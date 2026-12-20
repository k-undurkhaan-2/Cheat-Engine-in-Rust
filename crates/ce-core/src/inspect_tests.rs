use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

fn raw(text: &str, arch: Architecture, kind: InspectKind, limit: usize) -> InspectRequest {
    InspectRequest {
        source: InspectSource::Bytes {
            bytes: parse_bytes(text).unwrap(),
            arch,
            base: 0x1000,
        },
        address: None,
        kind,
        limit,
    }
}
fn run(request: &InspectRequest) -> InspectReport {
    inspect(None, request, &Cancellation::default()).unwrap()
}

#[test]
fn bitness_lengths_eof_and_instruction_metadata() {
    for arch in [Architecture::X86, Architecture::X64] {
        let report = run(&raw("B8 07 00 00 00 C3", arch, InspectKind::Disasm, 32));
        assert!(report.complete);
        assert_eq!(report.stop_reason, StopReason::EndOfInput);
        assert_eq!(report.instructions.len(), 2);
        assert_eq!(report.instructions[0].length, 5);
        assert_eq!(report.instructions[1].flow_control, "Return");
        assert_eq!(report.next_address, 0x1006);
    }
    let x86 = run(&raw(
        "48 89 C0",
        Architecture::X86,
        InspectKind::Instruction,
        1,
    ));
    let x64 = run(&raw(
        "48 89 C0",
        Architecture::X64,
        InspectKind::Instruction,
        1,
    ));
    assert_eq!(x86.instructions[0].mnemonic, "dec");
    assert_eq!(x86.instructions[0].length, 1);
    assert_eq!(x64.instructions[0].mnemonic, "mov");
    assert_eq!(x64.instructions[0].length, 3);
    assert!(x86.instructions[0].flags.written != 0);
}

#[test]
fn static_targets_registers_memory_flags_and_ce_field_order() {
    let report = run(&raw(
        "E8 10 00 00 00 FF E0 48 8B 05 10 00 00 00 F3 0F 10 01 39 D8",
        Architecture::X64,
        InspectKind::Disasm,
        5,
    ));
    assert_eq!(
        report.instructions[0].branch_target.as_deref(),
        Some("0x0000000000001015")
    );
    assert!(report.instructions[1].branch_target.is_none());
    assert_eq!(report.instructions[1].flow_control, "IndirectBranch");
    assert_eq!(
        report.instructions[2].ip_relative_address.as_deref(),
        Some("0x000000000000101E")
    );
    assert!(
        report.instructions[2]
            .registers
            .iter()
            .any(|r| r.register == "rax" && r.access == "Write")
    );
    assert!(
        report.instructions[3]
            .memory_operands
            .iter()
            .any(|m| m.base == "rcx" && m.access == "Read")
    );
    assert_ne!(report.instructions[4].flags.written, 0);
    let instruction = &report.instructions[0];
    let (extra, opcode, bytes, address) =
        split_disassembled(&instruction.ce_text(Architecture::X64)).unwrap();
    assert_eq!(extra, "");
    assert_eq!(opcode, instruction.text);
    assert_eq!(bytes, "E8 10 00 00 00");
    assert_eq!(address, "0000000000001000");
    assert_eq!(
        split_disassembled("00401000 - 90 - nop : comment").unwrap(),
        (
            "comment".into(),
            "nop".into(),
            "90".into(),
            "00401000".into()
        )
    );
    assert!(split_disassembled("not an instruction").is_err());
}

#[test]
fn invalid_truncated_and_maximum_length_instructions_are_distinct() {
    for (bytes, reason) in [
        (
            "0F 04 00 00 00 00 00 00 00 00 00 00 00 00 00",
            StopReason::InvalidInstruction,
        ),
        ("E8 01", StopReason::TruncatedInstruction),
    ] {
        let report = run(&raw(bytes, Architecture::X64, InspectKind::Instruction, 1));
        assert!(!report.complete);
        assert_eq!(report.stop_reason, reason);
        assert_eq!(report.next_address, 0x1000);
    }
    let text = format!("{}90", "66 ".repeat(14));
    assert_eq!(
        run(&raw(&text, Architecture::X64, InspectKind::Instruction, 1)).instructions[0].length,
        15
    );
    let text = format!("{}90", "66 ".repeat(15));
    assert!(!run(&raw(&text, Architecture::X64, InspectKind::Instruction, 1)).complete);
}

#[test]
fn dump_file_offsets_missing_bytes_and_high_addresses_preserve_precision() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample.bin");
    std::fs::write(&path, [b'A', 0, 0x90, 0xc3]).unwrap();
    let base = 0xffff_0000_0000_0001;
    let request = InspectRequest {
        source: InspectSource::File {
            path,
            arch: Architecture::X64,
            base,
        },
        address: Some(hex(base + 2)),
        kind: InspectKind::Dump,
        limit: 4,
    };
    let report = run(&request);
    assert_eq!(report.bytes, [Some(0x90), Some(0xc3), None, None]);
    assert_eq!(report.rows[0].hex, "90 C3 ?? ??");
    assert_eq!(report.rows[0].ascii, "..??");
    assert!(!report.complete);
    assert_eq!(report.unavailable[0].reason, StopReason::EndOfInput);
    assert_eq!(
        serde_json::to_value(report).unwrap()["address"],
        "0xFFFF000000000003"
    );
}

#[test]
fn input_limits_conflicts_and_x86_boundary_are_checked() {
    for text in ["", "9", "??", "A?", "zz", "🙂"] {
        assert!(parse_bytes(text).is_err());
    }
    assert_eq!(parse_bytes("90\tC3").unwrap(), [0x90, 0xc3]);
    let bad_options = [
        r#"{"bytes":"90"}"#,
        r#"{"arch":"x64","base":"0"}"#,
        r#"{"bytes":"90","file":"x","arch":"x64","base":"0"}"#,
        r#"{"snapshot":"x","arch":"x86","address":"1000"}"#,
        r#"{"frame":1,"address":"1000"}"#,
        r#"{"length":1,"address":"1000"}"#,
    ];
    for text in bad_options {
        assert!(
            serde_json::from_str::<InspectOptions>(text)
                .unwrap()
                .request(InspectKind::Disasm)
                .is_err(),
            "{text}"
        );
    }
    let mut request = raw("90", Architecture::X86, InspectKind::Instruction, 1);
    if let InspectSource::Bytes { base, .. } = &mut request.source {
        *base = u32::MAX as u64;
    }
    assert!(run(&request).complete);
    request.kind = InspectKind::Dump;
    request.limit = 2;
    assert!(inspect(None, &request, &Cancellation::default()).is_err());
    request.limit = MAX_BYTES + 1;
    assert!(request.validate().is_err());
    request.kind = InspectKind::Disasm;
    request.limit = MAX_INSTRUCTIONS + 1;
    assert!(request.validate().is_err());
}

struct Memory {
    bytes: Vec<u8>,
    width: usize,
    alive: AtomicBool,
    cancel_on_read: Option<Cancellation>,
}
impl MemoryAccess for Memory {
    fn pid(&self) -> u32 {
        123
    }
    fn pointer_width(&self) -> usize {
        self.width
    }
    fn creation_time(&self) -> Result<u64> {
        Ok(1)
    }
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
    fn modules(&self) -> Result<Vec<ModuleInfo>> {
        Ok(vec![ModuleInfo {
            name: "fixture.exe".into(),
            base: 0x1000,
            size: self.bytes.len() as u64,
        }])
    }
    fn regions(&self) -> Result<Vec<MemoryRegion>> {
        Ok(vec![self.query_region(0x1000)?])
    }
    fn query_region(&self, address: u64) -> Result<MemoryRegion> {
        let (size, state, protect) = if address < 0x1000 {
            (0x1000 - address, 0x10000, 0)
        } else if address < 0x1000 + self.bytes.len() as u64 {
            (0x1000 + self.bytes.len() as u64 - address, 0x1000, 0x02)
        } else {
            return Err(invalid("outside fixture"));
        };
        Ok(MemoryRegion::from_win32(
            address,
            size,
            Win32RegionMetadata {
                state,
                protect,
                r#type: 0x20000,
                allocation_base: 0x1000,
                allocation_protect: 0x02,
                valid_fields: 0,
            },
        ))
    }
    fn read_into(&self, address: u64, buffer: &mut [u8]) -> Result<usize> {
        if !self.is_alive() {
            return Err(Error::ProcessExited);
        }
        if let Some(cancel) = &self.cancel_on_read {
            cancel.cancel();
        }
        let Some(offset) = address
            .checked_sub(0x1000)
            .filter(|&n| n < self.bytes.len() as u64)
        else {
            return Err(Error::Memory {
                operation: "read",
                address,
                code: 299,
                transferred: 0,
            });
        };
        let count = buffer.len().min(self.bytes.len() - offset as usize);
        buffer[..count].copy_from_slice(&self.bytes[offset as usize..offset as usize + count]);
        Ok(count)
    }
    fn write(&self, _: u64, _: &[u8]) -> Result<usize> {
        panic!("inspection must not write")
    }
    fn protect(&self, _: u64, _: usize, _: PageProtection) -> Result<()> {
        panic!("inspection must not change protections")
    }
    fn allocate(&self, _: usize, _: Option<u64>, _: PageProtection) -> Result<u64> {
        panic!("inspection must not allocate in target")
    }
}
fn memory(bytes: Vec<u8>, width: usize) -> Arc<Memory> {
    Arc::new(Memory {
        bytes,
        width,
        alive: AtomicBool::new(true),
        cancel_on_read: None,
    })
}

#[test]
fn live_inspection_reads_short_instructions_without_requiring_a_full_lookahead() {
    for width in [4, 8] {
        let ctx = ScriptContext::new(memory(vec![0x90, 0xc3], width));
        ctx.symbols.write().unwrap().insert("entry".into(), 0x1000);
        ctx.cancel.cancel(); // Inspection uses its own token and never resets the job's token.
        let request = InspectOptions {
            address: Some("entry".into()),
            count: Some(2),
            ..Default::default()
        }
        .request(InspectKind::Disasm)
        .unwrap();
        let report = inspect(Some(&ctx), &request, &Cancellation::default()).unwrap();
        assert!(report.complete);
        assert_eq!(report.instructions.len(), 2);
        assert!(ctx.cancel.is_cancelled());
        assert_eq!(report.instructions[0].symbol.as_deref(), Some("entry"));
        let request = InspectRequest {
            limit: 3,
            ..request
        };
        let report = inspect(Some(&ctx), &request, &Cancellation::default()).unwrap();
        assert!(!report.complete);
        assert_eq!(report.stop_reason, StopReason::Unreadable);
        assert_eq!(report.next_address, 0x1002);
    }
}

#[test]
fn cancellation_exit_and_offline_source_isolation() {
    let cancel = Cancellation::default();
    let ctx = ScriptContext::new(Arc::new(Memory {
        bytes: vec![0x90],
        width: 4,
        alive: AtomicBool::new(true),
        cancel_on_read: Some(cancel.clone()),
    }));
    let live = InspectOptions {
        address: Some("1000".into()),
        ..Default::default()
    }
    .request(InspectKind::Instruction)
    .unwrap();
    assert!(matches!(
        inspect(Some(&ctx), &live, &cancel),
        Err(Error::Cancelled)
    ));
    let m = memory(vec![0x90], 4);
    let ctx = ScriptContext::new(m.clone());
    m.alive.store(false, Ordering::Relaxed);
    assert!(matches!(
        inspect(Some(&ctx), &live, &Cancellation::default()),
        Err(Error::ProcessExited)
    ));
    let report = inspect(
        Some(&ctx),
        &raw("48 89 C0", Architecture::X64, InspectKind::Instruction, 1),
        &Cancellation::default(),
    )
    .unwrap();
    assert_eq!(report.architecture, Architecture::X64);
    assert!(report.complete);
    assert!(report.instructions[0].symbol.is_none());
}

#[test]
fn snapshot_modes_and_legacy_frames_use_recorded_modules_and_coverage() {
    use sha2::{Digest, Sha256};
    for mode in [SnapshotMode::MemoryRegions, SnapshotMode::CandidateWindows] {
        for version in 1..=3 {
            let temp = tempfile::tempdir().unwrap();
            let ctx = ScriptContext::new(memory(vec![0x90, 0xc3, 0, 0, 0, 0], 8));
            let id = ctx
                .table
                .lock()
                .unwrap()
                .add("code", ValueType::U8, "1000", None)
                .unwrap();
            let source = if mode == SnapshotMode::MemoryRegions {
                SnapshotSource::Regions {
                    options: ScanOptions {
                        start: 0x1000,
                        end: 0x1006,
                        ..Default::default()
                    },
                }
            } else {
                SnapshotSource::Table { ids: vec![id] }
            };
            let mut capture = SnapshotRequest::new(temp.path().join("capture"), mode, source);
            capture.chunk_size = 512;
            capture.workers = 1;
            if mode == SnapshotMode::CandidateWindows {
                capture.before = Some(0);
                capture.after = Some(5);
            }
            capture_snapshot(&ctx, &capture, None, &SnapshotProgress::default()).unwrap();
            let manifest_path = capture.output.join("manifest.json");
            let mut manifest: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
            let frame_path = capture
                .output
                .join(manifest["frames"][0]["directory"].as_str().unwrap())
                .join("frame.json");
            let mut frame: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&frame_path).unwrap()).unwrap();
            manifest["version"] = version.into();
            frame["version"] = version.into();
            if version < 3 {
                frame.as_object_mut().unwrap().remove("region_query");
                frame["stats"]
                    .as_object_mut()
                    .unwrap()
                    .remove("region_metadata_complete");
            }
            let bytes = serde_json::to_vec(&frame).unwrap();
            manifest["frames"][0]["sha256"] = format!("{:x}", Sha256::digest(&bytes)).into();
            std::fs::write(&frame_path, bytes).unwrap();
            std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
            let request = InspectOptions {
                snapshot: Some(capture.output.clone()),
                address: Some("fixture.exe+0".into()),
                count: Some(2),
                ..Default::default()
            }
            .request(InspectKind::Disasm)
            .unwrap();
            assert!(run(&request).complete);
            let dump = InspectRequest {
                kind: InspectKind::Dump,
                limit: 8,
                ..request.clone()
            };
            let report = run(&dump);
            assert!(!report.complete);
            assert_eq!(report.unavailable[0].reason, StopReason::NotCaptured);
            let bad_frame = InspectRequest {
                source: InspectSource::Snapshot {
                    directory: capture.output.clone(),
                    frame: 1,
                },
                ..request.clone()
            };
            assert!(inspect(None, &bad_frame, &Cancellation::default()).is_err());
            manifest["request"]["mode"] = "exact-pool".into();
            frame["mode"] = "exact-pool".into();
            let bytes = serde_json::to_vec(&frame).unwrap();
            manifest["frames"][0]["sha256"] = format!("{:x}", Sha256::digest(&bytes)).into();
            std::fs::write(&frame_path, bytes).unwrap();
            std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
            assert!(
                inspect(None, &request, &Cancellation::default())
                    .unwrap_err()
                    .to_string()
                    .contains("exact-pool")
            );
        }
    }
}
