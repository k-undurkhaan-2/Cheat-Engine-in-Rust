//! GitHub-hosted Windows only. The inspected fixture bytes are never executed.
#![cfg(all(windows, target_arch = "x86_64"))]
use ce_core::{inspect::*, *};
use ce_lua::LuaRuntime;
use serde_json::Value;
use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
};

struct Fixture {
    child: Child,
    base: u64,
}
impl Fixture {
    fn new(x86: bool) -> Self {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        let executable = if x86 {
            Path::new(env!("CARGO_BIN_EXE_cer-test-target"))
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("i686-pc-windows-msvc/debug/cer-test-target.exe")
        } else {
            PathBuf::from(env!("CARGO_BIN_EXE_cer-test-target"))
        };
        let mut child = Command::new(executable)
            .arg("--inspection-fixture")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let info: Value = serde_json::from_str(&line).unwrap();
        let base = u64::from_str_radix(
            info["inspection_base"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        Self { child, base }
    }
    fn context(&self) -> ScriptContext {
        ScriptContext::new(Arc::new(ProcessSession::open(self.child.id()).unwrap()))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn request(base: u64, kind: InspectKind, limit: usize) -> InspectRequest {
    InspectRequest {
        source: InspectSource::Live,
        address: Some(format!("{base:X}")),
        kind,
        limit,
    }
}
fn quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\\', "/"))
}

#[test]
#[ignore = "hosted read-only memory acceptance"]
fn live_bitness_access_metadata_and_page_boundaries_x86_x64() {
    for x86 in [false, true] {
        let fixture = Fixture::new(x86);
        let ctx = fixture.context();
        let protection = ctx.memory.query_region(fixture.base).unwrap();
        assert!(!protection.executable);
        let report = inspect(
            Some(&ctx),
            &request(fixture.base, InspectKind::Disasm, if x86 { 6 } else { 5 }),
            &Cancellation::default(),
        )
        .unwrap();
        assert!(report.complete);
        assert_eq!(report.instructions[0].length, if x86 { 1 } else { 3 });
        let call = report
            .instructions
            .iter()
            .find(|i| i.mnemonic == "call")
            .unwrap();
        assert_eq!(
            call.branch_target,
            Some(format!("0x{:016X}", fixture.base + 12))
        );
        let indirect = report
            .instructions
            .iter()
            .find(|i| i.mnemonic == "jmp")
            .unwrap();
        assert!(indirect.branch_target.is_none());
        assert!(!indirect.registers.is_empty());
        let short = inspect(
            Some(&ctx),
            &request(fixture.base + 4095, InspectKind::Instruction, 1),
            &Cancellation::default(),
        )
        .unwrap();
        assert!(short.complete);
        let broken = inspect(
            Some(&ctx),
            &request(fixture.base + 4094, InspectKind::Instruction, 1),
            &Cancellation::default(),
        )
        .unwrap();
        assert!(!broken.complete);
        assert_eq!(broken.stop_reason, StopReason::Unreadable);
        let dump = inspect(
            Some(&ctx),
            &request(fixture.base + 4095, InspectKind::Dump, 3),
            &Cancellation::default(),
        )
        .unwrap();
        assert_eq!(dump.bytes, [Some(0xc3), None, None]);
        assert_eq!(
            ctx.memory
                .query_region(fixture.base)
                .unwrap()
                .win32
                .unwrap()
                .protect,
            protection.win32.unwrap().protect
        );
    }
}

#[test]
#[ignore = "hosted read-only memory acceptance"]
fn lua_queries_and_snapshot_capture_readback_x86_x64() {
    for x86 in [false, true] {
        let fixture = Fixture::new(x86);
        let ctx = fixture.context();
        ctx.symbols
            .write()
            .unwrap()
            .insert("inspection".into(), fixture.base);
        let mut lua = LuaRuntime::new(ctx.clone()).unwrap();
        lua.execute(
            &format!(
                r#"
            assert(getInstructionSize('inspection') == {})
            local text = assert(disassemble('inspection'))
            local extra, opcode, bytes, address = splitDisassembledString(text)
            assert(extra == '' and #opcode > 0 and #bytes > 0 and #address > 0)
            assert(getInstructionSize('{:X}') == 1)
            local value, err = getInstructionSize('{:X}')
            assert(value == nil and type(err) == 'string')
        "#,
                if x86 { 1 } else { 3 },
                fixture.base + 4095,
                fixture.base + 4094
            ),
            "inspection queries",
        )
        .unwrap();
        for mode in [SnapshotMode::CandidateWindows, SnapshotMode::MemoryRegions] {
            let dir = tempfile::tempdir().unwrap();
            let id = ctx
                .table
                .lock()
                .unwrap()
                .add("bytes", ValueType::U8, &format!("{:X}", fixture.base), None)
                .unwrap();
            let source = if mode == SnapshotMode::CandidateWindows {
                SnapshotSource::Table { ids: vec![id] }
            } else {
                SnapshotSource::Regions {
                    options: ScanOptions {
                        start: fixture.base,
                        end: fixture.base + 15,
                        ..Default::default()
                    },
                }
            };
            let mut capture = SnapshotRequest::new(dir.path().join("snapshot 中文"), mode, source);
            capture.chunk_size = 512;
            capture.workers = 1;
            if mode == SnapshotMode::CandidateWindows {
                capture.before = Some(0);
                capture.after = Some(14);
            }
            capture_snapshot(&ctx, &capture, None, &SnapshotProgress::default()).unwrap();
            let count = if x86 { 6 } else { 5 };
            let output = Command::new(env!("CARGO_BIN_EXE_cer"))
                .args([
                    "--json",
                    "memory",
                    "disasm",
                    &format!("{:X}", fixture.base),
                    "--count",
                    &count.to_string(),
                    "--snapshot",
                ])
                .arg(&capture.output)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["source"]["kind"], "snapshot");
            assert!(report["source"]["sampled_started_us"].is_number());
            assert_eq!(report["instructions"].as_array().unwrap().len(), count);
            lua.execute(&format!("local r=cer.memory.disasm{{snapshot={},address='{:X}',count={count}}}; assert(r.complete and #r.instructions=={count}); local d=cer.memory.dump{{snapshot={},address='{:X}',length=17}}; assert(not d.complete and d.bytes[16]==false)", quote(&capture.output), fixture.base, quote(&capture.output), fixture.base), "snapshot inspection").unwrap();
        }
    }
}

#[test]
#[ignore = "hosted read-only memory acceptance"]
fn cli_inspection_preserves_scan_table_and_background_script_x86_x64() {
    for x86 in [false, true] {
        let fixture = Fixture::new(x86);
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("waiting.lua");
        std::fs::write(&script, "while true do sleep(20) end").unwrap();
        let commands = dir.path().join("commands.txt");
        std::fs::write(&commands, format!("table add retained u8 {:X}\nscan u8 72 --start {:X} --end {:X}\nresults\nlua {} --background\nmemory instruction {:X}\nmemory instruction --bytes 90 --arch x64 --base FFFF000000000000\njobs\ntable list\nresults\nstop\nquit\n", fixture.base, fixture.base, fixture.base + 15, quote(&script), fixture.base)).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_cer"))
            .args([
                "--json",
                "--pid",
                &fixture.child.id().to_string(),
                "--commands",
            ])
            .arg(commands)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let rows: Vec<Value> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(rows[4]["complete"], true);
        assert_eq!(rows[5]["address"], "0xFFFF000000000000");
        assert_eq!(rows[6]["running"], true);
        assert_eq!(rows[7][0]["description"], "retained");
        assert_eq!(rows[2], rows[8]);
        assert_eq!(rows[9]["stopped"], true);
    }
}

#[test]
#[ignore = "hosted read-only memory acceptance"]
fn target_exit_and_cancel_leave_inspection_without_target_mutation() {
    let mut fixture = Fixture::new(false);
    let ctx = fixture.context();
    let cancel = Cancellation::default();
    cancel.cancel();
    assert!(matches!(
        inspect(
            Some(&ctx),
            &request(fixture.base, InspectKind::Dump, 16),
            &cancel
        ),
        Err(Error::Cancelled)
    ));
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    assert!(matches!(
        inspect(
            Some(&ctx),
            &request(fixture.base, InspectKind::Instruction, 1),
            &Cancellation::default()
        ),
        Err(Error::ProcessExited)
    ));
}
