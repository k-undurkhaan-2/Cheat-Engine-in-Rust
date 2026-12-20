//! Read-only, bounded memory inspection shared by CLI and Lua frontends.
use crate::*;
use iced_x86::{
    Decoder, DecoderError, DecoderOptions, Formatter, Instruction, InstructionInfoFactory,
    IntelFormatter, OpKind,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
};

fn argument(message: impl Into<String>) -> Error {
    Error::InspectionArgument(message.into())
}
fn address_error(error: Error) -> Error {
    match error {
        Error::Invalid(message) => argument(message),
        other => other,
    }
}

pub const MAX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_INSTRUCTIONS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Architecture {
    X86,
    X64,
}
impl Architecture {
    pub fn bits(self) -> u32 {
        match self {
            Self::X86 => 32,
            Self::X64 => 64,
        }
    }
    fn width(self) -> usize {
        (self.bits() / 8) as usize
    }
    fn from_width(width: usize) -> Result<Self> {
        match width {
            4 => Ok(Self::X86),
            8 => Ok(Self::X64),
            _ => Err(invalid("unsupported pointer width")),
        }
    }
    fn end(self) -> u64 {
        match self {
            Self::X86 => 1 << 32,
            Self::X64 => u64::MAX,
        }
    }
}

#[derive(Debug, Clone)]
pub enum InspectSource {
    Live,
    Bytes {
        bytes: Vec<u8>,
        arch: Architecture,
        base: u64,
    },
    File {
        path: PathBuf,
        arch: Architecture,
        base: u64,
    },
    Snapshot {
        directory: PathBuf,
        frame: u64,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectKind {
    Dump,
    Disasm,
    Instruction,
}
#[derive(Debug, Clone)]
pub struct InspectRequest {
    pub source: InspectSource,
    pub address: Option<String>,
    pub kind: InspectKind,
    /// Bytes for a dump, maximum instruction count for disassembly, one for instruction.
    pub limit: usize,
}

/// Flat frontend options. Raw sources require an explicit architecture and base.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InspectOptions {
    pub address: Option<String>,
    pub bytes: Option<String>,
    pub file: Option<PathBuf>,
    pub snapshot: Option<PathBuf>,
    pub arch: Option<Architecture>,
    pub base: Option<String>,
    pub frame: Option<u64>,
    pub length: Option<usize>,
    pub count: Option<usize>,
}
impl InspectOptions {
    pub fn request(self, kind: InspectKind) -> Result<InspectRequest> {
        if usize::from(self.bytes.is_some())
            + usize::from(self.file.is_some())
            + usize::from(self.snapshot.is_some())
            > 1
        {
            return Err(argument("choose only one of bytes, file or snapshot"));
        }
        let raw = self.bytes.is_some() || self.file.is_some();
        if raw != (self.arch.is_some() && self.base.is_some())
            || (!raw && (self.arch.is_some() || self.base.is_some()))
        {
            return Err(argument(
                "arch and base are required only for bytes/file sources",
            ));
        }
        if self.frame.is_some() && self.snapshot.is_none() {
            return Err(argument("frame requires a snapshot source"));
        }
        if (self.length.is_some() && kind != InspectKind::Dump)
            || (self.count.is_some() && kind != InspectKind::Disasm)
        {
            return Err(argument("length is for dump; count is for disasm"));
        }
        let source = if raw {
            let arch = self.arch.expect("validated architecture");
            let base = numeric(self.base.as_deref().expect("validated base"))?;
            if let Some(text) = self.bytes {
                InspectSource::Bytes {
                    bytes: parse_bytes(&text)?,
                    arch,
                    base,
                }
            } else {
                InspectSource::File {
                    path: self.file.expect("file source"),
                    arch,
                    base,
                }
            }
        } else if let Some(directory) = self.snapshot {
            InspectSource::Snapshot {
                directory,
                frame: self.frame.unwrap_or(0),
            }
        } else {
            InspectSource::Live
        };
        let request = InspectRequest {
            source,
            address: self.address,
            kind,
            limit: match kind {
                InspectKind::Dump => self.length.unwrap_or(256),
                InspectKind::Disasm => self.count.unwrap_or(32),
                InspectKind::Instruction => 1,
            },
        };
        request.validate()?;
        Ok(request)
    }
}
impl InspectRequest {
    pub fn is_live(&self) -> bool {
        matches!(self.source, InspectSource::Live)
    }
    pub fn validate(&self) -> Result<()> {
        let max = if self.kind == InspectKind::Dump {
            MAX_BYTES
        } else if self.kind == InspectKind::Instruction {
            1
        } else {
            MAX_INSTRUCTIONS
        };
        if self.limit == 0 || self.limit > max {
            return Err(argument(format!("inspection limit must be 1..{max}")));
        }
        if self
            .address
            .as_ref()
            .is_some_and(|s| s.trim().is_empty() || s.len() > 4096)
        {
            return Err(argument("address must be nonempty and at most 4096 bytes"));
        }
        if matches!(
            self.source,
            InspectSource::Live | InspectSource::Snapshot { .. }
        ) && self.address.is_none()
        {
            return Err(argument("live and snapshot inspection require an address"));
        }
        if let InspectSource::Bytes { bytes, arch, base } = &self.source {
            if bytes.is_empty() || bytes.len() > MAX_BYTES {
                return Err(argument("byte source must contain 1..16777216 bytes"));
            }
            span(*arch, *base, bytes.len() as u64)?;
        }
        if let InspectSource::Bytes { arch, base, .. } | InspectSource::File { arch, base, .. } =
            &self.source
        {
            span(*arch, *base, 0)?;
            let address = self
                .address
                .as_deref()
                .map(numeric)
                .transpose()?
                .unwrap_or(*base);
            if address < *base {
                return Err(argument("address precedes source base"));
            }
            span(
                *arch,
                address,
                if self.kind == InspectKind::Dump {
                    self.limit as u64
                } else {
                    0
                },
            )?;
        }
        Ok(())
    }
}

fn numeric(text: &str) -> Result<u64> {
    let text = text.trim();
    if let Some(decimal) = text.strip_prefix('#') {
        decimal
            .parse()
            .map_err(|_| argument("invalid decimal address"))
    } else {
        u64::from_str_radix(
            text.strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(text),
            16,
        )
        .map_err(|_| argument("expected a numeric address"))
    }
}
fn parse_bytes(text: &str) -> Result<Vec<u8>> {
    if text.len() > MAX_BYTES * 3 {
        return Err(argument("byte source exceeds 16 MiB"));
    }
    let text: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || text.len() / 2 > MAX_BYTES
        || !text.iter().all(u8::is_ascii_hexdigit)
    {
        return Err(argument(
            "bytes must be complete hexadecimal byte pairs without wildcards",
        ));
    }
    Ok(text
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            u8::from_str_radix(std::str::from_utf8(p).expect("ASCII hex"), 16).expect("hex byte")
        })
        .collect())
}
fn span(arch: Architecture, address: u64, length: u64) -> Result<u64> {
    let end = address
        .checked_add(length)
        .ok_or_else(|| argument("inspection address overflow"))?;
    if address >= arch.end() || end > arch.end() {
        return Err(argument("inspection exceeds target address space"));
    }
    Ok(end)
}
fn hex(address: u64) -> String {
    format!("0x{address:016X}")
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceDescription {
    pub kind: String,
    pub path: Option<PathBuf>,
    pub frame: Option<u64>,
    pub sampled_started_us: Option<u64>,
    pub sampled_finished_us: Option<u64>,
    pub capture_complete: Option<bool>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    Complete,
    CountLimit,
    EndOfInput,
    Unreadable,
    NotCaptured,
    InvalidInstruction,
    TruncatedInstruction,
    AddressLimit,
}
#[derive(Debug, Clone, Serialize)]
pub struct UnavailableRange {
    #[serde(with = "crate::snapshot::hex")]
    pub address: u64,
    pub length: usize,
    pub reason: StopReason,
}
#[derive(Debug, Clone, Serialize)]
pub struct HexRow {
    #[serde(with = "crate::snapshot::hex")]
    pub address: u64,
    pub hex: String,
    pub ascii: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct RegisterAccess {
    pub register: String,
    pub access: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct MemoryOperand {
    pub segment: String,
    pub base: String,
    pub index: String,
    pub scale: u32,
    pub displacement: String,
    pub size: String,
    pub access: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct FlagAccess {
    pub read: u32,
    pub written: u32,
    pub cleared: u32,
    pub set: u32,
    pub undefined: u32,
}
#[derive(Debug, Clone, Serialize)]
pub struct InstructionRecord {
    #[serde(with = "crate::snapshot::hex")]
    pub address: u64,
    pub bytes: Vec<u8>,
    pub length: usize,
    pub text: String,
    pub mnemonic: String,
    pub flow_control: String,
    pub branch_target: Option<String>,
    pub ip_relative_address: Option<String>,
    pub symbol: Option<String>,
    pub target_symbol: Option<String>,
    pub registers: Vec<RegisterAccess>,
    pub memory_operands: Vec<MemoryOperand>,
    pub flags: FlagAccess,
}
impl InstructionRecord {
    /// CE-compatible field boundaries; mnemonic formatting is the documented Intel subset.
    pub fn ce_text(&self, arch: Architecture) -> String {
        format!(
            "{:0width$X} - {} - {}",
            self.address,
            byte_text(&self.bytes),
            self.text,
            width = arch.width() * 2
        )
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    pub operation: InspectKind,
    pub source: SourceDescription,
    pub architecture: Architecture,
    #[serde(with = "crate::snapshot::hex")]
    pub address: u64,
    #[serde(with = "crate::snapshot::hex")]
    pub next_address: u64,
    pub complete: bool,
    pub stop_reason: StopReason,
    pub bytes: Vec<Option<u8>>,
    pub rows: Vec<HexRow>,
    pub instructions: Vec<InstructionRecord>,
    pub unavailable: Vec<UnavailableRange>,
}
pub fn byte_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

enum Reader<'a> {
    Live(&'a dyn MemoryAccess),
    Bytes {
        bytes: &'a [u8],
        base: u64,
    },
    File {
        file: File,
        base: u64,
        length: u64,
    },
    Snapshot {
        reader: Box<SnapshotReader>,
        frame: u64,
    },
}
impl Reader<'_> {
    fn finite(&self) -> bool {
        matches!(self, Self::Bytes { .. } | Self::File { .. })
    }
    fn read(
        &mut self,
        address: u64,
        length: usize,
        cancel: &Cancellation,
    ) -> Result<SnapshotWindow> {
        cancel.check()?;
        match self {
            Self::Snapshot { reader, frame } => {
                reader.read_window_with_coverage(*frame, address, length, cancel)
            }
            Self::Live(memory) => {
                let mut w = SnapshotWindow {
                    bytes: vec![0; length],
                    valid: vec![0; length],
                    captured: vec![1; length],
                };
                read_valid(*memory, address, &mut w.bytes, &mut w.valid, cancel)?;
                cancel.check()?;
                if !memory.is_alive() {
                    return Err(Error::ProcessExited);
                }
                Ok(w)
            }
            Self::Bytes { bytes, base } => {
                let offset = address
                    .checked_sub(*base)
                    .filter(|&n| n <= bytes.len() as u64)
                    .ok_or_else(|| argument("address outside byte source"))?
                    as usize;
                let count = length.min(bytes.len() - offset);
                Ok(SnapshotWindow {
                    bytes: bytes[offset..offset + count].to_vec(),
                    valid: vec![1; count],
                    captured: vec![1; count],
                })
            }
            Self::File {
                file,
                base,
                length: file_length,
            } => {
                let offset = address
                    .checked_sub(*base)
                    .filter(|&n| n <= *file_length)
                    .ok_or_else(|| argument("address outside file mapping"))?;
                let count = (length as u64).min(*file_length - offset) as usize;
                file.seek(SeekFrom::Start(offset))?;
                let mut bytes = vec![0; count];
                file.read_exact(&mut bytes)?;
                cancel.check()?;
                Ok(SnapshotWindow {
                    bytes,
                    valid: vec![1; count],
                    captured: vec![1; count],
                })
            }
        }
    }
}
struct Prepared<'a> {
    reader: Reader<'a>,
    arch: Architecture,
    address: u64,
    source: SourceDescription,
    modules: Vec<ModuleInfo>,
    symbols: BTreeMap<String, u64>,
}
// Address parsing for recorded modules cannot consult or dereference a live process.
struct RecordedModules {
    modules: Vec<ModuleInfo>,
    width: usize,
}
impl MemoryAccess for RecordedModules {
    fn pid(&self) -> u32 {
        0
    }
    fn pointer_width(&self) -> usize {
        self.width
    }
    fn is_alive(&self) -> bool {
        true
    }
    fn regions(&self) -> Result<Vec<MemoryRegion>> {
        Ok(Vec::new())
    }
    fn modules(&self) -> Result<Vec<ModuleInfo>> {
        Ok(self.modules.clone())
    }
    fn read_into(&self, _: u64, _: &mut [u8]) -> Result<usize> {
        Err(invalid(
            "offline address expressions cannot dereference memory",
        ))
    }
    fn write(&self, _: u64, _: &[u8]) -> Result<usize> {
        Err(invalid("inspection is read-only"))
    }
}
fn prepare<'a>(
    context: Option<&'a ScriptContext>,
    request: &'a InspectRequest,
) -> Result<Prepared<'a>> {
    let mut source = SourceDescription {
        kind: String::new(),
        path: None,
        frame: None,
        sampled_started_us: None,
        sampled_finished_us: None,
        capture_complete: None,
    };
    let mut modules = Vec::new();
    let mut symbols = BTreeMap::new();
    let (reader, arch, address) = match &request.source {
        InspectSource::Live => {
            source.kind = "live".into();
            let context =
                context.ok_or_else(|| invalid("live inspection requires an attached process"))?;
            if !context.memory.is_alive() {
                return Err(Error::ProcessExited);
            }
            let arch = Architecture::from_width(context.memory.pointer_width())?;
            let address = context
                .resolve(request.address.as_deref().expect("validated address"))
                .map_err(address_error)?;
            modules = context.memory.modules().unwrap_or_default();
            symbols = context
                .symbols
                .read()
                .map_err(|_| invalid("symbol lock"))?
                .clone();
            (Reader::Live(&*context.memory), arch, address)
        }
        InspectSource::Bytes { bytes, arch, base } => {
            source.kind = "bytes".into();
            (
                Reader::Bytes { bytes, base: *base },
                *arch,
                request
                    .address
                    .as_deref()
                    .map(numeric)
                    .transpose()?
                    .unwrap_or(*base),
            )
        }
        InspectSource::File { path, arch, base } => {
            source.kind = "file".into();
            source.path = Some(path.clone());
            let file = File::open(path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.len() == 0 {
                return Err(argument("file source must be a nonempty regular file"));
            }
            let length = metadata.len();
            span(*arch, *base, length)?;
            (
                Reader::File {
                    file,
                    base: *base,
                    length,
                },
                *arch,
                request
                    .address
                    .as_deref()
                    .map(numeric)
                    .transpose()?
                    .unwrap_or(*base),
            )
        }
        InspectSource::Snapshot { directory, frame } => {
            source.kind = "snapshot".into();
            source.path = Some(directory.clone());
            source.frame = Some(*frame);
            let reader = SnapshotReader::open(directory)?;
            if *frame >= reader.manifest.frames.len() as u64 {
                return Err(argument("snapshot frame index is out of range"));
            }
            let metadata = reader.frame(*frame)?;
            if metadata.mode == SnapshotMode::ExactPool {
                return Err(argument(
                    "exact-pool inspection is unsupported; use snapshot export",
                ));
            }
            let arch = Architecture::from_width(reader.manifest.identity.pointer_width)?;
            source.sampled_started_us = Some(metadata.started_us);
            source.sampled_finished_us = Some(metadata.finished_us);
            source.capture_complete = Some(metadata.stats.capture_complete);
            modules = metadata
                .modules
                .into_iter()
                .map(|m| ModuleInfo {
                    name: m.name,
                    base: m.base,
                    size: m.size,
                })
                .collect();
            let memory = RecordedModules {
                modules: modules.clone(),
                width: arch.width(),
            };
            let address = AddressExpr::new(request.address.as_deref().expect("validated address"))
                .resolve(&memory, &Symbols::default())
                .map_err(address_error)?;
            (
                Reader::Snapshot {
                    reader: Box::new(reader),
                    frame: *frame,
                },
                arch,
                address,
            )
        }
    };
    span(arch, address, 0)?;
    Ok(Prepared {
        reader,
        arch,
        address,
        source,
        modules,
        symbols,
    })
}
fn annotation(prepared: &Prepared<'_>, address: u64) -> Option<String> {
    prepared
        .symbols
        .iter()
        .find(|(_, value)| **value == address)
        .map(|(name, _)| name.clone())
        .or_else(|| {
            prepared
                .modules
                .iter()
                .find(|m| address >= m.base && address - m.base < m.size)
                .map(|m| format!("{}+{:X}", m.name, address - m.base))
        })
}
fn instruction_record(
    prepared: &Prepared<'_>,
    instruction: &Instruction,
    bytes: &[u8],
    formatter: &mut IntelFormatter,
    factory: &mut InstructionInfoFactory,
) -> InstructionRecord {
    let mut text = String::new();
    formatter.format(instruction, &mut text);
    let info = factory.info(instruction);
    let target = (0..instruction.op_count()).find_map(|i| {
        matches!(
            instruction.op_kind(i),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
        .then(|| instruction.near_branch_target())
    });
    InstructionRecord {
        address: instruction.ip(),
        bytes: bytes.to_vec(),
        length: instruction.len(),
        text,
        mnemonic: format!("{:?}", instruction.mnemonic()).to_ascii_lowercase(),
        flow_control: format!("{:?}", instruction.flow_control()),
        branch_target: target.map(hex),
        ip_relative_address: instruction
            .is_ip_rel_memory_operand()
            .then(|| hex(instruction.ip_rel_memory_address())),
        symbol: annotation(prepared, instruction.ip()),
        target_symbol: target.and_then(|address| annotation(prepared, address)),
        registers: info
            .used_registers()
            .iter()
            .map(|r| RegisterAccess {
                register: format!("{:?}", r.register()).to_ascii_lowercase(),
                access: format!("{:?}", r.access()),
            })
            .collect(),
        memory_operands: info
            .used_memory()
            .iter()
            .map(|m| MemoryOperand {
                segment: format!("{:?}", m.segment()).to_ascii_lowercase(),
                base: format!("{:?}", m.base()).to_ascii_lowercase(),
                index: format!("{:?}", m.index()).to_ascii_lowercase(),
                scale: m.scale(),
                displacement: hex(m.displacement()),
                size: format!("{:?}", m.memory_size()),
                access: format!("{:?}", m.access()),
            })
            .collect(),
        flags: FlagAccess {
            read: instruction.rflags_read(),
            written: instruction.rflags_written(),
            cleared: instruction.rflags_cleared(),
            set: instruction.rflags_set(),
            undefined: instruction.rflags_undefined(),
        },
    }
}
fn missing(window: &SnapshotWindow, index: usize) -> Option<StopReason> {
    if index >= window.bytes.len() {
        Some(StopReason::EndOfInput)
    } else if window.captured[index] == 0 {
        Some(StopReason::NotCaptured)
    } else if window.valid[index] == 0 {
        Some(StopReason::Unreadable)
    } else {
        None
    }
}
fn missing_ranges(window: &SnapshotWindow, address: u64, length: usize) -> Vec<UnavailableRange> {
    let mut result: Vec<UnavailableRange> = Vec::new();
    for i in 0..length {
        if let Some(reason) = missing(window, i) {
            if let Some(last) = result.last_mut()
                && last.reason == reason
                && last.address + last.length as u64 == address + i as u64
            {
                last.length += 1;
            } else {
                result.push(UnavailableRange {
                    address: address + i as u64,
                    length: 1,
                    reason,
                });
            }
        }
    }
    result
}

pub fn inspect(
    context: Option<&ScriptContext>,
    request: &InspectRequest,
    cancel: &Cancellation,
) -> Result<InspectReport> {
    request.validate()?;
    cancel.check()?;
    let mut prepared = prepare(context, request)?;
    let capacity = if request.kind == InspectKind::Dump {
        span(prepared.arch, prepared.address, request.limit as u64)?;
        request.limit
    } else {
        (request.limit * 15)
            .min((prepared.arch.end() - prepared.address).min(usize::MAX as u64) as usize)
    };
    let window = prepared.reader.read(prepared.address, capacity, cancel)?;
    let mut report = InspectReport {
        operation: request.kind,
        source: prepared.source.clone(),
        architecture: prepared.arch,
        address: prepared.address,
        next_address: prepared.address,
        complete: true,
        stop_reason: StopReason::Complete,
        bytes: Vec::new(),
        rows: Vec::new(),
        instructions: Vec::new(),
        unavailable: Vec::new(),
    };
    if request.kind == InspectKind::Dump {
        report.unavailable = missing_ranges(&window, prepared.address, capacity);
        report.bytes = (0..capacity)
            .map(|i| missing(&window, i).is_none().then(|| window.bytes[i]))
            .collect();
        report.rows = report
            .bytes
            .chunks(16)
            .enumerate()
            .map(|(i, bytes)| HexRow {
                address: prepared.address + (i * 16) as u64,
                hex: bytes
                    .iter()
                    .map(|b| b.map_or_else(|| "??".into(), |b| format!("{b:02X}")))
                    .collect::<Vec<_>>()
                    .join(" "),
                ascii: bytes
                    .iter()
                    .map(|b| match b {
                        Some(32..=126) => char::from(b.unwrap()),
                        Some(_) => '.',
                        None => '?',
                    })
                    .collect(),
            })
            .collect();
        report.complete = report.unavailable.is_empty();
        if let Some(first) = report.unavailable.first() {
            report.stop_reason = first.reason;
        }
        report.next_address += capacity as u64;
    } else {
        let mut formatter = IntelFormatter::new();
        formatter.options_mut().set_hex_prefix("0x");
        formatter.options_mut().set_hex_suffix("");
        formatter.options_mut().set_uppercase_hex(true);
        let mut factory = InstructionInfoFactory::new();
        let mut offset = 0;
        while report.instructions.len() < request.limit {
            cancel.check()?;
            if offset == window.bytes.len() && prepared.reader.finite() {
                report.stop_reason = StopReason::EndOfInput;
                report.complete = !report.instructions.is_empty();
                break;
            }
            if offset == capacity {
                report.complete = false;
                report.stop_reason = StopReason::AddressLimit;
                break;
            }
            if let Some(reason) = missing(&window, offset) {
                report.complete = false;
                report.stop_reason = reason;
                report.unavailable =
                    missing_ranges(&window, prepared.address, (offset + 15).min(capacity));
                break;
            }
            let available = (offset..window.bytes.len())
                .take(15)
                .take_while(|&i| missing(&window, i).is_none())
                .count();
            let mut decoder = Decoder::with_ip(
                prepared.arch.bits(),
                &window.bytes[offset..offset + available],
                prepared.address + offset as u64,
                DecoderOptions::NONE,
            );
            let instruction = decoder.decode();
            if instruction.is_invalid() {
                report.complete = false;
                report.stop_reason = if decoder.last_error() == DecoderError::NoMoreBytes {
                    let reason = missing(&window, offset + available);
                    if matches!(
                        reason,
                        Some(StopReason::Unreadable | StopReason::NotCaptured)
                    ) {
                        reason.unwrap()
                    } else {
                        StopReason::TruncatedInstruction
                    }
                } else {
                    StopReason::InvalidInstruction
                };
                report.unavailable =
                    missing_ranges(&window, prepared.address, (offset + 15).min(capacity));
                break;
            }
            report.instructions.push(instruction_record(
                &prepared,
                &instruction,
                &window.bytes[offset..offset + instruction.len()],
                &mut formatter,
                &mut factory,
            ));
            offset += instruction.len();
            report.next_address = prepared.address + offset as u64;
        }
        if report.instructions.len() == request.limit {
            report.stop_reason = StopReason::CountLimit;
        }
    }
    cancel.check()?;
    Ok(report)
}

/// Return CE's actual Lua order: extra, opcode, bytes, address.
pub fn split_disassembled(text: &str) -> Result<(String, String, String, String)> {
    let (address, rest) = text
        .split_once(" - ")
        .ok_or_else(|| argument("invalid disassembled string"))?;
    let (bytes, rest) = rest
        .split_once(" - ")
        .ok_or_else(|| argument("invalid disassembled string"))?;
    let (opcode, extra) = rest.split_once(" : ").unwrap_or((rest, ""));
    if address.trim().is_empty() || opcode.trim().is_empty() {
        return Err(argument("invalid disassembled string"));
    }
    parse_bytes(bytes)?;
    Ok((
        extra.trim().into(),
        opcode.trim().into(),
        bytes.trim().into(),
        address.trim().to_ascii_uppercase(),
    ))
}

#[cfg(test)]
#[path = "inspect_tests.rs"]
mod tests;
