use super::*;
use ce_core::inspect::{
    self, Architecture, InspectKind, InspectOptions, InspectReport, InspectRequest,
};

#[derive(clap::Subcommand)]
pub(crate) enum Action {
    /// Display hexadecimal bytes and ASCII, preserving unavailable ranges.
    Dump {
        #[command(flatten)]
        source: Source,
        #[arg(long, default_value_t = 256)]
        length: usize,
    },
    /// Decode forward in Intel syntax without crossing unavailable bytes.
    Disasm {
        #[command(flatten)]
        source: Source,
        #[arg(long, default_value_t = 32)]
        count: usize,
    },
    /// Inspect one complete instruction and its static access information.
    Instruction(Source),
}
#[derive(clap::Args, Clone)]
pub(crate) struct Source {
    address: Option<String>,
    #[arg(long, conflicts_with_all = ["file", "snapshot"])]
    bytes: Option<String>,
    #[arg(long, conflicts_with = "snapshot")]
    file: Option<PathBuf>,
    #[arg(long)]
    snapshot: Option<PathBuf>,
    #[arg(long, requires = "snapshot")]
    frame: Option<u64>,
    #[arg(long, value_parser = ["x86", "x64"])]
    arch: Option<String>,
    #[arg(long)]
    base: Option<String>,
}
impl Action {
    fn request(&self) -> Result<InspectRequest> {
        let (source, kind, length, count) = match self {
            Self::Dump { source, length } => (source, InspectKind::Dump, Some(*length), None),
            Self::Disasm { source, count } => (source, InspectKind::Disasm, None, Some(*count)),
            Self::Instruction(source) => (source, InspectKind::Instruction, None, None),
        };
        InspectOptions {
            address: source.address.clone(),
            bytes: source.bytes.clone(),
            file: source.file.clone(),
            snapshot: source.snapshot.clone(),
            frame: source.frame,
            base: source.base.clone(),
            arch: source.arch.as_ref().map(|s| {
                if s == "x86" {
                    Architecture::X86
                } else {
                    Architecture::X64
                }
            }),
            length,
            count,
        }
        .request(kind)
    }
}

pub(crate) fn validate(args: &Args) -> std::result::Result<(), clap::Error> {
    use clap::CommandFactory;
    if let Some(super::Action::Memory { action }) = &args.command {
        let request = action
            .request()
            .map_err(|e| Args::command().error(ErrorKind::ValueValidation, e.to_string()))?;
        if args.pid.is_some() && !request.is_live() {
            return Err(Args::command().error(
                ErrorKind::ArgumentConflict,
                "--pid cannot be combined with an offline memory source",
            ));
        }
    }
    Ok(())
}

struct InterruptGuard {
    slot: Arc<Mutex<Option<Cancellation>>>,
    previous: Option<Cancellation>,
}
impl Drop for InterruptGuard {
    fn drop(&mut self) {
        *self.slot.lock().expect("interrupt lock") = self.previous.take();
    }
}
pub(crate) fn execute(session: &Session, action: &Action) -> Result<InspectReport> {
    let request = action.request()?;
    let cancel = Cancellation::default();
    let previous = session
        .interrupt
        .lock()
        .map_err(|_| invalid("interrupt lock"))?
        .replace(cancel.clone());
    let _guard = InterruptGuard {
        slot: session.interrupt.clone(),
        previous,
    };
    inspect::inspect(session.context.as_ref(), &request, &cancel)
}
pub(crate) fn emit(report: &InspectReport, json_output: bool) {
    if json_output {
        super::emit(&json!(report), true);
        return;
    }
    for row in &report.rows {
        println!("{:016X}  {:47}  |{}|", row.address, row.hex, row.ascii);
    }
    for instruction in &report.instructions {
        println!("{}", instruction.ce_text(report.architecture));
        if let Some(symbol) = &instruction.symbol {
            println!("  Symbol: {symbol}");
        }
        if report.operation == InspectKind::Instruction {
            println!(
                "  Length: {}  Flow: {}",
                instruction.length, instruction.flow_control
            );
            println!(
                "  Branch target: {}  IP-relative address: {}",
                instruction.branch_target.as_deref().unwrap_or("unknown"),
                instruction.ip_relative_address.as_deref().unwrap_or("none")
            );
            for register in &instruction.registers {
                println!("  Register {}: {}", register.register, register.access);
            }
            for memory in &instruction.memory_operands {
                println!(
                    "  Memory: {} [{}:{} + {}*{} + {}] {}",
                    memory.size,
                    memory.segment,
                    memory.base,
                    memory.index,
                    memory.scale,
                    memory.displacement,
                    memory.access
                );
            }
            let flags = &instruction.flags;
            println!(
                "  Flags: read={:#X} written={:#X} cleared={:#X} set={:#X} undefined={:#X}",
                flags.read, flags.written, flags.cleared, flags.set, flags.undefined
            );
        }
    }
    for missing in &report.unavailable {
        println!(
            "  Unavailable at 0x{:016X}, {} bytes: {:?}",
            missing.address, missing.length, missing.reason
        );
    }
    println!(
        "{} at 0x{:016X}: {:?}",
        if report.complete {
            "Complete"
        } else {
            "Incomplete"
        },
        report.next_address,
        report.stop_reason
    );
}

#[cfg(test)]
#[path = "memory_tests.rs"]
mod tests;
