use super::*;
use ce_aa::lint::{LintArchitecture, LintInput, LintOptions, LintReport};

#[derive(clap::Args)]
pub(crate) struct Arguments {
    file: PathBuf,
    #[arg(long, default_value = "x64", value_parser = ["x86", "x64", "both"])]
    arch: String,
}

pub(crate) fn is_command(action: &Action) -> bool {
    matches!(
        action,
        Action::Aa {
            action: aa::Action::Lint(_)
        } | Action::Table {
            action: TableAction::Lint(_)
        }
    )
}

pub(crate) fn report(action: &Action) -> Option<LintReport> {
    let (args, kind) = match action {
        Action::Aa {
            action: aa::Action::Lint(args),
        } => (args, LintInput::AutoAssembler),
        Action::Table {
            action: TableAction::Lint(args),
        } => (args, LintInput::CheatTable),
        _ => return None,
    };
    let options = LintOptions {
        architecture: match args.arch.as_str() {
            "x86" => LintArchitecture::X86,
            "both" => LintArchitecture::Both,
            _ => LintArchitecture::X64,
        },
    };
    Some(match std::env::current_dir() {
        Ok(cwd) => ce_aa::lint::lint_file(&args.file, kind, &cwd, options),
        Err(error) => LintReport::input_error(
            ce_aa::SourceOrigin::file(&args.file),
            options,
            error.to_string(),
        ),
    })
}

pub(crate) fn validate(args: &Args) -> std::result::Result<(), clap::Error> {
    use clap::CommandFactory;
    if args.pid.is_some() && args.command.as_ref().is_some_and(is_command) {
        return Err(Args::command().error(
            ErrorKind::ArgumentConflict,
            "--pid cannot be combined with an offline lint command",
        ));
    }
    Ok(())
}

pub(crate) fn failed(value: &Value) -> bool {
    value["has_errors"]
        .as_bool()
        .expect("lint report has an explicit error verdict")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoTarget;
    impl MemoryAccess for NoTarget {
        fn pid(&self) -> u32 {
            1
        }
        fn pointer_width(&self) -> usize {
            4
        }
        fn is_alive(&self) -> bool {
            true
        }
        fn regions(&self) -> Result<Vec<MemoryRegion>> {
            panic!("lint must not query a target")
        }
        fn modules(&self) -> Result<Vec<ModuleInfo>> {
            panic!("lint must not query modules")
        }
        fn read_into(&self, _: u64, _: &mut [u8]) -> Result<usize> {
            panic!("lint must not read target memory")
        }
        fn write(&self, _: u64, _: &[u8]) -> Result<usize> {
            panic!("lint must not write target memory")
        }
    }

    #[test]
    fn lint_preserves_attached_state_cancellation_and_active_jobs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("source.cea");
        std::fs::write(&path, "label(offlinelabel)").unwrap();
        let context = ScriptContext::new(Arc::new(NoTarget));
        context
            .table
            .lock()
            .unwrap()
            .add("existing", ValueType::I32, "1000", None)
            .unwrap();
        context.active_scripts.lock().unwrap().insert(81);
        context.cancel.cancel();
        let table_before = context.table.lock().unwrap().to_xml().unwrap();
        let scan = ScanSession::new(
            context.memory.clone(),
            ValueType::I32,
            ScanOptions::default(),
        );
        let mut session = Session {
            persistent: true,
            dlls: ce_native::DllRegistry::default(),
            context: Some(context.clone()),
            lua: None,
            scan: Some(scan),
            job: None,
            interrupt: Arc::new(Mutex::new(Some(context.cancel.clone()))),
            interactive: true,
        };
        let action = || Action::Aa {
            action: aa::Action::Lint(Arguments {
                file: path.clone(),
                arch: "x64".into(),
            }),
        };
        let report = session.execute(action()).unwrap();
        assert_eq!(report["architectures"][0]["architecture"], "x64");
        assert!(context.cancel.is_cancelled());
        assert!(
            session
                .interrupt
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .is_cancelled()
        );
        assert_eq!(
            context.table.lock().unwrap().to_xml().unwrap(),
            table_before
        );
        assert!(context.active_scripts.lock().unwrap().contains(&81));
        assert!(session.scan.is_some());
        assert!(session.lua.is_none());
        assert!(Arc::ptr_eq(
            &session.context.as_ref().unwrap().memory,
            &context.memory
        ));

        let (release, wait) = std::sync::mpsc::channel();
        let cancel = Cancellation::default();
        session.job = Some(Job {
            pointer_progress: None,
            snapshot_progress: None,
            cancel: cancel.clone(),
            handle: std::thread::spawn(move || {
                wait.recv().unwrap();
                Ok(json!({"untouched":true}))
            }),
        });
        assert_eq!(session.execute(action()).unwrap()["has_errors"], false);
        assert!(session.job.is_some());
        assert!(!cancel.is_cancelled());
        release.send(()).unwrap();
        session.job.take().unwrap().handle.join().unwrap().unwrap();
        assert!(parse_command("--pid 1 aa lint sample.cea").is_err());
        assert!(parse_command("--pid 1 table lint sample.CT").is_err());
    }
}
