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
        panic!("offline inspection must not query target")
    }
    fn modules(&self) -> Result<Vec<ModuleInfo>> {
        panic!("offline inspection must not query modules")
    }
    fn read_into(&self, _: u64, _: &mut [u8]) -> Result<usize> {
        panic!("offline inspection must not read target")
    }
    fn write(&self, _: u64, _: &[u8]) -> Result<usize> {
        panic!("inspection must not write")
    }
}
#[test]
fn inspection_preserves_session_and_restores_interrupt_on_success_and_error() {
    let context = ScriptContext::new(Arc::new(NoTarget));
    context.cancel.cancel();
    context
        .table
        .lock()
        .unwrap()
        .add("retained", ValueType::U8, "1000", None)
        .unwrap();
    context.active_scripts.lock().unwrap().insert(9);
    let before = context.table.lock().unwrap().to_xml().unwrap();
    let job_cancel = Cancellation::default();
    let (release, wait) = std::sync::mpsc::channel();
    let mut session = Session {
        persistent: true,
        dlls: ce_native::DllRegistry::default(),
        scan: Some(ScanSession::new(
            context.memory.clone(),
            ValueType::U8,
            ScanOptions::default(),
        )),
        context: Some(context.clone()),
        lua: None,
        job: Some(Job {
            cancel: job_cancel.clone(),
            pointer_progress: None,
            snapshot_progress: None,
            handle: std::thread::spawn(move || {
                wait.recv().unwrap();
                Ok(json!({}))
            }),
        }),
        interrupt: Arc::new(Mutex::new(Some(context.cancel.clone()))),
        interactive: true,
    };
    for command in [
        "memory instruction --bytes 90 --arch x64 --base 1000",
        "memory instruction --file missing-phase9-file.bin --arch x64 --base 1000",
    ] {
        let SessionCommand::Execute { action, .. } = parse_command(command).unwrap() else {
            panic!()
        };
        let result = session.execute(action);
        if command.contains("--bytes") {
            assert_eq!(result.unwrap()["complete"], true);
        } else {
            assert!(result.is_err());
        }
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
        assert!(!job_cancel.is_cancelled());
        assert!(session.job.is_some());
        assert!(session.scan.is_some());
        assert_eq!(context.table.lock().unwrap().to_xml().unwrap(), before);
        assert!(context.active_scripts.lock().unwrap().contains(&9));
    }
    release.send(()).unwrap();
    session.job.take().unwrap().handle.join().unwrap().unwrap();
    assert!(parse_command("--pid 1 memory instruction --bytes 90 --arch x64 --base 0").is_err());
    assert!(parse_command("memory disasm --bytes 90 --arch x64 --base 0 --count 4097").is_err());
    assert!(parse_command("memory dump").is_err());
}
