//! Offline acceptance uses only byte inputs, files and mock-captured snapshots.
#![cfg(windows)]
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

fn cli(args: &[&str], cwd: &Path, input: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cer"))
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    } else {
        drop(child.stdin.take());
    }
    child.wait_with_output().unwrap()
}
fn single(output: Output, code: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).lines().count(), 1);
    serde_json::from_slice(&output.stdout).unwrap()
}
#[test]
fn bytes_files_offsets_architecture_and_high_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("中文 bytes.bin");
    fs::write(&path, [0x48, 0x89, 0xc0, 0xc3]).unwrap();
    for (arch, length) in [("x86", 1), ("x64", 3)] {
        let bytes = single(
            cli(
                &[
                    "--json",
                    "memory",
                    "instruction",
                    "--bytes",
                    "4889C0C3",
                    "--arch",
                    arch,
                    "--base",
                    "1000",
                ],
                dir.path(),
                None,
            ),
            0,
        );
        let file = single(
            cli(
                &[
                    "--json",
                    "memory",
                    "instruction",
                    "--file",
                    path.to_str().unwrap(),
                    "--arch",
                    arch,
                    "--base",
                    "1000",
                ],
                dir.path(),
                None,
            ),
            0,
        );
        assert_eq!(bytes["instructions"], file["instructions"]);
        assert_eq!(bytes["instructions"][0]["length"], length);
    }
    let report = single(
        cli(
            &[
                "--json",
                "memory",
                "dump",
                "FFFF000000001003",
                "--file",
                path.to_str().unwrap(),
                "--arch",
                "x64",
                "--base",
                "FFFF000000001000",
                "--length",
                "2",
            ],
            dir.path(),
            None,
        ),
        1,
    );
    assert_eq!(report["address"], "0xFFFF000000001003");
    assert_eq!(report["bytes"], serde_json::json!([195, null]));
    assert_eq!(report["rows"][0]["hex"], "C3 ??");
    assert_eq!(report["unavailable"][0]["reason"], "end_of_input");
}
#[test]
fn natural_eof_count_limit_and_truncated_instruction_have_distinct_status() {
    let dir = tempfile::tempdir().unwrap();
    for (bytes, count, code, reason, decoded) in [
        ("90C3", "32", 0, "end_of_input", 2),
        ("90C3", "1", 0, "count_limit", 1),
        ("90E801", "32", 1, "truncated_instruction", 1),
    ] {
        let report = single(
            cli(
                &[
                    "--json", "memory", "disasm", "--bytes", bytes, "--arch", "x64", "--base",
                    "1000", "--count", count,
                ],
                dir.path(),
                None,
            ),
            code,
        );
        assert_eq!(report["stop_reason"], reason);
        assert_eq!(report["instructions"].as_array().unwrap().len(), decoded);
    }
    let output = cli(
        &[
            "memory", "dump", "--bytes", "414200", "--arch", "x86", "--base", "1000", "--length",
            "3",
        ],
        dir.path(),
        None,
    );
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("41 42 00") && text.contains("|AB.|"));
}
#[test]
fn invalid_parameters_and_pid_conflicts_are_rejected_before_attach() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec![
            "--pid",
            "4294967295",
            "memory",
            "instruction",
            "--bytes",
            "90",
            "--arch",
            "x64",
            "--base",
            "0",
        ],
        vec!["memory", "instruction", "--bytes", "90"],
        vec![
            "memory",
            "instruction",
            "--bytes",
            "90",
            "--file",
            "missing",
            "--arch",
            "x64",
            "--base",
            "0",
        ],
        vec![
            "memory", "dump", "--bytes", "90", "--arch", "x86", "--base", "FFFFFFFF", "--length",
            "2",
        ],
        vec![
            "memory", "disasm", "--bytes", "90", "--arch", "x64", "--base", "0", "--count", "4097",
        ],
        vec!["memory", "instruction", "--snapshot", "missing"],
        vec![
            "memory",
            "instruction",
            "--bytes",
            "90",
            "--arch",
            "x64",
            "--base",
            "FFFFFFFFFFFFFFFF",
        ],
    ] {
        let output = cli(&args, dir.path(), None);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
    }
}
#[test]
fn command_file_stops_and_repl_remains_usable_with_one_report_per_command() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("bad-args.txt"),
        "memory instruction --unknown\nruntime\n",
    )
    .unwrap();
    let bad = cli(&["--json", "--commands", "bad-args.txt"], dir.path(), None);
    assert_eq!(bad.status.code(), Some(2));
    assert!(bad.stdout.is_empty());
    let command = "memory disasm --bytes 90E801 --arch x64 --base 1000\nruntime\n";
    fs::write(dir.path().join("commands.txt"), command).unwrap();
    assert_eq!(
        single(
            cli(&["--json", "--commands", "commands.txt"], dir.path(), None),
            1
        )["complete"],
        false
    );
    let output = cli(
        &["--json"],
        dir.path(),
        Some(&format!(
            "{command}--pid 4294967295 memory instruction --bytes 90 --arch x86 --base 0\nquit\n"
        )),
    );
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let values: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(values.len(), 4);
    assert_eq!(values[0]["complete"], false);
    assert!(values[1]["lua_version"].is_string());
    assert!(
        values[2]["error"]
            .as_str()
            .unwrap()
            .contains("--pid cannot be combined")
    );
    assert_eq!(values[3]["quit"], true);
}
