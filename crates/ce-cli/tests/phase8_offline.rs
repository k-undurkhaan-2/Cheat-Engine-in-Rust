//! Offline CLI acceptance: no target process, Lua code or native payload is executed.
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

fn single(output: &Output, status: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(status),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn default_architecture_formats_and_explicit_architectures() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("native.cea"),
        "loadlibrary(missing)\ncreatethread(entry)",
    )
    .unwrap();
    let output = cli(&["aa", "lint", "native.cea"], dir.path(), None);
    let report = single(&output, 0);
    assert_eq!(report["architectures"][0]["architecture"], "x64");
    assert_eq!(report["runtime_validation"], "not_performed");
    assert!(String::from_utf8_lossy(&output.stdout).lines().count() > 1);
    let output = cli(
        &["--json", "aa", "lint", "native.cea", "--arch", "x86"],
        dir.path(),
        None,
    );
    let report = single(&output, 1);
    assert_eq!(String::from_utf8_lossy(&output.stdout).lines().count(), 1);
    assert_eq!(report["architectures"][0]["architecture"], "x86");
    let report = single(
        &cli(
            &["--json", "aa", "lint", "native.cea", "--arch", "both"],
            dir.path(),
            None,
        ),
        1,
    );
    assert_eq!(report["architectures"].as_array().unwrap().len(), 2);
    assert_eq!(report["architectures"][0]["has_errors"], true);
    assert_eq!(report["architectures"][1]["has_errors"], false);
}

#[test]
fn target_arguments_are_rejected_before_attachment() {
    let dir = tempfile::tempdir().unwrap();
    for kind in ["aa", "table"] {
        let output = cli(
            &["--pid", "4294967295", kind, "lint", "missing"],
            dir.path(),
            None,
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("--pid cannot be combined"));
        let output = cli(
            &[kind, "lint", "missing", "--arch", "arm64"],
            dir.path(),
            None,
        );
        assert_eq!(output.status.code(), Some(2));
    }
}

#[test]
fn read_and_parse_failures_emit_one_report_without_secondary_error() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("bad.CT"), "<CheatTable>").unwrap();
    fs::write(
        dir.path().join("bad.cea"),
        "[ENABLE]\ninclude(missing)\n[DISABLE]\nalloc(x)",
    )
    .unwrap();
    for (kind, name, code) in [
        ("aa", "missing", "input.read"),
        ("table", "bad.CT", "ct.invalid"),
        ("aa", "bad.cea", "source.invalid"),
    ] {
        let output = cli(&["--json", kind, "lint", name], dir.path(), None);
        let report = single(&output, 1);
        assert_eq!(String::from_utf8_lossy(&output.stdout).lines().count(), 1);
        assert_eq!(report["has_errors"], true);
        assert_eq!(report["analysis_complete"], false);
        assert_eq!(report["architectures"][0]["diagnostics"][0]["code"], code);
    }
}

#[test]
fn command_files_stop_on_errors_but_continue_after_dynamic_warnings() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("bad.cea"), "alloc(x)").unwrap();
    fs::write(
        dir.path().join("dynamic.cea"),
        "{$lua}\nerror('never execute')",
    )
    .unwrap();
    fs::write(dir.path().join("bad.txt"), "aa lint bad.cea\nruntime\n").unwrap();
    let output = cli(&["--json", "--commands", "bad.txt"], dir.path(), None);
    assert_eq!(single(&output, 1)["has_errors"], true);
    fs::write(
        dir.path().join("warnings.txt"),
        "aa lint dynamic.cea\nruntime\n",
    )
    .unwrap();
    let output = cli(&["--json", "--commands", "warnings.txt"], dir.path(), None);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let values: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(values.len(), 2);
    assert_eq!(values[0]["has_errors"], false);
    assert_eq!(values[0]["analysis_complete"], false);
    assert!(values[1]["lua_version"].is_string());
}

#[test]
fn repl_continues_after_failed_lint_and_pid_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let output = cli(
        &["--json"],
        dir.path(),
        Some("aa lint missing.cea\n--pid 4294967295 table lint missing.CT\nruntime\nquit\n"),
    );
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let values: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(values.len(), 4);
    assert_eq!(values[0]["has_errors"], true);
    assert!(
        values[1]["error"]
            .as_str()
            .unwrap()
            .contains("--pid cannot be combined")
    );
    assert!(values[2]["lua_version"].is_string());
    assert_eq!(values[3]["quit"], true);
}

#[test]
fn table_origin_nested_dependencies_and_payloads_remain_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let inputs = dir.path().join("files with spaces");
    fs::create_dir(&inputs).unwrap();
    fs::write(inputs.join("nested.cea"), "include(leaf)").unwrap();
    fs::write(inputs.join("leaf.cea"), "label(from_file)").unwrap();
    fs::write(inputs.join("bytes.bin"), [1, 2, 3, 4]).unwrap();
    let xml = r#"<CheatTable><LuaScript>io.open('root-marker','w'):write('bad')</LuaScript><CheatEntries><CheatEntry><ID>9</ID><AssemblerScript><![CDATA[
include(nested)
loadbinary(address,bytes.bin)
[ENABLE]
{$lua}
io.open('block-marker','w'):write('bad')
error('never execute')
{$asm}
luacall(io.open('inline-marker','w'):write('bad'))
loadlibrary(missing-library)
createthread(unknown_entry)
[DISABLE]
]]></AssemblerScript></CheatEntry></CheatEntries></CheatTable>"#;
    fs::write(inputs.join("sample.CT"), xml).unwrap();
    let output = cli(
        &[
            "--json",
            "table",
            "lint",
            inputs.join("sample.CT").to_str().unwrap(),
        ],
        dir.path(),
        None,
    );
    let report = single(&output, 0);
    assert_eq!(report["analysis_complete"], false);
    let dependencies = report["architectures"][0]["dependencies"]
        .as_array()
        .unwrap();
    assert_eq!(dependencies.len(), 4);
    assert!(
        dependencies
            .iter()
            .any(|d| d["kind"] == "binary" && d["status"] == "verified")
    );
    for marker in ["root-marker", "block-marker", "inline-marker"] {
        assert!(!dir.path().join(marker).exists());
    }
    assert_eq!(fs::read_to_string(inputs.join("sample.CT")).unwrap(), xml);
}

#[test]
fn shipped_examples_have_the_documented_results() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir().unwrap();
    for (name, errors, complete) in [
        ("static.cea", false, true),
        ("dynamic.cea", false, false),
        ("invalid.cea", true, false),
        ("partial.ct", true, false),
    ] {
        let path = root.join("examples/aa/phase8").join(name);
        let kind = if name.ends_with(".ct") { "table" } else { "aa" };
        let report = single(
            &cli(
                &[
                    "--json",
                    kind,
                    "lint",
                    path.to_str().unwrap(),
                    "--arch",
                    "both",
                ],
                dir.path(),
                None,
            ),
            i32::from(errors),
        );
        assert_eq!(report["has_errors"], errors, "{name}");
        assert_eq!(report["analysis_complete"], complete, "{name}");
    }
}
