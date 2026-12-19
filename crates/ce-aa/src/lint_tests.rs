use super::*;
use std::fs;

fn report(source: &str) -> LintReport {
    lint_aa(
        source,
        SourceOrigin::default(),
        Path::new("."),
        LintOptions::default(),
    )
}

#[test]
fn static_grammar_and_structures_use_existing_rules() {
    let good = report(
        "struct Packet\nTag: db ?\nCount: dd ?\nendstruct\n[ENABLE]\nalloc(data,Packet_size)\nlabel(done)\ndata:\ndd Packet.Count\ndone:\n[DISABLE]\ndealloc(data)",
    );
    assert!(!good.has_errors, "{good:?}");
    assert!(good.analysis_complete);
    assert_eq!(good.runtime_validation, "not_performed");
    for source in [
        "alloc(x)",
        "label(x)\nlabel(x)",
        "struct X\nY: db ?",
        "{$c}",
        "unknown(foo)",
    ] {
        assert!(report(source).has_errors, "{source}");
    }
    assert!(!report("unknown_target:\nmov eax,missing_symbol").has_errors);
}

#[test]
fn errors_in_one_section_do_not_hide_the_other_section() {
    let result = report("[ENABLE]\nalloc(x)\n[DISABLE]\nunknown(x)");
    let issues = &result.architectures[0].diagnostics;
    assert!(
        issues
            .iter()
            .any(|d| d.section == Some(LintSection::Enable) && d.line == Some(2))
    );
    assert!(
        issues
            .iter()
            .any(|d| d.section == Some(LintSection::Disable) && d.line == Some(4))
    );
    assert!(!result.analysis_complete);
}

#[test]
fn dependencies_retain_successes_failures_origins_and_independent_sections() {
    let directory = tempfile::tempdir().unwrap();
    fs::create_dir(directory.path().join("parts")).unwrap();
    fs::write(directory.path().join("parts/good.cea"), "include(inner)\n").unwrap();
    fs::write(directory.path().join("parts/inner.cea"), "label(ok)\n").unwrap();
    let source = "[ENABLE]\ninclude(parts/good)\ninclude(missing)\n[DISABLE]\nalloc(bad)";
    let result = lint_aa(
        source,
        SourceOrigin::table(directory.path().join("table.CT"), 42),
        Path::new("."),
        LintOptions::default(),
    );
    let target = &result.architectures[0];
    assert!(result.has_errors);
    assert_eq!(target.dependencies.len(), 3);
    assert_eq!(target.dependencies[0].status, DependencyStatus::Verified);
    assert_eq!(target.dependencies[1].include_trace.len(), 1);
    assert_eq!(target.dependencies[2].status, DependencyStatus::Failed);
    assert!(
        target
            .diagnostics
            .iter()
            .any(|d| d.record_id == Some(42) && d.line == Some(3))
    );
    assert!(
        target
            .diagnostics
            .iter()
            .any(|d| d.section == Some(LintSection::Disable) && d.line == Some(5))
    );
}

#[test]
fn selected_architecture_controls_dependency_reads_and_native_support() {
    let source = "[32-BIT]\ninclude(missing-x86-file)\n[/32-BIT]\n[64-BIT]\nloadlibrary(missing-native-library)\ncreatethread(worker)\n[/64-BIT]";
    let x64 = report(source);
    assert!(!x64.has_errors, "{x64:?}");
    assert_eq!(x64.architectures[0].dependencies.len(), 1);
    assert_eq!(
        x64.architectures[0].dependencies[0].status,
        DependencyStatus::NotChecked
    );
    let both = lint_aa(
        source,
        SourceOrigin::default(),
        Path::new("."),
        LintOptions {
            architecture: LintArchitecture::Both,
        },
    );
    assert!(both.has_errors);
    assert!(both.architectures[0].has_errors);
    assert!(!both.architectures[1].has_errors);
    let native = lint_aa(
        "createthread(worker)\nloadlibrary(anything)",
        SourceOrigin::default(),
        Path::new("."),
        LintOptions {
            architecture: LintArchitecture::X86,
        },
    );
    assert!(
        native.architectures[0]
            .diagnostics
            .iter()
            .any(|d| d.code == "native.architecture")
    );
    assert!(report("[32-BIT]\n[/64-BIT]").has_errors);
}

#[test]
fn lua_and_native_payloads_are_never_executed() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("must-not-exist");
    let source = format!(
        "[ENABLE]\n{{$lua}}\nio.open([[{}]],'w'):write('bad')\nerror('must not execute')\nreturn 'struct Dynamic'\n{{$asm}}\nField: db ?\nendstruct\nlabel(shared)\nluacall(error('must not execute'))\nlabel(shared)\nloadlibrary(missing)\ncreatethread(missing_entry)\n[DISABLE]\n{{$lua}}\nthis is deliberately invalid Lua!",
        marker.display()
    );
    let result = report(&source);
    assert!(!result.has_errors, "{result:?}");
    assert!(!result.analysis_complete);
    assert!(!marker.exists());
    assert!(
        result.architectures[0]
            .diagnostics
            .iter()
            .any(|d| d.code == "lua.dynamic")
    );
}

#[test]
fn comments_strings_and_inactive_branches_do_not_open_fake_dependencies() {
    let result = report(
        "// include(no)\n{ include(no) }\ndb 'include(no)'\n{$lua}\nlocal s = [=[\ninclude(no)\n[32-BIT]\n{$asm}\n]=]\n-- include(no)\n{$asm}\n[32-BIT]\ninclude(no)\n[/32-BIT]",
    );
    assert!(!result.has_errors, "{result:?}");
    assert!(result.architectures[0].dependencies.is_empty());
}

#[test]
fn table_reports_entries_and_root_lua_without_rejecting_extensions() {
    let xml = r#"<CheatTable><Custom unknown="yes"/><LuaScript>error('never run')</LuaScript><CheatEntries>
<CheatEntry><ID>1</ID><VariableType>Unsupported</VariableType></CheatEntry>
<CheatEntry><ID>2</ID><VariableType>4 Bytes</VariableType><Offsets><Offset>symbol</Offset></Offsets></CheatEntry>
<CheatEntry><ID>3</ID><AssemblerScript>[ENABLE]
alloc(bad)
[DISABLE]
unknown(x)</AssemblerScript></CheatEntry>
<CheatEntry><ID>4</ID><AssemblerScript>label(ok)</AssemblerScript></CheatEntry>
</CheatEntries></CheatTable>"#;
    let result = lint_table(
        xml,
        SourceOrigin::file("sample.CT"),
        Path::new("."),
        LintOptions::default(),
    );
    let issues = &result.architectures[0].diagnostics;
    assert!(result.has_errors);
    for id in [1, 2, 3] {
        assert!(issues.iter().any(|d| d.record_id == Some(id)));
    }
    assert!(!issues.iter().any(|d| d.record_id == Some(4)));
    assert!(
        issues
            .iter()
            .any(|d| d.code == "lua.dynamic" && d.line.is_none())
    );
    assert!(
        issues
            .iter()
            .any(|d| d.record_id == Some(3) && d.line == Some(2))
    );
    for xml in [
        "bad XML",
        "<!DOCTYPE CheatTable><CheatTable/>",
        "<CheatTable><CheatEntries><CheatEntry><ID>1</ID></CheatEntry><CheatEntry><ID>1</ID></CheatEntry></CheatEntries></CheatTable>",
    ] {
        assert!(
            lint_table(
                xml,
                SourceOrigin::default(),
                Path::new("."),
                LintOptions::default()
            )
            .has_errors
        );
    }
    assert!(
        !lint_table(
            "<CheatTable><Unknown/></CheatTable>",
            SourceOrigin::default(),
            Path::new("."),
            LintOptions::default()
        )
        .has_errors
    );
}

#[test]
fn loader_bounds_cycles_depth_and_combined_binary_bytes() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("cycle.cea"), "include(cycle)").unwrap();
    let cycle = lint_aa(
        "include(cycle)",
        SourceOrigin::default(),
        directory.path(),
        LintOptions::default(),
    );
    assert!(
        cycle.architectures[0]
            .diagnostics
            .iter()
            .any(|d| d.message.contains("cycle"))
    );
    for n in 0..34 {
        fs::write(
            directory.path().join(format!("part{n}.cea")),
            format!("include(part{})", n + 1),
        )
        .unwrap();
    }
    let depth = lint_aa(
        "include(part0)",
        SourceOrigin::default(),
        directory.path(),
        LintOptions::default(),
    );
    assert!(
        depth.architectures[0]
            .diagnostics
            .iter()
            .any(|d| d.message.contains("32"))
    );
    let file = fs::File::create(directory.path().join("payload.bin")).unwrap();
    file.set_len(9 * 1024 * 1024).unwrap();
    let binary = lint_aa(
        "[ENABLE]\nloadbinary(address,payload.bin)\n[DISABLE]\nloadbinary(address,payload.bin)",
        SourceOrigin::default(),
        directory.path(),
        LintOptions::default(),
    );
    assert!(
        binary.architectures[0]
            .diagnostics
            .iter()
            .any(|d| d.message.contains("16 MiB"))
    );
    assert!(report(&" ".repeat(crate::source::MAX_SOURCE + 1)).has_errors);
}

#[test]
fn input_read_errors_use_the_normal_report() {
    let directory = tempfile::tempdir().unwrap();
    let result = lint_file(
        Path::new("absent.cea"),
        LintInput::AutoAssembler,
        directory.path(),
        LintOptions::default(),
    );
    assert!(result.has_errors);
    assert_eq!(result.architectures[0].diagnostics[0].code, "input.read");
    assert_eq!(result.architectures[0].diagnostics[0].line, None);
}

#[test]
fn nested_diagnostics_keep_ct_identity_and_script_relative_positions() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("outer.cea"), "include(inner)").unwrap();
    fs::write(directory.path().join("inner.cea"), "// comment\nalloc(bad)").unwrap();
    let result = lint_aa(
        "[ENABLE]\ninclude(outer)\n[DISABLE]\n",
        SourceOrigin::table(directory.path().join("sample.CT"), 17),
        Path::new("."),
        LintOptions::default(),
    );
    let diagnostic = &result.architectures[0].diagnostics[0];
    assert_eq!(diagnostic.record_id, Some(17));
    assert!(
        diagnostic
            .origin
            .path
            .as_ref()
            .unwrap()
            .ends_with("inner.cea")
    );
    assert_eq!(diagnostic.line, Some(2));
    assert_eq!(diagnostic.include_trace.len(), 2);
    assert_eq!(diagnostic.include_trace[0].origin.record_id, Some(17));
    assert_eq!(diagnostic.include_trace[0].line, 2);
}
