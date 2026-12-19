//! Read-only, bounded compatibility analysis. No target, executor or Lua VM is used.
use crate::{
    DependencyKind, DependencyStatus, Diagnostic, SourceDependency, SourceDocument, SourceLocation,
    SourceOrigin,
    source::{Lexer, SourceLine},
    syntax,
};
use serde::Serialize;
use std::{io::Read, path::Path};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LintArchitecture {
    X86,
    #[default]
    X64,
    Both,
}
impl LintArchitecture {
    fn targets(self) -> &'static [Self] {
        match self {
            Self::X86 => &[Self::X86],
            Self::X64 => &[Self::X64],
            Self::Both => &[Self::X86, Self::X64],
        }
    }
    fn pointer_width(self) -> usize {
        match self {
            Self::X86 => 4,
            Self::X64 => 8,
            Self::Both => unreachable!("reports analyze one architecture at a time"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LintOptions {
    pub architecture: LintArchitecture,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LintInput {
    AutoAssembler,
    CheatTable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Error,
    Warning,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LintSection {
    Enable,
    Disable,
}
impl From<bool> for LintSection {
    fn from(enable: bool) -> Self {
        if enable { Self::Enable } else { Self::Disable }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LintDiagnostic {
    pub code: &'static str,
    pub severity: LintSeverity,
    pub message: String,
    pub origin: SourceOrigin,
    /// Retains the owning CT entry even when the location is an included file.
    pub record_id: Option<u32>,
    /// CT script positions are relative to AssemblerScript, not to the XML file.
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub section: Option<LintSection>,
    pub include_trace: Vec<SourceLocation>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LintArchitectureReport {
    pub architecture: LintArchitecture,
    pub has_errors: bool,
    /// False when errors or dynamic source prevent the selected static checks.
    pub analysis_complete: bool,
    pub diagnostics: Vec<LintDiagnostic>,
    pub dependencies: Vec<SourceDependency>,
}
impl LintArchitectureReport {
    fn add(
        &mut self,
        origin: &SourceOrigin,
        section: Option<bool>,
        severity: LintSeverity,
        code: &'static str,
        diagnostic: Diagnostic,
    ) {
        self.has_errors |= severity == LintSeverity::Error;
        if severity == LintSeverity::Error {
            self.analysis_complete = false;
        }
        let item = LintDiagnostic {
            code,
            severity,
            message: diagnostic.message,
            record_id: origin.record_id,
            origin: diagnostic.origin.unwrap_or_else(|| origin.clone()),
            line: Some(diagnostic.line),
            column: Some(diagnostic.column),
            section: section.map(Into::into),
            include_trace: diagnostic.include_trace,
        };
        if !self.diagnostics.contains(&item) {
            self.diagnostics.push(item);
        }
    }

    fn file_issue(&mut self, origin: &SourceOrigin, code: &'static str, message: String) {
        self.has_errors = true;
        self.analysis_complete = false;
        self.diagnostics.push(LintDiagnostic {
            code,
            severity: LintSeverity::Error,
            message,
            origin: origin.clone(),
            record_id: origin.record_id,
            line: None,
            column: None,
            section: None,
            include_trace: Vec::new(),
        });
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LintReport {
    pub has_errors: bool,
    pub analysis_complete: bool,
    pub runtime_validation: &'static str,
    pub unchecked: Vec<&'static str>,
    pub architectures: Vec<LintArchitectureReport>,
}
impl LintReport {
    fn new(options: LintOptions) -> Self {
        Self {
            has_errors: false,
            analysis_complete: true,
            runtime_validation: "not_performed",
            unchecked: vec![
                "Lua syntax, execution and generated assembly",
                "target symbols, addresses, AOB matches and memory reads",
                "instruction encoding, patch layout and execution effects",
                "DLL file validity, loading and worker execution",
                "unknown CT extensions and GUI behavior",
            ],
            architectures: options
                .architecture
                .targets()
                .iter()
                .map(|&architecture| LintArchitectureReport {
                    architecture,
                    has_errors: false,
                    analysis_complete: true,
                    diagnostics: Vec::new(),
                    dependencies: Vec::new(),
                })
                .collect(),
        }
    }
    fn finish(mut self) -> Self {
        self.has_errors = self.architectures.iter().any(|r| r.has_errors);
        self.analysis_complete = self.architectures.iter().all(|r| r.analysis_complete);
        self
    }
    pub fn input_error(origin: SourceOrigin, options: LintOptions, message: String) -> Self {
        let mut report = Self::new(options);
        for target in &mut report.architectures {
            target.file_issue(&origin, "input.read", message.clone());
        }
        report.finish()
    }
}

/// Analyze source without resolving target addresses or running any script code.
pub fn lint_aa(source: &str, origin: SourceOrigin, cwd: &Path, options: LintOptions) -> LintReport {
    let mut report = LintReport::new(options);
    for target in &mut report.architectures {
        analyze(source, origin.clone(), cwd, target);
    }
    report.finish()
}

/// Parse a temporary CT definition; never replace or activate the session's table.
pub fn lint_table(xml: &str, origin: SourceOrigin, cwd: &Path, options: LintOptions) -> LintReport {
    let mut report = LintReport::new(options);
    let table = match ce_core::CheatTable::parse(xml) {
        Ok(table) => table,
        Err(error) => {
            for target in &mut report.architectures {
                target.file_issue(&origin, "ct.invalid", error.to_string());
            }
            return report.finish();
        }
    };
    let records = table
        .records()
        .expect("a parsed table has a valid record index");
    for target in &mut report.architectures {
        if !table.lua_script().trim().is_empty() {
            target.analysis_complete = false;
            target.diagnostics.push(LintDiagnostic {
                code: "lua.dynamic",
                severity: LintSeverity::Warning,
                message: "Root LuaScript was not checked or executed".into(),
                origin: origin.clone(),
                record_id: None,
                line: None,
                column: None,
                section: None,
                include_trace: Vec::new(),
            });
        }
        for record in &records {
            let record_origin = SourceOrigin {
                record_id: Some(record.id),
                ..origin.clone()
            };
            if let Some(reason) = &record.unsupported {
                target.file_issue(&record_origin, "ct.unsupported_entry", reason.clone());
            }
            if let Some(script) = &record.script {
                analyze(script, record_origin, cwd, target);
            }
        }
    }
    report.finish()
}

/// Read an input file and return read failures in the same report as lint findings.
pub fn lint_file(path: &Path, kind: LintInput, cwd: &Path, options: LintOptions) -> LintReport {
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        cwd.join(path)
    };
    let origin = SourceOrigin::file(std::fs::canonicalize(&path).unwrap_or(path.clone()));
    let read = || -> std::io::Result<String> {
        let file = std::fs::File::open(&path)?;
        let mut source = String::new();
        match kind {
            LintInput::AutoAssembler => {
                file.take((crate::source::MAX_SOURCE + 1) as u64)
                    .read_to_string(&mut source)?;
            }
            LintInput::CheatTable => {
                // CT parsing retains the existing import format and size policy.
                std::io::BufReader::new(file).read_to_string(&mut source)?;
            }
        }
        Ok(source)
    };
    match read() {
        Ok(source) => match kind {
            LintInput::AutoAssembler => lint_aa(&source, origin, cwd, options),
            LintInput::CheatTable => lint_table(&source, origin, cwd, options),
        },
        Err(error) => LintReport::input_error(origin, options, error.to_string()),
    }
}

fn analyze(source: &str, origin: SourceOrigin, cwd: &Path, target: &mut LintArchitectureReport) {
    let (document, issues) = SourceDocument::load_for_lint(
        source,
        origin.clone(),
        cwd,
        target.architecture.pointer_width(),
    );
    target
        .dependencies
        .extend_from_slice(document.dependencies());
    for issue in &issues {
        target.add(
            &origin,
            issue.section,
            LintSeverity::Error,
            "source.invalid",
            issue.diagnostic.clone(),
        );
    }
    for enable in [true, false] {
        if issues
            .iter()
            .any(|issue| issue.section.is_none_or(|section| section == enable))
        {
            continue;
        }
        let selected = match crate::section(&document.text, enable) {
            Ok(selected) => selected,
            Err(error) => {
                target.add(
                    &origin,
                    None,
                    LintSeverity::Error,
                    "aa.section",
                    document.diagnostic(error),
                );
                break;
            }
        };
        analyze_section(&selected, &document, &origin, enable, target);
    }
}

fn analyze_section(
    selected: &str,
    document: &SourceDocument,
    origin: &SourceOrigin,
    enable: bool,
    target: &mut LintArchitectureReport,
) {
    let mut lexer = Lexer::default();
    let mut assembly = String::new();
    let mut dynamic = false;
    let mut invalid = false;
    for (index, raw) in selected.lines().enumerate() {
        let line = index + 1;
        let result = (|| -> Result<Option<String>, Diagnostic> {
            match lexer.line(raw) {
                SourceLine::Mode(true) => {
                    dynamic = true;
                    target.add(
                        origin,
                        Some(enable),
                        LintSeverity::Warning,
                        "lua.dynamic",
                        document.diagnostic(Diagnostic::new(
                            line,
                            "Lua block and any generated assembly were not checked or executed",
                        )),
                    );
                }
                SourceLine::Asm(text) => {
                    let text = text.trim();
                    if text.starts_with("{$") {
                        target.add(
                            origin,
                            Some(enable),
                            LintSeverity::Error,
                            "aa.unsupported_control",
                            document.diagnostic(Diagnostic::new(
                                line,
                                "unsupported AA language or preprocessor control",
                            )),
                        );
                        invalid = true;
                    } else if crate::inline_lua(text, line)?.is_some() {
                        dynamic = true;
                        target.add(
                            origin,
                            Some(enable),
                            LintSeverity::Warning,
                            "lua.dynamic",
                            document.diagnostic(Diagnostic::new(
                                line,
                                "luacall payload was not checked or executed",
                            )),
                        );
                    } else if let Some(path) = crate::library_argument(text, line)? {
                        let path = document.resolve_path(line, &path, Some("dll"))?;
                        let mapped = document.diagnostic(Diagnostic::new(
                            line,
                            "DLL file and loading behavior were not checked",
                        ));
                        let dependency = SourceDependency {
                            kind: DependencyKind::Library,
                            path,
                            status: DependencyStatus::NotChecked,
                            location: document.location(line),
                            include_trace: mapped.include_trace.clone(),
                        };
                        if !target.dependencies.contains(&dependency) {
                            target.dependencies.push(dependency);
                        }
                        target.add(
                            origin,
                            Some(enable),
                            LintSeverity::Warning,
                            "native.unverified",
                            mapped,
                        );
                        native_architecture(target, origin, document, enable, line);
                    } else {
                        let name = text.split_once('(').map(|(name, _)| name.trim());
                        if name.is_some_and(|name| {
                            name.eq_ignore_ascii_case("createthread")
                                || name.eq_ignore_ascii_case("createthreadandwait")
                        }) {
                            target.add(
                                origin,
                                Some(enable),
                                LintSeverity::Warning,
                                "native.unverified",
                                document.diagnostic(Diagnostic::new(
                                    line,
                                    "Worker entry and execution were not checked or started",
                                )),
                            );
                            native_architecture(target, origin, document, enable, line);
                        }
                        return Ok(Some(text.to_owned()));
                    }
                }
                _ => (),
            }
            Ok(None)
        })();
        match result {
            Ok(Some(text)) => assembly.push_str(&text),
            Ok(None) => (),
            Err(error) => {
                // resolve_path already maps locations; the other helpers use document lines.
                let error = if error.origin.is_some() {
                    error
                } else {
                    document.diagnostic(error)
                };
                target.add(
                    origin,
                    Some(enable),
                    LintSeverity::Error,
                    "aa.syntax",
                    error,
                );
                invalid = true;
            }
        }
        assembly.push('\n');
    }
    if dynamic {
        target.analysis_complete = false;
        // Generated text can open/close structures or supply declarations. Only
        // validate independent instruction/directive shells across these holes.
        let mut structure = false;
        for (index, line) in assembly.lines().enumerate() {
            let op = line.split_whitespace().next().unwrap_or("");
            if op.eq_ignore_ascii_case("struct") {
                structure = true;
                continue;
            }
            if op.eq_ignore_ascii_case("ends") || op.eq_ignore_ascii_case("endstruct") {
                structure = false;
                continue;
            }
            if structure || line.trim().is_empty() {
                continue;
            }
            if let Err(mut error) = syntax::parse(line) {
                error.line = index + 1;
                target.add(
                    origin,
                    Some(enable),
                    LintSeverity::Error,
                    "aa.syntax",
                    document.diagnostic(error),
                );
            }
        }
    } else if !invalid && let Err(error) = syntax::parse(&assembly) {
        target.add(
            origin,
            Some(enable),
            LintSeverity::Error,
            "aa.syntax",
            document.diagnostic(error),
        );
    }
}

fn native_architecture(
    target: &mut LintArchitectureReport,
    origin: &SourceOrigin,
    document: &SourceDocument,
    enable: bool,
    line: usize,
) {
    if target.architecture == LintArchitecture::X86 {
        target.add(
            origin,
            Some(enable),
            LintSeverity::Error,
            "native.architecture",
            document.diagnostic(Diagnostic::new(
                line,
                "native AA execution requires an x64 target",
            )),
        );
    }
}

#[cfg(test)]
#[path = "lint_tests.rs"]
mod tests;
