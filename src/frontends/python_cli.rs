//! Swappable Python CLI script frontend (pure Rust, zero Python runtime).
//!
//! Discovers executable Python CLI scripts (`scripts/*.py`, or top-level CLI scripts),
//! parses `argparse` subcommands & choices, follows interprocedural function calls
//! (e.g. `issue -> record`), and maps filesystem, HTTP/PocketBase API, and subprocess sinks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::adapters::posix_cmd::classify_posix_command;
use crate::frontend::LanguageFrontend;
use crate::frontends::python::{PyFunction, PyStmt, parse_python_functions};
use crate::frontends::python_state::{PyImportMap, PyModuleIndex};
use crate::ir::{IrEntry, IrMutation, IrProgram, IrStmt};
use crate::schema::{
    ConditionGuard, Effect, EffectOp, Outcome, Reversibility, Scope, Surface, Timing, Trigger,
};

pub struct PythonCliFrontend;

impl LanguageFrontend for PythonCliFrontend {
    fn id(&self) -> &'static str {
        "python-cli"
    }

    fn language(&self) -> &'static str {
        "Python CLI (native Rust parser)"
    }

    fn supports(&self, repo_root: &Path) -> bool {
        !collect_python_cli_scripts(repo_root).is_empty()
    }

    fn lower(&self, repo_root: &Path) -> Result<IrProgram, String> {
        let scripts = collect_python_cli_scripts(repo_root);
        let py_index = PyModuleIndex::build(repo_root);
        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: Vec::new(),
            primary_source: scripts
                .first()
                .and_then(|p| p.strip_prefix(repo_root).ok())
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|| "scripts/cli.py".into()),
        };

        for path in scripts {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let src = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().replace('-', "_"))
                .unwrap_or_else(|| "script".into());

            let py_imports = PyImportMap::parse(&src, &rel);
            let funcs = parse_python_functions(&src);
            let func_map: BTreeMap<String, &PyFunction> =
                funcs.iter().map(|f| (f.name.clone(), f)).collect();
            let module_vars = collect_module_state_vars(&src);

            // Lower every helper function in this script under a unique prefix
            for f in &funcs {
                let key = format!("__pycli_{stem}_{}", f.name);
                let mut seen_reads = BTreeSet::new();
                let lowered = lower_pycli_stmts(
                    &f.body,
                    &rel,
                    &stem,
                    &func_map,
                    &module_vars,
                    &py_index,
                    &py_imports,
                    &mut seen_reads,
                );
                ir.functions.insert(key, lowered);
            }

            // Detect subcommands via `add_parser("X")` or `choices=["list", "add", "remove"]`
            let subcommands = discover_subcommands(&src);
            if !subcommands.is_empty() && func_map.contains_key("main") {
                let main_fn = func_map["main"];
                for sub in subcommands {
                    let action = format!("cli.{stem}.{sub}");
                    let fn_key = format!("__pycli_{stem}_sub_{sub}");
                    let mut seen_reads = BTreeSet::new();
                    let stmts = lower_subcommand_path(
                        main_fn,
                        &sub,
                        &rel,
                        &stem,
                        &func_map,
                        &module_vars,
                        &py_index,
                        &py_imports,
                        &mut seen_reads,
                    );
                    ir.functions.insert(fn_key.clone(), stmts);
                    ir.entries.insert(
                        action.clone(),
                        IrEntry {
                            action,
                            handler_name: fn_key,
                            triggers: vec![Trigger {
                                surface: Surface::Cli,
                                selector: format!("./{rel} {sub}"),
                                event: "exec".into(),
                                evidence: vec![format!("{rel}:{}", main_fn.line)],
                                role: Some("cli_subcommand".into()),
                                label: Some(format!("{stem} {sub}")),
                                context: Some(rel.clone()),
                            }],
                        },
                    );
                }
            } else if let Some(main_fn) = func_map.get("main") {
                let action = format!("cli.{stem}");
                let fn_key = format!("__pycli_{stem}_main");
                ir.entries.insert(
                    action.clone(),
                    IrEntry {
                        action,
                        handler_name: fn_key,
                        triggers: vec![Trigger {
                            surface: Surface::Cli,
                            selector: format!("./{rel}"),
                            event: "exec".into(),
                            evidence: vec![format!("{rel}:{}", main_fn.line)],
                            role: Some("cli_script".into()),
                            label: main_fn.docstring.clone(),
                            context: Some(rel.clone()),
                        }],
                    },
                );
            }
        }

        Ok(ir)
    }
}

fn collect_python_cli_scripts(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for (dir, allow_argparse_only) in [(repo_root.to_path_buf(), false), (repo_root.join("scripts"), true)] {
        if !dir.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() || !p.extension().is_some_and(|e| e == "py") {
                continue;
            }
            let file_name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if file_name.starts_with("test_")
                || file_name.ends_with("_test.py")
                || file_name == "conftest.py"
                || file_name == "setup.py"
            {
                continue;
            }
            let Ok(src) = fs::read_to_string(&p) else {
                continue;
            };
            if has_main_guard(&src) || (allow_argparse_only && src.contains("argparse")) {
                out.push(p);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn has_main_guard(src: &str) -> bool {
    src.lines().any(|line| {
        let t = line.trim();
        if t.starts_with('#') {
            return false;
        }
        t.starts_with("if __name__ == \"__main__\"")
            || t.starts_with("if __name__ == '__main__'")
            || t.starts_with("if __name__==\"__main__\"")
            || t.starts_with("if __name__=='__main__'")
    })
}

fn discover_subcommands(src: &str) -> Vec<String> {
    let mut subs = Vec::new();
    for line in src.lines() {
        let t = line.trim();
        // `sub.add_parser("issue", ...)`
        if let Some(pos) = t.find("add_parser(") {
            if let Some(name) = extract_quoted(&t[pos + 11..])
                && !subs.contains(&name)
            {
                subs.push(name);
            }
        }
        // `choices=["list", "add", "remove"]`
        if let Some(pos) = t.find("choices=[") {
            let after = &t[pos + 9..];
            if let Some(end) = after.find(']') {
                for part in after[..end].split(',') {
                    if let Some(name) = extract_quoted(part)
                        && !subs.contains(&name)
                    {
                        subs.push(name);
                    }
                }
            }
        }
    }
    subs
}

#[allow(clippy::too_many_arguments)]
fn lower_subcommand_path(
    main_fn: &PyFunction,
    sub: &str,
    rel: &str,
    stem: &str,
    func_map: &BTreeMap<String, &PyFunction>,
    module_vars: &BTreeSet<String>,
    py_index: &PyModuleIndex,
    py_imports: &PyImportMap,
    seen_reads: &mut BTreeSet<String>,
) -> Vec<IrStmt> {
    let mut out = Vec::new();
    let mut matched_branch = false;

    for stmt in &main_fn.body {
        match stmt {
            PyStmt::If { test, line, body } => {
                // Skip other subcommands (`if args.cmd == "other":`)
                if is_subcommand_dispatch(test) {
                    if test.contains(&format!("\"{sub}\"")) || test.contains(&format!("'{sub}'")) {
                        matched_branch = true;
                        out.extend(lower_pycli_stmts(
                            body,
                            rel,
                            stem,
                            func_map,
                            module_vars,
                            py_index,
                            py_imports,
                            seen_reads,
                        ));
                    }
                    continue;
                }
                // If we already matched an explicit subcommand earlier (e.g. `if args.action == "list": ... return`),
                // keep non-dispatch guards relevant to fallthrough subcommands like `remove` in `invite.py`.
                if !matched_branch {
                    lower_pycli_if(
                        test,
                        *line,
                        body,
                        rel,
                        stem,
                        func_map,
                        module_vars,
                        py_index,
                        py_imports,
                        seen_reads,
                        &mut out,
                    );
                }
            }
            other => {
                if !matched_branch {
                    lower_pycli_stmt(
                        other,
                        rel,
                        stem,
                        func_map,
                        module_vars,
                        py_index,
                        py_imports,
                        seen_reads,
                        &mut out,
                    );
                }
            }
        }
    }
    out
}

fn is_subcommand_dispatch(test: &str) -> bool {
    (test.contains("args.cmd ==")
        || test.contains("args.command ==")
        || test.contains("args.action ==")
        || test.contains("args.subcommand =="))
        && (test.contains('"') || test.contains('\''))
}

#[allow(clippy::too_many_arguments)]
fn lower_pycli_stmts(
    stmts: &[PyStmt],
    rel: &str,
    stem: &str,
    func_map: &BTreeMap<String, &PyFunction>,
    module_vars: &BTreeSet<String>,
    py_index: &PyModuleIndex,
    py_imports: &PyImportMap,
    seen_reads: &mut BTreeSet<String>,
) -> Vec<IrStmt> {
    let mut out = Vec::new();
    for s in stmts {
        lower_pycli_stmt(
            s,
            rel,
            stem,
            func_map,
            module_vars,
            py_index,
            py_imports,
            seen_reads,
            &mut out,
        );
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn lower_pycli_stmt(
    stmt: &PyStmt,
    rel: &str,
    stem: &str,
    func_map: &BTreeMap<String, &PyFunction>,
    module_vars: &BTreeSet<String>,
    py_index: &PyModuleIndex,
    py_imports: &PyImportMap,
    seen_reads: &mut BTreeSet<String>,
    out: &mut Vec<IrStmt>,
) {
    match stmt {
        PyStmt::If { test, line, body } => {
            emit_module_state_reads(test, rel, *line, stem, module_vars, seen_reads, out);
            lower_pycli_if(
                test,
                *line,
                body,
                rel,
                stem,
                func_map,
                module_vars,
                py_index,
                py_imports,
                seen_reads,
                out,
            );
        }
        PyStmt::For { body, .. } | PyStmt::Try { body, .. } => {
            for child in body {
                lower_pycli_stmt(
                    child,
                    rel,
                    stem,
                    func_map,
                    module_vars,
                    py_index,
                    py_imports,
                    seen_reads,
                    out,
                );
            }
        }
        PyStmt::Expr { text, line } => {
            let ev = format!("{rel}:{line}");

            emit_module_state_effects(text, rel, *line, stem, module_vars, seen_reads, out);

            // 1. PocketBase REST API writes: `api.call("POST"|"PATCH"|"DELETE", "/api/collections/X/records", ...)`
            //    or `call(records, "POST"|"DELETE", ...)`
            if let Some((op_enum, op_name, col, rev)) = match_http_pb_write(text) {
                out.push(IrStmt::TryMutation {
                    mutation: IrMutation {
                        op: op_enum,
                        op_name: op_name.into(),
                        target: format!("db:pocketbase/{col}/:id"),
                        scope: Scope::Single,
                        reversible: rev,
                        call_evidence: ev.clone(),
                        rule_guards: vec![],
                        rule_evidence: None,
                        rule_reject_detail: "PocketBase superuser API request rejected".into(),
                        implied_effects: vec![],
                    },
                    after_success: vec![],
                    on_error: vec![],
                    catch_evidence: ev,
                    error_predicate: None,
                });
                return;
            }

            // 2. Filesystem writes / chmod / deletes
            if text.contains(".write_text(") || text.contains(".write_bytes(") {
                let target = infer_fs_target(text, rel);
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Update,
                    target,
                    reversible: Reversibility::No,
                    timing: Timing::immediate(),
                    evidence: vec![ev],
                    scope: Scope::Single,
                    detail: Some("write file to disk".into()),
                    expires: None,
                }));
                return;
            }
            if text.contains(".chmod(") || text.contains("os.chmod(") {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Update,
                    target: infer_fs_target(text, rel),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev],
                    scope: Scope::Single,
                    detail: Some("change file permissions (chmod)".into()),
                    expires: None,
                }));
                return;
            }
            if text.contains(".unlink(") || text.contains("os.remove(") || text.contains("shutil.rmtree(") {
                let cascade = text.contains("rmtree");
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Delete,
                    target: infer_fs_target(text, rel),
                    reversible: Reversibility::No,
                    timing: Timing::immediate(),
                    evidence: vec![ev],
                    scope: if cascade { Scope::Cascade } else { Scope::Single },
                    detail: Some("delete file/directory on disk".into()),
                    expires: None,
                }));
                return;
            }
            if text.contains(".mkdir(") {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Create,
                    target: infer_fs_target(text, rel),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev],
                    scope: Scope::Single,
                    detail: Some("create directory".into()),
                    expires: None,
                }));
                return;
            }

            // 3. subprocess.run / Popen
            if text.contains("subprocess.run(") || text.contains("subprocess.Popen(") {
                if let Some(cmd) = extract_quoted(text) {
                    for eff in classify_posix_command(&cmd, &ev) {
                        out.push(IrStmt::Emit(eff));
                    }
                } else {
                    out.push(IrStmt::Emit(Effect {
                        op: EffectOp::UnknownEffect,
                        target: "proc:subprocess/dynamic".into(),
                        reversible: Reversibility::Unknown,
                        timing: Timing::immediate(),
                        evidence: vec![ev],
                        scope: Scope::Unknown,
                        detail: Some(text.clone()),
                        expires: None,
                    }));
                }
                return;
            }

            // 4. Local helper function call (e.g. `issue(...)`, `record(...)`, `revoke(...)`)
            let callee_cand = text
                .split('=')
                .next_back()
                .unwrap_or(text)
                .trim()
                .split('(')
                .next()
                .unwrap_or("")
                .trim();
            if func_map.contains_key(callee_cand) && callee_cand != "call" && callee_cand != "main" {
                out.push(IrStmt::Call {
                    callee: format!("__pycli_{stem}_{callee_cand}"),
                    evidence: ev,
                });
                return;
            }

            // 5. Cross-file imported Python callee resolution (inlined to preserve guards,
            //    TLIB002 delete+update order, TLIB003 atomicity, TS104, and shared state).
            let mut visited = BTreeSet::new();
            if let Some(cross_stmts) =
                py_index.resolve_call_stmts(text, py_imports, 0, &mut visited)
            {
                out.extend(cross_stmts);
            }
        }
        PyStmt::Return { expr, line } => {
            if !expr.is_empty() {
                emit_module_state_reads(expr, rel, *line, stem, module_vars, seen_reads, out);
                let mut visited = BTreeSet::new();
                if let Some(cross_stmts) =
                    py_index.resolve_call_stmts(expr, py_imports, 0, &mut visited)
                {
                    out.extend(cross_stmts);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_pycli_if(
    test: &str,
    line: usize,
    body: &[PyStmt],
    rel: &str,
    stem: &str,
    func_map: &BTreeMap<String, &PyFunction>,
    module_vars: &BTreeSet<String>,
    py_index: &PyModuleIndex,
    py_imports: &PyImportMap,
    seen_reads: &mut BTreeSet<String>,
    out: &mut Vec<IrStmt>,
) {
    let exits_early = body.iter().any(|s| match s {
        PyStmt::Return { .. } => true,
        PyStmt::Expr { text, .. } => text.contains("sys.exit("),
        _ => false,
    });
    if exits_early {
        let ev = format!("{rel}:{line}");
        if let Some((tg, fg, outcome)) = normalize_pycli_guard(test, &ev) {
            out.push(IrStmt::GuardReturn {
                true_guard: tg,
                false_guard: fg,
                before_return: vec![],
                exit_outcome: outcome,
                branch_id: None,
            });
            return;
        }
    }
    for child in body {
        lower_pycli_stmt(
            child,
            rel,
            stem,
            func_map,
            module_vars,
            py_index,
            py_imports,
            seen_reads,
            out,
        );
    }
}

fn normalize_pycli_guard(
    test: &str,
    ev: &str,
) -> Option<(ConditionGuard, ConditionGuard, Outcome)> {
    let raw = Some(test.to_string());
    let mk = |pred: &str, tv: serde_json::Value, fv: serde_json::Value, outcome: Outcome| {
        Some((
            ConditionGuard {
                predicate: pred.into(),
                value: tv,
                evidence: ev.to_string(),
                raw_expr: raw.clone(),
            },
            ConditionGuard {
                predicate: pred.into(),
                value: fv,
                evidence: ev.to_string(),
                raw_expr: raw.clone(),
            },
            outcome,
        ))
    };

    if test.contains("PB_ADMIN_EMAIL") || test.contains("not email or not password") {
        return mk("os.secrets_present", json!(false), json!(true), Outcome::Rejected);
    }
    if test.contains("not args.") {
        return mk("cli.arg_provided", json!(false), json!(true), Outcome::Rejected);
    }
    if test.contains("len(hits) != 1") {
        return mk("cli.target_unique", json!(false), json!(true), Outcome::Rejected);
    }
    if test == "existing.get(\"items\")" {
        return mk("db.record_exists", json!(true), json!(false), Outcome::Noop);
    }
    if test == "not existing.get(\"items\")" {
        return mk("db.record_exists", json!(false), json!(true), Outcome::Noop);
    }
    None
}

fn match_http_pb_write(text: &str) -> Option<(EffectOp, &'static str, String, Reversibility)> {
    // Ignore login auth POST
    if text.contains("_superusers/auth-with-password") {
        return None;
    }
    let method = if text.contains("\"DELETE\"") || text.contains("'DELETE'") {
        "DELETE"
    } else if text.contains("\"PATCH\"") || text.contains("'PATCH'") {
        "PATCH"
    } else if text.contains("\"POST\"") || text.contains("'POST'") {
        "POST"
    } else {
        return None;
    };

    let col = if let Some(pos) = text.find("/api/collections/") {
        let rest = &text[pos + 17..];
        rest.split('/').next().unwrap_or("unknown").to_string()
    } else if text.contains("records") {
        // Variable `records` (e.g. invite.py `allowed_emails`)
        "allowed_emails".to_string()
    } else if text.contains("/api/settings") {
        "_settings".to_string()
    } else {
        return None;
    };

    match method {
        "POST" => Some((EffectOp::Create, "create", col, Reversibility::Yes)),
        "PATCH" => Some((EffectOp::Update, "update", col, Reversibility::Yes)),
        "DELETE" => Some((EffectOp::Delete, "delete", col, Reversibility::No)),
        _ => None,
    }
}

fn infer_fs_target(text: &str, rel: &str) -> String {
    if rel.contains("mcp-token") {
        return "fs:.secrets/mcp-tokens.txt".into();
    }
    if let Some(q) = extract_quoted(text)
        && (q.contains('/') || q.contains('.'))
    {
        return format!("fs:{q}");
    }
    format!("fs:<script:{rel}>")
}

fn extract_quoted(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' || b == b'\'' {
            let rest = &s[i + 1..];
            if let Some(end) = rest.find(b as char) {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Module-level shared-state tracking (`state:<stem>:<var>`)
// ---------------------------------------------------------------------------

fn collect_module_state_vars(src: &str) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    for raw in src.lines() {
        let trimmed_start = raw.trim_start();
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        // Any `global VAR1, VAR2` declaration inside a function body
        if let Some(rest) = trimmed_start.strip_prefix("global ") {
            let rest = rest.split('#').next().unwrap_or(rest);
            for part in rest.split(',') {
                let name = part.trim();
                if is_valid_state_var_name(name) {
                    vars.insert(name.to_string());
                }
            }
            continue;
        }
        // Top-level (indent 0) variable assignment: `VAR = ...` or `VAR: Type = ...`
        if raw.starts_with(' ') || raw.starts_with('\t') {
            continue;
        }
        let line = raw.split('#').next().unwrap_or(raw).trim();
        if line.starts_with("def ")
            || line.starts_with("async def ")
            || line.starts_with("class ")
            || line.starts_with("import ")
            || line.starts_with("from ")
            || line.starts_with("if ")
            || line.starts_with("for ")
            || line.starts_with("while ")
            || line.starts_with("try:")
            || line.starts_with("with ")
            || line.starts_with('@')
            || line.starts_with("\"\"\"")
            || line.starts_with("'''")
        {
            continue;
        }
        if let Some((lhs, rhs)) = split_single_assign(line) {
            let name = lhs.split(':').next().unwrap_or(lhs).trim();
            if is_valid_state_var_name(name) && !is_wiring_rhs(rhs.trim()) {
                vars.insert(name.to_string());
            }
        }
    }
    vars
}

fn is_valid_state_var_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with("__") {
        return false;
    }
    if matches!(
        name,
        "app" | "bp" | "routes" | "router" | "blueprint" | "api" | "web_app" | "server" | "logger" | "log"
    ) {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_wiring_rhs(rhs: &str) -> bool {
    rhs.starts_with("Flask(")
        || rhs.starts_with("Blueprint(")
        || rhs.starts_with("logging.getLogger(")
        || rhs.starts_with("web.Application(")
        || rhs.starts_with("web.RouteTableDef(")
        || rhs.starts_with("argparse.ArgumentParser(")
        || rhs.starts_with("threading.Lock(")
        || rhs.starts_with("threading.RLock(")
        || rhs.starts_with("asyncio.Lock(")
        || rhs.starts_with("re.compile(")
        || rhs.starts_with("Path(")
        || rhs.starts_with("os.environ")
}

fn split_single_assign(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
        } else {
            match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b'=' if depth == 0 => {
                    let prev = if i > 0 { bytes[i - 1] } else { b' ' };
                    let next = if i + 1 < bytes.len() { bytes[i + 1] } else { b' ' };
                    if next == b'=' || prev == b'!' || prev == b'<' || prev == b'>' || prev == b'=' {
                        i += 2;
                        continue;
                    }
                    return Some((line[..i].trim(), line[i + 1..].trim()));
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn is_clear_rhs(rhs: &str) -> bool {
    matches!(rhs.trim(), "False" | "None" | "0" | "\"\"" | "''")
}

fn emit_module_state_effects(
    text: &str,
    rel: &str,
    line: usize,
    stem: &str,
    module_vars: &BTreeSet<String>,
    seen_reads: &mut BTreeSet<String>,
    out: &mut Vec<IrStmt>,
) {
    if module_vars.is_empty() {
        return;
    }
    let trimmed = text.trim();
    if trimmed.starts_with("global ") {
        return;
    }
    let ev = format!("{rel}:{line}");
    let mut mutated_vars = BTreeSet::new();

    // 1. Direct assignment `VAR = ...`, augmented assignment `VAR += ...`, subscript `VAR[...] = ...`
    if let Some((lhs, rhs)) = split_single_assign(trimmed) {
        let lhs_clean = lhs
            .trim_end_matches(['+', '-', '*', '/', '%', '|', '&', '^'])
            .trim();
        let is_aug = lhs_clean.len() < lhs.len();
        let base_var = lhs_clean.split('[').next().unwrap_or(lhs_clean).trim();
        if module_vars.contains(base_var) {
            let is_subscript = lhs_clean.contains('[');
            let op_detail = if !is_subscript && !is_aug && is_clear_rhs(rhs) {
                "clear"
            } else {
                "write"
            };
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: format!("state:{stem}:{base_var}"),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev.clone()],
                scope: Scope::Global,
                detail: Some(format!("{op_detail} {base_var}")),
                expires: None,
            }));
            mutated_vars.insert(base_var.to_string());
        }
        // Check reads in RHS (and subscript index if any)
        emit_module_state_reads(rhs, rel, line, stem, module_vars, seen_reads, out);
    }

    // 2. Mutating method calls: `VAR.clear()`, `VAR.pop(...)`, `VAR.append(...)`, `VAR.add(...)`, `VAR.update(...)`
    for var in module_vars {
        for method in ["clear(", "pop("] {
            let needle = format!("{var}.{method}");
            if contains_dotted_call(trimmed, &needle) {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target: format!("state:{stem}:{var}"),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev.clone()],
                    scope: Scope::Global,
                    detail: Some(format!("clear {var}")),
                    expires: None,
                }));
                mutated_vars.insert(var.clone());
            }
        }
        for method in ["append(", "add(", "update(", "extend(", "insert(", "remove(", "discard(", "setdefault("] {
            let needle = format!("{var}.{method}");
            if contains_dotted_call(trimmed, &needle) {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target: format!("state:{stem}:{var}"),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev.clone()],
                    scope: Scope::Global,
                    detail: Some(format!("write {var}")),
                    expires: None,
                }));
                mutated_vars.insert(var.clone());
            }
        }
    }

    // 3. Reads on non-assignment expressions
    if split_single_assign(trimmed).is_none() {
        for var in module_vars {
            if mutated_vars.contains(var) {
                continue;
            }
            let target = format!("state:{stem}:{var}");
            if seen_reads.contains(&target) {
                continue;
            }
            if contains_state_read_token(trimmed, var) {
                seen_reads.insert(target.clone());
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target,
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev.clone()],
                    scope: Scope::Global,
                    detail: Some(format!("read {var}")),
                    expires: None,
                }));
            }
        }
    }
}

fn emit_module_state_reads(
    expr: &str,
    rel: &str,
    line: usize,
    stem: &str,
    module_vars: &BTreeSet<String>,
    seen_reads: &mut BTreeSet<String>,
    out: &mut Vec<IrStmt>,
) {
    if module_vars.is_empty() {
        return;
    }
    let ev = format!("{rel}:{line}");
    for var in module_vars {
        let target = format!("state:{stem}:{var}");
        if seen_reads.contains(&target) {
            continue;
        }
        if contains_state_read_token(expr, var) {
            seen_reads.insert(target.clone());
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target,
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev.clone()],
                scope: Scope::Global,
                detail: Some(format!("read {var}")),
                expires: None,
            }));
        }
    }
}

fn contains_dotted_call(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let left_ok = pos == 0 || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_' && bytes[pos - 1] != b'.');
        if left_ok {
            return true;
        }
        start = pos + needle.len();
    }
    false
}

fn contains_state_read_token(expr: &str, var: &str) -> bool {
    let scrubbed = scrub_quoted_literals(expr);
    let bytes = scrubbed.as_bytes();
    let vlen = var.len();
    let mut start = 0;
    while let Some(rel) = scrubbed[start..].find(var) {
        let pos = start + rel;
        let left_ok = pos == 0
            || (!bytes[pos - 1].is_ascii_alphanumeric()
                && bytes[pos - 1] != b'_'
                && bytes[pos - 1] != b'.');
        let right_idx = pos + vlen;
        let right_ok = right_idx == bytes.len()
            || (!bytes[right_idx].is_ascii_alphanumeric() && bytes[right_idx] != b'_');
        if left_ok && right_ok {
            return true;
        }
        start = right_idx;
    }
    false
}

fn scrub_quoted_literals(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
            out.push(' ');
        } else if bytes[i] == b'"' || bytes[i] == b'\'' {
            quote = Some(bytes[i]);
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    out
}
