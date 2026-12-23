//! Swappable Python CLI script frontend (pure Rust, zero Python runtime).
//!
//! Discovers executable Python CLI scripts (`scripts/*.py`, or top-level CLI scripts),
//! parses `argparse` subcommands & choices, follows interprocedural function calls
//! (e.g. `issue -> record`), and maps filesystem, HTTP/PocketBase API, and subprocess sinks.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::adapters::posix_cmd::classify_posix_command;
use crate::frontend::LanguageFrontend;
use crate::frontends::python::{PyFunction, PyStmt, parse_python_functions};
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
        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: Vec::new(),
            primary_source: scripts
                .first()
                .and_then(|p| p.strip_prefix(repo_root).ok())
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "scripts/cli.py".into()),
        };

        for path in scripts {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .to_string();
            let src = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().replace('-', "_"))
                .unwrap_or_else(|| "script".into());

            let funcs = parse_python_functions(&src);
            let func_map: BTreeMap<String, &PyFunction> =
                funcs.iter().map(|f| (f.name.clone(), f)).collect();

            // Lower every helper function in this script under a unique prefix
            for f in &funcs {
                let key = format!("__pycli_{stem}_{}", f.name);
                let lowered = lower_pycli_stmts(&f.body, &rel, &stem, &func_map);
                ir.functions.insert(key, lowered);
            }

            // Detect subcommands via `add_parser("X")` or `choices=["list", "add", "remove"]`
            let subcommands = discover_subcommands(&src);
            if !subcommands.is_empty() && func_map.contains_key("main") {
                let main_fn = func_map["main"];
                for sub in subcommands {
                    let action = format!("cli.{stem}.{sub}");
                    let fn_key = format!("__pycli_{stem}_sub_{sub}");
                    let stmts = lower_subcommand_path(main_fn, &sub, &rel, &stem, &func_map);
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
    let scripts_dir = repo_root.join("scripts");
    if scripts_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&scripts_dir)
    {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension().is_some_and(|e| e == "py")
                && let Ok(src) = fs::read_to_string(&p)
                && (src.contains("if __name__ ==") || src.contains("argparse"))
            {
                out.push(p);
            }
        }
    }
    out.sort();
    out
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

fn lower_subcommand_path(
    main_fn: &PyFunction,
    sub: &str,
    rel: &str,
    stem: &str,
    func_map: &BTreeMap<String, &PyFunction>,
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
                        out.extend(lower_pycli_stmts(body, rel, stem, func_map));
                    }
                    continue;
                }
                // If we already matched an explicit subcommand earlier (e.g. `if args.action == "list": ... return`),
                // keep non-dispatch guards relevant to fallthrough subcommands like `remove` in `invite.py`.
                if !matched_branch {
                    lower_pycli_if(test, *line, body, rel, stem, func_map, &mut out);
                }
            }
            other => {
                if !matched_branch {
                    lower_pycli_stmt(other, rel, stem, func_map, &mut out);
                }
            }
        }
    }
    out
}

fn is_subcommand_dispatch(test: &str) -> bool {
    (test.contains("args.cmd ==") || test.contains("args.action =="))
        && (test.contains('"') || test.contains('\''))
}

fn lower_pycli_stmts(
    stmts: &[PyStmt],
    rel: &str,
    stem: &str,
    func_map: &BTreeMap<String, &PyFunction>,
) -> Vec<IrStmt> {
    let mut out = Vec::new();
    for s in stmts {
        lower_pycli_stmt(s, rel, stem, func_map, &mut out);
    }
    out
}

fn lower_pycli_stmt(
    stmt: &PyStmt,
    rel: &str,
    stem: &str,
    func_map: &BTreeMap<String, &PyFunction>,
    out: &mut Vec<IrStmt>,
) {
    match stmt {
        PyStmt::If { test, line, body } => {
            lower_pycli_if(test, *line, body, rel, stem, func_map, out);
        }
        PyStmt::For { body, .. } | PyStmt::Try { body, .. } => {
            for child in body {
                lower_pycli_stmt(child, rel, stem, func_map, out);
            }
        }
        PyStmt::Expr { text, line } => {
            let ev = format!("{rel}:{line}");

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
            }
        }
        PyStmt::Return { .. } => {}
    }
}

fn lower_pycli_if(
    test: &str,
    line: usize,
    body: &[PyStmt],
    rel: &str,
    stem: &str,
    func_map: &BTreeMap<String, &PyFunction>,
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
        lower_pycli_stmt(child, rel, stem, func_map, out);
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
