//! Swappable Python MCP frontend (pure Rust, zero Python runtime).
//!
//! Lowers `@server.tool()` handlers in `mcp/server.py` into the same language-neutral
//! `IrProgram` used by `JsOxcFrontend` and `walker.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde_json::json;

use crate::frontend::LanguageFrontend;
use crate::frontends::python::{PyFunction, PyStmt, parse_python_functions};
use crate::frontends::python_state::{PyImportMap, PyModuleIndex};
use crate::ir::{IrEntry, IrMutation, IrProgram, IrStmt};
use crate::schema::{
    Atomicity, ConditionGuard, Effect, EffectOp, Outcome, Reversibility, Scope, Surface, Timing,
    TimingPhase, Trigger,
};

pub struct PythonMcpFrontend;

impl LanguageFrontend for PythonMcpFrontend {
    fn id(&self) -> &'static str {
        "python-mcp"
    }

    fn language(&self) -> &'static str {
        "Python MCP (native Rust parser)"
    }

    fn supports(&self, repo_root: &Path) -> bool {
        repo_root.join("mcp/server.py").is_file()
    }

    fn lower(&self, repo_root: &Path) -> Result<IrProgram, String> {
        let rel = "mcp/server.py";
        let full = repo_root.join(rel);
        let src = fs::read_to_string(&full)
            .map_err(|e| format!("failed to read {}: {e}", full.display()))?;

        let py_index = PyModuleIndex::build(repo_root);
        let py_imports = PyImportMap::parse(&src, rel);

        let funcs = parse_python_functions(&src);
        let verify_line = src
            .lines()
            .enumerate()
            .find_map(|(i, l)| {
                if l.trim_start().starts_with("async def verify_token(")
                    || l.trim_start().starts_with("def verify_token(")
                {
                    Some(i + 1)
                } else {
                    None
                }
            })
            .unwrap_or(1);

        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: Vec::new(),
            primary_source: rel.into(),
        };

        // Lower helper `remember_place`
        if let Some(rp) = funcs.iter().find(|f| f.name == "remember_place") {
            let lowered = lower_py_helper(rp, rel, &py_index, &py_imports);
            ir.functions.insert("py_remember_place".into(), lowered);
        }

        // Lower every `@server.tool()` and `@server.custom_route(...)` function;
        // any unrecognized `@server.*` decorator is explicitly recorded in `not_mapped`.
        for func in &funcs {
            let server_decs: Vec<&String> = func
                .decorators
                .iter()
                .filter(|d| d.starts_with("@server."))
                .collect();
            if server_decs.is_empty() {
                continue;
            }

            if server_decs.iter().any(|d| d.starts_with("@server.tool")) {
                let action = format!("mcp.{}", func.name);
                let fn_key = format!("__mcp_{}", func.name);
                let lowered = lower_mcp_tool(func, rel, verify_line, &py_index, &py_imports);
                ir.functions.insert(fn_key.clone(), lowered);
                ir.entries.insert(
                    action.clone(),
                    IrEntry {
                        action,
                        handler_name: fn_key,
                        triggers: vec![Trigger {
                            surface: Surface::Mcp,
                            selector: format!("tool:{}", func.name),
                            event: "tool_call".into(),
                            evidence: vec![format!("{rel}:{}", func.line)],
                            role: Some("tool".into()),
                            label: func.docstring.clone(),
                            context: Some("mcp:hca-calendar".into()),
                        }],
                    },
                );
            } else if let Some(route_dec) = server_decs
                .iter()
                .find(|d| d.starts_with("@server.custom_route("))
            {
                let route_path = extract_first_quoted_str(
                    route_dec.trim_start_matches("@server.custom_route("),
                )
                .unwrap_or("/unknown");
                let action = format!("http.mcp_{}", func.name);
                let fn_key = format!("__http_mcp_{}", func.name);
                let mut stmts = Vec::new();
                for s in &func.body {
                    lower_py_stmt(s, rel, &py_index, &py_imports, &mut stmts);
                }
                ir.functions.insert(fn_key.clone(), stmts);
                ir.entries.insert(
                    action.clone(),
                    IrEntry {
                        action,
                        handler_name: fn_key,
                        triggers: vec![Trigger {
                            surface: Surface::Http,
                            selector: format!("GET {route_path}"),
                            event: "http_request".into(),
                            evidence: vec![format!("{rel}:{}", func.line)],
                            role: Some("route".into()),
                            label: Some(format!("MCP HTTP route {route_path}")),
                            context: Some("mcp:hca-calendar".into()),
                        }],
                    },
                );
            } else {
                ir.not_mapped.push(crate::schema::NotMappedSurface {
                    surface: Surface::Mcp,
                    kind: server_decs[0].clone(),
                    selector: format!("fn:{}", func.name),
                    evidence: format!("{rel}:{}", func.line),
                    reason: "unrecognized @server decorator".into(),
                });
            }
        }

        Ok(ir)
    }
}

fn lower_py_helper(
    func: &PyFunction,
    rel: &str,
    py_index: &PyModuleIndex,
    py_imports: &PyImportMap,
) -> Vec<IrStmt> {
    let mut out = Vec::new();
    for stmt in &func.body {
        lower_py_stmt(stmt, rel, py_index, py_imports, &mut out);
    }
    out
}

fn lower_mcp_tool(
    func: &PyFunction,
    rel: &str,
    verify_line: usize,
    py_index: &PyModuleIndex,
    py_imports: &PyImportMap,
) -> Vec<IrStmt> {
    let mut out = Vec::new();

    // Every MCP tool sits behind TokenVerifierImpl bearer-token auth middleware.
    let auth_ev = format!("{rel}:{verify_line}");
    out.push(IrStmt::GuardReturn {
        true_guard: ConditionGuard {
            predicate: "auth.token_valid".into(),
            value: json!(false),
            evidence: auth_ev.clone(),
            raw_expr: Some("TokenVerifierImpl.verify_token(token) is None".into()),
        },
        false_guard: ConditionGuard {
            predicate: "auth.token_valid".into(),
            value: json!(true),
            evidence: auth_ev.clone(),
            raw_expr: Some("TokenVerifierImpl.verify_token(token) valid & not revoked".into()),
        },
        before_return: vec![IrStmt::Emit(Effect {
            op: EffectOp::Rejected,
            target: format!("mcp:hca-calendar/{}", func.name),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![auth_ev],
            scope: Scope::Single,
            detail: Some("401 invalid or revoked bearer token".into()),
            expires: None,
        })],
        exit_outcome: Outcome::Rejected,
        branch_id: Some("rejected_invalid_token".into()),
    });

    for stmt in &func.body {
        lower_py_stmt(stmt, rel, py_index, py_imports, &mut out);
    }

    out
}

fn lower_py_stmt(
    stmt: &PyStmt,
    rel: &str,
    py_index: &PyModuleIndex,
    py_imports: &PyImportMap,
    out: &mut Vec<IrStmt>,
) {
    match stmt {
        PyStmt::If { test, line, body } => {
            // Early error return: `if <cond>: return {"error": ...}`
            if let Some(err_ret) = find_error_return(body) {
                let (true_g, false_g) = normalize_py_guard(test, rel, *line);
                out.push(IrStmt::GuardReturn {
                    true_guard: true_g,
                    false_guard: false_g,
                    before_return: vec![IrStmt::Emit(Effect {
                        op: EffectOp::Rejected,
                        target: "mcp:hca-calendar/response".into(),
                        reversible: Reversibility::Yes,
                        timing: Timing::immediate(),
                        evidence: vec![format!("{rel}:{err_ret}")],
                        scope: Scope::Single,
                        detail: Some(format!("tool validation rejected ({test})")),
                        expires: None,
                    })],
                    exit_outcome: Outcome::Rejected,
                    branch_id: None,
                });
                return;
            }

            // Otherwise inspect nested statements (e.g., `if place: await remember_place(...)`)
            for child in body {
                lower_py_stmt(child, rel, py_index, py_imports, out);
            }
        }
        PyStmt::For { body, .. } => {
            for child in body {
                lower_py_stmt(child, rel, py_index, py_imports, out);
            }
        }
        PyStmt::Try { body, .. } => {
            for child in body {
                lower_py_stmt(child, rel, py_index, py_imports, out);
            }
        }
        PyStmt::Expr { text, line } => {
            let ev = format!("{rel}:{line}");

            // `await remember_place(...)`
            if text.contains("remember_place(") {
                out.push(IrStmt::Call {
                    callee: "py_remember_place".into(),
                    evidence: ev,
                });
                return;
            }

            // `await pb.create("col", ...)` / `pb.patch("col", ...)` / `pb.delete("col", ...)`
            if let Some((op, col)) = match_py_pb_write(text) {
                let (op_enum, op_name, reversible) = match op {
                    "create" => (EffectOp::Create, "create", Reversibility::Yes),
                    "patch" => (EffectOp::Update, "update", Reversibility::Yes),
                    "delete" => (EffectOp::Delete, "delete", Reversibility::No),
                    _ => (EffectOp::UnknownEffect, "unknown", Reversibility::Unknown),
                };

                // MCP server runs on PocketBase superuser credentials, bypassing collection rules,
                // and still emits PocketBase realtime SSE updates to open browser tabs.
                let implied = if matches!(col, "events" | "places" | "people") {
                    vec![Effect {
                        op: EffectOp::Publish,
                        target: format!("ipc:pocketbase_sse/{col}"),
                        reversible: Reversibility::Yes,
                        timing: Timing {
                            when: TimingPhase::Deferred,
                            delay: Some("350ms".into()),
                            cancellable_by: None,
                            atomicity: Some(Atomicity::Racy),
                            on_cancel: None,
                        },
                        evidence: vec![ev.clone()],
                        scope: Scope::Global,
                        detail: Some(format!(
                            "realtime {op_name} via MCP notifies open calendar tabs"
                        )),
                        expires: None,
                    }]
                } else {
                    vec![]
                };

                out.push(IrStmt::TryMutation {
                    mutation: IrMutation {
                        op: op_enum,
                        op_name: op_name.into(),
                        target: format!("db:pocketbase/{col}/:id"),
                        scope: Scope::Single,
                        reversible,
                        call_evidence: ev.clone(),
                        // Superuser admin client in mcp/server.py bypasses per-user rules
                        rule_guards: vec![],
                        rule_evidence: None,
                        rule_reject_detail: "PocketBase admin write failed".into(),
                        implied_effects: implied,
                    },
                    after_success: vec![],
                    on_error: vec![],
                    catch_evidence: ev,
                    error_predicate: None,
                });
                return;
            }

            // Cross-file imported Python helper call resolution
            let mut visited = BTreeSet::new();
            if let Some(cross_stmts) =
                py_index.resolve_call_stmts(text, py_imports, 0, &mut visited)
            {
                out.extend(cross_stmts);
            }
        }
        PyStmt::Return { expr, .. } => {
            if !expr.is_empty() {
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

fn find_error_return(stmts: &[PyStmt]) -> Option<usize> {
    for s in stmts {
        if let PyStmt::Return { expr, line } = s
            && expr.contains("\"error\"")
        {
            return Some(*line);
        }
    }
    None
}

fn match_py_pb_write(text: &str) -> Option<(&'static str, &str)> {
    for op in ["create", "patch", "delete"] {
        let needle = format!("pb.{op}(");
        if let Some(pos) = text.find(&needle) {
            let after = &text[pos + needle.len()..];
            let col = extract_first_quoted_str(after)?;
            return Some((op, col));
        }
    }
    None
}

fn extract_first_quoted_str(s: &str) -> Option<&str> {
    let trimmed = s.trim_start();
    let quote = trimmed.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &trimmed[1..];
    let end = rest.find(quote as char)?;
    Some(&rest[..end])
}

fn normalize_py_guard(test: &str, rel: &str, line: usize) -> (ConditionGuard, ConditionGuard) {
    let ev = format!("{rel}:{line}");
    let raw = Some(test.to_string());

    let mk = |pred: &str, true_val: serde_json::Value, false_val: serde_json::Value| {
        (
            ConditionGuard {
                predicate: pred.into(),
                value: true_val,
                evidence: ev.clone(),
                raw_expr: raw.clone(),
            },
            ConditionGuard {
                predicate: pred.into(),
                value: false_val,
                evidence: ev.clone(),
                raw_expr: raw.clone(),
            },
        )
    };

    if test == "not title" || test == "not clean" && rel.contains("server.py") && test.contains("title") {
        return mk("input.title_non_empty", json!(false), json!(true));
    }
    if test == "not clean" {
        return mk("input.place_non_empty", json!(false), json!(true));
    }
    if test.contains("DATE_RE.match") {
        return mk("input.date_valid", json!(false), json!(true));
    }
    if test.contains("TIME_RE.match") {
        return mk("input.time_valid", json!(false), json!(true));
    }
    if test.contains("end <= start") || test.contains("new_end < new_start") {
        return mk("input.time_range_valid", json!(false), json!(true));
    }
    if test == "unknown" {
        return mk("input.people_resolved", json!(false), json!(true));
    }
    if test.contains("not in COLORS") {
        return mk("input.color_valid", json!(false), json!(true));
    }
    if test == "not existing" || test == "not items" {
        return mk("db.record_exists", json!(false), json!(true));
    }
    if test.contains("confirm_title") {
        return mk("user.confirm_title_matches", json!(false), json!(true));
    }
    if test == "not body" {
        return mk("input.has_changes", json!(false), json!(true));
    }
    if test.contains("\"error\" in listed") {
        return mk("input.date_valid", json!(false), json!(true));
    }

    // Never guess!
    (
        ConditionGuard {
            predicate: "UNKNOWN_CONDITION".into(),
            value: json!(format!("({test})")),
            evidence: ev.clone(),
            raw_expr: raw.clone(),
        },
        ConditionGuard {
            predicate: "UNKNOWN_CONDITION".into(),
            value: json!(format!("NOT ({test})")),
            evidence: ev,
            raw_expr: raw,
        },
    )
}
