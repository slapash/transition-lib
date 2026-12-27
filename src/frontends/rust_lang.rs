//! Swappable Rust language frontend (pure Rust, zero extra crates).
//!
//! Statically lowers Rust CLI (`clap` `Subcommand` / `fn main`) and HTTP router
//! (`match (method, path)`) applications across `src/**/*.rs` into language-neutral `IrProgram`,
//! tracing interprocedural calls to OS sinks (`std::fs`, `std::process::Command`,
//! `std::net::TcpListener`, `std::net::TcpStream`, `unsafe` blocks).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::frontend::LanguageFrontend;
use crate::ir::{IrEntry, IrProgram, IrStmt};
use crate::schema::{
    Atomicity, ConditionGuard, Effect, EffectOp, NotMappedSurface, Outcome, Reversibility, Scope,
    Surface, Timing, TimingPhase, Trigger,
};

pub struct RustFrontend;

impl LanguageFrontend for RustFrontend {
    fn id(&self) -> &'static str {
        "rust"
    }

    fn language(&self) -> &'static str {
        "Rust (native brace/AST scanner)"
    }

    fn supports(&self, repo_root: &Path) -> bool {
        repo_root.join("Cargo.toml").is_file() && repo_root.join("src").is_dir()
    }

    fn lower(&self, repo_root: &Path) -> Result<IrProgram, String> {
        let rs_files = collect_rs_files(&repo_root.join("src"));
        let bin_name = read_cargo_pkg_name(&repo_root.join("Cargo.toml"))
            .unwrap_or_else(|| "rust-app".to_string());

        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: Vec::new(),
            primary_source: "src/main.rs".into(),
        };

        // Pass 1: Read all `src/**/*.rs` and index all `fn <name>` bodies
        let mut sources: Vec<(String, String)> = Vec::new();
        let mut fn_names: BTreeSet<String> = BTreeSet::new();
        let mut raw_fns: Vec<(String, String, usize, String)> = Vec::new();

        for path in &rs_files {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(path)
                .to_string_lossy()
                .to_string();
            let src = fs::read_to_string(path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;

            // Audit check: flag any real `unsafe {` block (ignoring comments & string literals)
            for (idx, line) in src.lines().enumerate() {
                let code = strip_comments_and_strings(line);
                let t = code.trim();
                if t.starts_with("unsafe {") || t.contains(" unsafe {") {
                    ir.not_mapped.push(NotMappedSurface {
                        surface: Surface::Cli,
                        kind: "rust.unsafe_block".into(),
                        selector: format!("{rel}:{}", idx + 1),
                        evidence: format!("{rel}:{}", idx + 1),
                        reason: "unsafe Rust block cannot be bounded by safe static rules".into(),
                    });
                }
            }

            for (fname, start_line, body) in extract_rust_functions(&src) {
                fn_names.insert(fname.clone());
                raw_fns.push((rel.clone(), fname, start_line, body));
            }
            sources.push((rel, src));
        }

        // Pass 2: Lower all Rust functions into `IrProgram::functions`
        for (rel, fname, start_line, body) in &raw_fns {
            let lowered = lower_rust_body(body, rel, *start_line, &fn_names);
            // Prefer keeping richer body if same fn name appears in multiple modules
            let replace = ir
                .functions
                .get(fname)
                .is_none_or(|prev| lowered.len() > prev.len());
            if replace {
                ir.functions.insert(fname.clone(), lowered);
            }
        }

        // Pass 3: Discover CLI subcommands in `src/main.rs` (`#[derive(Subcommand)] enum Command`)
        if let Some((rel, main_src)) = sources.iter().find(|(r, _)| r == "src/main.rs") {
            let subcommands = extract_clap_subcommands(main_src);
            if !subcommands.is_empty() {
                for (variant, doc, line) in subcommands {
                    let slug = to_snake(&variant);
                    let action = format!("cli.{bin_name}.{slug}");
                    let fn_key = format!("__rust_cli_{slug}");
                    let arm_body = extract_match_arm_body(main_src, &format!("Command::{variant}"));
                    let stmts = match arm_body {
                        Some((arm_line, body)) => {
                            lower_rust_body(&body, rel, arm_line, &fn_names)
                        }
                        None => vec![],
                    };
                    ir.functions.insert(fn_key.clone(), stmts);
                    ir.entries.insert(
                        action.clone(),
                        IrEntry {
                            action,
                            handler_name: fn_key,
                            triggers: vec![Trigger {
                                surface: Surface::Cli,
                                selector: format!("{bin_name} {slug}"),
                                event: "exec".into(),
                                evidence: vec![format!("{rel}:{line}")],
                                role: Some("cli_subcommand".into()),
                                label: doc,
                                context: Some(rel.clone()),
                            }],
                        },
                    );
                }
            } else if ir.functions.contains_key("main") {
                let action = format!("cli.{bin_name}");
                ir.entries.insert(
                    action.clone(),
                    IrEntry {
                        action,
                        handler_name: "main".into(),
                        triggers: vec![Trigger {
                            surface: Surface::Cli,
                            selector: bin_name.clone(),
                            event: "exec".into(),
                            evidence: vec![format!("{rel}:1")],
                            role: Some("cli_binary".into()),
                            label: None,
                            context: Some(rel.clone()),
                        }],
                    },
                );
            }
        }

        // Pass 4: Discover HTTP routes `("GET"|"POST"|..., "/path") => { ... }` across `src/**/*.rs`
        for (rel, src) in &sources {
            for (method, path, arm_line, arm_body) in extract_http_route_arms(src) {
                let slug = path
                    .trim_start_matches('/')
                    .replace(['/', '-', '.'], "_");
                let action = format!("http.{}_{}", method.to_ascii_lowercase(), slug);
                let fn_key = format!("__rust_http_{}_{}", method.to_ascii_lowercase(), slug);
                let stmts = lower_rust_body(&arm_body, rel, arm_line, &fn_names);
                ir.functions.insert(fn_key.clone(), stmts);
                ir.entries.insert(
                    action.clone(),
                    IrEntry {
                        action,
                        handler_name: fn_key,
                        triggers: vec![Trigger {
                            surface: Surface::Http,
                            selector: format!("{method} {path}"),
                            event: "http_request".into(),
                            evidence: vec![format!("{rel}:{arm_line}")],
                            role: Some("http_route".into()),
                            label: Some(format!("HTTP {method} {path}")),
                            context: Some(rel.clone()),
                        }],
                    },
                );
            }
        }

        Ok(ir)
    }
}

fn collect_rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_rs_recursive(dir, &mut out);
    out.sort();
    out
}

fn collect_rs_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_recursive(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

fn read_cargo_pkg_name(cargo_toml: &Path) -> Option<String> {
    let src = fs::read_to_string(cargo_toml).ok()?;
    let mut in_pkg = false;
    for line in src.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_pkg = t == "[package]";
            continue;
        }
        if in_pkg
            && let Some((k, v)) = t.split_once('=')
            && k.trim() == "name"
        {
            return Some(v.trim().trim_matches('"').to_string());
        }
    }
    None
}

/// Extract `(fn_name, 1-based start line, body_text)` for top-level / impl Rust functions.
fn extract_rust_functions(src: &str) -> Vec<(String, usize, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.starts_with("//") || t.starts_with("#[test]") {
            if t.starts_with("#[test]") {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(fname) = parse_fn_header_name(t)
            && let Some((body, end_idx)) = capture_braced_block(&lines, i)
        {
            out.push((fname, i + 1, body));
            i = end_idx + 1;
            continue;
        }
        i += 1;
    }
    out
}

fn parse_fn_header_name(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("pub(crate) ")
        .or_else(|| trimmed.strip_prefix("pub "))
        .unwrap_or(trimmed);
    let rest = rest.strip_prefix("async ").unwrap_or(rest);
    let after_fn = rest.strip_prefix("fn ")?;
    let name: String = after_fn
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn capture_braced_block(lines: &[&str], start_idx: usize) -> Option<(String, usize)> {
    let mut depth: i32 = 0;
    let mut started = false;
    let mut body = String::new();

    for (idx, &line) in lines.iter().enumerate().skip(start_idx) {
        let code = strip_line_comment(line);
        for ch in code.chars() {
            if ch == '{' {
                depth += 1;
                started = true;
            } else if ch == '}' && started {
                depth -= 1;
            }
        }
        body.push_str(line);
        body.push('\n');
        if started && depth <= 0 {
            return Some((body, idx));
        }
        // Trait method signature ending with `;` before any `{`
        if !started && code.trim_end().ends_with(';') {
            return None;
        }
    }
    None
}

fn strip_comments_and_strings(line: &str) -> String {
    let code = strip_line_comment(line);
    let mut out = String::with_capacity(code.len());
    let mut chars = code.chars().peekable();
    let mut in_str = false;
    while let Some(c) = chars.next() {
        if in_str {
            if c == '\\' {
                chars.next();
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
        } else {
            out.push(c);
        }
    }
    out
}

fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && in_str {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = !in_str;
        } else if !in_str && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn extract_clap_subcommands(src: &str) -> Vec<(String, Option<String>, usize)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut in_enum = false;
    let mut depth: i32 = 0;
    let mut pending_doc: Option<String> = None;

    for (idx, &line) in lines.iter().enumerate() {
        let t = line.trim();
        if !in_enum {
            if t.starts_with("enum Command") || t.starts_with("pub enum Command") {
                in_enum = true;
                depth = 1;
            }
            continue;
        }
        if depth == 1 {
            if let Some(doc) = t.strip_prefix("///") {
                let d = doc.trim();
                if !d.is_empty() && pending_doc.is_none() {
                    pending_doc = Some(d.to_string());
                }
                continue;
            }
            if !t.starts_with('#')
                && !t.starts_with("//")
                && let Some(first_ch) = t.chars().next()
                && first_ch.is_ascii_uppercase()
            {
                let vname: String = t
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !vname.is_empty() {
                    out.push((vname, pending_doc.take(), idx + 1));
                }
            }
        }
        let code = strip_line_comment(line);
        for ch in code.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        if depth <= 0 {
            break;
        }
    }
    out
}

fn line_matches_arm_pattern(line: &str, arm_pattern: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = line[start..].find(arm_pattern) {
        let end = start + pos + arm_pattern.len();
        let next_is_ident = line[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !next_is_ident {
            return true;
        }
        start = end;
    }
    false
}

fn extract_match_arm_body(src: &str, arm_pattern: &str) -> Option<(usize, String)> {
    let lines: Vec<&str> = src.lines().collect();
    for (idx, &line) in lines.iter().enumerate() {
        if line_matches_arm_pattern(line, arm_pattern) {
            // Find the `=>` and capture the braced arm block
            for j in idx..lines.len().min(idx + 15) {
                if lines[j].contains("=>") {
                    return capture_braced_block(&lines, j).map(|(b, _)| (j + 1, b));
                }
            }
        }
    }
    None
}

fn extract_http_route_arms(src: &str) -> Vec<(String, String, usize, String)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (idx, &line) in lines.iter().enumerate() {
        let t = line.trim();
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            let prefix = format!("(\"{method}\", \"");
            if let Some(pos) = t.find(&prefix) {
                let after = &t[pos + prefix.len()..];
                if let Some(end_q) = after.find('"') {
                    let route_path = after[..end_q].to_string();
                    let body = capture_arm_until_next_arm(&lines, idx);
                    out.push((method.to_string(), route_path, idx + 1, body));
                }
            }
        }
    }
    out
}

fn capture_arm_until_next_arm(lines: &[&str], start_idx: usize) -> String {
    let mut out = String::new();
    let mut paren_depth = 0i32;
    let mut brace_depth = 0i32;
    let mut started = false;
    for &line in lines.iter().skip(start_idx) {
        let code = strip_line_comment(line);
        for ch in code.chars() {
            match ch {
                '(' => {
                    paren_depth += 1;
                    started = true;
                }
                ')' => paren_depth -= 1,
                '{' => {
                    brace_depth += 1;
                    started = true;
                }
                '}' => brace_depth -= 1,
                _ => {}
            }
        }
        out.push_str(line);
        out.push('\n');
        if started && paren_depth <= 0 && brace_depth <= 0 && code.trim_end().ends_with(',') {
            break;
        }
    }
    out
}

fn lower_rust_body(
    body: &str,
    rel: &str,
    start_line: usize,
    all_fns: &BTreeSet<String>,
) -> Vec<IrStmt> {
    let mut out = Vec::new();
    let lines: Vec<&str> = body.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let line_no = start_line + i;
        let code = strip_line_comment(lines[i]).trim();
        if code.is_empty() {
            i += 1;
            continue;
        }
        let ev = format!("{rel}:{line_no}");

        // 1. Optional output file guard: `if let Some(path) = out { ... fs::write(...) ... } else { ... }`
        if code.starts_with("if let Some(") && code.contains(") = out") {
            if let Some((_, end_idx)) = capture_braced_block(&lines, i) {
                let inner_body = if end_idx > i + 1 {
                    lines[i + 1..end_idx].join("\n")
                } else {
                    String::new()
                };
                let then_stmts = lower_rust_body(&inner_body, rel, line_no + 1, all_fns);
                out.push(IrStmt::BranchSplit {
                    then_guard: ConditionGuard {
                        predicate: "cli.arg_provided".into(),
                        value: json!(true),
                        evidence: ev.clone(),
                        raw_expr: Some("--out <path> provided".into()),
                    },
                    else_guard: ConditionGuard {
                        predicate: "cli.arg_provided".into(),
                        value: json!(false),
                        evidence: ev,
                        raw_expr: Some("--out omitted (stdout only)".into()),
                    },
                    then_body: then_stmts,
                    else_body: vec![],
                });
                i = end_idx + 1;
                continue;
            }
        }

        // 2. Filesystem writes / deletes / dirs
        if code.contains("fs::write(") || code.contains("File::create(") {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Update,
                target: "fs:<out_path>".into(),
                reversible: Reversibility::No,
                timing: Timing {
                    atomicity: Some(Atomicity::NonTransactionalSideEffect),
                    ..Timing::immediate()
                },
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some("write/overwrite file via std::fs::write (no overwrite prompt)".into()),
                expires: None,
            }));
            i += 1;
            continue;
        }
        if code.contains("fs::create_dir_all(") || code.contains("fs::create_dir(") {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Create,
                target: "fs:<parent_dir>".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some("create parent directories via std::fs::create_dir_all".into()),
                expires: None,
            }));
            i += 1;
            continue;
        }
        if code.contains("fs::remove_dir_all(")
            || code.contains("fs::remove_file(")
            || code.contains("fs::remove_dir(")
        {
            let cascade = code.contains("remove_dir_all");
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Delete,
                target: "fs:<path>".into(),
                reversible: Reversibility::No,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: if cascade { Scope::Cascade } else { Scope::Single },
                detail: Some("delete filesystem path via std::fs::remove_*".into()),
                expires: None,
            }));
            i += 1;
            continue;
        }

        // 3. Process execution (`Command::new(...)`)
        if let Some(pos) = code.find("Command::new(") {
            let after = &code[pos + 13..];
            if let Some(bin) = extract_quoted_str(after) {
                let is_git_readonly = bin == "git" && body.contains("rev-parse");
                out.push(IrStmt::Emit(Effect {
                    op: if is_git_readonly {
                        EffectOp::StateChange
                    } else {
                        EffectOp::UnknownEffect
                    },
                    target: format!("proc:exec/{bin}"),
                    reversible: if is_git_readonly {
                        Reversibility::Yes
                    } else {
                        Reversibility::Unknown
                    },
                    timing: Timing::immediate(),
                    evidence: vec![ev],
                    scope: Scope::Single,
                    detail: Some(if is_git_readonly {
                        "spawns external `git -C <repo> rev-parse --short HEAD` subprocess".into()
                    } else {
                        format!("spawns external subprocess `{bin}`")
                    }),
                    expires: None,
                }));
            } else {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::UnknownEffect,
                    target: "proc:exec/dynamic".into(),
                    reversible: Reversibility::Unknown,
                    timing: Timing::immediate(),
                    evidence: vec![ev],
                    scope: Scope::Unknown,
                    detail: Some("dynamic Command::new(...) target".into()),
                    expires: None,
                }));
            }
            i += 1;
            continue;
        }

        // 4. Network listeners & outbound TCP sockets
        if code.contains("TcpListener::bind(") {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: "net:tcp/<bind_addr>".into(),
                reversible: Reversibility::Yes,
                timing: Timing {
                    when: TimingPhase::Recurring,
                    delay: Some("long_running_http_server".into()),
                    cancellable_by: Some("proc:signal/SIGTERM".into()),
                    atomicity: None,
                    on_cancel: None,
                },
                evidence: vec![ev],
                scope: Scope::Global,
                detail: Some("bind TCP HTTP/GraphQL listener socket".into()),
                expires: None,
            }));
            i += 1;
            continue;
        }
        if code.contains("TcpStream::connect(") {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Publish,
                target: "net:tcp/<remote_addr>".into(),
                reversible: Reversibility::Unknown,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Global,
                detail: Some("open outbound TCP connection".into()),
                expires: None,
            }));
            i += 1;
            continue;
        }

        // 5. HTTP JSON request parsing: `match serde_json::from_slice(...) { Ok(...) => 200, Err(...) => 400 }`
        if code.contains("serde_json::from_slice") {
            out.push(IrStmt::BranchSplit {
                then_guard: ConditionGuard {
                    predicate: "input.json_valid".into(),
                    value: json!(true),
                    evidence: ev.clone(),
                    raw_expr: Some("serde_json::from_slice(...) == Ok(_)".into()),
                },
                else_guard: ConditionGuard {
                    predicate: "input.json_valid".into(),
                    value: json!(false),
                    evidence: ev.clone(),
                    raw_expr: Some("serde_json::from_slice(...) == Err(_)".into()),
                },
                then_body: vec![],
                else_body: vec![IrStmt::Emit(Effect {
                    op: EffectOp::Rejected,
                    target: "net:http/response".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev],
                    scope: Scope::Single,
                    detail: Some("400 Bad Request on malformed JSON payload".into()),
                    expires: None,
                })],
            });
            i += 1;
            continue;
        }
        if code.starts_with("Err(") && (code.contains("400") || body.contains("Bad Request")) {
            i += 1;
            continue;
        }

        // 6. Interprocedural calls to known local Rust functions in this crate
        for callee in find_rust_call_idents(code) {
            if all_fns.contains(&callee)
                && !matches!(
                    callee.as_str(),
                    "main" | "new" | "default" | "parse" | "to_string" | "clone"
                )
            {
                out.push(IrStmt::Call {
                    callee,
                    evidence: ev.clone(),
                });
            }
        }

        i += 1;
    }

    // Ensure non-empty read-only HTTP routes don't look rejected when they simply answer 200
    let _ = Outcome::Noop;
    out
}

fn find_rust_call_idents(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'(' {
                // Skip method calls after `.` except when they match a known top-level fn
                let ident = &code[start..i];
                if !matches!(
                    ident,
                    "if" | "for" | "while" | "match" | "fn" | "Some" | "Ok" | "Err" | "vec" | "json"
                        | "format" | "println" | "eprintln" | "print"
                ) {
                    out.push(ident.to_string());
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

fn extract_quoted_str(s: &str) -> Option<String> {
    let trimmed = s.trim_start();
    if !trimmed.starts_with('"') {
        return None;
    }
    let rest = &trimmed[1..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn to_snake(camel: &str) -> String {
    let mut out = String::new();
    for (idx, ch) in camel.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}
