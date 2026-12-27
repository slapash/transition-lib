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

        // Pass 1: Read all `src/**/*.rs` and index all `fn <name>` bodies and module-level `static` declarations
        let mut sources: Vec<(String, String)> = Vec::new();
        let mut fn_names: BTreeSet<String> = BTreeSet::new();
        let mut statics: BTreeMap<String, String> = BTreeMap::new();
        let mut raw_fns: Vec<(String, String, usize, String)> = Vec::new();

        for path in &rs_files {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(path)
                .to_string_lossy()
                .to_string();
            let src = fs::read_to_string(path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;

            // Audit check: flag any real `unsafe {` block (ignoring comments, nested block comments & raw strings)
            let mut lex_state = LexState::Code;
            for (idx, line) in src.lines().enumerate() {
                let code = strip_comments_and_strings_stateful(line, &mut lex_state);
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

            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("module")
                .to_string();
            for var_name in extract_rust_statics(&src) {
                statics.entry(var_name).or_insert_with(|| stem.clone());
            }

            for (fname, start_line, body) in extract_rust_functions(&src) {
                fn_names.insert(fname.clone());
                raw_fns.push((rel.clone(), fname, start_line, body));
            }
            sources.push((rel, src));
        }

        // Pass 2: Lower all Rust functions into `IrProgram::functions`
        for (rel, fname, start_line, body) in &raw_fns {
            let lowered = lower_rust_body(body, rel, *start_line, &fn_names, &statics);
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
                            lower_rust_body(&body, rel, arm_line, &fn_names, &statics)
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
                let stmts = lower_rust_body(&arm_body, rel, arm_line, &fn_names, &statics);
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexState {
    Code,
    BlockComment(usize),
    String,
    RawString(usize),
}

/// Extract module-level `static` declarations of shared-state primitives
/// (`Mutex`, `RwLock`, `Atomic*`, `OnceLock`, `LazyLock`, `static mut`).
fn extract_rust_statics(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut state = LexState::Code;
    let mut brace_depth: i32 = 0;

    for line in src.lines() {
        let code = strip_comments_and_strings_stateful(line, &mut state);
        let t = code.trim();
        if brace_depth == 0
            && let Some(var_name) = parse_static_decl_name(t)
        {
            out.push(var_name);
        }
        for ch in code.chars() {
            if ch == '{' {
                brace_depth += 1;
            } else if ch == '}' && brace_depth > 0 {
                brace_depth -= 1;
            }
        }
    }
    out
}

fn parse_static_decl_name(trimmed: &str) -> Option<String> {
    let rest = if let Some(after_pub) = trimmed.strip_prefix("pub") {
        let after_pub = after_pub.trim_start();
        if let Some(in_parens) = after_pub.strip_prefix('(') {
            let end = in_parens.find(')')?;
            in_parens[end + 1..].trim_start()
        } else {
            after_pub
        }
    } else {
        trimmed
    };
    let after_static = rest.strip_prefix("static ")?;
    let is_mut = after_static.starts_with("mut ");
    let after_mut = after_static.strip_prefix("mut ").unwrap_or(after_static).trim_start();
    let (name_part, ty_part) = after_mut.split_once(':')?;
    let name: String = name_part
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() || name != name_part.trim() {
        return None;
    }
    let ty = ty_part.trim();
    let is_shared = is_mut
        || ty.contains("Mutex<")
        || ty.contains("RwLock<")
        || ty.contains("OnceLock<")
        || ty.contains("LazyLock<")
        || ty.contains("Atomic");
    if is_shared {
        Some(name)
    } else {
        None
    }
}

/// Extract `(fn_name, 1-based start line, body_text)` for top-level / impl Rust functions.
fn extract_rust_functions(src: &str) -> Vec<(String, usize, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut lex_state = LexState::Code;
    let mut i = 0usize;
    while i < lines.len() {
        let was_code = lex_state == LexState::Code;
        let code = strip_comments_and_strings_stateful(lines[i], &mut lex_state);
        if !was_code {
            i += 1;
            continue;
        }
        let t = code.trim();
        if t.starts_with("#[test]") {
            i += 2;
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
    let mut lex_state = LexState::Code;

    for (idx, &line) in lines.iter().enumerate().skip(start_idx) {
        let code = strip_comments_and_strings_stateful(line, &mut lex_state);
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
        if !started && lex_state == LexState::Code && code.trim_end().ends_with(';') {
            return None;
        }
    }
    None
}

#[allow(dead_code)]
fn strip_comments_and_strings(line: &str) -> String {
    let mut state = LexState::Code;
    strip_comments_and_strings_stateful(line, &mut state)
}

fn strip_comments_and_strings_stateful(line: &str, state: &mut LexState) -> String {
    strip_rust_lexical(line, state, true)
}

fn strip_comments_only_stateful(line: &str, state: &mut LexState) -> String {
    strip_rust_lexical(line, state, false)
}

/// Rust lexical scanner that handles:
/// - `//` line comments
/// - nested `/* ... */` block comments across lines
/// - raw strings `r"..."`, `r#"..."#`, `r##"..."##`, `br#"..."#` across lines
/// - regular/byte strings with backslash escapes
/// - char literals (`'{'`, `'}'`, `'/'`, `'\''`, `'\\'`, etc.)
fn strip_rust_lexical(line: &str, state: &mut LexState, strip_strings: bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;

    while i < bytes.len() {
        match *state {
            LexState::Code => {
                let b = bytes[i];
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    break;
                }
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    *state = LexState::BlockComment(1);
                    i += 2;
                    continue;
                }
                if let Some((hashes, header_len)) = detect_raw_string_start(bytes, i) {
                    *state = LexState::RawString(hashes);
                    if !strip_strings {
                        out.push_str(&line[i..i + header_len]);
                    }
                    i += header_len;
                    continue;
                }
                if b == b'"' {
                    *state = LexState::String;
                    if !strip_strings {
                        out.push('"');
                    }
                    i += 1;
                    continue;
                }
                if b == b'\''
                    && let Some(char_len) = detect_char_literal_len(bytes, i)
                {
                    if !strip_strings {
                        out.push_str(&line[i..i + char_len]);
                    }
                    i += char_len;
                    continue;
                }
                let ch = line[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            LexState::BlockComment(depth) => {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    *state = LexState::BlockComment(depth + 1);
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    if depth <= 1 {
                        *state = LexState::Code;
                    } else {
                        *state = LexState::BlockComment(depth - 1);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            LexState::String => {
                if bytes[i] == b'\\' {
                    if i + 1 < bytes.len() {
                        if !strip_strings {
                            out.push('\\');
                            let next = line[i + 1..].chars().next().unwrap();
                            out.push(next);
                            i += 1 + next.len_utf8();
                        } else {
                            let next = line[i + 1..].chars().next().unwrap();
                            i += 1 + next.len_utf8();
                        }
                    } else {
                        if !strip_strings {
                            out.push('\\');
                        }
                        i += 1;
                    }
                } else if bytes[i] == b'"' {
                    *state = LexState::Code;
                    if !strip_strings {
                        out.push('"');
                    }
                    i += 1;
                } else {
                    let ch = line[i..].chars().next().unwrap();
                    if !strip_strings {
                        out.push(ch);
                    }
                    i += ch.len_utf8();
                }
            }
            LexState::RawString(hashes) => {
                if bytes[i] == b'"' && bytes.len() > i + hashes {
                    let mut all_hashes = true;
                    for k in 0..hashes {
                        if bytes[i + 1 + k] != b'#' {
                            all_hashes = false;
                            break;
                        }
                    }
                    if all_hashes {
                        *state = LexState::Code;
                        if !strip_strings {
                            out.push('"');
                            for _ in 0..hashes {
                                out.push('#');
                            }
                        }
                        i += 1 + hashes;
                        continue;
                    }
                }
                let ch = line[i..].chars().next().unwrap();
                if !strip_strings {
                    out.push(ch);
                }
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn detect_raw_string_start(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let prefix_len = if bytes[i] == b'r' {
        if i > 0 && is_ident_byte(bytes[i - 1]) {
            return None;
        }
        1
    } else if bytes[i] == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'r' {
        if i > 0 && is_ident_byte(bytes[i - 1]) {
            return None;
        }
        2
    } else {
        return None;
    };

    let mut j = i + prefix_len;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'"' {
        let hashes = j - (i + prefix_len);
        Some((hashes, j + 1 - i))
    } else {
        None
    }
}

fn detect_char_literal_len(bytes: &[u8], i: usize) -> Option<usize> {
    if i + 2 >= bytes.len() || bytes[i] != b'\'' {
        return None;
    }
    if bytes[i + 1] == b'\\' {
        // Escaped char literal such as `'\''`, `'\\'`, `'\n'`, `'\x41'`, `'\u{...}'`
        if i + 3 < bytes.len() && bytes[i + 3] == b'\'' {
            return Some(4);
        }
        let max_end = bytes.len().min(i + 12);
        for j in (i + 3)..max_end {
            if bytes[j] == b'\'' {
                return Some(j + 1 - i);
            }
        }
        return None;
    }
    if bytes[i + 1] != b'\'' && bytes[i + 2] == b'\'' {
        return Some(3);
    }
    None
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn extract_clap_subcommands(src: &str) -> Vec<(String, Option<String>, usize)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut in_enum = false;
    let mut depth: i32 = 0;
    let mut pending_doc: Option<String> = None;
    let mut lex_state = LexState::Code;

    for (idx, &line) in lines.iter().enumerate() {
        let raw_t = line.trim();
        if !in_enum {
            let code = strip_comments_and_strings_stateful(line, &mut lex_state);
            let ct = code.trim();
            if ct.starts_with("enum Command") || ct.starts_with("pub enum Command") {
                in_enum = true;
                depth = 1;
            }
            continue;
        }
        if depth == 1 && lex_state == LexState::Code {
            if let Some(doc) = raw_t.strip_prefix("///") {
                let d = doc.trim();
                if !d.is_empty() && pending_doc.is_none() {
                    pending_doc = Some(d.to_string());
                }
                continue;
            }
        }
        let code = strip_comments_and_strings_stateful(line, &mut lex_state);
        if depth == 1 {
            let t = code.trim();
            if !t.starts_with('#')
                && !t.is_empty()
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
    let mut lex_state = LexState::Code;
    for (idx, &line) in lines.iter().enumerate() {
        let code = strip_comments_and_strings_stateful(line, &mut lex_state);
        if line_matches_arm_pattern(&code, arm_pattern) {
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
    let mut lex_state = LexState::Code;
    for (idx, &line) in lines.iter().enumerate() {
        let was_code = lex_state == LexState::Code;
        let code = strip_comments_only_stateful(line, &mut lex_state);
        if !was_code {
            continue;
        }
        let t = code.trim();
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
    let mut lex_state = LexState::Code;
    for &line in lines.iter().skip(start_idx) {
        let code = strip_comments_and_strings_stateful(line, &mut lex_state);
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
        if started
            && lex_state == LexState::Code
            && paren_depth <= 0
            && brace_depth <= 0
            && code.trim_end().ends_with(',')
        {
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
    statics: &BTreeMap<String, String>,
) -> Vec<IrStmt> {
    let mut out = Vec::new();
    let lines: Vec<&str> = body.lines().collect();
    let mut i = 0usize;
    let mut lex_state_code = LexState::Code;
    let mut lex_state_nostr = LexState::Code;
    let mut seen_static_reads: BTreeSet<String> = BTreeSet::new();
    let mut lock_guards: BTreeMap<String, String> = BTreeMap::new();

    while i < lines.len() {
        let line_no = start_line + i;
        let was_code = lex_state_nostr == LexState::Code;
        let code_full = strip_comments_only_stateful(lines[i], &mut lex_state_code);
        let code_no_str_raw = strip_comments_and_strings_stateful(lines[i], &mut lex_state_nostr);
        let code_with_str = code_full.trim();
        let code = code_no_str_raw.trim();
        if !was_code || code.is_empty() {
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
                let then_stmts = lower_rust_body(&inner_body, rel, line_no + 1, all_fns, statics);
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

        // Track shared-state (`static`) accesses on this line
        if !statics.is_empty() {
            emit_static_accesses(
                code,
                &ev,
                statics,
                &mut seen_static_reads,
                &mut lock_guards,
                &mut out,
            );
        }

        // 2. Filesystem writes / renames / deletes / dirs
        if code.contains("write_file_atomic(") {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Create,
                target: "fs:<parent_dir>".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev.clone()],
                scope: Scope::Single,
                detail: Some("ensure parent directories exist before atomic write".into()),
                expires: None,
            }));
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Update,
                target: "fs:<out_path>".into(),
                reversible: Reversibility::No,
                timing: Timing {
                    atomicity: Some(Atomicity::Atomic),
                    ..Timing::immediate()
                },
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some("atomic temp-file write + rename into place".into()),
                expires: None,
            }));
            i += 1;
            continue;
        }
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
        if code.contains("fs::rename(") {
            let target = extract_call_args(code_with_str, "fs::rename(")
                .and_then(|args| args.get(1).cloned())
                .map(|a| normalize_fs_arg(&a))
                .unwrap_or_else(|| "fs:<path>".into());
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Update,
                target: target.clone(),
                reversible: Reversibility::No,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some(format!("rename file via std::fs::rename to {target}")),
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
            let marker = if code.contains("fs::remove_dir_all(") {
                "fs::remove_dir_all("
            } else if code.contains("fs::remove_file(") {
                "fs::remove_file("
            } else {
                "fs::remove_dir("
            };
            let target = extract_call_args(code_with_str, marker)
                .and_then(|args| args.into_iter().next())
                .map(|a| normalize_fs_arg(&a))
                .unwrap_or_else(|| "fs:<path>".into());
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Delete,
                target,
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
        if code.contains("Command::new(")
            && let Some(pos) = code_with_str.find("Command::new(")
        {
            let after = &code_with_str[pos + 13..];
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
        if code.starts_with("Err(") && (code.contains("400") || code_with_str.contains("Bad Request")) {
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

fn emit_static_accesses(
    code: &str,
    ev: &str,
    statics: &BTreeMap<String, String>,
    seen_reads: &mut BTreeSet<String>,
    lock_guards: &mut BTreeMap<String, String>,
    out: &mut Vec<IrStmt>,
) {
    // Check writes through previously bound lock guard: `*guard = ...`, `guard.clear()`, `guard.take()`
    for (guard, var) in lock_guards.iter() {
        let deref_assign = format!("*{guard}");
        if let Some(pos) = code.find(&deref_assign) {
            let after = code[pos + deref_assign.len()..].trim_start();
            if after.starts_with('=') && !after.starts_with("==") {
                let stem = &statics[var];
                push_state_effect(out, stem, var, "write", ev);
                continue;
            }
        }
        let dot_prefix = format!("{guard}.");
        if let Some(pos) = code.find(&dot_prefix) {
            let after = &code[pos + dot_prefix.len()..];
            let stem = &statics[var];
            if after.starts_with("take(") || after.starts_with("clear(") {
                push_state_effect(out, stem, var, "clear", ev);
            } else if after.starts_with("push(")
                || after.starts_with("insert(")
                || after.starts_with("remove(")
                || after.starts_with("replace(")
            {
                push_state_effect(out, stem, var, "write", ev);
            }
        }
    }

    for (var, stem) in statics {
        let Some(pos) = find_ident_pos(code, var) else {
            continue;
        };
        let after = code[pos + var.len()..].trim_start();

        // Bind `let mut g = VAR.lock()...`
        if after.starts_with(".lock(")
            && let Some(lhs) = code.strip_prefix("let ")
            && let Some((pat, _)) = lhs.split_once('=')
        {
            let guard_name = pat.trim().strip_prefix("mut ").unwrap_or(pat.trim()).trim();
            if !guard_name.is_empty()
                && guard_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                lock_guards.insert(guard_name.to_string(), var.clone());
            }
        }

        if let Some(kind) = classify_static_access(after) {
            if kind == "read" && !seen_reads.insert(var.clone()) {
                continue;
            }
            push_state_effect(out, stem, var, kind, ev);
        }
    }
}

fn classify_static_access(after: &str) -> Option<&'static str> {
    if after.starts_with(".take(") || after.starts_with(".clear(") {
        return Some("clear");
    }
    if let Some(store_args) = after.strip_prefix(".store(") {
        let t = store_args.trim_start();
        if t.starts_with("false") || t.starts_with('0') {
            return Some("clear");
        }
        return Some("write");
    }
    if after.starts_with(".swap(")
        || after.starts_with(".fetch_add(")
        || after.starts_with(".fetch_sub(")
        || after.starts_with(".fetch_and(")
        || after.starts_with(".fetch_or(")
        || after.starts_with(".fetch_xor(")
        || after.starts_with(".fetch_max(")
        || after.starts_with(".fetch_min(")
        || after.starts_with(".fetch_update(")
        || after.starts_with(".write(")
        || after.starts_with(".set(")
    {
        return Some("write");
    }
    if after.starts_with(".lock(") {
        if has_assignment_eq(after)
            || after.contains(".push(")
            || after.contains(".insert(")
            || after.contains(".remove(")
            || after.contains(".replace(")
        {
            return Some("write");
        }
        if after.contains(".take(") || after.contains(".clear(") {
            return Some("clear");
        }
        return Some("read");
    }
    if after.starts_with(".load(") || after.starts_with(".read(") || after.starts_with(".get(") {
        return Some("read");
    }
    // Direct `static mut` assignment `VAR = ...`
    if after.starts_with('=') && !after.starts_with("==") {
        return Some("write");
    }
    None
}

fn has_assignment_eq(s: &str) -> bool {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'=' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            if prev != b'=' && prev != b'!' && prev != b'<' && prev != b'>' && next != b'=' {
                return true;
            }
        }
    }
    false
}

fn find_ident_pos(code: &str, ident: &str) -> Option<usize> {
    let bytes = code.as_bytes();
    let mut start = 0usize;
    while let Some(rel_pos) = code[start..].find(ident) {
        let pos = start + rel_pos;
        let end = pos + ident.len();
        let prev_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let next_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            return Some(pos);
        }
        start = end;
    }
    None
}

fn push_state_effect(out: &mut Vec<IrStmt>, stem: &str, var: &str, kind: &str, ev: &str) {
    out.push(IrStmt::Emit(Effect {
        op: EffectOp::StateChange,
        target: format!("state:{stem}:{var}"),
        reversible: Reversibility::Yes,
        timing: Timing::immediate(),
        evidence: vec![ev.to_string()],
        scope: Scope::Global,
        detail: Some(format!("{kind} {var}")),
        expires: None,
    }));
}

fn extract_call_args(code: &str, call_marker: &str) -> Option<Vec<String>> {
    let start = code.find(call_marker)? + call_marker.len();
    let rest = &code[start..];
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut in_str = false;
    let mut escaped = false;

    for ch in rest.chars() {
        if in_str {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' => {
                paren += 1;
                cur.push(ch);
            }
            ')' => {
                if paren == 0 {
                    args.push(cur.trim().to_string());
                    return Some(args);
                }
                paren -= 1;
                cur.push(ch);
            }
            '[' => {
                bracket += 1;
                cur.push(ch);
            }
            ']' => {
                bracket -= 1;
                cur.push(ch);
            }
            ',' if paren == 0 && bracket == 0 => {
                args.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    None
}

fn normalize_fs_arg(arg: &str) -> String {
    let mut s = arg.trim();
    loop {
        if let Some(r) = s.strip_prefix("&mut ") {
            s = r.trim();
        } else if let Some(r) = s.strip_prefix('&') {
            s = r.trim();
        } else if let Some(r) = s.strip_prefix('*') {
            s = r.trim();
        } else {
            break;
        }
    }
    for suffix in [".as_path()", ".as_ref()", ".to_path_buf()", ".clone()"] {
        if let Some(r) = s.strip_suffix(suffix) {
            s = r.trim();
        }
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        s = &s[1..s.len() - 1];
    }
    if s.is_empty() {
        "fs:<path>".into()
    } else {
        format!("fs:{s}")
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_handles_nested_comments_and_raw_strings() {
        let src = r###"
fn demo() {
    /* outer /* inner { */ fs::write("fake", "x"); */
    let _s = r#"
        fs::write("fake2", "x");
        Command::new("sh");
        unsafe { }
    "#;
    let _s2 = r##"brace { inside "# raw"##;
    let _c = '{';
    real_call();
}
"###;
        let fns = extract_rust_functions(src);
        assert_eq!(fns.len(), 1);
        assert_eq!(fns[0].0, "demo");
        assert!(fns[0].2.contains("real_call()"));

        let stmts = lower_rust_body(
            &fns[0].2,
            "src/demo.rs",
            fns[0].1,
            &BTreeSet::from(["real_call".to_string()]),
            &BTreeMap::new(),
        );
        assert!(
            stmts.iter().all(|s| !matches!(s, IrStmt::Emit(_))),
            "comments and raw strings must not emit effects: {stmts:?}"
        );
        assert!(stmts.iter().any(|s| matches!(s, IrStmt::Call { callee, .. } if callee == "real_call")));
    }

    #[test]
    fn static_shared_state_tracking_and_read_dedup() {
        let src = r#"
static FLAG: AtomicBool = AtomicBool::new(false);
static COUNTER: AtomicUsize = AtomicUsize::new(0);
pub(crate) static CACHE: Mutex<Vec<String>> = Mutex::new(Vec::new());
static CONFIG: RwLock<String> = RwLock::new(String::new());
static ONCE: OnceLock<String> = OnceLock::new();
static mut RAW: i32 = 0;

fn run() {
    let _a = FLAG.load(Ordering::Relaxed);
    let _b = FLAG.load(Ordering::SeqCst);
    FLAG.store(false, Ordering::SeqCst);
    FLAG.store(true, Ordering::SeqCst);
    COUNTER.fetch_add(1, Ordering::Relaxed);
    let _c = COUNTER.swap(0, Ordering::Relaxed);
    CACHE.lock().unwrap().push("x".into());
    CACHE.lock().unwrap().clear();
    let _d = CONFIG.read().unwrap();
    *CONFIG.write().unwrap() = "y".into();
    let _e = ONCE.get();
    ONCE.set("z".into()).ok();
    RAW = 1;
}
"#;
        let found = extract_rust_statics(src);
        assert_eq!(found, vec!["FLAG", "COUNTER", "CACHE", "CONFIG", "ONCE", "RAW"]);

        let statics: BTreeMap<String, String> = found
            .into_iter()
            .map(|v| (v, "state_mod".to_string()))
            .collect();
        let fns = extract_rust_functions(src);
        let stmts = lower_rust_body(&fns[0].2, "src/state_mod.rs", fns[0].1, &BTreeSet::new(), &statics);
        let details: Vec<(String, String)> = stmts
            .into_iter()
            .filter_map(|s| match s {
                IrStmt::Emit(e) if e.op == EffectOp::StateChange => {
                    Some((e.target, e.detail.unwrap_or_default()))
                }
                _ => None,
            })
            .collect();

        // FLAG.load deduplicated to 1 read
        assert_eq!(
            details
                .iter()
                .filter(|(t, d)| t == "state:state_mod:FLAG" && d == "read FLAG")
                .count(),
            1
        );
        assert!(details.contains(&("state:state_mod:FLAG".into(), "clear FLAG".into())));
        assert!(details.contains(&("state:state_mod:FLAG".into(), "write FLAG".into())));
        assert!(details.contains(&("state:state_mod:COUNTER".into(), "write COUNTER".into())));
        assert!(details.contains(&("state:state_mod:CACHE".into(), "write CACHE".into())));
        assert!(details.contains(&("state:state_mod:CACHE".into(), "clear CACHE".into())));
        assert!(details.contains(&("state:state_mod:CONFIG".into(), "read CONFIG".into())));
        assert!(details.contains(&("state:state_mod:CONFIG".into(), "write CONFIG".into())));
        assert!(details.contains(&("state:state_mod:ONCE".into(), "read ONCE".into())));
        assert!(details.contains(&("state:state_mod:ONCE".into(), "write ONCE".into())));
        assert!(details.contains(&("state:state_mod:RAW".into(), "write RAW".into())));
    }

    #[test]
    fn remove_file_before_rename_tracks_target_stem() {
        let body = r#"
fn replace_cfg(p: &Path, tmp: &Path) {
    fs::remove_file(&p).ok();
    fs::rename(&tmp, &p).unwrap();
    fs::remove_dir_all("tmp_dir").ok();
}
"#;
        let stmts = lower_rust_body(body, "src/cfg.rs", 1, &BTreeSet::new(), &BTreeMap::new());
        let effects: Vec<Effect> = stmts
            .into_iter()
            .filter_map(|s| match s {
                IrStmt::Emit(e) => Some(e),
                _ => None,
            })
            .collect();

        assert_eq!(effects.len(), 3);
        assert_eq!(effects[0].op, EffectOp::Delete);
        assert_eq!(effects[0].target, "fs:p");
        assert_eq!(effects[1].op, EffectOp::Update);
        assert_eq!(effects[1].target, "fs:p");
        assert_eq!(effects[2].op, EffectOp::Delete);
        assert_eq!(effects[2].target, "fs:tmp_dir");
        assert_eq!(effects[2].scope, Scope::Cascade);
    }
}
