//! Swappable Electron & Tauri desktop GUI IPC frontend.
//!
//! Pure static extractor (zero `unsafe`, zero subprocesses, zero new crates) that
//! links renderer/preload IPC calls to main-process / Rust command handlers:
//! - Electron: `contextBridge.exposeInMainWorld`, `ipcRenderer.{invoke,send,sendSync}`,
//!   `ipcMain.{handle,on,once}`, `globalShortcut.register`, `Menu.buildFromTemplate`,
//!   and `Tray` context menus, parsed via `oxc_parser`.
//! - Tauri: frontend `invoke("cmd")` / `invoke<T>("cmd")` parsed via `oxc_parser`,
//!   linked to `#[tauri::command]` Rust handlers (with `tauri::generate_handler!`
//!   registration check) parsed via a comment- and string-aware Rust scanner.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, BindingPattern, CallExpression, ChainElement, Expression, FunctionBody,
    JSXAttributeItem, JSXAttributeValue, JSXExpression, ObjectPropertyKind, Program, PropertyKey,
    Statement, VariableDeclaration,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use serde_json::json;

use crate::frontend::{LanguageFrontend, default_sources, lower_default};
use crate::frontends::gui_common::{
    bool_guard_exit, gui_candidates, with_extensions, confirm_dialog_guard, effect_clipboard_write,
    effect_fs_delete, effect_fs_trash, effect_fs_write, effect_settings_write, effect_subprocess,
    effect_ui_notify, effect_ui_state, file_dialog_guard, gui_trigger, make_guard, rel_path,
    sanitize_action_segment,
};
use crate::frontends::js::{LineIndex, ident_name, lit_bool, lit_str, unwrap_parens_and_await};
use crate::ir::{IrEntry, IrProgram, IrStmt};
use crate::schema::{Effect, EffectOp, NotMappedSurface, Outcome, Reversibility, Scope, Surface};

const JS_EXTENSIONS: &[&str] = &["js", "ts", "mjs", "cjs", "jsx", "tsx"];
const JS_IMPORT_EXTENSIONS: &[&str] = &["js", "ts", "mjs", "cjs"];
const MAX_INLINE_DEPTH: usize = 2;

fn is_js_test_file(repo_root: &Path, path: &Path) -> bool {
    let rel = rel_path(repo_root, path).to_ascii_lowercase();
    if rel.starts_with("tests/")
        || rel.starts_with("__tests__/")
        || rel.starts_with("e2e/")
        || rel.contains("/tests/")
        || rel.contains("/__tests__/")
        || rel.contains("/e2e/")
    {
        return true;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    for suffix in [
        ".test.ts",
        ".test.tsx",
        ".test.js",
        ".test.jsx",
        ".test.mjs",
        ".test.cjs",
        ".spec.ts",
        ".spec.tsx",
        ".spec.js",
        ".spec.jsx",
        ".spec.mjs",
        ".spec.cjs",
    ] {
        if file_name.ends_with(suffix) {
            return true;
        }
    }
    false
}

pub struct GuiDesktopIpcFrontend;

impl LanguageFrontend for GuiDesktopIpcFrontend {
    fn id(&self) -> &'static str {
        "gui-desktop-ipc"
    }

    fn language(&self) -> &'static str {
        "electron-tauri-gui"
    }

    fn source_candidates(&self, repo_root: &Path) -> Vec<PathBuf> {
        let mut exts = JS_EXTENSIONS.to_vec();
        exts.push("rs");
        gui_candidates(repo_root, &exts)
            .into_iter()
            .filter(|p| !is_js_test_file(repo_root, p))
            .collect()
    }

    fn supports(&self, root: &Path) -> bool {
        self.supports_sources(root, &default_sources(self.source_candidates(root)))
    }

    fn lower(&self, root: &Path) -> Result<IrProgram, String> {
        lower_default(self, root)
    }

    fn supports_sources(&self, repo_root: &Path, files: &[PathBuf]) -> bool {
        is_electron_repo(repo_root, files) || is_tauri_repo(repo_root, files)
    }

    fn lower_sources(&self, repo_root: &Path, files: &[PathBuf]) -> Result<IrProgram, String> {
        let mut ir = IrProgram::default();
        let has_electron = is_electron_repo(repo_root, files);
        let has_tauri = is_tauri_repo(repo_root, files);

        if has_electron {
            lower_electron_repo(repo_root, files, &mut ir)?;
        }
        if has_tauri {
            lower_tauri_repo(repo_root, files, &mut ir)?;
        }

        ir.not_mapped.sort_by(|a, b| {
            a.evidence
                .cmp(&b.evidence)
                .then(a.selector.cmp(&b.selector))
                .then(a.kind.cmp(&b.kind))
        });

        Ok(ir)
    }
}

pub struct GuiElectronFrontend;

impl LanguageFrontend for GuiElectronFrontend {
    fn id(&self) -> &'static str {
        "gui-electron"
    }

    fn language(&self) -> &'static str {
        "electron-gui"
    }

    fn source_candidates(&self, repo_root: &Path) -> Vec<PathBuf> {
        gui_candidates(repo_root, JS_EXTENSIONS)
            .into_iter()
            .filter(|p| !is_js_test_file(repo_root, p))
            .collect()
    }

    fn supports(&self, root: &Path) -> bool {
        self.supports_sources(root, &default_sources(self.source_candidates(root)))
    }

    fn lower(&self, root: &Path) -> Result<IrProgram, String> {
        lower_default(self, root)
    }

    fn supports_sources(&self, repo_root: &Path, files: &[PathBuf]) -> bool {
        is_electron_repo(repo_root, files)
    }

    fn lower_sources(&self, repo_root: &Path, files: &[PathBuf]) -> Result<IrProgram, String> {
        let mut ir = IrProgram::default();
        if is_electron_repo(repo_root, files) {
            lower_electron_repo(repo_root, files, &mut ir)?;
        }
        ir.not_mapped.sort_by(|a, b| {
            a.evidence
                .cmp(&b.evidence)
                .then(a.selector.cmp(&b.selector))
                .then(a.kind.cmp(&b.kind))
        });
        Ok(ir)
    }
}

// ============================================================================
// Repo Detection (`supports`)
// ============================================================================

fn is_electron_repo(repo_root: &Path, files: &[PathBuf]) -> bool {
    let pkg_path = repo_root.join("package.json");
    if pkg_path.is_file() && package_json_depends_on_electron(&pkg_path) {
        return true;
    }

    for path in with_extensions(files, JS_IMPORT_EXTENSIONS) {
        let Ok(src) = fs::read_to_string(&path) else {
            continue;
        };
        if !src.contains("'electron'") && !src.contains("\"electron\"") {
            continue;
        }
        if js_file_imports_electron(&path, &src) {
            return true;
        }
    }
    false
}

fn package_json_depends_on_electron(pkg_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(pkg_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if val
            .get(section)
            .and_then(|s| s.as_object())
            .is_some_and(|obj| obj.contains_key("electron"))
        {
            return true;
        }
    }
    false
}

fn source_type_for_path(path: &Path) -> SourceType {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("tsx") => SourceType::tsx(),
        Some("ts") => SourceType::ts(),
        Some("jsx") => SourceType::jsx(),
        Some("cjs") => SourceType::cjs(),
        _ => SourceType::mjs(),
    }
}

fn parse_js_or_ts<'a>(allocator: &'a Allocator, path: &Path, source: &'a str) -> Program<'a> {
    let st = source_type_for_path(path);
    Parser::new(allocator, source, st).parse().program
}

fn js_file_imports_electron(path: &Path, src: &str) -> bool {
    let alloc = Allocator::default();
    let prog = parse_js_or_ts(&alloc, path, src);
    for stmt in &prog.body {
        match stmt {
            Statement::ImportDeclaration(imp) if imp.source.value.as_str() == "electron" => {
                return true;
            }
            _ => {}
        }
    }
    let mut found = false;
    visit_stmts_for_electron_require(&prog.body, &mut found);
    found
}

fn visit_stmts_for_electron_require(stmts: &[Statement<'_>], found: &mut bool) {
    if *found {
        return;
    }
    for stmt in stmts {
        match stmt {
            Statement::ImportDeclaration(imp) if imp.source.value.as_str() == "electron" => {
                *found = true;
                return;
            }
            Statement::VariableDeclaration(vd) => {
                for decl in &vd.declarations {
                    if let Some(init) = &decl.init {
                        visit_expr_for_electron_require(init, found);
                    }
                }
            }
            Statement::ExpressionStatement(es) => {
                visit_expr_for_electron_require(&es.expression, found);
            }
            Statement::BlockStatement(b) => visit_stmts_for_electron_require(&b.body, found),
            Statement::IfStatement(s) => {
                visit_expr_for_electron_require(&s.test, found);
                visit_stmt_for_electron_require(&s.consequent, found);
                if let Some(alt) = &s.alternate {
                    visit_stmt_for_electron_require(alt, found);
                }
            }
            Statement::TryStatement(t) => {
                visit_stmts_for_electron_require(&t.block.body, found);
                if let Some(h) = &t.handler {
                    visit_stmts_for_electron_require(&h.body.body, found);
                }
                if let Some(f) = &t.finalizer {
                    visit_stmts_for_electron_require(&f.body, found);
                }
            }
            Statement::ExportDefaultDeclaration(e) => {
                if let Some(expr) = e.declaration.as_expression() {
                    visit_expr_for_electron_require(expr, found);
                }
            }
            Statement::ExportNamedDeclaration(e) => {
                if let Some(decl) = &e.declaration {
                    if let oxc_ast::ast::Declaration::VariableDeclaration(vd) = decl {
                        for d in &vd.declarations {
                            if let Some(init) = &d.init {
                                visit_expr_for_electron_require(init, found);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn visit_stmt_for_electron_require(stmt: &Statement<'_>, found: &mut bool) {
    visit_stmts_for_electron_require(std::slice::from_ref(stmt), found);
}

fn visit_expr_for_electron_require(expr: &Expression<'_>, found: &mut bool) {
    if *found {
        return;
    }
    match unwrap_parens_and_await(expr) {
        Expression::CallExpression(call) => {
            if ident_name(&call.callee) == Some("require")
                && call
                    .arguments
                    .first()
                    .and_then(|a| a.as_expression())
                    .and_then(lit_str)
                    == Some("electron")
            {
                *found = true;
                return;
            }
            visit_expr_for_electron_require(&call.callee, found);
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    visit_expr_for_electron_require(e, found);
                }
            }
        }
        Expression::ImportExpression(imp) => {
            if lit_str(&imp.source) == Some("electron") {
                *found = true;
            }
        }
        Expression::StaticMemberExpression(m) => {
            visit_expr_for_electron_require(&m.object, found);
        }
        Expression::ArrowFunctionExpression(f) => {
            visit_stmts_for_electron_require(&f.body.statements, found);
        }
        Expression::FunctionExpression(f) => {
            if let Some(b) = &f.body {
                visit_stmts_for_electron_require(&b.statements, found);
            }
        }
        _ => {}
    }
}

fn is_tauri_repo(repo_root: &Path, files: &[PathBuf]) -> bool {
    if repo_root.join("tauri.conf.json").is_file()
        || repo_root.join("src-tauri/tauri.conf.json").is_file()
    {
        return true;
    }
    for cargo_rel in ["Cargo.toml", "src-tauri/Cargo.toml"] {
        let p = repo_root.join(cargo_rel);
        if p.is_file() && cargo_toml_depends_on_tauri(&p) {
            return true;
        }
    }
    for rs_path in with_extensions(files, &["rs"]) {
        let Ok(src) = fs::read_to_string(&rs_path) else {
            continue;
        };
        if !src.contains("tauri") {
            continue;
        }
        let cleaned = clean_rust_comments_and_strings(&src);
        if rust_clean_has_tauri_command_attr(&cleaned) {
            return true;
        }
    }
    false
}

fn cargo_toml_depends_on_tauri(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let mut in_deps = false;
    for line in raw.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let section = trimmed[1..trimmed.len() - 1].trim();
            in_deps = matches!(
                section,
                "dependencies" | "build-dependencies" | "workspace.dependencies"
            ) || section.ends_with(".dependencies")
                || section == "dependencies.tauri"
                || section.ends_with(".dependencies.tauri");
            if section == "dependencies.tauri" || section.ends_with(".dependencies.tauri") {
                return true;
            }
            continue;
        }
        if in_deps && let Some((key, _)) = trimmed.split_once('=') {
            let k = key.trim().trim_matches('"').trim_matches('\'');
            if k == "tauri" {
                return true;
            }
        }
    }
    false
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

// ============================================================================
// Rust Lexer / Comment+String Cleaner (for Tauri detection & lowering)
// ============================================================================

/// Replace Rust comments (`//`, nested `/* */`) and string/char literal bodies
/// with ASCII spaces while preserving exact byte length and every `\n`.
/// Correctly distinguishes char literals (`'\''`, `'a'`) from lifetimes (`'static`).
fn clean_rust_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = vec![b' '; bytes.len()];
    let mut i = 0;

    while i < bytes.len() {
        // Line comment
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out[i] = b'\n';
                    }
                    i += 1;
                }
            }
            continue;
        }
        // Raw string: r"...", r#"..."#, br"...", br#"..."#, cr"..."
        if let Some((prefix_len, hashes)) = match_rust_raw_string_start(bytes, i) {
            i += prefix_len;
            while i < bytes.len() {
                if bytes[i] == b'"' && bytes[i + 1..].len() >= hashes
                    && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
                {
                    i += 1 + hashes;
                    break;
                }
                if bytes[i] == b'\n' {
                    out[i] = b'\n';
                }
                i += 1;
            }
            continue;
        }
        // Normal string or byte/c string
        if bytes[i] == b'"'
            || (bytes[i] == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'"')
            || (bytes[i] == b'c' && i + 1 < bytes.len() && bytes[i + 1] == b'"')
        {
            let prev_is_ident = i > 0 && is_ident_continue(bytes[i - 1]);
            if bytes[i] == b'"' || !prev_is_ident {
                if bytes[i] != b'"' {
                    i += 1;
                }
                i += 1; // opening quote
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        if bytes[i + 1] == b'\n' {
                            out[i + 1] = b'\n';
                        }
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'\n' {
                        out[i] = b'\n';
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        // Char literal vs lifetime
        if bytes[i] == b'\'' {
            if let Some(end) = match_rust_char_literal_end(bytes, i) {
                i = end;
                continue;
            }
        }
        out[i] = bytes[i];
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

fn match_rust_raw_string_start(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let prev_is_ident = i > 0 && is_ident_continue(bytes[i - 1]);
    if prev_is_ident {
        return None;
    }
    let mut j = i;
    if bytes[j] == b'b' || bytes[j] == b'c' {
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'r' {
        return None;
    }
    j += 1;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'"' {
        Some((j + 1 - i, hashes))
    } else {
        None
    }
}

fn match_rust_char_literal_end(bytes: &[u8], start: usize) -> Option<usize> {
    if start + 2 >= bytes.len() {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        // Escaped char literal: '\n', '\'', '\\', '\x41', '\u{1f}'
        let mut j = start + 2;
        if j < bytes.len() && bytes[j] == b'u' && j + 1 < bytes.len() && bytes[j + 1] == b'{' {
            j += 2;
            while j < bytes.len() && bytes[j] != b'}' && bytes[j] != b'\n' {
                j += 1;
            }
            if j + 1 < bytes.len() && bytes[j] == b'}' && bytes[j + 1] == b'\'' {
                return Some(j + 2);
            }
            return None;
        }
        while j < bytes.len() && j <= start + 6 && bytes[j] != b'\n' {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        return None;
    }
    // Single UTF-8 char between quotes
    let first = bytes[start + 1];
    if first == b'\'' || first == b'\n' {
        return None;
    }
    let width = if first < 0x80 {
        1
    } else if first & 0xE0 == 0xC0 {
        2
    } else if first & 0xF0 == 0xE0 {
        3
    } else if first & 0xF8 == 0xF0 {
        4
    } else {
        return None;
    };
    let j = start + 1 + width;
    if j < bytes.len() && bytes[j] == b'\'' {
        Some(j + 1)
    } else {
        None
    }
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn rust_clean_has_tauri_command_attr(clean: &str) -> bool {
    !find_rust_tauri_command_attrs(clean).is_empty()
}

/// Find byte offsets right after `#[tauri::command...]` (or `#[ tauri :: command ... ]`)
/// in a comment/string-cleaned Rust source string.
fn find_rust_tauri_command_attrs(clean: &str) -> Vec<usize> {
    let bytes = clean.as_bytes();
    let mut hits = Vec::new();
    let mut i = 0;

    while i + 1 < bytes.len() {
        if bytes[i] == b'#' && bytes[i + 1] == b'[' {
            if let Some(close) = find_matching_bracket(bytes, i + 1) {
                let inner = &clean[i + 2..close];
                let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
                if compact == "tauri::command" || compact.starts_with("tauri::command(") {
                    hits.push(close + 1);
                }
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
    hits
}

fn find_matching_bracket(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open_idx;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            depth += 1;
        } else if bytes[i] == b']' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_matching_brace(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open_idx;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            depth += 1;
        } else if bytes[i] == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_matching_paren(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open_idx;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            depth += 1;
        } else if bytes[i] == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn byte_line(src: &str, offset: usize) -> usize {
    let end = offset.min(src.len());
    src.as_bytes()[..end].iter().filter(|&&b| b == b'\n').count() + 1
}

// ============================================================================
// Electron Lowering
// ============================================================================

#[derive(Debug, Clone)]
struct ElectronBridgeCall {
    api: String,
    method: String,
    kind: String, // "invoke" | "send" | "sendSync"
    evidence: String,
}

#[derive(Debug, Clone)]
struct ElectronRendererCall {
    kind: String,
    evidence: String,
    context: Option<String>,
}

#[derive(Debug, Clone)]
struct ElectronMainHandler {
    kind: String, // "handle" | "on" | "once"
    evidence: String,
    stmts: Vec<IrStmt>,
}

#[derive(Debug, Clone)]
struct ElectronUiTrigger {
    action_id: String,
    selector: String,
    event: String,
    role: &'static str,
    label: String,
    context: Option<String>,
    evidence: String,
    stmts: Vec<IrStmt>,
}

#[derive(Default)]
struct ElectronCollector {
    bridge_calls: BTreeMap<String, Vec<ElectronBridgeCall>>,
    bridge_by_api_method: BTreeMap<(String, String), String>,
    renderer_calls: BTreeMap<String, Vec<ElectronRendererCall>>,
    main_handlers: BTreeMap<String, Vec<ElectronMainHandler>>,
    ui_triggers: Vec<ElectronUiTrigger>,
    not_mapped: Vec<NotMappedSurface>,
    primary_source: Option<String>,
    /// Deferred `window.<api>.<method>()` calls recorded before all preload files are scanned.
    api_method_refs: Vec<(String, String, String, Option<String>)>,
    /// Optimistic-no-catch patterns keyed directly by IPC channel name.
    optimistic_by_channel: BTreeMap<String, Vec<IrStmt>>,
    /// Deferred optimistic-no-catch patterns keyed by `(api, method)` for `window.<api>.<method>()`.
    optimistic_by_api_method: Vec<(String, String, IrStmt)>,
}

#[derive(Default)]
struct JsFileAliases {
    ipc_main_names: BTreeSet<String>,
    ipc_renderer_names: BTreeSet<String>,
    context_bridge_names: BTreeSet<String>,
    dialog_names: BTreeSet<String>,
    shell_names: BTreeSet<String>,
    clipboard_names: BTreeSet<String>,
    shortcut_names: BTreeSet<String>,
    menu_names: BTreeSet<String>,
    app_names: BTreeSet<String>,
    notification_names: BTreeSet<String>,
    fs_names: BTreeSet<String>,
    fs_fn_names: BTreeMap<String, String>, // local_name -> canonical fs fn name
    cp_names: BTreeSet<String>,
    cp_fn_names: BTreeMap<String, String>, // local_name -> canonical cp fn name
    store_vars: BTreeSet<String>,
    window_vars: BTreeSet<String>,
    electron_ns: BTreeSet<String>,
    str_consts: BTreeMap<String, String>,
    module_state_vars: BTreeSet<String>,
    imported_funcs: BTreeMap<String, (String, String)>,
    imported_ns: BTreeMap<String, String>,
}

#[derive(Default)]
struct ElectronExportIndex {
    exported_consts: BTreeMap<(String, String), String>,
    exported_funcs: BTreeMap<(String, String), Vec<IrStmt>>,
}

fn resolve_relative_module(
    from_rel: &str,
    spec: &str,
    known_files: &BTreeSet<String>,
) -> Option<String> {
    if !spec.starts_with("./") && !spec.starts_with("../") {
        return None;
    }
    let parent = Path::new(from_rel).parent().unwrap_or_else(|| Path::new(""));
    let joined = parent.join(spec);
    let mut parts: Vec<String> = Vec::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().to_string()),
            std::path::Component::ParentDir => {
                parts.pop();
            }
            _ => {}
        }
    }
    let base = parts.join("/");
    if known_files.contains(&base) {
        return Some(base);
    }
    let stem = base
        .strip_suffix(".js")
        .or_else(|| base.strip_suffix(".mjs"))
        .or_else(|| base.strip_suffix(".cjs"))
        .unwrap_or(&base);
    for ext in ["ts", "tsx", "js", "jsx", "mjs", "cjs"] {
        let cand = format!("{stem}.{ext}");
        if known_files.contains(&cand) {
            return Some(cand);
        }
    }
    for idx in ["index.ts", "index.tsx", "index.js", "index.mjs"] {
        let cand = format!("{stem}/{idx}");
        if known_files.contains(&cand) {
            return Some(cand);
        }
    }
    None
}

fn module_state_stem(rel_file: &str) -> String {
    let stem = Path::new(rel_file)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "mod".into());
    sanitize_action_segment(&stem)
}

impl JsFileAliases {
    fn from_program(prog: &Program<'_>) -> Self {
        let empty_idx = ElectronExportIndex::default();
        let empty_files = BTreeSet::new();
        Self::from_program_with_exports(prog, "", &empty_idx, &empty_files)
    }

    fn from_program_with_exports(
        prog: &Program<'_>,
        rel_file: &str,
        exports: &ElectronExportIndex,
        known_files: &BTreeSet<String>,
    ) -> Self {
        let mut a = Self::default();
        // Always include canonical Electron / Node module names so bare idioms work.
        a.ipc_main_names.insert("ipcMain".into());
        a.ipc_main_names.insert("ipc".into());
        a.ipc_renderer_names.insert("ipcRenderer".into());
        a.context_bridge_names.insert("contextBridge".into());
        a.dialog_names.insert("dialog".into());
        a.shell_names.insert("shell".into());
        a.clipboard_names.insert("clipboard".into());
        a.shortcut_names.insert("globalShortcut".into());
        a.menu_names.insert("Menu".into());
        a.app_names.insert("app".into());
        a.notification_names.insert("Notification".into());
        a.fs_names.insert("fs".into());
        a.fs_names.insert("fsp".into());
        a.fs_names.insert("fsPromises".into());
        a.store_vars.insert("store".into());
        a.window_vars.insert("win".into());
        a.window_vars.insert("mainWindow".into());
        a.window_vars.insert("mainWin".into());
        a.window_vars.insert("browserWindow".into());
        a.window_vars.insert("window".into());

        for stmt in &prog.body {
            match stmt {
                Statement::ImportDeclaration(imp) => {
                    let src = imp.source.value.as_str();
                    let resolved_mod = resolve_relative_module(rel_file, src, known_files);
                    if let Some(specs) = &imp.specifiers {
                        for spec in specs {
                            match spec {
                                oxc_ast::ast::ImportDeclarationSpecifier::ImportSpecifier(s) => {
                                    let imported = s.imported.name().as_str();
                                    let local = s.local.name.as_str();
                                    a.register_named_import(src, imported, local);
                                    if let Some(target_file) = &resolved_mod {
                                        if let Some(val) = exports
                                            .exported_consts
                                            .get(&(target_file.clone(), imported.to_string()))
                                        {
                                            a.str_consts.insert(local.to_string(), val.clone());
                                        }
                                        a.imported_funcs.insert(
                                            local.to_string(),
                                            (target_file.clone(), imported.to_string()),
                                        );
                                    }
                                }
                                oxc_ast::ast::ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => {
                                    let local = s.local.name.as_str();
                                    a.register_default_import(src, local);
                                    if let Some(target_file) = &resolved_mod {
                                        a.imported_funcs.insert(
                                            local.to_string(),
                                            (target_file.clone(), "default".to_string()),
                                        );
                                    }
                                }
                                oxc_ast::ast::ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => {
                                    let local = s.local.name.as_str();
                                    a.register_default_import(src, local);
                                    if let Some(target_file) = &resolved_mod {
                                        a.imported_ns.insert(local.to_string(), target_file.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                Statement::VariableDeclaration(vd) => a.scan_var_decl(vd),
                Statement::ExportNamedDeclaration(exp) => {
                    if let Some(oxc_ast::ast::Declaration::VariableDeclaration(vd)) = &exp.declaration {
                        a.scan_var_decl(vd);
                    }
                }
                _ => {}
            }
        }
        a
    }

    fn register_named_import(&mut self, src: &str, imported: &str, local: &str) {
        match src {
            "electron" => match imported {
                "ipcMain" => { self.ipc_main_names.insert(local.into()); }
                "ipcRenderer" => { self.ipc_renderer_names.insert(local.into()); }
                "contextBridge" => { self.context_bridge_names.insert(local.into()); }
                "dialog" => { self.dialog_names.insert(local.into()); }
                "shell" => { self.shell_names.insert(local.into()); }
                "clipboard" => { self.clipboard_names.insert(local.into()); }
                "globalShortcut" => { self.shortcut_names.insert(local.into()); }
                "Menu" => { self.menu_names.insert(local.into()); }
                "app" => { self.app_names.insert(local.into()); }
                "Notification" => { self.notification_names.insert(local.into()); }
                _ => {}
            },
            "fs" | "node:fs" | "fs/promises" | "node:fs/promises" => {
                self.fs_fn_names.insert(local.into(), imported.into());
            }
            "child_process" | "node:child_process" => {
                self.cp_fn_names.insert(local.into(), imported.into());
            }
            _ => {}
        }
    }

    fn register_default_import(&mut self, src: &str, local: &str) {
        match src {
            "electron" => { self.electron_ns.insert(local.into()); }
            "fs" | "node:fs" | "fs/promises" | "node:fs/promises" => {
                self.fs_names.insert(local.into());
            }
            "child_process" | "node:child_process" => {
                self.cp_names.insert(local.into());
            }
            "electron-store" => {
                self.store_vars.insert(local.into());
            }
            _ => {}
        }
    }

    fn scan_var_decl(&mut self, vd: &VariableDeclaration<'_>) {
        let is_let_or_var = matches!(
            vd.kind,
            oxc_ast::ast::VariableDeclarationKind::Let | oxc_ast::ast::VariableDeclarationKind::Var
        );
        for decl in &vd.declarations {
            if is_let_or_var
                && let BindingPattern::BindingIdentifier(id) = &decl.id
            {
                self.module_state_vars.insert(id.name.as_str().to_string());
            }
            let Some(init) = &decl.init else { continue };
            let init_u = unwrap_parens_and_await(init);
            if let Some(mod_name) = require_module_name(init_u) {
                match &decl.id {
                    BindingPattern::BindingIdentifier(id) => {
                        self.register_default_import(mod_name, id.name.as_str());
                    }
                    BindingPattern::ObjectPattern(obj) => {
                        for prop in &obj.properties {
                            if let (Some(key), BindingPattern::BindingIdentifier(local)) =
                                (prop_key_name(&prop.key), &prop.value)
                            {
                                self.register_named_import(mod_name, &key, local.name.as_str());
                            }
                        }
                    }
                    _ => {}
                }
            } else if let Expression::NewExpression(ne) = init_u {
                if let BindingPattern::BindingIdentifier(id) = &decl.id {
                    match ident_name(&ne.callee) {
                        Some("BrowserWindow") => {
                            self.window_vars.insert(id.name.as_str().into());
                        }
                        Some("Store") => {
                            self.store_vars.insert(id.name.as_str().into());
                        }
                        Some("Map" | "Set" | "WeakMap" | "WeakSet") => {
                            self.module_state_vars.insert(id.name.as_str().into());
                        }
                        _ => {}
                    }
                }
            } else if let Some(s) = static_string_expr(init_u) {
                if let BindingPattern::BindingIdentifier(id) = &decl.id {
                    self.str_consts.insert(id.name.as_str().to_string(), s);
                }
            }
        }
    }

    fn resolve_string_arg(&self, arg: Option<&Argument<'_>>) -> Option<String> {
        let expr = arg?.as_expression()?;
        if let Some(s) = static_string_expr(expr) {
            return Some(s);
        }
        if let Some(id) = ident_name(unwrap_parens_and_await(expr)) {
            return self.str_consts.get(id).cloned();
        }
        None
    }

    fn match_electron_member(&self, expr: &Expression<'_>, set: &BTreeSet<String>, member_name: &str) -> Option<String> {
        let m = expr.as_member_expression()?;
        let prop = m.static_property_name()?;
        let obj = unwrap_parens_and_await(m.object());
        if let Some(id) = ident_name(obj) {
            if set.contains(id) {
                return Some(prop.to_string());
            }
        } else if let Some(inner) = obj.as_member_expression() {
            if let (Some(ns), Some(sub)) = (ident_name(unwrap_parens_and_await(inner.object())), inner.static_property_name()) {
                if self.electron_ns.contains(ns) && sub == member_name {
                    return Some(prop.to_string());
                }
                if member_name == "ipcMain" && (sub == "ipcMain" || sub == "ipc") {
                    return Some(prop.to_string());
                }
                if member_name == "fs" && set.contains(ns) && sub == "promises" {
                    return Some(prop.to_string());
                }
            }
        }
        None
    }
}

fn require_module_name<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    if let Expression::CallExpression(call) = expr
        && ident_name(&call.callee) == Some("require")
    {
        return call.arguments.first().and_then(|a| a.as_expression()).and_then(lit_str);
    }
    None
}

fn prop_key_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StringLiteral(s) => Some(s.value.as_str().to_string()),
        _ => None,
    }
}

fn static_string_arg(arg: Option<&Argument<'_>>) -> Option<String> {
    let expr = arg?.as_expression()?;
    static_string_expr(expr)
}

fn static_string_expr(expr: &Expression<'_>) -> Option<String> {
    match unwrap_parens_and_await(expr) {
        Expression::StringLiteral(s) => Some(s.value.as_str().to_string()),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            t.quasis.first().map(|q| q.value.raw.as_str().to_string())
        }
        _ => None,
    }
}

fn lower_electron_repo(repo_root: &Path, files: &[PathBuf], ir: &mut IrProgram) -> Result<(), String> {
    let files = with_extensions(files, JS_EXTENSIONS);
    let known_files: BTreeSet<String> = files.iter().map(|p| rel_path(repo_root, p)).collect();

    // Pass 1: build repo-wide export index (exported string constants + lowered function summaries).
    let mut export_index = ElectronExportIndex::default();
    let empty_index = ElectronExportIndex::default();
    for path in &files {
        let Ok(src) = fs::read_to_string(path) else {
            continue;
        };
        let rel = rel_path(repo_root, path);
        let lines = LineIndex::new(rel.clone(), src);
        let alloc = Allocator::default();
        let prog = parse_js_or_ts(&alloc, path, &lines.source);
        let aliases = JsFileAliases::from_program(&prog);
        let funcs = index_all_js_functions(&prog);
        let lowerer = ElectronBodyLowerer {
            lines: &lines,
            aliases: &aliases,
            funcs: &funcs,
            exports: &empty_index,
        };

        for stmt in &prog.body {
            match stmt {
                Statement::ExportNamedDeclaration(exp) => {
                    if let Some(decl) = &exp.declaration {
                        match decl {
                            oxc_ast::ast::Declaration::VariableDeclaration(vd) => {
                                for d in &vd.declarations {
                                    let BindingPattern::BindingIdentifier(id) = &d.id else {
                                        continue;
                                    };
                                    let Some(init) = &d.init else { continue };
                                    let init_u = unwrap_parens_and_await(init);
                                    if let Some(s) = static_string_expr(init_u) {
                                        export_index
                                            .exported_consts
                                            .insert((rel.clone(), id.name.as_str().to_string()), s);
                                    } else {
                                        let body_opt = match init_u {
                                            Expression::ArrowFunctionExpression(f) => Some(f.body.as_ref()),
                                            Expression::FunctionExpression(f) => f.body.as_deref(),
                                            _ => None,
                                        };
                                        if let Some(body) = body_opt {
                                            let mut visited = BTreeSet::new();
                                            visited.insert(id.name.as_str().to_string());
                                            let mut dialogs = Vec::new();
                                            let mut stmts = lowerer.lower_stmts(
                                                &body.statements,
                                                0,
                                                &mut visited,
                                                &mut dialogs,
                                            );
                                            flush_pending_dialogs(&mut dialogs, &mut stmts);
                                            if !stmts.is_empty() {
                                                export_index.exported_funcs.insert(
                                                    (rel.clone(), id.name.as_str().to_string()),
                                                    stmts,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            oxc_ast::ast::Declaration::FunctionDeclaration(f) => {
                                if let (Some(id), Some(body)) = (&f.id, &f.body) {
                                    let mut visited = BTreeSet::new();
                                    visited.insert(id.name.as_str().to_string());
                                    let mut dialogs = Vec::new();
                                    let mut stmts = lowerer.lower_stmts(
                                        &body.statements,
                                        0,
                                        &mut visited,
                                        &mut dialogs,
                                    );
                                    flush_pending_dialogs(&mut dialogs, &mut stmts);
                                    if !stmts.is_empty() {
                                        export_index.exported_funcs.insert(
                                            (rel.clone(), id.name.as_str().to_string()),
                                            stmts,
                                        );
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Statement::ExportDefaultDeclaration(exp) => {
                    if let oxc_ast::ast::ExportDefaultDeclarationKind::FunctionDeclaration(f) =
                        &exp.declaration
                        && let Some(body) = &f.body
                    {
                        let mut visited = BTreeSet::new();
                        let mut dialogs = Vec::new();
                        let mut stmts =
                            lowerer.lower_stmts(&body.statements, 0, &mut visited, &mut dialogs);
                        flush_pending_dialogs(&mut dialogs, &mut stmts);
                        if !stmts.is_empty() {
                            export_index
                                .exported_funcs
                                .insert((rel.clone(), "default".to_string()), stmts);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut collector = ElectronCollector::default();

    for path in files {
        let Ok(src) = fs::read_to_string(&path) else {
            continue;
        };
        let rel = rel_path(repo_root, &path);
        let lines = LineIndex::new(rel.clone(), src);
        let alloc = Allocator::default();
        let prog = parse_js_or_ts(&alloc, &path, &lines.source);
        let aliases =
            JsFileAliases::from_program_with_exports(&prog, &rel, &export_index, &known_files);
        let funcs = index_all_js_functions(&prog);

        if collector.primary_source.is_none()
            && (rel.ends_with("main.js") || rel.ends_with("main.ts") || rel.ends_with("preload.js"))
        {
            collector.primary_source = Some(rel.clone());
        }

        let mut claimed_ipc_spans = BTreeSet::new();
        let mut ctx = ElectronFileCtx {
            lines: &lines,
            aliases: &aliases,
            funcs: &funcs,
            exports: &export_index,
            claimed_ipc_spans: &mut claimed_ipc_spans,
            collector: &mut collector,
        };
        ctx.scan_stmts(&prog.body, None, false);
    }

    if ir.primary_source.is_empty() {
        ir.primary_source = collector
            .primary_source
            .clone()
            .unwrap_or_else(|| "main.js".to_string());
    }

    // Attach renderer `window.<api>.<method>()` evidence to matching channels.
    for (api, method, ev, context) in collector.api_method_refs {
        if let Some(ch) = collector.bridge_by_api_method.get(&(api, method)) {
            collector
                .renderer_calls
                .entry(ch.clone())
                .or_default()
                .push(ElectronRendererCall {
                    kind: "bridge_call".into(),
                    evidence: ev,
                    context,
                });
        }
    }

    // Resolve deferred optimistic-no-catch patterns for `window.<api>.<method>()`.
    for (api, method, stmt) in collector.optimistic_by_api_method {
        if let Some(ch) = collector.bridge_by_api_method.get(&(api, method)) {
            collector
                .optimistic_by_channel
                .entry(ch.clone())
                .or_default()
                .push(stmt);
        }
    }

    // Link IPC channels: bridge / renderer <-> ipcMain
    let mut all_channels = BTreeSet::new();
    for ch in collector.bridge_calls.keys() {
        all_channels.insert(ch.clone());
    }
    for ch in collector.renderer_calls.keys() {
        all_channels.insert(ch.clone());
    }
    for ch in collector.main_handlers.keys() {
        all_channels.insert(ch.clone());
    }

    for ch in all_channels {
        let bridges = collector.bridge_calls.get(&ch);
        let renderers = collector.renderer_calls.get(&ch);
        let handlers = collector.main_handlers.get(&ch);

        match handlers {
            Some(hs) if !hs.is_empty() => {
                let mut triggers = Vec::new();
                if let Some(bs) = bridges {
                    for b in bs {
                        triggers.push(gui_trigger(
                            format!("bridge:{}.{}", b.api, b.method),
                            b.kind.clone(),
                            Some("ipc_command"),
                            Some(&b.method),
                            Some(&format!("ipc:{ch}")),
                            vec![b.evidence.clone()],
                        ));
                    }
                }
                if let Some(rs) = renderers {
                    for r in rs {
                        triggers.push(gui_trigger(
                            format!("ipc:{ch}"),
                            r.kind.clone(),
                            Some("ipc_command"),
                            None,
                            r.context.as_deref(),
                            vec![r.evidence.clone()],
                        ));
                    }
                }
                for h in hs {
                    triggers.push(gui_trigger(
                        format!("ipc:{ch}"),
                        h.kind.clone(),
                        Some("ipc_command"),
                        None,
                        None,
                        vec![h.evidence.clone()],
                    ));
                }

                let mut combined_stmts = Vec::new();
                for h in hs {
                    combined_stmts.extend(h.stmts.clone());
                }
                if let Some(opt_stmts) = collector.optimistic_by_channel.get(&ch) {
                    combined_stmts.extend(opt_stmts.clone());
                }

                let action = format!("ui.ipc.{}", sanitize_action_segment(&ch));
                let fn_key = format!("__electron_ipc_{}", sanitize_action_segment(&ch));
                ir.functions.insert(fn_key.clone(), combined_stmts);
                ir.entries.insert(
                    action.clone(),
                    IrEntry {
                        action,
                        handler_name: fn_key,
                        triggers,
                    },
                );
            }
            _ => {
                // Orphan renderer/preload IPC channel with no matching ipcMain handler.
                if let Some(bs) = bridges {
                    for b in bs {
                        collector.not_mapped.push(NotMappedSurface {
                            surface: Surface::Ui,
                            kind: "ipc_orphan_channel".into(),
                            selector: format!("ipc:{ch}"),
                            evidence: b.evidence.clone(),
                            reason: format!(
                                "preload bridge {}.{} calls ipcRenderer.{}('{ch}') with no matching ipcMain handler",
                                b.api, b.method, b.kind
                            ),
                        });
                    }
                }
                if let Some(rs) = renderers {
                    for r in rs {
                        if r.kind == "bridge_call" {
                            continue;
                        }
                        collector.not_mapped.push(NotMappedSurface {
                            surface: Surface::Ui,
                            kind: "ipc_orphan_channel".into(),
                            selector: format!("ipc:{ch}"),
                            evidence: r.evidence.clone(),
                            reason: format!(
                                "ipcRenderer.{}('{ch}') has no matching ipcMain.handle/on handler",
                                r.kind
                            ),
                        });
                    }
                }
            }
        }
    }

    // Main-process UI triggers: globalShortcut, Menu, Tray menus
    for t in collector.ui_triggers {
        let mut action = t.action_id.clone();
        let mut suffix = 2usize;
        while ir.entries.contains_key(&action) {
            action = format!("{}_{suffix}", t.action_id);
            suffix += 1;
        }
        let fn_key = format!("__electron_ui_{}", sanitize_action_segment(&action));
        ir.functions.insert(fn_key.clone(), t.stmts);
        ir.entries.insert(
            action.clone(),
            IrEntry {
                action,
                handler_name: fn_key,
                triggers: vec![gui_trigger(
                    t.selector,
                    t.event,
                    Some(t.role),
                    Some(&t.label),
                    t.context.as_deref(),
                    vec![t.evidence],
                )],
            },
        );
    }

    ir.not_mapped.extend(collector.not_mapped);
    Ok(())
}

/// Index top-level function declarations and arrow/function-expression variables
/// (plus nested declarations inside blocks like `app.whenReady().then(...)`).
fn index_all_js_functions<'a>(prog: &'a Program<'a>) -> BTreeMap<String, &'a FunctionBody<'a>> {
    let mut map = BTreeMap::new();
    index_fn_stmts(&prog.body, &mut map);
    map
}

fn index_fn_stmts<'a>(stmts: &'a [Statement<'a>], map: &mut BTreeMap<String, &'a FunctionBody<'a>>) {
    for stmt in stmts {
        match stmt {
            Statement::FunctionDeclaration(f) => {
                if let (Some(id), Some(body)) = (&f.id, &f.body) {
                    map.entry(id.name.as_str().to_string()).or_insert(body.as_ref());
                }
            }
            Statement::VariableDeclaration(vd) => {
                for decl in &vd.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &decl.id
                        && let Some(init) = &decl.init
                    {
                        match unwrap_parens_and_await(init) {
                            Expression::FunctionExpression(f) => {
                                if let Some(body) = &f.body {
                                    map.entry(id.name.as_str().to_string()).or_insert(body.as_ref());
                                }
                            }
                            Expression::ArrowFunctionExpression(f) => {
                                map.entry(id.name.as_str().to_string())
                                    .or_insert(f.body.as_ref());
                            }
                            _ => {}
                        }
                    }
                }
            }
            Statement::ExportNamedDeclaration(e) => match &e.declaration {
                Some(oxc_ast::ast::Declaration::FunctionDeclaration(f)) => {
                    if let (Some(id), Some(body)) = (&f.id, &f.body) {
                        map.entry(id.name.as_str().to_string()).or_insert(body.as_ref());
                    }
                }
                Some(oxc_ast::ast::Declaration::VariableDeclaration(vd)) => {
                    for decl in &vd.declarations {
                        if let BindingPattern::BindingIdentifier(id) = &decl.id
                            && let Some(init) = &decl.init
                        {
                            match unwrap_parens_and_await(init) {
                                Expression::FunctionExpression(f) => {
                                    if let Some(body) = &f.body {
                                        map.entry(id.name.as_str().to_string())
                                            .or_insert(body.as_ref());
                                    }
                                }
                                Expression::ArrowFunctionExpression(f) => {
                                    map.entry(id.name.as_str().to_string())
                                        .or_insert(f.body.as_ref());
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            },
            Statement::ExportDefaultDeclaration(e) => {
                if let oxc_ast::ast::ExportDefaultDeclarationKind::FunctionDeclaration(f) =
                    &e.declaration
                {
                    if let (Some(id), Some(body)) = (&f.id, &f.body) {
                        map.entry(id.name.as_str().to_string()).or_insert(body.as_ref());
                    }
                }
            }
            _ => {}
        }
    }
}

struct ElectronFileCtx<'a, 'c> {
    lines: &'a LineIndex,
    aliases: &'a JsFileAliases,
    funcs: &'a BTreeMap<String, &'a FunctionBody<'a>>,
    exports: &'a ElectronExportIndex,
    claimed_ipc_spans: &'c mut BTreeSet<u32>,
    collector: &'c mut ElectronCollector,
}

impl<'a, 'c> ElectronFileCtx<'a, 'c> {
    fn scan_stmts(&mut self, stmts: &'a [Statement<'a>], context: Option<&str>, in_tray: bool) {
        for stmt in stmts {
            self.scan_stmt(stmt, context, in_tray);
        }
    }

    fn scan_stmt(&mut self, stmt: &'a Statement<'a>, context: Option<&str>, in_tray: bool) {
        match stmt {
            Statement::ExpressionStatement(es) => self.scan_expr(&es.expression, context, in_tray),
            Statement::VariableDeclaration(vd) => {
                for decl in &vd.declarations {
                    if let Some(init) = &decl.init {
                        let fn_name = match &decl.id {
                            BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
                            _ => context,
                        };
                        match unwrap_parens_and_await(init) {
                            Expression::ArrowFunctionExpression(f) => {
                                self.check_electron_optimistic(
                                    &f.body.statements,
                                    fn_name.unwrap_or("anonymous"),
                                );
                            }
                            Expression::FunctionExpression(f) => {
                                if let Some(body) = &f.body {
                                    let name = f
                                        .id
                                        .as_ref()
                                        .map(|i| i.name.as_str())
                                        .or(fn_name)
                                        .unwrap_or("anonymous");
                                    self.check_electron_optimistic(&body.statements, name);
                                }
                            }
                            _ => {}
                        }
                        self.scan_expr(init, context, in_tray);
                    }
                }
            }
            Statement::FunctionDeclaration(f) => {
                let next_ctx = f.id.as_ref().map(|i| i.name.as_str()).or(context);
                if let Some(body) = &f.body {
                    self.check_electron_optimistic(
                        &body.statements,
                        next_ctx.unwrap_or("anonymous"),
                    );
                    self.scan_stmts(&body.statements, next_ctx, in_tray);
                }
            }
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    self.scan_expr(arg, context, in_tray);
                }
            }
            Statement::BlockStatement(b) => self.scan_stmts(&b.body, context, in_tray),
            Statement::IfStatement(s) => {
                self.scan_expr(&s.test, context, in_tray);
                self.scan_stmt(&s.consequent, context, in_tray);
                if let Some(alt) = &s.alternate {
                    self.scan_stmt(alt, context, in_tray);
                }
            }
            Statement::TryStatement(t) => {
                self.scan_stmts(&t.block.body, context, in_tray);
                if let Some(h) = &t.handler {
                    self.scan_stmts(&h.body.body, context, in_tray);
                }
                if let Some(f) = &t.finalizer {
                    self.scan_stmts(&f.body, context, in_tray);
                }
            }
            Statement::ExportDefaultDeclaration(e) => {
                if let Some(expr) = e.declaration.as_expression() {
                    self.scan_expr(expr, context, in_tray);
                }
            }
            Statement::ExportNamedDeclaration(e) => {
                if let Some(decl) = &e.declaration {
                    match decl {
                        oxc_ast::ast::Declaration::FunctionDeclaration(f) => {
                            let next_ctx = f.id.as_ref().map(|i| i.name.as_str()).or(context);
                            if let Some(body) = &f.body {
                                self.check_electron_optimistic(
                                    &body.statements,
                                    next_ctx.unwrap_or("anonymous"),
                                );
                                self.scan_stmts(&body.statements, next_ctx, in_tray);
                            }
                        }
                        oxc_ast::ast::Declaration::VariableDeclaration(vd) => {
                            for d in &vd.declarations {
                                if let Some(init) = &d.init {
                                    let fn_name = match &d.id {
                                        BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
                                        _ => context,
                                    };
                                    match unwrap_parens_and_await(init) {
                                        Expression::ArrowFunctionExpression(f) => {
                                            self.check_electron_optimistic(
                                                &f.body.statements,
                                                fn_name.unwrap_or("anonymous"),
                                            );
                                        }
                                        Expression::FunctionExpression(f) => {
                                            if let Some(body) = &f.body {
                                                let name = f
                                                    .id
                                                    .as_ref()
                                                    .map(|i| i.name.as_str())
                                                    .or(fn_name)
                                                    .unwrap_or("anonymous");
                                                self.check_electron_optimistic(&body.statements, name);
                                            }
                                        }
                                        _ => {}
                                    }
                                    self.scan_expr(init, context, in_tray);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn check_electron_optimistic(&mut self, stmts: &'a [Statement<'a>], fn_name: &str) {
        let mut hits = Vec::new();
        let mut saw_mutation = false;
        scan_optimistic_stmts(
            stmts,
            self.lines,
            self.aliases,
            fn_name,
            false,
            false,
            &mut saw_mutation,
            &mut hits,
        );
        for hit in hits {
            let stmt = make_optimistic_no_catch_stmt(self.lines, fn_name, hit.evidence);
            match hit.target {
                OptimisticTarget::Channel(ch) => {
                    self.collector
                        .optimistic_by_channel
                        .entry(ch)
                        .or_default()
                        .push(stmt);
                }
                OptimisticTarget::BridgeMethod(api, method) => {
                    self.collector
                        .optimistic_by_api_method
                        .push((api, method, stmt));
                }
                OptimisticTarget::TauriCommand(_) => {}
            }
        }
    }

    fn scan_expr(&mut self, expr: &'a Expression<'a>, context: Option<&str>, in_tray: bool) {
        match unwrap_parens_and_await(expr) {
            Expression::CallExpression(call) => self.scan_call(call, context, in_tray),
            Expression::ChainExpression(ch) => {
                if let ChainElement::CallExpression(call) = &ch.expression {
                    self.scan_call(call, context, in_tray);
                }
            }
            Expression::ArrowFunctionExpression(f) => {
                self.scan_stmts(&f.body.statements, context, in_tray);
            }
            Expression::FunctionExpression(f) => {
                let next_ctx = f.id.as_ref().map(|i| i.name.as_str()).or(context);
                if let Some(body) = &f.body {
                    self.scan_stmts(&body.statements, next_ctx, in_tray);
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop {
                        self.scan_expr(&p.value, context, in_tray);
                    }
                }
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    if let Some(e) = el.as_expression() {
                        self.scan_expr(e, context, in_tray);
                    }
                }
            }
            Expression::ConditionalExpression(c) => {
                self.scan_expr(&c.test, context, in_tray);
                self.scan_expr(&c.consequent, context, in_tray);
                self.scan_expr(&c.alternate, context, in_tray);
            }
            Expression::LogicalExpression(l) => {
                self.scan_expr(&l.left, context, in_tray);
                self.scan_expr(&l.right, context, in_tray);
            }
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.scan_expr(e, context, in_tray);
                }
            }
            Expression::JSXElement(el) => {
                for attr in &el.opening_element.attributes {
                    if let JSXAttributeItem::Attribute(a) = attr {
                        if let Some(JSXAttributeValue::ExpressionContainer(ec)) = &a.value {
                            if let Some(e) = ec.expression.as_expression() {
                                self.scan_expr(e, context, in_tray);
                            }
                        }
                    }
                }
                for child in &el.children {
                    match child {
                        oxc_ast::ast::JSXChild::ExpressionContainer(ec) => {
                            if let Some(e) = ec.expression.as_expression() {
                                self.scan_expr(e, context, in_tray);
                            }
                        }
                        oxc_ast::ast::JSXChild::Element(sub) => {
                            for attr in &sub.opening_element.attributes {
                                if let JSXAttributeItem::Attribute(a) = attr {
                                    if let Some(JSXAttributeValue::ExpressionContainer(ec)) =
                                        &a.value
                                    {
                                        if let Some(e) = ec.expression.as_expression() {
                                            self.scan_expr(e, context, in_tray);
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn scan_call(&mut self, call: &'a CallExpression<'a>, context: Option<&str>, in_tray: bool) {
        let ev = self.lines.ev(call.span);

        // 1. contextBridge.exposeInMainWorld('apiName', { method: () => ipcRenderer.invoke('ch') })
        if let Some(prop) = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.context_bridge_names, "contextBridge")
            && prop == "exposeInMainWorld"
        {
            if let (Some(api), Some(obj_expr)) = (
                static_string_arg(call.arguments.first()),
                call.arguments.get(1).and_then(|a| a.as_expression()),
            ) {
                if let Expression::ObjectExpression(obj) = unwrap_parens_and_await(obj_expr) {
                    for p in &obj.properties {
                        if let ObjectPropertyKind::ObjectProperty(prop) = p
                            && let Some(method) = prop_key_name(&prop.key)
                        {
                            self.extract_bridge_method(&api, &method, &prop.value);
                        }
                    }
                }
            }
            return;
        }

        // 2. ipcMain.handle / on / once
        if let Some(kind) = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.ipc_main_names, "ipcMain")
            && matches!(kind.as_str(), "handle" | "on" | "once")
        {
            let Some(ch_arg) = call.arguments.first() else {
                return;
            };
            let Some(channel) = self.aliases.resolve_string_arg(Some(ch_arg)) else {
                let raw = ch_arg
                    .as_expression()
                    .map(|e| self.lines.snippet(e.span()).to_string())
                    .unwrap_or_else(|| "<dynamic>".into());
                self.collector.not_mapped.push(NotMappedSurface {
                    surface: Surface::Ui,
                    kind: "ipc_dynamic_channel".into(),
                    selector: format!("ipc:{raw}"),
                    evidence: ev,
                    reason: format!("ipcMain.{kind} uses dynamic non-literal channel expression"),
                });
                return;
            };

            let handler_expr = call.arguments.get(1).and_then(|a| a.as_expression());
            let (stmts, resolved) = self.lower_handler_expr(handler_expr, &ev);
            if !resolved {
                let raw = handler_expr
                    .map(|e| self.lines.snippet(e.span()).to_string())
                    .unwrap_or_else(|| "<missing>".into());
                self.collector.not_mapped.push(NotMappedSurface {
                    surface: Surface::Ui,
                    kind: "ipc_unresolved_handler".into(),
                    selector: format!("ipc:{channel}"),
                    evidence: ev.clone(),
                    reason: format!("ipcMain.{kind}('{channel}') handler '{raw}' could not be resolved"),
                });
            }
            self.collector
                .main_handlers
                .entry(channel.clone())
                .or_default()
                .push(ElectronMainHandler {
                    kind,
                    evidence: ev,
                    stmts,
                });
            return;
        }

        // 3. Direct ipcRenderer.invoke / send / sendSync (outside exposeInMainWorld)
        if let Some(kind) = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.ipc_renderer_names, "ipcRenderer")
            && matches!(kind.as_str(), "invoke" | "send" | "sendSync")
        {
            if !self.claimed_ipc_spans.contains(&call.span.start) {
                if let Some(channel) = self.aliases.resolve_string_arg(call.arguments.first()) {
                    self.collector
                        .renderer_calls
                        .entry(channel.clone())
                        .or_default()
                        .push(ElectronRendererCall {
                            kind,
                            evidence: ev,
                            context: context.map(|s| s.to_string()),
                        });
                } else {
                    let raw = call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .map(|e| self.lines.snippet(e.span()).to_string())
                        .unwrap_or_else(|| "<dynamic>".into());
                    self.collector.not_mapped.push(NotMappedSurface {
                        surface: Surface::Ui,
                        kind: "ipc_dynamic_channel".into(),
                        selector: format!("ipc:{raw}"),
                        evidence: ev,
                        reason: format!("ipcRenderer.{kind} uses dynamic non-literal channel expression"),
                    });
                }
            }
            return;
        }

        // 4. globalShortcut.register('accel', handler)
        if let Some(prop) = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.shortcut_names, "globalShortcut")
            && matches!(prop.as_str(), "register" | "registerAll")
        {
            if let Some(accel) = static_string_arg(call.arguments.first()) {
                let handler_expr = call.arguments.get(1).and_then(|a| a.as_expression());
                let (stmts, resolved) = self.lower_handler_expr(handler_expr, &ev);
                if !resolved {
                    self.collector.not_mapped.push(NotMappedSurface {
                        surface: Surface::Ui,
                        kind: "shortcut_unresolved_handler".into(),
                        selector: format!("shortcut:{accel}"),
                        evidence: ev.clone(),
                        reason: format!("globalShortcut.{prop}('{accel}') handler could not be resolved"),
                    });
                }
                self.collector.ui_triggers.push(ElectronUiTrigger {
                    action_id: format!(
                        "ui.shortcut.{}",
                        sanitize_action_segment(&accel.replace('+', "_"))
                    ),
                    selector: format!("shortcut:{accel}"),
                    event: "press".into(),
                    role: "shortcut",
                    label: accel,
                    context: context.map(|s| s.to_string()),
                    evidence: ev,
                    stmts,
                });
            }
            return;
        }

        // 5. tray.setContextMenu(Menu.buildFromTemplate([...]))
        if let Some(m) = call.callee.as_member_expression()
            && m.static_property_name() == Some("setContextMenu")
        {
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    self.scan_expr(e, context, true);
                }
            }
            return;
        }

        // 6. Menu.buildFromTemplate([... { label, click } ...])
        if let Some(prop) = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.menu_names, "Menu")
            && prop == "buildFromTemplate"
        {
            if let Some(arr_expr) = call.arguments.first().and_then(|a| a.as_expression()) {
                if let Expression::ArrayExpression(arr) = unwrap_parens_and_await(arr_expr) {
                    self.scan_menu_template(arr, if in_tray { Some("tray") } else { context });
                }
            }
            return;
        }

        // 7. Track `window.<api>.<method>()` calls for bridge cross-linking
        if let Some(m) = call.callee.as_member_expression()
            && let Some(method) = m.static_property_name()
            && let Some(inner) = unwrap_parens_and_await(m.object()).as_member_expression()
            && let Some(api) = inner.static_property_name()
            && ident_name(unwrap_parens_and_await(inner.object())) == Some("window")
        {
            self.collector.api_method_refs.push((
                api.to_string(),
                method.to_string(),
                ev.clone(),
                context.map(|s| s.to_string()),
            ));
        }

        // Recurse into callee / arguments (e.g., `app.whenReady().then(() => { ... })`)
        if let Some(m) = call.callee.as_member_expression() {
            self.scan_expr(m.object(), context, in_tray);
        }
        for arg in &call.arguments {
            if let Some(e) = arg.as_expression() {
                self.scan_expr(e, context, in_tray);
            }
        }
    }

    fn scan_menu_template(
        &mut self,
        arr: &'a oxc_ast::ast::ArrayExpression<'a>,
        context: Option<&str>,
    ) {
        for el in &arr.elements {
            let Some(expr) = el.as_expression() else {
                continue;
            };
            let Expression::ObjectExpression(obj) = unwrap_parens_and_await(expr) else {
                continue;
            };
            let mut label: Option<String> = None;
            let mut click_expr: Option<&'a Expression<'a>> = None;
            let mut submenu_arr: Option<&'a oxc_ast::ast::ArrayExpression<'a>> = None;

            for prop in &obj.properties {
                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                    continue;
                };
                match prop_key_name(&p.key).as_deref() {
                    Some("label") => label = static_string_expr(&p.value),
                    Some("click") => click_expr = Some(&p.value),
                    Some("submenu") => {
                        if let Expression::ArrayExpression(sub) = unwrap_parens_and_await(&p.value) {
                            submenu_arr = Some(sub);
                        }
                    }
                    _ => {}
                }
            }

            if let Some(click) = click_expr {
                let ev = self.lines.ev(click.span());
                let lbl = label.clone().unwrap_or_else(|| "item".into());
                let (stmts, _) = self.lower_handler_expr(Some(click), &ev);
                self.collector.ui_triggers.push(ElectronUiTrigger {
                    action_id: format!("ui.menu.{}", sanitize_action_segment(&lbl)),
                    selector: format!("menu:{lbl}"),
                    event: "click".into(),
                    role: "menu_item",
                    label: lbl,
                    context: context.map(|s| s.to_string()),
                    evidence: ev,
                    stmts,
                });
            }
            if let Some(sub) = submenu_arr {
                let next_ctx = label.as_deref().or(context);
                self.scan_menu_template(sub, next_ctx);
            }
        }
    }

    fn extract_bridge_method(&mut self, api: &str, method: &str, val_expr: &'a Expression<'a>) {
        let mut calls = Vec::new();
        self.find_ipc_renderer_calls_in_expr(val_expr, &mut calls);
        for (kind, channel, span) in calls {
            self.claimed_ipc_spans.insert(span.start);
            let ev = self.lines.ev(span);
            self.collector
                .bridge_by_api_method
                .insert((api.to_string(), method.to_string()), channel.clone());
            self.collector
                .bridge_calls
                .entry(channel.clone())
                .or_default()
                .push(ElectronBridgeCall {
                    api: api.to_string(),
                    method: method.to_string(),
                    kind,
                    evidence: ev,
                });
        }
    }

    fn find_ipc_renderer_calls_in_expr(
        &mut self,
        expr: &'a Expression<'a>,
        out: &mut Vec<(String, String, Span)>,
    ) {
        match unwrap_parens_and_await(expr) {
            Expression::ArrowFunctionExpression(f) => {
                for stmt in &f.body.statements {
                    self.find_ipc_renderer_calls_in_stmt(stmt, out);
                }
            }
            Expression::FunctionExpression(f) => {
                if let Some(b) = &f.body {
                    for stmt in &b.statements {
                        self.find_ipc_renderer_calls_in_stmt(stmt, out);
                    }
                }
            }
            Expression::CallExpression(call) => {
                if let Some(kind) = self.aliases.match_electron_member(
                    &call.callee,
                    &self.aliases.ipc_renderer_names,
                    "ipcRenderer",
                ) && matches!(kind.as_str(), "invoke" | "send" | "sendSync")
                {
                    if let Some(ch) = self.aliases.resolve_string_arg(call.arguments.first()) {
                        out.push((kind, ch, call.span));
                    } else {
                        let ev = self.lines.ev(call.span);
                        self.claimed_ipc_spans.insert(call.span.start);
                        let raw = call
                            .arguments
                            .first()
                            .and_then(|a| a.as_expression())
                            .map(|e| self.lines.snippet(e.span()).to_string())
                            .unwrap_or_else(|| "<dynamic>".into());
                        self.collector.not_mapped.push(NotMappedSurface {
                            surface: Surface::Ui,
                            kind: "ipc_dynamic_channel".into(),
                            selector: format!("ipc:{raw}"),
                            evidence: ev,
                            reason: format!("preload ipcRenderer.{kind} uses dynamic channel expression"),
                        });
                    }
                } else {
                    for arg in &call.arguments {
                        if let Some(e) = arg.as_expression() {
                            self.find_ipc_renderer_calls_in_expr(e, out);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn find_ipc_renderer_calls_in_stmt(
        &mut self,
        stmt: &'a Statement<'a>,
        out: &mut Vec<(String, String, Span)>,
    ) {
        match stmt {
            Statement::ExpressionStatement(es) => {
                self.find_ipc_renderer_calls_in_expr(&es.expression, out);
            }
            Statement::ReturnStatement(r) => {
                if let Some(e) = &r.argument {
                    self.find_ipc_renderer_calls_in_expr(e, out);
                }
            }
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.find_ipc_renderer_calls_in_stmt(s, out);
                }
            }
            _ => {}
        }
    }

    fn lower_handler_expr(
        &self,
        expr_opt: Option<&'a Expression<'a>>,
        _ev: &str,
    ) -> (Vec<IrStmt>, bool) {
        let Some(expr) = expr_opt else {
            return (Vec::new(), false);
        };
        let mut visited = BTreeSet::new();
        let lowerer = ElectronBodyLowerer {
            lines: self.lines,
            aliases: self.aliases,
            funcs: self.funcs,
            exports: self.exports,
        };
        match unwrap_parens_and_await(expr) {
            Expression::ArrowFunctionExpression(f) => {
                let mut dialogs = Vec::new();
                let mut stmts = lowerer.lower_stmts(&f.body.statements, 0, &mut visited, &mut dialogs);
                flush_pending_dialogs(&mut dialogs, &mut stmts);
                (stmts, true)
            }
            Expression::FunctionExpression(f) => {
                if let Some(b) = &f.body {
                    let mut dialogs = Vec::new();
                    let mut stmts = lowerer.lower_stmts(&b.statements, 0, &mut visited, &mut dialogs);
                    flush_pending_dialogs(&mut dialogs, &mut stmts);
                    (stmts, true)
                } else {
                    (Vec::new(), false)
                }
            }
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                if let Some(body) = self.funcs.get(name) {
                    visited.insert(name.to_string());
                    let mut dialogs = Vec::new();
                    let mut stmts = lowerer.lower_stmts(&body.statements, 0, &mut visited, &mut dialogs);
                    flush_pending_dialogs(&mut dialogs, &mut stmts);
                    (stmts, true)
                } else {
                    (Vec::new(), false)
                }
            }
            Expression::CallExpression(call) => {
                // Unwrap higher-order handler wrappers such as
                // `withAuth(withMetrics(async (event, arg) => { ... }))`.
                for arg in &call.arguments {
                    if let Some(inner) = arg.as_expression() {
                        let (stmts, resolved) = self.lower_handler_expr(Some(inner), _ev);
                        if resolved {
                            return (stmts, true);
                        }
                    }
                }
                (Vec::new(), false)
            }
            _ => (Vec::new(), false),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DialogKind {
    Confirm,
    File,
}

#[derive(Clone)]
struct PendingDialog {
    var_names: Vec<String>,
    kind: DialogKind,
    evidence: String,
    raw: String,
    emitted: bool,
}

fn flush_pending_dialogs(dialogs: &mut [PendingDialog], out: &mut Vec<IrStmt>) {
    let mut insert_at = 0usize;
    for d in dialogs.iter_mut() {
        if !d.emitted {
            d.emitted = true;
            let stmt = match d.kind {
                DialogKind::Confirm => confirm_dialog_guard(&d.evidence, &d.raw),
                DialogKind::File => file_dialog_guard(&d.evidence, &d.raw),
            };
            out.insert(insert_at, stmt);
            insert_at += 1;
        }
    }
}

struct ElectronBodyLowerer<'a> {
    lines: &'a LineIndex,
    aliases: &'a JsFileAliases,
    funcs: &'a BTreeMap<String, &'a FunctionBody<'a>>,
    exports: &'a ElectronExportIndex,
}

impl<'a> ElectronBodyLowerer<'a> {
    fn lower_stmts(
        &self,
        stmts: &'a [Statement<'a>],
        depth: usize,
        visited: &mut BTreeSet<String>,
        dialogs: &mut Vec<PendingDialog>,
    ) -> Vec<IrStmt> {
        let mut out = Vec::new();
        let stem = module_state_stem(&self.lines.rel_path);
        let state_prefix = format!("state:{stem}:");
        let mut mutated_state_vars: Vec<(String, String)> = Vec::new();
        let mut seen_reads: BTreeSet<String> = BTreeSet::new();

        for (idx, stmt) in stmts.iter().enumerate() {
            let rest = &stmts[idx + 1..];
            let before_len = out.len();
            match stmt {
                Statement::VariableDeclaration(vd) => {
                    for decl in &vd.declarations {
                        let Some(init) = &decl.init else { continue };
                        if let Some((kind, ev, raw)) = self.match_dialog_call(init) {
                            match &decl.id {
                                BindingPattern::BindingIdentifier(id) => {
                                    dialogs.push(PendingDialog {
                                        var_names: vec![id.name.as_str().to_string()],
                                        kind,
                                        evidence: ev,
                                        raw,
                                        emitted: false,
                                    });
                                }
                                BindingPattern::ObjectPattern(obj) => {
                                    let var_names: Vec<String> = obj
                                        .properties
                                        .iter()
                                        .filter_map(|p| match &p.value {
                                            BindingPattern::BindingIdentifier(local) => {
                                                Some(local.name.as_str().to_string())
                                            }
                                            _ => None,
                                        })
                                        .collect();
                                    dialogs.push(PendingDialog {
                                        var_names,
                                        kind,
                                        evidence: ev,
                                        raw,
                                        emitted: false,
                                    });
                                }
                                _ => {}
                            }
                        } else {
                            self.lower_expr(init, depth, visited, dialogs, &mut out);
                        }
                    }
                }
                Statement::ExpressionStatement(es) => {
                    self.lower_expr(&es.expression, depth, visited, dialogs, &mut out);
                }
                Statement::ReturnStatement(r) => {
                    if let Some(arg) = &r.argument {
                        self.lower_expr(arg, depth, visited, dialogs, &mut out);
                    }
                }
                Statement::BlockStatement(b) => {
                    out.extend(self.lower_stmts(&b.body, depth, visited, dialogs));
                }
                Statement::TryStatement(t) => {
                    out.extend(self.lower_stmts(&t.block.body, depth, visited, dialogs));
                    if let Some(h) = &t.handler {
                        out.extend(self.lower_stmts(&h.body.body, depth, visited, dialogs));
                    }
                }
                Statement::IfStatement(if_s) => {
                    self.lower_expr(&if_s.test, depth, visited, dialogs, &mut out);
                    if stmt_always_returns(&if_s.consequent) && !mutated_state_vars.is_empty() {
                        let guard_ev = self.lines.ev(if_s.test.span());
                        for (var, mut_ev) in &mutated_state_vars {
                            if !expr_is_sole_var_guard(&if_s.test, var) {
                                out.push(IrStmt::Emit(Effect {
                                    op: EffectOp::StateChange,
                                    target: format!("pattern:mutate_before_guard:{stem}:{var}"),
                                    reversible: Reversibility::No,
                                    timing: crate::schema::Timing::immediate(),
                                    evidence: vec![mut_ev.clone(), guard_ev.clone()],
                                    scope: Scope::Session,
                                    detail: Some(format!(
                                        "'{var}' mutated before early-return guard"
                                    )),
                                    expires: None,
                                }));
                            }
                        }
                    }
                    if self.lower_if(if_s, rest, depth, visited, dialogs, &mut out) {
                        // `rest` was already lowered and appended by `lower_if` (O(N), avoids O(2^N) re-probing).
                        break;
                    }
                }
                _ => {}
            }

            // Inspect newly emitted statements for state mutations, reads deduplication,
            // and memory-before-disk `fs.writeFileSync` desyncs.
            let mut new_writes: Vec<(String, String)> = Vec::new();
            let mut write_file_sync_ev: Option<String> = None;
            let mut write_idx = before_len;
            for read_idx in before_len..out.len() {
                let drop_dup_read = if let IrStmt::Emit(e) = &out[read_idx] {
                    if e.op == EffectOp::StateChange
                        && let Some(detail) = &e.detail
                        && let Some(var) = detail.strip_prefix("read ")
                    {
                        !seen_reads.insert(var.to_string())
                    } else {
                        false
                    }
                } else {
                    false
                };
                if drop_dup_read {
                    continue;
                }
                if let IrStmt::Emit(e) = &out[read_idx] {
                    if e.op == EffectOp::StateChange
                        && let Some(var) = e.target.strip_prefix(&state_prefix)
                        && e.detail
                            .as_deref()
                            .is_some_and(|d| d.starts_with("write ") || d.starts_with("clear "))
                    {
                        let ev = e.evidence.first().cloned().unwrap_or_default();
                        new_writes.push((var.to_string(), ev));
                    }
                    if e.detail
                        .as_deref()
                        .is_some_and(|d| d.starts_with("fs.writeFile"))
                        && write_file_sync_ev.is_none()
                    {
                        write_file_sync_ev = e.evidence.first().cloned();
                    }
                }
                if write_idx != read_idx {
                    out.swap(write_idx, read_idx);
                }
                write_idx += 1;
            }
            out.truncate(write_idx);

            if let Some(fs_ev) = write_file_sync_ev {
                for (var, mut_ev) in &mutated_state_vars {
                    out.push(IrStmt::Emit(Effect {
                        op: EffectOp::StateChange,
                        target: format!("pattern:mutate_before_guard:{stem}:{var}"),
                        reversible: Reversibility::No,
                        timing: crate::schema::Timing::immediate(),
                        evidence: vec![mut_ev.clone(), fs_ev.clone()],
                        scope: Scope::Session,
                        detail: Some(format!(
                            "'{var}' mutated in memory before fallible fs.writeFileSync"
                        )),
                        expires: None,
                    }));
                }
            }

            for (var, ev) in new_writes {
                if !mutated_state_vars.iter().any(|(v, _)| v == &var) {
                    mutated_state_vars.push((var, ev));
                }
            }
        }
        out
    }

    fn lower_if(
        &self,
        if_s: &'a oxc_ast::ast::IfStatement<'a>,
        rest: &'a [Statement<'a>],
        depth: usize,
        visited: &mut BTreeSet<String>,
        dialogs: &mut Vec<PendingDialog>,
        out: &mut Vec<IrStmt>,
    ) -> bool {
        let ev = self.lines.ev(if_s.test.span());
        let raw = self.lines.snippet(if_s.test.span()).to_string();
        let then_returns = stmt_always_returns(&if_s.consequent);

        // 1. Direct dialog call inside `if (...)` or reference to a pending dialog variable
        if let Some((kind, d_ev, d_raw)) = self.match_dialog_call(&if_s.test) {
            let guard = match kind {
                DialogKind::Confirm => confirm_dialog_guard(d_ev, d_raw),
                DialogKind::File => file_dialog_guard(d_ev, d_raw),
            };
            out.push(guard);
            let mut inner_dialogs = Vec::new();
            out.extend(self.lower_stmt_as_vec(&if_s.consequent, depth, visited, &mut inner_dialogs));
            if let Some(alt) = &if_s.alternate {
                out.extend(self.lower_stmt_as_vec(alt, depth, visited, &mut inner_dialogs));
            }
            return false;
        }
        if let Some(idx) = find_matching_dialog_idx(&if_s.test, dialogs) {
            let dialog = dialogs[idx].clone();
            dialogs[idx].emitted = true;
            let (pred, cancel_val, accept_val) = match dialog.kind {
                DialogKind::Confirm => ("user.confirm_dialog", "cancelled", "accepted"),
                DialogKind::File => ("user.file_dialog", "cancelled", "selected"),
            };
            let is_cancel_check = test_checks_dialog_cancelled(&if_s.test, &dialog.var_names);
            if then_returns && if_s.alternate.is_none() {
                let mut inner_dialogs = Vec::new();
                let before = self.lower_stmt_as_vec(&if_s.consequent, depth, visited, &mut inner_dialogs);
                out.push(IrStmt::GuardReturn {
                    true_guard: make_guard(
                        pred,
                        json!(if is_cancel_check { cancel_val } else { accept_val }),
                        dialog.evidence,
                        Some(raw),
                    ),
                    false_guard: make_guard(
                        pred,
                        json!(if is_cancel_check { accept_val } else { cancel_val }),
                        ev,
                        None,
                    ),
                    before_return: before,
                    exit_outcome: Outcome::Noop,
                    branch_id: Some(if dialog.kind == DialogKind::Confirm {
                        "confirm_cancelled".into()
                    } else {
                        "file_dialog_cancelled".into()
                    }),
                });
            } else {
                let mut d_then = Vec::new();
                let mut d_else = Vec::new();
                let then_body = self.lower_stmt_as_vec(&if_s.consequent, depth, visited, &mut d_then);
                let else_body = if_s
                    .alternate
                    .as_ref()
                    .map(|a| self.lower_stmt_as_vec(a, depth, visited, &mut d_else))
                    .unwrap_or_default();
                let (then_val, else_val) = if is_cancel_check {
                    (cancel_val, accept_val)
                } else {
                    (accept_val, cancel_val)
                };
                out.push(IrStmt::BranchSplit {
                    then_guard: make_guard(pred, json!(then_val), dialog.evidence.clone(), Some(raw)),
                    else_guard: make_guard(pred, json!(else_val), dialog.evidence, None),
                    then_body,
                    else_body,
                });
            }
            return false;
        }

        // 2. fs.existsSync guard -> `os.path_exists`
        if let Some((negated, exists_ev)) = self.match_exists_check(&if_s.test) {
            if then_returns && if_s.alternate.is_none() {
                let mut inner_dialogs = Vec::new();
                let before = self.lower_stmt_as_vec(&if_s.consequent, depth, visited, &mut inner_dialogs);
                out.push(IrStmt::GuardReturn {
                    true_guard: make_guard("os.path_exists", json!(!negated), exists_ev.clone(), Some(raw.clone())),
                    false_guard: make_guard("os.path_exists", json!(negated), exists_ev, Some(raw)),
                    before_return: before,
                    exit_outcome: Outcome::Noop,
                    branch_id: Some(if negated { "path_missing".into() } else { "path_exists".into() }),
                });
            } else {
                let mut d_then = Vec::new();
                let mut d_else = Vec::new();
                let then_body = self.lower_stmt_as_vec(&if_s.consequent, depth, visited, &mut d_then);
                let else_body = if_s
                    .alternate
                    .as_ref()
                    .map(|a| self.lower_stmt_as_vec(a, depth, visited, &mut d_else))
                    .unwrap_or_default();
                out.push(IrStmt::BranchSplit {
                    then_guard: make_guard("os.path_exists", json!(!negated), exists_ev.clone(), Some(raw.clone())),
                    else_guard: make_guard("os.path_exists", json!(negated), exists_ev, Some(raw)),
                    then_body,
                    else_body,
                });
            }
            return false;
        }

        // 3. Unrecognized guard: emit UNKNOWN_CONDITION ONLY when around destructive mutations.
        let mut d_then = Vec::new();
        let mut d_else = Vec::new();
        let then_body = self.lower_stmt_as_vec(&if_s.consequent, depth, visited, &mut d_then);
        let else_body = if_s
            .alternate
            .as_ref()
            .map(|a| self.lower_stmt_as_vec(a, depth, visited, &mut d_else))
            .unwrap_or_default();

        let arm_destructive =
            ir_stmts_have_destructive(&then_body) || ir_stmts_have_destructive(&else_body);

        if then_returns && if_s.alternate.is_none() {
            let rest_stmts = self.lower_stmts(rest, depth, visited, dialogs);
            if ir_stmts_have_destructive(&rest_stmts) {
                out.push(IrStmt::GuardReturn {
                    true_guard: make_guard("UNKNOWN_CONDITION", json!(true), ev.clone(), Some(raw.clone())),
                    false_guard: make_guard("UNKNOWN_CONDITION", json!(false), ev, Some(raw)),
                    before_return: then_body,
                    exit_outcome: Outcome::Noop,
                    branch_id: None,
                });
            } else {
                out.extend(then_body);
            }
            out.extend(rest_stmts);
            return true;
        } else if arm_destructive {
            out.push(IrStmt::BranchSplit {
                then_guard: make_guard("UNKNOWN_CONDITION", json!(true), ev.clone(), Some(raw.clone())),
                else_guard: make_guard("UNKNOWN_CONDITION", json!(false), ev, Some(raw)),
                then_body,
                else_body,
            });
        } else {
            out.extend(then_body);
            out.extend(else_body);
        }
        false
    }

    fn lower_stmt_as_vec(
        &self,
        stmt: &'a Statement<'a>,
        depth: usize,
        visited: &mut BTreeSet<String>,
        dialogs: &mut Vec<PendingDialog>,
    ) -> Vec<IrStmt> {
        match stmt {
            Statement::BlockStatement(b) => self.lower_stmts(&b.body, depth, visited, dialogs),
            other => self.lower_stmts(std::slice::from_ref(other), depth, visited, dialogs),
        }
    }

    fn match_dialog_call(&self, expr: &Expression<'_>) -> Option<(DialogKind, String, String)> {
        let Expression::CallExpression(call) = unwrap_parens_and_await(expr) else {
            return None;
        };
        let prop = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.dialog_names, "dialog")?;
        let kind = match prop.as_str() {
            "showMessageBox" | "showMessageBoxSync" => DialogKind::Confirm,
            "showOpenDialog" | "showOpenDialogSync" | "showSaveDialog" | "showSaveDialogSync" => {
                DialogKind::File
            }
            _ => return None,
        };
        Some((
            kind,
            self.lines.ev(call.span),
            self.lines.snippet(call.span).to_string(),
        ))
    }

    fn match_exists_check(&self, expr: &Expression<'_>) -> Option<(bool, String)> {
        let u = unwrap_parens_and_await(expr);
        if let Expression::UnaryExpression(un) = u
            && matches!(un.operator, oxc_ast::ast::UnaryOperator::LogicalNot)
        {
            return self.match_exists_check(&un.argument).map(|(neg, ev)| (!neg, ev));
        }
        let Expression::CallExpression(call) = u else {
            return None;
        };
        let is_exists = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.fs_names, "fs")
            .is_some_and(|p| p == "existsSync" || p == "exists")
            || ident_name(&call.callee)
                .and_then(|n| self.aliases.fs_fn_names.get(n))
                .is_some_and(|c| c == "existsSync" || c == "exists");
        if is_exists {
            Some((false, self.lines.ev(call.span)))
        } else {
            None
        }
    }

    fn emit_module_state(&self, var: &str, op: &str, ev: String) -> IrStmt {
        let stem = module_state_stem(&self.lines.rel_path);
        IrStmt::Emit(Effect {
            op: EffectOp::StateChange,
            target: format!("state:{stem}:{var}"),
            reversible: Reversibility::Yes,
            timing: crate::schema::Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Session,
            detail: Some(format!("{op} {var}")),
            expires: None,
        })
    }

    fn lower_expr(
        &self,
        expr: &'a Expression<'a>,
        depth: usize,
        visited: &mut BTreeSet<String>,
        dialogs: &mut Vec<PendingDialog>,
        out: &mut Vec<IrStmt>,
    ) {
        let u = unwrap_parens_and_await(expr);
        match u {
            Expression::Identifier(id) => {
                let var = id.name.as_str();
                if self.aliases.module_state_vars.contains(var) {
                    out.push(self.emit_module_state(var, "read", self.lines.ev(id.span)));
                }
            }
            Expression::UnaryExpression(un) => {
                self.lower_expr(&un.argument, depth, visited, dialogs, out);
            }
            Expression::BinaryExpression(b) => {
                self.lower_expr(&b.left, depth, visited, dialogs, out);
                self.lower_expr(&b.right, depth, visited, dialogs, out);
            }
            Expression::StaticMemberExpression(m) => {
                self.lower_expr(&m.object, depth, visited, dialogs, out);
            }
            Expression::ComputedMemberExpression(m) => {
                self.lower_expr(&m.object, depth, visited, dialogs, out);
                self.lower_expr(&m.expression, depth, visited, dialogs, out);
            }
            Expression::CallExpression(call) => self.lower_call(call, depth, visited, dialogs, out),
            Expression::ChainExpression(ch) => {
                if let ChainElement::CallExpression(call) = &ch.expression {
                    self.lower_call(call, depth, visited, dialogs, out);
                }
            }
            Expression::NewExpression(ne) => {
                let ev = self.lines.ev(ne.span);
                let callee_name = ident_name(&ne.callee);
                if callee_name.is_some_and(|n| self.aliases.notification_names.contains(n)) {
                    let title = static_string_arg(ne.arguments.first())
                        .unwrap_or_else(|| "notification".into());
                    out.push(IrStmt::Emit(effect_ui_notify(
                        "notification",
                        format!("new Notification({title})"),
                        vec![ev],
                    )));
                } else if callee_name == Some("Promise")
                    && let Some(exec_arg) = ne.arguments.first().and_then(|a| a.as_expression())
                {
                    match unwrap_parens_and_await(exec_arg) {
                        Expression::ArrowFunctionExpression(f) => {
                            let mut inner_dialogs = Vec::new();
                            out.extend(self.lower_stmts(
                                &f.body.statements,
                                depth,
                                visited,
                                &mut inner_dialogs,
                            ));
                        }
                        Expression::FunctionExpression(f) => {
                            if let Some(body) = &f.body {
                                let mut inner_dialogs = Vec::new();
                                out.extend(self.lower_stmts(
                                    &body.statements,
                                    depth,
                                    visited,
                                    &mut inner_dialogs,
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            }
            Expression::ConditionalExpression(c) => {
                self.lower_expr(&c.test, depth, visited, dialogs, out);
                self.lower_expr(&c.consequent, depth, visited, dialogs, out);
                self.lower_expr(&c.alternate, depth, visited, dialogs, out);
            }
            Expression::LogicalExpression(l) => {
                self.lower_expr(&l.left, depth, visited, dialogs, out);
                self.lower_expr(&l.right, depth, visited, dialogs, out);
            }
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.lower_expr(e, depth, visited, dialogs, out);
                }
            }
            Expression::AssignmentExpression(a) => {
                if let oxc_ast::ast::AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left {
                    let var = id.name.as_str();
                    if self.aliases.module_state_vars.contains(var) {
                        let ev = self.lines.ev(a.span);
                        let op = if a.operator == oxc_ast::ast::AssignmentOperator::Assign
                            && is_clear_value(&a.right)
                        {
                            "clear"
                        } else {
                            "write"
                        };
                        out.push(self.emit_module_state(var, op, ev));
                    }
                }
                self.lower_expr(&a.right, depth, visited, dialogs, out);
            }
            _ => {}
        }
    }

    fn lower_call(
        &self,
        call: &'a CallExpression<'a>,
        depth: usize,
        visited: &mut BTreeSet<String>,
        dialogs: &mut Vec<PendingDialog>,
        out: &mut Vec<IrStmt>,
    ) {
        let ev = self.lines.ev(call.span);

        // Dialog call directly in expression statement
        if let Some(prop) = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.dialog_names, "dialog")
        {
            match prop.as_str() {
                "showMessageBox" | "showMessageBoxSync" => {
                    out.push(confirm_dialog_guard(ev, self.lines.snippet(call.span)));
                    return;
                }
                "showOpenDialog" | "showOpenDialogSync" | "showSaveDialog" | "showSaveDialogSync" => {
                    out.push(file_dialog_guard(ev, self.lines.snippet(call.span)));
                    return;
                }
                _ => {}
            }
        }

        // 1. shell.trashItem / shell.openExternal
        if let Some(prop) = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.shell_names, "shell")
        {
            match prop.as_str() {
                "trashItem" => {
                    let target = arg_path_hint(call.arguments.first(), self.lines);
                    out.push(IrStmt::Emit(effect_fs_trash(
                        &target,
                        format!("shell.trashItem({target})"),
                        vec![ev],
                    )));
                    return;
                }
                "openExternal" => {
                    let target = arg_path_hint(call.arguments.first(), self.lines);
                    out.push(IrStmt::Emit(effect_subprocess(
                        Some("open_external"),
                        format!("shell.openExternal({target})"),
                        vec![ev],
                    )));
                    return;
                }
                _ => {}
            }
        }

        // 2. fs.* / fsp.* / fsPromises.* / imported fs fn
        let fs_op = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.fs_names, "fs")
            .or_else(|| {
                ident_name(&call.callee).and_then(|n| self.aliases.fs_fn_names.get(n).cloned())
            });
        if let Some(op) = fs_op {
            match op.as_str() {
                "rm" | "rmSync" | "rmdir" | "rmdirSync" => {
                    let target = arg_path_hint(call.arguments.first(), self.lines);
                    let recursive = options_has_recursive(call.arguments.get(1));
                    let scope = if recursive {
                        Scope::Cascade
                    } else {
                        Scope::Single
                    };
                    out.push(IrStmt::Emit(effect_fs_delete(
                        &target,
                        scope,
                        format!("fs.{op}({target}{})", if recursive { ", recursive" } else { "" }),
                        vec![ev],
                    )));
                    return;
                }
                "unlink" | "unlinkSync" => {
                    let target = arg_path_hint(call.arguments.first(), self.lines);
                    out.push(IrStmt::Emit(effect_fs_delete(
                        &target,
                        Scope::Single,
                        format!("fs.{op}({target})"),
                        vec![ev],
                    )));
                    return;
                }
                "writeFile" | "writeFileSync" | "appendFile" | "appendFileSync" | "copyFile"
                | "copyFileSync" => {
                    let target = arg_path_hint(call.arguments.first(), self.lines);
                    out.push(IrStmt::Emit(effect_fs_write(
                        &target,
                        EffectOp::Update,
                        Reversibility::No,
                        format!("fs.{op}({target})"),
                        vec![ev],
                    )));
                    return;
                }
                "rename" | "renameSync" => {
                    let target = arg_path_hint(
                        call.arguments.get(1).or_else(|| call.arguments.first()),
                        self.lines,
                    );
                    let mut eff = effect_fs_write(
                        &target,
                        EffectOp::Update,
                        Reversibility::No,
                        format!("fs.{op}({target})"),
                        vec![ev],
                    );
                    eff.timing.atomicity = Some(crate::schema::Atomicity::Atomic);
                    out.push(IrStmt::Emit(eff));
                    return;
                }
                "mkdir" | "mkdirSync" => {
                    let target = arg_path_hint(call.arguments.first(), self.lines);
                    out.push(IrStmt::Emit(effect_fs_write(
                        &target,
                        EffectOp::Create,
                        Reversibility::Yes,
                        format!("fs.{op}({target})"),
                        vec![ev],
                    )));
                    return;
                }
                _ => {}
            }
        }

        // 3. electron-store: store.set(key, val)
        if let Some(m) = call.callee.as_member_expression()
            && m.static_property_name() == Some("set")
            && ident_name(unwrap_parens_and_await(m.object()))
                .is_some_and(|n| self.aliases.store_vars.contains(n))
        {
            let key = static_string_arg(call.arguments.first()).unwrap_or_else(|| "<key>".into());
            out.push(IrStmt::Emit(effect_settings_write(
                "electron_store",
                &key,
                format!("store.set('{key}')"),
                vec![ev],
            )));
            return;
        }

        // 4. child_process: exec / execSync / spawn / spawnSync / execFile / execFileSync
        let cp_op = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.cp_names, "child_process")
            .or_else(|| {
                ident_name(&call.callee).and_then(|n| self.aliases.cp_fn_names.get(n).cloned())
            });
        if let Some(op) = cp_op
            && matches!(
                op.as_str(),
                "exec" | "execSync" | "spawn" | "spawnSync" | "execFile" | "execFileSync" | "fork"
            )
        {
            let cmd = static_string_arg(call.arguments.first());
            let detail = match &cmd {
                Some(c) => format!("child_process.{op}('{c}')"),
                None => format!("child_process.{op}(<dynamic>)"),
            };
            out.push(IrStmt::Emit(effect_subprocess(cmd.as_deref(), detail, vec![ev])));
            return;
        }

        // 5. clipboard.writeText / write / writeImage
        if let Some(prop) = self
            .aliases
            .match_electron_member(&call.callee, &self.aliases.clipboard_names, "clipboard")
            && matches!(prop.as_str(), "writeText" | "write" | "writeImage" | "writeHTML")
        {
            out.push(IrStmt::Emit(effect_clipboard_write(
                format!("clipboard.{prop}()"),
                vec![ev],
            )));
            return;
        }

        // 6. BrowserWindow / app state mutations
        if let Some(m) = call.callee.as_member_expression()
            && let Some(prop) = m.static_property_name()
            && let Some(obj_name) = ident_name(unwrap_parens_and_await(m.object()))
        {
            if self.aliases.window_vars.contains(obj_name) {
                let state_key = match prop {
                    "show" => Some("window/show"),
                    "hide" => Some("window/hide"),
                    "close" => Some("window/close"),
                    "minimize" => Some("window/minimize"),
                    "maximize" => Some("window/maximize"),
                    "restore" => Some("window/restore"),
                    "destroy" => Some("window/destroy"),
                    "focus" => Some("window/focus"),
                    "moveTop" => Some("window/move_top"),
                    "loadURL" | "loadFile" => Some("window/load_url"),
                    "setBounds" => Some("window/set_bounds"),
                    "setAlwaysOnTop" => Some("window/set_always_on_top"),
                    _ => None,
                };
                if let Some(key) = state_key {
                    out.push(IrStmt::Emit(effect_ui_state(
                        key,
                        format!("{obj_name}.{prop}()"),
                        vec![ev],
                    )));
                    return;
                }
            }
            if self.aliases.app_names.contains(obj_name)
                && matches!(prop, "quit" | "exit" | "relaunch")
            {
                out.push(IrStmt::Emit(effect_ui_state(
                    format!("app/{prop}").as_str(),
                    format!("{obj_name}.{prop}()"),
                    vec![ev],
                )));
                return;
            }
            // webContents.send(...)
            if prop == "send"
                && m.object().as_member_expression().is_some_and(|inner| {
                    inner.static_property_name() == Some("webContents")
                })
            {
                let ch = static_string_arg(call.arguments.first()).unwrap_or_else(|| "dynamic".into());
                out.push(IrStmt::Emit(effect_ui_state(
                    &format!("ipc/send_{}", sanitize_action_segment(&ch)),
                    format!("webContents.send('{ch}')"),
                    vec![ev],
                )));
                return;
            }
        }

        // 6b. Top-level shared Map/Set mutations & reads (e.g. `beforeOnboarding.set/delete/clear/get/has`)
        if let Some(m) = call.callee.as_member_expression()
            && let Some(prop) = m.static_property_name()
            && matches!(prop, "set" | "delete" | "clear" | "add" | "get" | "has")
            && let Some(obj_name) = ident_name(unwrap_parens_and_await(m.object()))
            && self.aliases.module_state_vars.contains(obj_name)
        {
            let op = match prop {
                "delete" | "clear" => "clear",
                "set" | "add" => "write",
                _ => "read",
            };
            out.push(self.emit_module_state(obj_name, op, ev.clone()));
        }

        // 6c. Unsettled `setTimeout(() => { proc.kill() }, ms)` (no SIGKILL, no resolve/reject)
        if ident_name(&call.callee) == Some("setTimeout") && check_set_timeout_unsettled_kill(call) {
            let stem = module_state_stem(&self.lines.rel_path);
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: format!("pattern:unsettled_timeout_kill:{stem}"),
                reversible: Reversibility::No,
                timing: crate::schema::Timing::immediate(),
                evidence: vec![ev.clone()],
                scope: Scope::Session,
                detail: Some(
                    "setTimeout calls .kill() (SIGTERM) without settling Promise or SIGKILL escalation"
                        .into(),
                ),
                expires: None,
            }));
        }

        // 7. 1-hop (up to MAX_INLINE_DEPTH) local helper function inlining
        if depth < MAX_INLINE_DEPTH
            && let Some(callee_name) = ident_name(&call.callee)
            && let Some(body) = self.funcs.get(callee_name)
            && visited.insert(callee_name.to_string())
        {
            let mut inner_dialogs = Vec::new();
            let mut inner = self.lower_stmts(&body.statements, depth + 1, visited, &mut inner_dialogs);
            flush_pending_dialogs(&mut inner_dialogs, &mut inner);
            out.extend(inner);
            visited.remove(callee_name);
            return;
        }

        // 7b. Cross-file imported helper function inlining
        if depth < MAX_INLINE_DEPTH {
            let target_key = if let Some(callee_name) = ident_name(&call.callee) {
                self.aliases.imported_funcs.get(callee_name).cloned()
            } else if let Some(m) = call.callee.as_member_expression()
                && let Some(prop) = m.static_property_name()
                && let Some(ns) = ident_name(unwrap_parens_and_await(m.object()))
            {
                self.aliases
                    .imported_ns
                    .get(ns)
                    .map(|file| (file.clone(), prop.to_string()))
            } else {
                None
            };
            if let Some(key) = target_key
                && let Some(summary) = self.exports.exported_funcs.get(&key)
            {
                let visit_tag = format!("{}::{}", key.0, key.1);
                if visited.insert(visit_tag.clone()) {
                    out.extend(summary.clone());
                    visited.remove(&visit_tag);
                    return;
                }
            }
        }

        // Recurse into arguments (e.g. callbacks passed to `.then(...)`)
        for arg in &call.arguments {
            if let Some(e) = arg.as_expression() {
                self.lower_expr(e, depth, visited, dialogs, out);
            }
        }
    }
}

fn find_matching_dialog_idx(test: &Expression<'_>, dialogs: &[PendingDialog]) -> Option<usize> {
    for (idx, d) in dialogs.iter().enumerate().rev() {
        if d.emitted || d.var_names.is_empty() {
            continue;
        }
        if d.var_names.iter().any(|v| expr_references_ident(test, v)) {
            return Some(idx);
        }
    }
    None
}

fn expr_references_ident(expr: &Expression<'_>, name: &str) -> bool {
    match unwrap_parens_and_await(expr) {
        Expression::Identifier(id) => id.name.as_str() == name,
        Expression::StaticMemberExpression(m) => expr_references_ident(&m.object, name),
        Expression::ComputedMemberExpression(m) => expr_references_ident(&m.object, name),
        Expression::UnaryExpression(u) => expr_references_ident(&u.argument, name),
        Expression::BinaryExpression(b) => {
            expr_references_ident(&b.left, name) || expr_references_ident(&b.right, name)
        }
        Expression::LogicalExpression(l) => {
            expr_references_ident(&l.left, name) || expr_references_ident(&l.right, name)
        }
        _ => false,
    }
}

fn test_checks_dialog_cancelled(test: &Expression<'_>, var_names: &[String]) -> bool {
    match unwrap_parens_and_await(test) {
        Expression::StaticMemberExpression(m) => {
            let prop = m.property.name.as_str();
            prop == "canceled" || prop == "cancelled"
        }
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            var_names.iter().any(|v| v == name) && (name == "canceled" || name == "cancelled")
        }
        Expression::BinaryExpression(b) => {
            // `res.response === 1` / `res.response !== 0` / `res.response > 0`
            let is_response = expr_is_member_prop(&b.left, "response")
                || expr_is_member_prop(&b.right, "response");
            if is_response {
                let is_zero = expr_is_zero(&b.left) || expr_is_zero(&b.right);
                match b.operator {
                    oxc_ast::ast::BinaryOperator::StrictEquality
                    | oxc_ast::ast::BinaryOperator::Equality => return !is_zero,
                    oxc_ast::ast::BinaryOperator::StrictInequality
                    | oxc_ast::ast::BinaryOperator::Inequality => return is_zero,
                    oxc_ast::ast::BinaryOperator::GreaterThan => return is_zero,
                    _ => {}
                }
            }
            test_checks_dialog_cancelled(&b.left, var_names)
                || test_checks_dialog_cancelled(&b.right, var_names)
        }
        Expression::UnaryExpression(u)
            if matches!(u.operator, oxc_ast::ast::UnaryOperator::LogicalNot) =>
        {
            !test_checks_dialog_cancelled(&u.argument, var_names)
        }
        _ => true,
    }
}

fn expr_is_member_prop(expr: &Expression<'_>, prop: &str) -> bool {
    unwrap_parens_and_await(expr)
        .as_member_expression()
        .is_some_and(|m| m.static_property_name() == Some(prop))
        || ident_name(unwrap_parens_and_await(expr)) == Some(prop)
}

fn expr_is_zero(expr: &Expression<'_>) -> bool {
    matches!(unwrap_parens_and_await(expr), Expression::NumericLiteral(n) if n.value == 0.0)
}

fn options_has_recursive(arg: Option<&Argument<'_>>) -> bool {
    let Some(expr) = arg.and_then(|a| a.as_expression()) else {
        return false;
    };
    let Expression::ObjectExpression(obj) = unwrap_parens_and_await(expr) else {
        return false;
    };
    for prop in &obj.properties {
        if let ObjectPropertyKind::ObjectProperty(p) = prop
            && prop_key_name(&p.key).as_deref() == Some("recursive")
        {
            return lit_bool(&p.value) == Some(true);
        }
    }
    false
}

fn arg_path_hint(arg: Option<&Argument<'_>>, lines: &LineIndex) -> String {
    let Some(expr) = arg.and_then(|a| a.as_expression()) else {
        return "<path>".into();
    };
    if let Some(s) = static_string_expr(expr) {
        return s;
    }
    let snip = lines.snippet(expr.span());
    if snip.is_empty() || snip.len() > 64 {
        "<path>".into()
    } else {
        snip.to_string()
    }
}

fn is_clear_value(expr: &Expression<'_>) -> bool {
    match unwrap_parens_and_await(expr) {
        Expression::BooleanLiteral(b) => !b.value,
        Expression::NullLiteral(_) => true,
        Expression::Identifier(id) => id.name.as_str() == "undefined",
        Expression::NumericLiteral(n) => n.value == 0.0,
        Expression::StringLiteral(s) => s.value.is_empty(),
        Expression::TemplateLiteral(t) => {
            t.expressions.is_empty() && t.quasis.first().is_some_and(|q| q.value.raw.is_empty())
        }
        _ => false,
    }
}

fn expr_is_sole_var_guard(expr: &Expression<'_>, var: &str) -> bool {
    match unwrap_parens_and_await(expr) {
        Expression::Identifier(id) => id.name.as_str() == var,
        Expression::UnaryExpression(u)
            if matches!(u.operator, oxc_ast::ast::UnaryOperator::LogicalNot) =>
        {
            expr_is_sole_var_guard(&u.argument, var)
        }
        Expression::BinaryExpression(b) => {
            let left_is_var = ident_name(unwrap_parens_and_await(&b.left)) == Some(var);
            let right_is_var = ident_name(unwrap_parens_and_await(&b.right)) == Some(var);
            let left_is_lit = matches!(
                unwrap_parens_and_await(&b.left),
                Expression::BooleanLiteral(_)
                    | Expression::NullLiteral(_)
                    | Expression::NumericLiteral(_)
                    | Expression::StringLiteral(_)
            ) || ident_name(unwrap_parens_and_await(&b.left)) == Some("undefined");
            let right_is_lit = matches!(
                unwrap_parens_and_await(&b.right),
                Expression::BooleanLiteral(_)
                    | Expression::NullLiteral(_)
                    | Expression::NumericLiteral(_)
                    | Expression::StringLiteral(_)
            ) || ident_name(unwrap_parens_and_await(&b.right)) == Some("undefined");
            (left_is_var && right_is_lit) || (right_is_var && left_is_lit)
        }
        _ => false,
    }
}

fn check_set_timeout_unsettled_kill(call: &CallExpression<'_>) -> bool {
    let Some(cb) = call.arguments.first().and_then(|a| a.as_expression()) else {
        return false;
    };
    let mut has_non_sigkill = false;
    let mut has_settle = false;
    match unwrap_parens_and_await(cb) {
        Expression::ArrowFunctionExpression(f) => {
            scan_timeout_cb_stmts(&f.body.statements, &mut has_non_sigkill, &mut has_settle);
        }
        Expression::FunctionExpression(f) => {
            if let Some(body) = &f.body {
                scan_timeout_cb_stmts(&body.statements, &mut has_non_sigkill, &mut has_settle);
            }
        }
        _ => return false,
    }
    has_non_sigkill && !has_settle
}

fn scan_timeout_cb_stmts(
    stmts: &[Statement<'_>],
    has_non_sigkill: &mut bool,
    has_settle: &mut bool,
) {
    for stmt in stmts {
        match stmt {
            Statement::ExpressionStatement(es) => {
                scan_timeout_cb_expr(&es.expression, has_non_sigkill, has_settle);
            }
            Statement::VariableDeclaration(vd) => {
                for d in &vd.declarations {
                    if let Some(init) = &d.init {
                        scan_timeout_cb_expr(init, has_non_sigkill, has_settle);
                    }
                }
            }
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    scan_timeout_cb_expr(arg, has_non_sigkill, has_settle);
                }
            }
            Statement::BlockStatement(b) => {
                scan_timeout_cb_stmts(&b.body, has_non_sigkill, has_settle);
            }
            Statement::IfStatement(s) => {
                scan_timeout_cb_expr(&s.test, has_non_sigkill, has_settle);
                scan_timeout_cb_stmts(std::slice::from_ref(&s.consequent), has_non_sigkill, has_settle);
                if let Some(alt) = &s.alternate {
                    scan_timeout_cb_stmts(std::slice::from_ref(alt), has_non_sigkill, has_settle);
                }
            }
            Statement::TryStatement(t) => {
                scan_timeout_cb_stmts(&t.block.body, has_non_sigkill, has_settle);
                if let Some(h) = &t.handler {
                    scan_timeout_cb_stmts(&h.body.body, has_non_sigkill, has_settle);
                }
                if let Some(f) = &t.finalizer {
                    scan_timeout_cb_stmts(&f.body, has_non_sigkill, has_settle);
                }
            }
            _ => {}
        }
    }
}

fn scan_timeout_cb_expr(expr: &Expression<'_>, has_non_sigkill: &mut bool, has_settle: &mut bool) {
    match unwrap_parens_and_await(expr) {
        Expression::CallExpression(call) => {
            if matches!(ident_name(&call.callee), Some("resolve" | "reject")) {
                *has_settle = true;
            }
            if let Some(m) = call.callee.as_member_expression()
                && m.static_property_name() == Some("kill")
            {
                let has_sigkill = call.arguments.iter().any(|a| {
                    a.as_expression().is_some_and(|e| {
                        static_string_expr(e)
                            .is_some_and(|s| s.eq_ignore_ascii_case("SIGKILL"))
                            || ident_name(unwrap_parens_and_await(e)) == Some("SIGKILL")
                    })
                });
                if !has_sigkill {
                    *has_non_sigkill = true;
                }
            }
            if let Some(m) = call.callee.as_member_expression() {
                scan_timeout_cb_expr(m.object(), has_non_sigkill, has_settle);
            }
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    scan_timeout_cb_expr(e, has_non_sigkill, has_settle);
                }
            }
        }
        Expression::ChainExpression(ch) => {
            if let ChainElement::CallExpression(call) = &ch.expression {
                if let Some(m) = call.callee.as_member_expression()
                    && m.static_property_name() == Some("kill")
                {
                    let has_sigkill = call.arguments.iter().any(|a| {
                        a.as_expression().is_some_and(|e| {
                            static_string_expr(e)
                                .is_some_and(|s| s.eq_ignore_ascii_case("SIGKILL"))
                                || ident_name(unwrap_parens_and_await(e)) == Some("SIGKILL")
                        })
                    });
                    if !has_sigkill {
                        *has_non_sigkill = true;
                    }
                }
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        scan_timeout_cb_expr(e, has_non_sigkill, has_settle);
                    }
                }
            }
        }
        Expression::LogicalExpression(l) => {
            scan_timeout_cb_expr(&l.left, has_non_sigkill, has_settle);
            scan_timeout_cb_expr(&l.right, has_non_sigkill, has_settle);
        }
        Expression::ConditionalExpression(c) => {
            scan_timeout_cb_expr(&c.test, has_non_sigkill, has_settle);
            scan_timeout_cb_expr(&c.consequent, has_non_sigkill, has_settle);
            scan_timeout_cb_expr(&c.alternate, has_non_sigkill, has_settle);
        }
        Expression::SequenceExpression(s) => {
            for e in &s.expressions {
                scan_timeout_cb_expr(e, has_non_sigkill, has_settle);
            }
        }
        Expression::ArrowFunctionExpression(f) => {
            scan_timeout_cb_stmts(&f.body.statements, has_non_sigkill, has_settle);
        }
        Expression::FunctionExpression(f) => {
            if let Some(body) = &f.body {
                scan_timeout_cb_stmts(&body.statements, has_non_sigkill, has_settle);
            }
        }
        _ => {}
    }
}

enum OptimisticTarget {
    Channel(String),
    BridgeMethod(String, String),
    TauriCommand(String),
}

struct OptimisticHit {
    target: OptimisticTarget,
    evidence: String,
}

fn make_optimistic_no_catch_stmt(lines: &LineIndex, fn_name: &str, ev: String) -> IrStmt {
    let stem = module_state_stem(&lines.rel_path);
    let safe_fn = sanitize_action_segment(fn_name);
    IrStmt::Emit(Effect {
        op: EffectOp::StateChange,
        target: format!("pattern:optimistic_no_catch:{stem}:{safe_fn}"),
        reversible: Reversibility::No,
        timing: crate::schema::Timing::immediate(),
        evidence: vec![ev],
        scope: Scope::Session,
        detail: Some(
            "UI/store state mutated before unguarded await IPC invoke (no try/catch rollback)"
                .into(),
        ),
        expires: None,
    })
}

fn is_ui_state_setter_name(name: &str) -> bool {
    name.len() > 3
        && name.starts_with("set")
        && name.as_bytes()[3].is_ascii_uppercase()
}

fn expr_has_catch_chain(expr: &Expression<'_>) -> bool {
    let mut cur = expr;
    loop {
        match cur {
            Expression::ParenthesizedExpression(p) => cur = &p.expression,
            Expression::CallExpression(call) => {
                if let Some(m) = call.callee.as_member_expression() {
                    if m.static_property_name() == Some("catch") {
                        return true;
                    }
                    cur = m.object();
                } else {
                    return false;
                }
            }
            Expression::ChainExpression(ch) => {
                if let ChainElement::CallExpression(call) = &ch.expression
                    && let Some(m) = call.callee.as_member_expression()
                {
                    if m.static_property_name() == Some("catch") {
                        return true;
                    }
                    cur = m.object();
                } else {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_optimistic_stmts(
    stmts: &[Statement<'_>],
    lines: &LineIndex,
    aliases: &JsFileAliases,
    _fn_name: &str,
    is_tauri: bool,
    in_try: bool,
    saw_mutation: &mut bool,
    hits: &mut Vec<OptimisticHit>,
) {
    for stmt in stmts {
        match stmt {
            Statement::ExpressionStatement(es) => {
                scan_optimistic_expr(
                    &es.expression,
                    lines,
                    aliases,
                    is_tauri,
                    in_try,
                    saw_mutation,
                    hits,
                );
            }
            Statement::VariableDeclaration(vd) => {
                for d in &vd.declarations {
                    if let Some(init) = &d.init {
                        scan_optimistic_expr(
                            init,
                            lines,
                            aliases,
                            is_tauri,
                            in_try,
                            saw_mutation,
                            hits,
                        );
                    }
                }
            }
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    scan_optimistic_expr(
                        arg,
                        lines,
                        aliases,
                        is_tauri,
                        in_try,
                        saw_mutation,
                        hits,
                    );
                }
            }
            Statement::BlockStatement(b) => {
                scan_optimistic_stmts(
                    &b.body,
                    lines,
                    aliases,
                    _fn_name,
                    is_tauri,
                    in_try,
                    saw_mutation,
                    hits,
                );
            }
            Statement::IfStatement(s) => {
                scan_optimistic_expr(
                    &s.test,
                    lines,
                    aliases,
                    is_tauri,
                    in_try,
                    saw_mutation,
                    hits,
                );
                let mut then_mut = *saw_mutation;
                scan_optimistic_stmts(
                    std::slice::from_ref(&s.consequent),
                    lines,
                    aliases,
                    _fn_name,
                    is_tauri,
                    in_try,
                    &mut then_mut,
                    hits,
                );
                if let Some(alt) = &s.alternate {
                    let mut else_mut = *saw_mutation;
                    scan_optimistic_stmts(
                        std::slice::from_ref(alt),
                        lines,
                        aliases,
                        _fn_name,
                        is_tauri,
                        in_try,
                        &mut else_mut,
                        hits,
                    );
                    *saw_mutation = *saw_mutation || then_mut || else_mut;
                } else {
                    *saw_mutation = *saw_mutation || then_mut;
                }
            }
            Statement::TryStatement(t) => {
                scan_optimistic_stmts(
                    &t.block.body,
                    lines,
                    aliases,
                    _fn_name,
                    is_tauri,
                    true,
                    saw_mutation,
                    hits,
                );
                if let Some(h) = &t.handler {
                    scan_optimistic_stmts(
                        &h.body.body,
                        lines,
                        aliases,
                        _fn_name,
                        is_tauri,
                        in_try,
                        saw_mutation,
                        hits,
                    );
                }
                if let Some(f) = &t.finalizer {
                    scan_optimistic_stmts(
                        &f.body,
                        lines,
                        aliases,
                        _fn_name,
                        is_tauri,
                        in_try,
                        saw_mutation,
                        hits,
                    );
                }
            }
            _ => {}
        }
    }
}

fn scan_optimistic_expr(
    expr: &Expression<'_>,
    lines: &LineIndex,
    aliases: &JsFileAliases,
    is_tauri: bool,
    in_try: bool,
    saw_mutation: &mut bool,
    hits: &mut Vec<OptimisticHit>,
) {
    match expr {
        Expression::ParenthesizedExpression(p) => {
            scan_optimistic_expr(&p.expression, lines, aliases, is_tauri, in_try, saw_mutation, hits);
        }
        Expression::AwaitExpression(aw) => {
            let has_catch = expr_has_catch_chain(&aw.argument);
            if *saw_mutation && !in_try && !has_catch {
                let inner = unwrap_parens_and_await(&aw.argument);
                let call_opt = match inner {
                    Expression::CallExpression(c) => Some(c.as_ref()),
                    Expression::ChainExpression(ch) => match &ch.expression {
                        ChainElement::CallExpression(c) => Some(c.as_ref()),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(call) = call_opt {
                    let ev = lines.ev(call.span);
                    if is_tauri {
                        if is_tauri_invoke_callee(&call.callee, aliases)
                            && let Some(cmd) = static_string_arg(call.arguments.first())
                        {
                            hits.push(OptimisticHit {
                                target: OptimisticTarget::TauriCommand(cmd),
                                evidence: ev,
                            });
                        }
                    } else if let Some(kind) = aliases.match_electron_member(
                        &call.callee,
                        &aliases.ipc_renderer_names,
                        "ipcRenderer",
                    ) && kind == "invoke"
                        && let Some(ch) = aliases.resolve_string_arg(call.arguments.first())
                    {
                        hits.push(OptimisticHit {
                            target: OptimisticTarget::Channel(ch),
                            evidence: ev,
                        });
                    } else if let Some(m) = call.callee.as_member_expression()
                        && let Some(method) = m.static_property_name()
                        && let Some(inner_m) = unwrap_parens_and_await(m.object()).as_member_expression()
                        && let Some(api) = inner_m.static_property_name()
                        && ident_name(unwrap_parens_and_await(inner_m.object())) == Some("window")
                    {
                        hits.push(OptimisticHit {
                            target: OptimisticTarget::BridgeMethod(
                                api.to_string(),
                                method.to_string(),
                            ),
                            evidence: ev,
                        });
                    }
                }
            }
            // Don't double-report nested await unless it's not already handled; check args for mutations
            if let Expression::CallExpression(call) = unwrap_parens_and_await(&aw.argument) {
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        scan_optimistic_expr(e, lines, aliases, is_tauri, in_try, saw_mutation, hits);
                    }
                }
            }
        }
        Expression::AssignmentExpression(a) => {
            scan_optimistic_expr(&a.right, lines, aliases, is_tauri, in_try, saw_mutation, hits);
            *saw_mutation = true;
        }
        Expression::CallExpression(call) => {
            if let Some(m) = call.callee.as_member_expression()
                && m.static_property_name() == Some("set")
            {
                *saw_mutation = true;
            } else if ident_name(&call.callee).is_some_and(is_ui_state_setter_name) {
                *saw_mutation = true;
            }
            if let Some(m) = call.callee.as_member_expression() {
                scan_optimistic_expr(m.object(), lines, aliases, is_tauri, in_try, saw_mutation, hits);
            }
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    scan_optimistic_expr(e, lines, aliases, is_tauri, in_try, saw_mutation, hits);
                }
            }
        }
        Expression::LogicalExpression(l) => {
            scan_optimistic_expr(&l.left, lines, aliases, is_tauri, in_try, saw_mutation, hits);
            scan_optimistic_expr(&l.right, lines, aliases, is_tauri, in_try, saw_mutation, hits);
        }
        Expression::ConditionalExpression(c) => {
            scan_optimistic_expr(&c.test, lines, aliases, is_tauri, in_try, saw_mutation, hits);
            scan_optimistic_expr(&c.consequent, lines, aliases, is_tauri, in_try, saw_mutation, hits);
            scan_optimistic_expr(&c.alternate, lines, aliases, is_tauri, in_try, saw_mutation, hits);
        }
        Expression::SequenceExpression(s) => {
            for e in &s.expressions {
                scan_optimistic_expr(e, lines, aliases, is_tauri, in_try, saw_mutation, hits);
            }
        }
        _ => {}
    }
}

fn stmt_always_returns(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => true,
        Statement::BlockStatement(b) => b.body.last().is_some_and(stmt_always_returns),
        _ => false,
    }
}

fn ir_stmts_have_destructive(stmts: &[IrStmt]) -> bool {
    for stmt in stmts {
        match stmt {
            IrStmt::Emit(e) => {
                if is_destructive_effect(e) {
                    return true;
                }
            }
            IrStmt::BranchSplit {
                then_body,
                else_body,
                ..
            } => {
                if ir_stmts_have_destructive(then_body) || ir_stmts_have_destructive(else_body) {
                    return true;
                }
            }
            IrStmt::GuardReturn { before_return, .. } => {
                if ir_stmts_have_destructive(before_return) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn is_destructive_effect(e: &Effect) -> bool {
    matches!(e.op, EffectOp::Delete | EffectOp::UnknownEffect)
        || (matches!(e.op, EffectOp::Update)
            && (e.target.starts_with("fs:") || e.target.starts_with("config:")))
        || (matches!(e.op, EffectOp::Create) && e.target.starts_with("proc:"))
}

// ============================================================================
// Tauri Lowering
// ============================================================================

#[derive(Debug, Clone)]
struct TauriInvoke {
    evidence: String,
    context: Option<String>,
}

#[derive(Debug, Clone)]
struct TauriCommand {
    name: String,
    rel_path: String,
    evidence: String,
    body_start: usize,
    body_end: usize,
}

#[derive(Debug, Clone)]
struct RustFnDef {
    rel_path: String,
    body_start: usize,
    body_end: usize,
}

fn lower_tauri_repo(repo_root: &Path, files: &[PathBuf], ir: &mut IrProgram) -> Result<(), String> {
    let mut invokes: BTreeMap<String, Vec<TauriInvoke>> = BTreeMap::new();
    let mut optimistic_by_cmd: BTreeMap<String, Vec<IrStmt>> = BTreeMap::new();
    let mut not_mapped = Vec::new();
    let mut commands: BTreeMap<String, TauriCommand> = BTreeMap::new();
    let mut registered_handlers: BTreeSet<String> = BTreeSet::new();
    let mut rust_files_data: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut rust_fns: BTreeMap<String, RustFnDef> = BTreeMap::new();

    // 1. Scan frontend JS/TS/JSX/TSX files for `invoke("cmd")` / `invoke<T>("cmd")`
    for path in with_extensions(files, JS_EXTENSIONS) {
        if is_js_test_file(repo_root, &path) {
            continue;
        }
        let Ok(src) = fs::read_to_string(&path) else {
            continue;
        };
        if !src.contains("invoke") {
            continue;
        }
        let rel = rel_path(repo_root, &path);
        let lines = LineIndex::new(rel, src);
        let alloc = Allocator::default();
        let prog = parse_js_or_ts(&alloc, &path, &lines.source);
        let aliases = JsFileAliases::from_program(&prog);
        scan_tauri_invokes_stmts(
            &prog.body,
            &lines,
            &aliases,
            None,
            &mut invokes,
            &mut optimistic_by_cmd,
            &mut not_mapped,
        );
    }

    // 2. Scan Rust files for `#[tauri::command]`, `generate_handler![...]`, and helper fns
    let mut first_rs: Option<String> = None;
    for path in with_extensions(files, &["rs"]) {
        let Ok(src) = fs::read_to_string(&path) else {
            continue;
        };
        let rel = rel_path(repo_root, &path);
        if first_rs.is_none() {
            first_rs = Some(rel.clone());
        }
        let clean = clean_rust_comments_and_strings(&src);

        // Index all `fn <name>` bodies for 1-hop helper inlining
        for (fn_name, b_start, b_end) in find_all_rust_fn_bodies(&clean) {
            rust_fns.entry(fn_name).or_insert(RustFnDef {
                rel_path: rel.clone(),
                body_start: b_start,
                body_end: b_end,
            });
        }

        // Parse `tauri::generate_handler![...]`
        for h in find_tauri_generate_handlers(&clean) {
            registered_handlers.insert(h);
        }

        // Parse `#[tauri::command]` functions
        for cmd in find_tauri_commands(&rel, &src, &clean) {
            commands.entry(cmd.name.clone()).or_insert(cmd);
        }

        rust_files_data.insert(rel, (src, clean));
    }

    if ir.primary_source.is_empty() {
        ir.primary_source = commands
            .values()
            .next()
            .map(|c| c.rel_path.clone())
            .or(first_rs)
            .unwrap_or_else(|| "src-tauri/src/main.rs".to_string());
    }

    // 3. Link frontend invokes <-> Rust #[tauri::command]
    let mut all_cmds = BTreeSet::new();
    for k in invokes.keys() {
        all_cmds.insert(k.clone());
    }
    for k in commands.keys() {
        all_cmds.insert(k.clone());
    }

    for cmd_name in all_cmds {
        let fe_list = invokes.get(&cmd_name);
        match commands.get(&cmd_name) {
            Some(cmd) => {
                let mut triggers = Vec::new();
                if let Some(list) = fe_list {
                    for inv in list {
                        triggers.push(gui_trigger(
                            format!("tauri:{cmd_name}"),
                            "invoke",
                            Some("ipc_command"),
                            Some(&cmd_name),
                            inv.context.as_deref(),
                            vec![inv.evidence.clone()],
                        ));
                    }
                }
                let reg_ctx = if registered_handlers.contains(&cmd_name) {
                    Some("registered:generate_handler")
                } else {
                    None
                };
                triggers.push(gui_trigger(
                    format!("tauri:{cmd_name}"),
                    "command",
                    Some("ipc_command"),
                    Some(&cmd_name),
                    reg_ctx,
                    vec![cmd.evidence.clone()],
                ));

                let mut visited = BTreeSet::new();
                visited.insert(cmd_name.clone());
                let mut stmts = if let Some((raw_src, clean_src)) = rust_files_data.get(&cmd.rel_path) {
                    lower_rust_body(
                        &cmd.rel_path,
                        raw_src,
                        clean_src,
                        cmd.body_start,
                        cmd.body_end,
                        &rust_files_data,
                        &rust_fns,
                        0,
                        &mut visited,
                    )
                } else {
                    Vec::new()
                };
                if let Some(opt_stmts) = optimistic_by_cmd.get(&cmd_name) {
                    stmts.extend(opt_stmts.clone());
                }

                let action = format!("ui.tauri.{}", sanitize_action_segment(&cmd_name));
                let fn_key = format!("__tauri_cmd_{}", sanitize_action_segment(&cmd_name));
                ir.functions.insert(fn_key.clone(), stmts);
                ir.entries.insert(
                    action.clone(),
                    IrEntry {
                        action,
                        handler_name: fn_key,
                        triggers,
                    },
                );
            }
            None => {
                if let Some(list) = fe_list {
                    for inv in list {
                        not_mapped.push(NotMappedSurface {
                            surface: Surface::Ui,
                            kind: "tauri_orphan_invoke".into(),
                            selector: format!("tauri:{cmd_name}"),
                            evidence: inv.evidence.clone(),
                            reason: format!(
                                "frontend invoke('{cmd_name}') has no matching #[tauri::command] fn {cmd_name}"
                            ),
                        });
                    }
                }
            }
        }
    }

    ir.not_mapped.extend(not_mapped);
    Ok(())
}

fn check_tauri_optimistic(
    stmts: &[Statement<'_>],
    lines: &LineIndex,
    aliases: &JsFileAliases,
    fn_name: &str,
    optimistic_by_cmd: &mut BTreeMap<String, Vec<IrStmt>>,
) {
    let mut hits = Vec::new();
    let mut saw_mutation = false;
    scan_optimistic_stmts(
        stmts,
        lines,
        aliases,
        fn_name,
        true,
        false,
        &mut saw_mutation,
        &mut hits,
    );
    for hit in hits {
        if let OptimisticTarget::TauriCommand(cmd) = hit.target {
            optimistic_by_cmd
                .entry(cmd)
                .or_default()
                .push(make_optimistic_no_catch_stmt(lines, fn_name, hit.evidence));
        }
    }
}

fn scan_tauri_invokes_stmts(
    stmts: &[Statement<'_>],
    lines: &LineIndex,
    aliases: &JsFileAliases,
    context: Option<&str>,
    invokes: &mut BTreeMap<String, Vec<TauriInvoke>>,
    optimistic_by_cmd: &mut BTreeMap<String, Vec<IrStmt>>,
    not_mapped: &mut Vec<NotMappedSurface>,
) {
    for stmt in stmts {
        match stmt {
            Statement::ExpressionStatement(es) => {
                scan_tauri_invokes_expr(
                    &es.expression,
                    lines,
                    aliases,
                    context,
                    invokes,
                    optimistic_by_cmd,
                    not_mapped,
                );
            }
            Statement::VariableDeclaration(vd) => {
                for decl in &vd.declarations {
                    let next_ctx = match &decl.id {
                        BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
                        _ => context,
                    };
                    if let Some(init) = &decl.init {
                        match unwrap_parens_and_await(init) {
                            Expression::ArrowFunctionExpression(f) => {
                                check_tauri_optimistic(
                                    &f.body.statements,
                                    lines,
                                    aliases,
                                    next_ctx.unwrap_or("anonymous"),
                                    optimistic_by_cmd,
                                );
                            }
                            Expression::FunctionExpression(f) => {
                                if let Some(body) = &f.body {
                                    let name = f
                                        .id
                                        .as_ref()
                                        .map(|i| i.name.as_str())
                                        .or(next_ctx)
                                        .unwrap_or("anonymous");
                                    check_tauri_optimistic(
                                        &body.statements,
                                        lines,
                                        aliases,
                                        name,
                                        optimistic_by_cmd,
                                    );
                                }
                            }
                            _ => {}
                        }
                        scan_tauri_invokes_expr(
                            init,
                            lines,
                            aliases,
                            next_ctx,
                            invokes,
                            optimistic_by_cmd,
                            not_mapped,
                        );
                    }
                }
            }
            Statement::FunctionDeclaration(f) => {
                let next_ctx = f.id.as_ref().map(|i| i.name.as_str()).or(context);
                if let Some(body) = &f.body {
                    check_tauri_optimistic(
                        &body.statements,
                        lines,
                        aliases,
                        next_ctx.unwrap_or("anonymous"),
                        optimistic_by_cmd,
                    );
                    scan_tauri_invokes_stmts(
                        &body.statements,
                        lines,
                        aliases,
                        next_ctx,
                        invokes,
                        optimistic_by_cmd,
                        not_mapped,
                    );
                }
            }
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    scan_tauri_invokes_expr(
                        arg,
                        lines,
                        aliases,
                        context,
                        invokes,
                        optimistic_by_cmd,
                        not_mapped,
                    );
                }
            }
            Statement::BlockStatement(b) => {
                scan_tauri_invokes_stmts(
                    &b.body,
                    lines,
                    aliases,
                    context,
                    invokes,
                    optimistic_by_cmd,
                    not_mapped,
                );
            }
            Statement::IfStatement(s) => {
                scan_tauri_invokes_expr(
                    &s.test,
                    lines,
                    aliases,
                    context,
                    invokes,
                    optimistic_by_cmd,
                    not_mapped,
                );
                scan_tauri_invokes_stmts(
                    std::slice::from_ref(&s.consequent),
                    lines,
                    aliases,
                    context,
                    invokes,
                    optimistic_by_cmd,
                    not_mapped,
                );
                if let Some(alt) = &s.alternate {
                    scan_tauri_invokes_stmts(
                        std::slice::from_ref(alt),
                        lines,
                        aliases,
                        context,
                        invokes,
                        optimistic_by_cmd,
                        not_mapped,
                    );
                }
            }
            Statement::TryStatement(t) => {
                scan_tauri_invokes_stmts(
                    &t.block.body,
                    lines,
                    aliases,
                    context,
                    invokes,
                    optimistic_by_cmd,
                    not_mapped,
                );
                if let Some(h) = &t.handler {
                    scan_tauri_invokes_stmts(
                        &h.body.body,
                        lines,
                        aliases,
                        context,
                        invokes,
                        optimistic_by_cmd,
                        not_mapped,
                    );
                }
            }
            Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                oxc_ast::ast::ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    let next_ctx = f.id.as_ref().map(|i| i.name.as_str()).or(context);
                    if let Some(body) = &f.body {
                        check_tauri_optimistic(
                            &body.statements,
                            lines,
                            aliases,
                            next_ctx.unwrap_or("default"),
                            optimistic_by_cmd,
                        );
                        scan_tauri_invokes_stmts(
                            &body.statements,
                            lines,
                            aliases,
                            next_ctx,
                            invokes,
                            optimistic_by_cmd,
                            not_mapped,
                        );
                    }
                }
                other => {
                    if let Some(expr) = other.as_expression() {
                        scan_tauri_invokes_expr(
                            expr,
                            lines,
                            aliases,
                            context,
                            invokes,
                            optimistic_by_cmd,
                            not_mapped,
                        );
                    }
                }
            },
            Statement::ExportNamedDeclaration(e) => {
                if let Some(decl) = &e.declaration {
                    match decl {
                        oxc_ast::ast::Declaration::FunctionDeclaration(f) => {
                            let next_ctx = f.id.as_ref().map(|i| i.name.as_str()).or(context);
                            if let Some(body) = &f.body {
                                check_tauri_optimistic(
                                    &body.statements,
                                    lines,
                                    aliases,
                                    next_ctx.unwrap_or("anonymous"),
                                    optimistic_by_cmd,
                                );
                                scan_tauri_invokes_stmts(
                                    &body.statements,
                                    lines,
                                    aliases,
                                    next_ctx,
                                    invokes,
                                    optimistic_by_cmd,
                                    not_mapped,
                                );
                            }
                        }
                        oxc_ast::ast::Declaration::VariableDeclaration(vd) => {
                            for d in &vd.declarations {
                                let next_ctx = match &d.id {
                                    BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
                                    _ => context,
                                };
                                if let Some(init) = &d.init {
                                    match unwrap_parens_and_await(init) {
                                        Expression::ArrowFunctionExpression(f) => {
                                            check_tauri_optimistic(
                                                &f.body.statements,
                                                lines,
                                                aliases,
                                                next_ctx.unwrap_or("anonymous"),
                                                optimistic_by_cmd,
                                            );
                                        }
                                        Expression::FunctionExpression(f) => {
                                            if let Some(body) = &f.body {
                                                let name = f
                                                    .id
                                                    .as_ref()
                                                    .map(|i| i.name.as_str())
                                                    .or(next_ctx)
                                                    .unwrap_or("anonymous");
                                                check_tauri_optimistic(
                                                    &body.statements,
                                                    lines,
                                                    aliases,
                                                    name,
                                                    optimistic_by_cmd,
                                                );
                                            }
                                        }
                                        _ => {}
                                    }
                                    scan_tauri_invokes_expr(
                                        init,
                                        lines,
                                        aliases,
                                        next_ctx,
                                        invokes,
                                        optimistic_by_cmd,
                                        not_mapped,
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn scan_tauri_invokes_expr(
    expr: &Expression<'_>,
    lines: &LineIndex,
    aliases: &JsFileAliases,
    context: Option<&str>,
    invokes: &mut BTreeMap<String, Vec<TauriInvoke>>,
    optimistic_by_cmd: &mut BTreeMap<String, Vec<IrStmt>>,
    not_mapped: &mut Vec<NotMappedSurface>,
) {
    match unwrap_parens_and_await(expr) {
        Expression::CallExpression(call) => {
            if is_tauri_invoke_callee(&call.callee, aliases) {
                let ev = lines.ev(call.span);
                if let Some(cmd) = static_string_arg(call.arguments.first()) {
                    invokes.entry(cmd).or_default().push(TauriInvoke {
                        evidence: ev,
                        context: context.map(|s| s.to_string()),
                    });
                } else {
                    let raw = call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .map(|e| lines.snippet(e.span()).to_string())
                        .unwrap_or_else(|| "<dynamic>".into());
                    not_mapped.push(NotMappedSurface {
                        surface: Surface::Ui,
                        kind: "tauri_dynamic_invoke".into(),
                        selector: format!("tauri:{raw}"),
                        evidence: ev,
                        reason: "Tauri invoke() uses dynamic non-literal command name".into(),
                    });
                }
            }
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    scan_tauri_invokes_expr(
                        e,
                        lines,
                        aliases,
                        context,
                        invokes,
                        optimistic_by_cmd,
                        not_mapped,
                    );
                }
            }
        }
        Expression::ChainExpression(ch) => {
            if let ChainElement::CallExpression(call) = &ch.expression {
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        scan_tauri_invokes_expr(
                            e,
                            lines,
                            aliases,
                            context,
                            invokes,
                            optimistic_by_cmd,
                            not_mapped,
                        );
                    }
                }
            }
        }
        Expression::ArrowFunctionExpression(f) => {
            scan_tauri_invokes_stmts(
                &f.body.statements,
                lines,
                aliases,
                context,
                invokes,
                optimistic_by_cmd,
                not_mapped,
            );
        }
        Expression::FunctionExpression(f) => {
            if let Some(b) = &f.body {
                scan_tauri_invokes_stmts(
                    &b.statements,
                    lines,
                    aliases,
                    context,
                    invokes,
                    optimistic_by_cmd,
                    not_mapped,
                );
            }
        }
        Expression::ObjectExpression(obj) => {
            for prop in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop {
                    scan_tauri_invokes_expr(
                        &p.value,
                        lines,
                        aliases,
                        context,
                        invokes,
                        optimistic_by_cmd,
                        not_mapped,
                    );
                }
            }
        }
        Expression::JSXElement(el) => {
            scan_tauri_jsx_element(
                el,
                lines,
                aliases,
                context,
                invokes,
                optimistic_by_cmd,
                not_mapped,
            );
        }
        Expression::JSXFragment(frag) => {
            for child in &frag.children {
                scan_tauri_jsx_child(
                    child,
                    lines,
                    aliases,
                    context,
                    invokes,
                    optimistic_by_cmd,
                    not_mapped,
                );
            }
        }
        Expression::ConditionalExpression(c) => {
            scan_tauri_invokes_expr(
                &c.consequent,
                lines,
                aliases,
                context,
                invokes,
                optimistic_by_cmd,
                not_mapped,
            );
            scan_tauri_invokes_expr(
                &c.alternate,
                lines,
                aliases,
                context,
                invokes,
                optimistic_by_cmd,
                not_mapped,
            );
        }
        Expression::LogicalExpression(l) => {
            scan_tauri_invokes_expr(
                &l.left,
                lines,
                aliases,
                context,
                invokes,
                optimistic_by_cmd,
                not_mapped,
            );
            scan_tauri_invokes_expr(
                &l.right,
                lines,
                aliases,
                context,
                invokes,
                optimistic_by_cmd,
                not_mapped,
            );
        }
        _ => {}
    }
}

fn scan_tauri_jsx_element(
    el: &oxc_ast::ast::JSXElement<'_>,
    lines: &LineIndex,
    aliases: &JsFileAliases,
    context: Option<&str>,
    invokes: &mut BTreeMap<String, Vec<TauriInvoke>>,
    optimistic_by_cmd: &mut BTreeMap<String, Vec<IrStmt>>,
    not_mapped: &mut Vec<NotMappedSurface>,
) {
    let elem_name = match &el.opening_element.name {
        oxc_ast::ast::JSXElementName::Identifier(id) => Some(id.name.as_str()),
        _ => None,
    };
    let next_ctx = if elem_name == Some("button") {
        Some("button")
    } else {
        context
    };
    for attr in &el.opening_element.attributes {
        if let JSXAttributeItem::Attribute(a) = attr
            && let Some(JSXAttributeValue::ExpressionContainer(ec)) = &a.value
            && let JSXExpression::EmptyExpression(_) = ec.expression
        {
            continue;
        } else if let JSXAttributeItem::Attribute(a) = attr
            && let Some(JSXAttributeValue::ExpressionContainer(ec)) = &a.value
            && let Some(e) = ec.expression.as_expression()
        {
            scan_tauri_invokes_expr(
                e,
                lines,
                aliases,
                next_ctx,
                invokes,
                optimistic_by_cmd,
                not_mapped,
            );
        }
    }
    for child in &el.children {
        scan_tauri_jsx_child(
            child,
            lines,
            aliases,
            context,
            invokes,
            optimistic_by_cmd,
            not_mapped,
        );
    }
}

fn scan_tauri_jsx_child(
    child: &oxc_ast::ast::JSXChild<'_>,
    lines: &LineIndex,
    aliases: &JsFileAliases,
    context: Option<&str>,
    invokes: &mut BTreeMap<String, Vec<TauriInvoke>>,
    optimistic_by_cmd: &mut BTreeMap<String, Vec<IrStmt>>,
    not_mapped: &mut Vec<NotMappedSurface>,
) {
    match child {
        oxc_ast::ast::JSXChild::ExpressionContainer(ec) => {
            if let Some(e) = ec.expression.as_expression() {
                scan_tauri_invokes_expr(
                    e,
                    lines,
                    aliases,
                    context,
                    invokes,
                    optimistic_by_cmd,
                    not_mapped,
                );
            }
        }
        oxc_ast::ast::JSXChild::Element(sub) => {
            scan_tauri_jsx_element(
                sub,
                lines,
                aliases,
                context,
                invokes,
                optimistic_by_cmd,
                not_mapped,
            );
        }
        oxc_ast::ast::JSXChild::Fragment(sub) => {
            for c in &sub.children {
                scan_tauri_jsx_child(
                    c,
                    lines,
                    aliases,
                    context,
                    invokes,
                    optimistic_by_cmd,
                    not_mapped,
                );
            }
        }
        _ => {}
    }
}

fn is_tauri_invoke_callee(callee: &Expression<'_>, aliases: &JsFileAliases) -> bool {
    let u = unwrap_parens_and_await(callee);
    if ident_name(u) == Some("invoke") {
        return true;
    }
    if let Some(m) = u.as_member_expression()
        && m.static_property_name() == Some("invoke")
    {
        // Exclude Electron ipcRenderer.invoke(...)
        if ident_name(unwrap_parens_and_await(m.object()))
            .is_some_and(|n| aliases.ipc_renderer_names.contains(n))
        {
            return false;
        }
        let obj_text_ok = match unwrap_parens_and_await(m.object()) {
            Expression::Identifier(id) => matches!(id.name.as_str(), "core" | "tauri" | "__TAURI__"),
            Expression::StaticMemberExpression(inner) => {
                matches!(inner.property.name.as_str(), "core" | "tauri" | "__TAURI__")
            }
            _ => false,
        };
        return obj_text_ok;
    }
    false
}

fn find_tauri_generate_handlers(clean: &str) -> Vec<String> {
    let mut out = Vec::new();
    let needle = "generate_handler!";
    let mut pos = 0;
    while let Some(rel_idx) = clean[pos..].find(needle) {
        let start = pos + rel_idx + needle.len();
        let bytes = clean.as_bytes();
        let mut i = start;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'[' {
            if let Some(close) = find_matching_bracket(bytes, i) {
                let inner = &clean[i + 1..close];
                for part in inner.split(',') {
                    let item = part.trim();
                    if item.is_empty() {
                        continue;
                    }
                    let name = item.rsplit("::").next().unwrap_or(item).trim();
                    if !name.is_empty() && name.bytes().all(is_ident_continue) {
                        out.push(name.to_string());
                    }
                }
                pos = close + 1;
                continue;
            }
        }
        pos = start;
    }
    out
}

fn find_tauri_commands(rel: &str, raw_src: &str, clean: &str) -> Vec<TauriCommand> {
    let mut out = Vec::new();
    let bytes = clean.as_bytes();

    for attr_end in find_rust_tauri_command_attrs(clean) {
        let mut i = attr_end;
        // Skip whitespace and any intervening attributes (`#[allow(...)]`, etc.)
        loop {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i + 1 < bytes.len() && bytes[i] == b'#' && bytes[i + 1] == b'[' {
                if let Some(close) = find_matching_bracket(bytes, i + 1) {
                    i = close + 1;
                    continue;
                }
            }
            break;
        }

        if let Some((fn_name, fn_kw_pos, open_brace, close_brace)) = parse_rust_fn_header(clean, i) {
            out.push(TauriCommand {
                name: fn_name,
                rel_path: rel.to_string(),
                evidence: format!("{rel}:{}", byte_line(raw_src, fn_kw_pos)),
                body_start: open_brace + 1,
                body_end: close_brace,
            });
        }
    }

    out
}

fn find_all_rust_fn_bodies(clean: &str) -> Vec<(String, usize, usize)> {
    let bytes = clean.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if &bytes[i..i + 2] == b"fn"
            && (i == 0 || !is_ident_continue(bytes[i - 1]))
            && bytes[i + 2].is_ascii_whitespace()
        {
            if let Some((name, _, open_brace, close_brace)) = parse_rust_fn_from_kw(clean, i) {
                out.push((name, open_brace + 1, close_brace));
                i = open_brace + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn parse_rust_fn_header(clean: &str, mut i: usize) -> Option<(String, usize, usize, usize)> {
    let bytes = clean.as_bytes();
    // Skip optional modifiers: pub, pub(crate), async, unsafe, const
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let rest = &clean[i..];
        if rest.starts_with("pub") && rest.as_bytes().get(3).is_some_and(|&b| b.is_ascii_whitespace() || b == b'(') {
            i += 3;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'(' {
                let close = find_matching_paren(bytes, i)?;
                i = close + 1;
            }
            continue;
        }
        let matched = ["async", "unsafe", "const"]
            .into_iter()
            .find(|kw| rest.starts_with(kw) && rest.as_bytes().get(kw.len()).is_some_and(|&b| b.is_ascii_whitespace()));
        if let Some(kw) = matched {
            i += kw.len();
            continue;
        }
        break;
    }

    if clean[i..].starts_with("fn")
        && clean.as_bytes().get(i + 2).is_some_and(|&b| b.is_ascii_whitespace())
    {
        parse_rust_fn_from_kw(clean, i)
    } else {
        None
    }
}

fn parse_rust_fn_from_kw(clean: &str, fn_kw: usize) -> Option<(String, usize, usize, usize)> {
    let bytes = clean.as_bytes();
    let mut i = fn_kw + 2;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let name_start = i;
    while i < bytes.len() && is_ident_continue(bytes[i]) {
        i += 1;
    }
    if i == name_start {
        return None;
    }
    let name = clean[name_start..i].to_string();

    // Find opening `{` (skip generics, params, return type, where clause; abort on `;`)
    let mut paren_depth = 0i32;
    let mut j = i;
    while j < bytes.len() {
        match bytes[j] {
            b'(' => paren_depth += 1,
            b')' => paren_depth = (paren_depth - 1).max(0),
            b';' if paren_depth == 0 => return None,
            b'{' if paren_depth == 0 => {
                let close = find_matching_brace(bytes, j)?;
                return Some((name, fn_kw, j, close));
            }
            _ => {}
        }
        j += 1;
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn lower_rust_body(
    rel: &str,
    raw_src: &str,
    clean_src: &str,
    start: usize,
    end: usize,
    rust_files: &BTreeMap<String, (String, String)>,
    rust_fns: &BTreeMap<String, RustFnDef>,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> Vec<IrStmt> {
    let mut out = Vec::new();
    let clean_slice = &clean_src[start..end];
    let bytes = clean_slice.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        // Check `if <cond> { ... } [else { ... }]`
        if clean_slice[i..].starts_with("if")
            && clean_slice.as_bytes().get(i + 2).is_some_and(|&b| b.is_ascii_whitespace() || b == b'(')
        {
            if let Some((cond_end, brace_open, brace_close)) = parse_rust_if(bytes, i + 2) {
                let abs_cond = start + i;
                let ev = format!("{rel}:{}", byte_line(raw_src, abs_cond));
                let raw_cond = raw_src[start + i..start + cond_end].trim().to_string();
                let clean_cond = &clean_slice[i + 2..cond_end];
                let then_body = lower_rust_body(
                    rel,
                    raw_src,
                    clean_src,
                    start + brace_open + 1,
                    start + brace_close,
                    rust_files,
                    rust_fns,
                    depth,
                    visited,
                );

                // Optional `else { ... }`
                let mut after = brace_close + 1;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                let mut else_body = Vec::new();
                if clean_slice[after..].starts_with("else")
                    && clean_slice.as_bytes().get(after + 4).is_some_and(|&b| b.is_ascii_whitespace() || b == b'{')
                {
                    let mut e = after + 4;
                    while e < bytes.len() && bytes[e].is_ascii_whitespace() {
                        e += 1;
                    }
                    if e < bytes.len() && bytes[e] == b'{' {
                        if let Some(ec) = find_matching_brace(bytes, e) {
                            else_body = lower_rust_body(
                                rel,
                                raw_src,
                                clean_src,
                                start + e + 1,
                                start + ec,
                                rust_files,
                                rust_fns,
                                depth,
                                visited,
                            );
                            after = ec + 1;
                        }
                    }
                }

                let then_clean = &clean_slice[brace_open + 1..brace_close];
                let then_returns = then_clean.contains("return");
                if clean_cond.contains(".exists(") {
                    let negated = clean_cond.trim_start().starts_with('!');
                    if then_returns && else_body.is_empty() {
                        out.push(bool_guard_exit(
                            "os.path_exists",
                            !negated,
                            ev,
                            raw_cond,
                            Some(if negated { "path_missing" } else { "path_exists" }),
                        ));
                    } else {
                        out.push(IrStmt::BranchSplit {
                            then_guard: make_guard("os.path_exists", json!(!negated), ev.clone(), Some(raw_cond.clone())),
                            else_guard: make_guard("os.path_exists", json!(negated), ev, Some(raw_cond)),
                            then_body,
                            else_body,
                        });
                    }
                } else if ir_stmts_have_destructive(&then_body) || ir_stmts_have_destructive(&else_body) {
                    out.push(IrStmt::BranchSplit {
                        then_guard: make_guard("UNKNOWN_CONDITION", json!(true), ev.clone(), Some(raw_cond.clone())),
                        else_guard: make_guard("UNKNOWN_CONDITION", json!(false), ev, Some(raw_cond)),
                        then_body,
                        else_body,
                    });
                } else if then_returns && else_body.is_empty() {
                    // Check if rest of body has destructive mutations
                    let rest_probe = lower_rust_body(
                        rel,
                        raw_src,
                        clean_src,
                        start + after,
                        end,
                        rust_files,
                        rust_fns,
                        depth,
                        &mut visited.clone(),
                    );
                    if ir_stmts_have_destructive(&rest_probe) {
                        out.push(IrStmt::GuardReturn {
                            true_guard: make_guard("UNKNOWN_CONDITION", json!(true), ev.clone(), Some(raw_cond.clone())),
                            false_guard: make_guard("UNKNOWN_CONDITION", json!(false), ev, Some(raw_cond)),
                            before_return: then_body,
                            exit_outcome: Outcome::Noop,
                            branch_id: None,
                        });
                    } else {
                        out.extend(then_body);
                    }
                } else {
                    out.extend(then_body);
                    out.extend(else_body);
                }

                i = after;
                continue;
            }
        }

        // Scan one statement (up to `;` at paren/brace depth 0, or end of block)
        let stmt_start = i;
        let mut p_depth = 0i32;
        let mut b_depth = 0i32;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => p_depth += 1,
                b')' => p_depth = (p_depth - 1).max(0),
                b'{' => b_depth += 1,
                b'}' => b_depth = (b_depth - 1).max(0),
                b';' if p_depth == 0 && b_depth == 0 => {
                    i += 1;
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        let abs_start = start + stmt_start;
        let abs_end = start + i;
        let clean_stmt = &clean_src[abs_start..abs_end];
        let raw_stmt = &raw_src[abs_start..abs_end];

        lower_rust_stmt(
            rel,
            raw_src,
            abs_start,
            clean_stmt,
            raw_stmt,
            rust_files,
            rust_fns,
            depth,
            visited,
            &mut out,
        );
    }

    out
}

fn parse_rust_if(bytes: &[u8], start: usize) -> Option<(usize, usize, usize)> {
    let mut i = start;
    let mut p_depth = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => p_depth += 1,
            b')' => p_depth = (p_depth - 1).max(0),
            b'{' if p_depth == 0 => {
                let close = find_matching_brace(bytes, i)?;
                return Some((i, i, close));
            }
            b';' if p_depth == 0 => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn lower_rust_stmt(
    rel: &str,
    raw_src: &str,
    abs_start: usize,
    clean_stmt: &str,
    raw_stmt: &str,
    rust_files: &BTreeMap<String, (String, String)>,
    rust_fns: &BTreeMap<String, RustFnDef>,
    depth: usize,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<IrStmt>,
) {
    let compact: String = clean_stmt.chars().filter(|c| !c.is_whitespace()).collect();
    let ev = format!("{rel}:{}", byte_line(raw_src, abs_start));

    // File chooser dialogs (Tauri / rfd)
    if compact.contains("rfd::FileDialog")
        || compact.contains("FileDialog::new(")
        || compact.contains(".dialog().file(")
    {
        out.push(file_dialog_guard(ev, raw_stmt.trim()));
        return;
    }

    // trash::delete / trash::delete_all
    if compact.contains("trash::delete_all(") || compact.contains("trash::delete(") {
        let hint = extract_rust_first_arg_hint(raw_stmt, "delete").unwrap_or_else(|| "<path>".into());
        out.push(IrStmt::Emit(effect_fs_trash(
            &hint,
            format!("trash::delete({hint})"),
            vec![ev],
        )));
        return;
    }

    // std::fs::remove_dir_all / fs::remove_dir_all / remove_dir_all
    if compact.contains("remove_dir_all(") {
        let hint =
            extract_rust_first_arg_hint(raw_stmt, "remove_dir_all").unwrap_or_else(|| "<path>".into());
        out.push(IrStmt::Emit(effect_fs_delete(
            &hint,
            Scope::Cascade,
            format!("fs::remove_dir_all({hint})"),
            vec![ev],
        )));
        return;
    }

    // std::fs::remove_file / remove_dir
    if compact.contains("remove_file(") || compact.contains("remove_dir(") {
        let fn_name = if compact.contains("remove_file(") {
            "remove_file"
        } else {
            "remove_dir"
        };
        let hint = extract_rust_first_arg_hint(raw_stmt, fn_name).unwrap_or_else(|| "<path>".into());
        out.push(IrStmt::Emit(effect_fs_delete(
            &hint,
            Scope::Single,
            format!("fs::{fn_name}({hint})"),
            vec![ev],
        )));
        return;
    }

    // std::fs::write / rename / copy / create_dir / create_dir_all
    for (needle, op, rev) in [
        ("fs::write(", EffectOp::Update, Reversibility::No),
        ("fs::rename(", EffectOp::Update, Reversibility::No),
        ("fs::copy(", EffectOp::Update, Reversibility::No),
        ("fs::create_dir_all(", EffectOp::Create, Reversibility::Yes),
        ("fs::create_dir(", EffectOp::Create, Reversibility::Yes),
    ] {
        if compact.contains(needle) {
            let fn_name = needle.trim_start_matches("fs::").trim_end_matches('(');
            let hint =
                extract_rust_first_arg_hint(raw_stmt, fn_name).unwrap_or_else(|| "<path>".into());
            out.push(IrStmt::Emit(effect_fs_write(
                &hint,
                op,
                rev,
                format!("fs::{fn_name}({hint})"),
                vec![ev],
            )));
            return;
        }
    }

    // opener::open / open::that / tauri_plugin_opener
    if compact.contains("opener::open(")
        || compact.contains("open::that(")
        || compact.contains("open_url(")
        || compact.contains("open_path(")
    {
        out.push(IrStmt::Emit(effect_subprocess(
            Some("open_external"),
            raw_stmt.trim(),
            vec![ev],
        )));
        return;
    }

    // std::process::Command::new / Command::new
    if compact.contains("Command::new(") {
        let cmd = extract_rust_string_arg_after(raw_stmt, "Command::new(");
        let detail = match &cmd {
            Some(c) => format!("Command::new(\"{c}\")"),
            None => "Command::new(<dynamic>)".into(),
        };
        out.push(IrStmt::Emit(effect_subprocess(cmd.as_deref(), detail, vec![ev])));
        return;
    }

    // Notification::new
    if compact.contains("Notification::new(") {
        out.push(IrStmt::Emit(effect_ui_notify(
            "notification",
            "Notification::new()",
            vec![ev],
        )));
        return;
    }

    // Window / app state changes
    for (needle, suffix) in [
        (".close(", "window/close"),
        (".show(", "window/show"),
        (".hide(", "window/hide"),
        (".minimize(", "window/minimize"),
        (".maximize(", "window/maximize"),
        (".emit(", "ipc/emit"),
        (".exit(", "app/exit"),
    ] {
        if compact.contains(needle) {
            out.push(IrStmt::Emit(effect_ui_state(
                suffix,
                format!("tauri {}", needle.trim_end_matches('(')),
                vec![ev],
            )));
            return;
        }
    }

    // 1-hop helper inlining for Rust calls
    if depth < MAX_INLINE_DEPTH {
        for callee in extract_rust_call_names(clean_stmt) {
            if let Some(def) = rust_fns.get(&callee)
                && visited.insert(callee.clone())
            {
                if let Some((f_raw, f_clean)) = rust_files.get(&def.rel_path) {
                    out.extend(lower_rust_body(
                        &def.rel_path,
                        f_raw,
                        f_clean,
                        def.body_start,
                        def.body_end,
                        rust_files,
                        rust_fns,
                        depth + 1,
                        visited,
                    ));
                }
                visited.remove(&callee);
            }
        }
    }
}

fn extract_rust_string_arg_after(raw: &str, needle: &str) -> Option<String> {
    let idx = raw.find(needle)?;
    let after = raw[idx + needle.len()..].trim_start();
    if let Some(rest) = after.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    None
}

fn extract_rust_first_arg_hint(raw: &str, fn_name: &str) -> Option<String> {
    let needle = format!("{fn_name}(");
    let idx = raw.find(&needle)?;
    let after = raw[idx + needle.len()..].trim_start();
    if let Some(rest) = after.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    let end = after.find([',', ')'])?;
    let arg = after[..end].trim().trim_start_matches('&');
    if arg.is_empty() || arg.len() > 64 {
        None
    } else {
        Some(arg.to_string())
    }
}

fn extract_rust_call_names(clean_stmt: &str) -> Vec<String> {
    let bytes = clean_stmt.as_bytes();
    let mut names = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && is_ident_continue(bytes[i]) {
                i += 1;
            }
            let name = &clean_stmt[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len()
                && bytes[j] == b'('
                && (start == 0 || bytes[start - 1] != b'.')
                && !matches!(
                    name,
                    "if" | "else" | "match" | "while" | "for" | "return" | "Ok" | "Err" | "Some"
                        | "None" | "let" | "mut"
                )
            {
                names.push(name.to_string());
            }
            continue;
        }
        i += 1;
    }
    names
}
