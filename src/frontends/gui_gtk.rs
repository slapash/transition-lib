//! Swappable GTK3/GTK4/Libadwaita native GUI frontend (pure Rust, zero execution).
//!
//! Statically lowers GTK/Libadwaita UI declarations and callbacks into `IrProgram`:
//! - GtkBuilder `.ui` XML (`<interface>`, `<object>`, `<template>`, `<property>`, `<signal>`, `<menu>`)
//! - Blueprint `.blp` (`Gtk.*`, `Adw.*`, `label`, `action-name`, `clicked => $handler()`)
//! - C bindings (`GActionEntry`, `gtk_widget_class_install_action`, `g_signal_connect*`)
//! - Rust (`gtk-rs`) bindings (`gio::SimpleAction::new`, `connect_clicked`, `connect_activate`)
//! - Python (PyGObject) bindings (`Gtk.Button`, `Gio.SimpleAction.new`, `.connect(...)`)
//! - Handler body lowering with 1-hop helper and async dialog callback inlining.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::frontend::{LanguageFrontend, default_sources, lower_default};
use crate::frontends::gui_common::{
    bool_guard_exit, gui_candidates, confirm_dialog_guard, effect_clipboard_write,
    effect_dbus_call, effect_fs_delete, effect_fs_trash, effect_fs_write, effect_settings_write,
    effect_subprocess, effect_ui_notify, effect_ui_state, extract_brace_body,
    extract_python_indent_body, file_dialog_guard, gui_trigger, make_guard, rel_path,
    sanitize_action_segment, strip_c_style_comments,
};
use crate::ir::{IrEntry, IrProgram, IrStmt};
use crate::schema::{
    Effect, EffectOp, NotMappedSurface, Outcome, Reversibility, Scope, Surface, Trigger,
};

pub struct GuiGtkFrontend;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodeLang {
    C,
    Rust,
    Python,
}

#[derive(Debug, Clone)]
struct UiTriggerDecl {
    selector: String,
    event: String,
    role: String,
    label: Option<String>,
    context: Option<String>,
    action_name: Option<String>,
    handler_name: Option<String>,
    evidence: String,
    from_declarative: bool,
    kind: &'static str,
}

#[derive(Debug, Clone)]
struct ActionBinding {
    action_name: String,
    handler_name: String,
    evidence: String,
}

#[derive(Debug, Clone)]
struct FuncDef {
    name: String,
    lang: CodeLang,
    rel: String,
    /// 1-indexed source lines (original text stripped of comments, preserving line numbers).
    lines: Vec<(usize, String)>,
}

#[derive(Debug, Clone)]
struct WidgetMeta {
    role: String,
    label: Option<String>,
    action_name: Option<String>,
    context: Option<String>,
}

impl LanguageFrontend for GuiGtkFrontend {
    fn id(&self) -> &'static str {
        "gui-gtk"
    }

    fn language(&self) -> &'static str {
        "gtk-gui"
    }

    fn source_candidates(&self, repo_root: &Path) -> Vec<PathBuf> {
        gui_candidates(repo_root, &["ui", "blp", "c", "h", "rs", "py"])
    }

    fn supports(&self, root: &Path) -> bool {
        self.supports_sources(root, &default_sources(self.source_candidates(root)))
    }

    fn lower(&self, root: &Path) -> Result<IrProgram, String> {
        lower_default(self, root)
    }

    fn supports_sources(&self, _repo_root: &Path, files: &[PathBuf]) -> bool {
        for path in files {
            let Ok(src) = fs::read_to_string(path) else {
                continue;
            };
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let matched = match ext.as_str() {
                "ui" => is_gtk_ui_xml(&src),
                "blp" => is_gtk_blueprint(&src),
                "c" | "h" => is_gtk_c_source(&src),
                "rs" => is_gtk_rust_source(&src),
                "py" => is_gtk_python_source(&src),
                _ => false,
            };
            if matched {
                return true;
            }
        }
        false
    }

    fn lower_sources(&self, repo_root: &Path, files: &[PathBuf]) -> Result<IrProgram, String> {
        let mut decl_triggers: Vec<UiTriggerDecl> = Vec::new();
        let mut prog_triggers: Vec<UiTriggerDecl> = Vec::new();
        let mut action_bindings: BTreeMap<String, Vec<ActionBinding>> = BTreeMap::new();
        let mut functions: BTreeMap<String, FuncDef> = BTreeMap::new();
        let mut primary_source = String::new();
        let mut global_dbus_vars: BTreeMap<String, String> = BTreeMap::new();
        let mut global_settings_vars: BTreeSet<String> = BTreeSet::new();

        for path in files {
            let Ok(src) = fs::read_to_string(path) else {
                continue;
            };
            let rel = rel_path(repo_root, path);
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();

            match ext.as_str() {
                "ui" if is_gtk_ui_xml(&src) => {
                    if primary_source.is_empty() {
                        primary_source = rel.clone();
                    }
                    parse_gtk_ui_xml(&rel, &src, &mut decl_triggers);
                }
                "blp" if is_gtk_blueprint(&src) => {
                    if primary_source.is_empty() {
                        primary_source = rel.clone();
                    }
                    parse_gtk_blueprint(&rel, &src, &mut decl_triggers);
                }
                "c" | "h" => {
                    if primary_source.is_empty() && is_gtk_c_source(&src) {
                        primary_source = rel.clone();
                    }
                    let stripped = strip_c_style_comments(&src);
                    let orig_lines: Vec<&str> = src.lines().collect();
                    let stripped_lines: Vec<&str> = stripped.lines().collect();
                    extract_c_functions(&rel, &stripped_lines, &orig_lines, &mut functions);
                    extract_c_bindings(
                        &rel,
                        &stripped_lines,
                        &orig_lines,
                        &mut action_bindings,
                        &mut prog_triggers,
                        &mut global_dbus_vars,
                        &mut global_settings_vars,
                    );
                }
                "rs" => {
                    if primary_source.is_empty() && is_gtk_rust_source(&src) {
                        primary_source = rel.clone();
                    }
                    let stripped = strip_c_style_comments(&src);
                    let orig_lines: Vec<&str> = src.lines().collect();
                    let stripped_lines: Vec<&str> = stripped.lines().collect();
                    extract_rust_functions(&rel, &stripped_lines, &orig_lines, &mut functions);
                    extract_rust_bindings(
                        &rel,
                        &stripped_lines,
                        &orig_lines,
                        &mut action_bindings,
                        &mut prog_triggers,
                        &mut functions,
                    );
                }
                "py" => {
                    if primary_source.is_empty() && is_gtk_python_source(&src) {
                        primary_source = rel.clone();
                    }
                    let stripped = strip_python_comments(&src);
                    let orig_lines: Vec<&str> = src.lines().collect();
                    let stripped_lines: Vec<&str> = stripped.lines().collect();
                    extract_python_functions(&rel, &stripped_lines, &orig_lines, &mut functions);
                    extract_python_bindings(
                        &rel,
                        &stripped_lines,
                        &orig_lines,
                        &mut action_bindings,
                        &mut prog_triggers,
                        &mut global_dbus_vars,
                        &mut global_settings_vars,
                    );
                }
                _ => {}
            }
        }

        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: Vec::new(),
            primary_source,
        };

        // Group resolved triggers by handler name so declarative + programmatic bindings merge cleanly.
        let mut handler_triggers: BTreeMap<String, Vec<UiTriggerDecl>> = BTreeMap::new();
        let mut handler_action_id: BTreeMap<String, String> = BTreeMap::new();
        let mut linked_actions: BTreeSet<String> = BTreeSet::new();
        let mut not_mapped: Vec<NotMappedSurface> = Vec::new();

        // 1. Declarative triggers (.ui / .blp)
        for decl in &decl_triggers {
            if let Some(h) = &decl.handler_name {
                if functions.contains_key(h) {
                    handler_triggers
                        .entry(h.clone())
                        .or_default()
                        .push(decl.clone());
                    let seg = if !decl.selector.is_empty() {
                        sanitize_action_segment(&decl.selector)
                    } else {
                        sanitize_action_segment(h)
                    };
                    handler_action_id
                        .entry(h.clone())
                        .or_insert_with(|| format!("ui.{seg}"));
                } else {
                    not_mapped.push(NotMappedSurface {
                        surface: Surface::Ui,
                        kind: decl.kind.to_string(),
                        selector: decl.selector.clone(),
                        evidence: decl.evidence.clone(),
                        reason: format!("GTK signal handler '{h}' could not be resolved statically"),
                    });
                }
            } else if let Some(act) = &decl.action_name {
                if let Some(binding) = resolve_action_binding(act, &action_bindings) {
                    if functions.contains_key(&binding.handler_name) {
                        linked_actions.insert(binding.action_name.clone());
                        linked_actions.insert(act.clone());
                        if let Some((_, short)) = act.split_once('.') {
                            linked_actions.insert(short.to_string());
                        }
                        handler_triggers
                            .entry(binding.handler_name.clone())
                            .or_default()
                            .push(decl.clone());
                        handler_action_id
                            .entry(binding.handler_name.clone())
                            .or_insert_with(|| format!("ui.{}", sanitize_action_segment(act)));
                    } else {
                        not_mapped.push(NotMappedSurface {
                            surface: Surface::Ui,
                            kind: "gtk_action".to_string(),
                            selector: act.clone(),
                            evidence: decl.evidence.clone(),
                            reason: format!(
                                "GTK action '{act}' binds handler '{}' which could not be resolved statically",
                                binding.handler_name
                            ),
                        });
                    }
                } else {
                    not_mapped.push(NotMappedSurface {
                        surface: Surface::Ui,
                        kind: "gtk_action".to_string(),
                        selector: act.clone(),
                        evidence: decl.evidence.clone(),
                        reason: format!("GTK action '{act}' has no matching action handler binding"),
                    });
                }
            }
        }

        // 2. Programmatic triggers (C g_signal_connect, Rust connect_*, Python .connect)
        for pt in &prog_triggers {
            if let Some(h) = &pt.handler_name {
                if functions.contains_key(h) {
                    handler_triggers
                        .entry(h.clone())
                        .or_default()
                        .push(pt.clone());
                    let seg = if let Some(act) = &pt.action_name {
                        sanitize_action_segment(act)
                    } else if !pt.selector.is_empty() {
                        sanitize_action_segment(&pt.selector)
                    } else {
                        sanitize_action_segment(h)
                    };
                    handler_action_id
                        .entry(h.clone())
                        .or_insert_with(|| format!("ui.{seg}"));
                } else {
                    not_mapped.push(NotMappedSurface {
                        surface: Surface::Ui,
                        kind: pt.kind.to_string(),
                        selector: pt.selector.clone(),
                        evidence: pt.evidence.clone(),
                        reason: format!("GTK callback '{h}' could not be resolved statically"),
                    });
                }
            }
        }

        // 3. Unlinked GActionEntry / install_action / SimpleAction bindings
        for bindings in action_bindings.values() {
            for b in bindings {
                let short = b
                    .action_name
                    .split_once('.')
                    .map(|(_, s)| s)
                    .unwrap_or(&b.action_name);
                if linked_actions.contains(&b.action_name) || linked_actions.contains(short) {
                    continue;
                }
                linked_actions.insert(b.action_name.clone());
                linked_actions.insert(short.to_string());
                if functions.contains_key(&b.handler_name) {
                    if !handler_triggers.contains_key(&b.handler_name) {
                        handler_triggers
                            .entry(b.handler_name.clone())
                            .or_default()
                            .push(UiTriggerDecl {
                                selector: b.action_name.clone(),
                                event: "activate".to_string(),
                                role: "menuitem".to_string(),
                                label: Some(short.replace(['_', '-'], " ")),
                                context: None,
                                action_name: Some(b.action_name.clone()),
                                handler_name: Some(b.handler_name.clone()),
                                evidence: b.evidence.clone(),
                                from_declarative: false,
                                kind: "gtk_action",
                            });
                        handler_action_id
                            .entry(b.handler_name.clone())
                            .or_insert_with(|| {
                                format!("ui.{}", sanitize_action_segment(&b.action_name))
                            });
                    }
                } else {
                    not_mapped.push(NotMappedSurface {
                        surface: Surface::Ui,
                        kind: "gtk_action".to_string(),
                        selector: b.action_name.clone(),
                        evidence: b.evidence.clone(),
                        reason: format!(
                            "GTK action '{}' binds handler '{}' which could not be resolved statically",
                            b.action_name, b.handler_name
                        ),
                    });
                }
            }
        }

        // Ensure deterministic unique action IDs and lower each handler body.
        let mut used_action_ids: BTreeSet<String> = BTreeSet::new();
        for (handler_name, decls) in handler_triggers {
            let base_id = handler_action_id
                .get(&handler_name)
                .cloned()
                .unwrap_or_else(|| format!("ui.{}", sanitize_action_segment(&handler_name)));
            let action_id = if used_action_ids.insert(base_id.clone()) {
                base_id
            } else {
                let alt = format!("{base_id}_{}", sanitize_action_segment(&handler_name));
                if used_action_ids.insert(alt.clone()) {
                    alt
                } else {
                    let mut n = 2;
                    loop {
                        let cand = format!("{alt}_{n}");
                        if used_action_ids.insert(cand.clone()) {
                            break cand;
                        }
                        n += 1;
                    }
                }
            };

            let triggers = build_deduped_triggers(decls);
            ir.entries.insert(
                action_id.clone(),
                IrEntry {
                    action: action_id,
                    handler_name: handler_name.clone(),
                    triggers,
                },
            );

            if let Some(func) = functions.get(&handler_name) {
                let mut visited = BTreeSet::new();
                visited.insert(handler_name.clone());
                let stmts = lower_function_body(
                    func,
                    &functions,
                    &global_dbus_vars,
                    &global_settings_vars,
                    0,
                    false,
                    &mut visited,
                );
                ir.functions.insert(handler_name, stmts);
            }
        }

        // Deduplicate and deterministically sort not_mapped surfaces.
        let mut seen_nm: BTreeSet<(String, String, String)> = BTreeSet::new();
        not_mapped.retain(|nm| {
            seen_nm.insert((nm.evidence.clone(), nm.selector.clone(), nm.kind.clone()))
        });
        not_mapped.sort_by(|a, b| {
            a.evidence
                .cmp(&b.evidence)
                .then(a.selector.cmp(&b.selector))
                .then(a.kind.cmp(&b.kind))
        });
        ir.not_mapped = not_mapped;

        Ok(ir)
    }
}

// ---------------------------------------------------------------------------
// Detection (`supports`) with comment + string literal masking
// ---------------------------------------------------------------------------

fn is_gtk_ui_xml(src: &str) -> bool {
    let masked = strip_xml_comments(src);
    if !masked.contains("<interface") {
        return false;
    }
    // Reject Qt Designer files (<ui version="4.0">)
    if masked.contains("<ui version=") && !masked.contains("class=\"Gtk") && !masked.contains("class=\"Adw") {
        return false;
    }
    masked.contains("class=\"Gtk")
        || masked.contains("class='Gtk")
        || masked.contains("class=\"Adw")
        || masked.contains("class='Adw")
        || masked.contains("lib=\"gtk")
        || masked.contains("lib='gtk")
        || masked.contains("lib=\"libadwaita")
        || masked.contains("lib='libadwaita")
}

fn is_gtk_blueprint(src: &str) -> bool {
    let masked = mask_c_comments_and_strings(src);
    contains_ident_prefix(&masked, "Gtk.") || contains_ident_prefix(&masked, "Adw.")
}

fn is_gtk_c_source(src: &str) -> bool {
    let no_comments = strip_c_style_comments(src);
    for line in no_comments.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            let after_hash = trimmed[1..].trim_start();
            if let Some(rest) = after_hash.strip_prefix("include") {
                let inc = rest.trim();
                if inc.starts_with("<gtk/gtk.h>")
                    || inc.starts_with("<adwaita.h>")
                    || inc.starts_with("<gtk4/gtk/gtk.h>")
                    || inc.starts_with("<libadwaita-1/adwaita.h>")
                    || inc.starts_with("\"gtk/gtk.h\"")
                    || inc.starts_with("\"adwaita.h\"")
                {
                    return true;
                }
            }
        }
    }
    let masked = mask_c_comments_and_strings(src);
    contains_word(&masked, "GActionEntry") || contains_word(&masked, "gtk_widget_class_install_action")
}

fn is_gtk_rust_source(src: &str) -> bool {
    let masked = mask_rust_comments_and_strings(src);
    contains_ident_prefix(&masked, "gtk4::")
        || contains_ident_prefix(&masked, "gtk::")
        || contains_ident_prefix(&masked, "libadwaita::")
        || contains_ident_prefix(&masked, "adw::")
}

fn is_gtk_python_source(src: &str) -> bool {
    let masked = mask_python_comments_and_strings(src);
    if !masked.contains("gi.repository") {
        return false;
    }
    // Check import statements referencing gi.repository alongside Gtk or Adw.
    let mut in_gi_import = false;
    let mut paren_depth: i32 = 0;
    for line in masked.lines() {
        let trimmed = line.trim();
        if trimmed.contains("gi.repository")
            && (trimmed.starts_with("from ") || trimmed.starts_with("import "))
        {
            if contains_word(trimmed, "Gtk") || contains_word(trimmed, "Adw") {
                return true;
            }
            if trimmed.contains('(') && !trimmed.contains(')') {
                in_gi_import = true;
                paren_depth = trimmed.matches('(').count() as i32
                    - trimmed.matches(')').count() as i32;
            }
        } else if in_gi_import {
            if contains_word(trimmed, "Gtk") || contains_word(trimmed, "Adw") {
                return true;
            }
            paren_depth += trimmed.matches('(').count() as i32;
            paren_depth -= trimmed.matches(')').count() as i32;
            if paren_depth <= 0 {
                in_gi_import = false;
            }
        }
    }
    false
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let wb = word.as_bytes();
    let hb = haystack.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || !is_ident_char(hb[abs - 1]);
        let right = abs + wb.len();
        let right_ok = right == hb.len() || !is_ident_char(hb[right]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn contains_ident_prefix(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let left_ok = abs == 0 || !is_ident_char(hb[abs - 1]);
        if left_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn strip_xml_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"<!--") {
            out.extend_from_slice(b"    ");
            i += 4;
            while i < bytes.len() {
                if bytes[i..].starts_with(b"-->") {
                    out.extend_from_slice(b"   ");
                    i += 3;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

fn mask_c_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.extend_from_slice(b"  ");
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.extend_from_slice(b"  ");
                    i += 2;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(b' ');
                    out.push(if bytes[i + 1] == b'\n' { b'\n' } else { b' ' });
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    out.push(b' ');
                    i += 1;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

fn mask_rust_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Line comment
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            out.extend_from_slice(b"  ");
            i += 2;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                } else {
                    out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
            }
            continue;
        }
        // Raw string r"..." / r#"..."# / br#"..."#
        let is_raw = (bytes[i] == b'r'
            && (i == 0 || !is_ident_char(bytes[i - 1]))
            && i + 1 < bytes.len()
            && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#'))
            || (bytes[i] == b'b'
                && i + 2 < bytes.len()
                && bytes[i + 1] == b'r'
                && (i == 0 || !is_ident_char(bytes[i - 1]))
                && (bytes[i + 2] == b'"' || bytes[i + 2] == b'#'));
        if is_raw {
            let start_hashes = if bytes[i] == b'b' {
                out.extend_from_slice(b"  ");
                i += 2;
                i
            } else {
                out.push(b' ');
                i += 1;
                i
            };
            let mut hashes = 0usize;
            while i < bytes.len() && bytes[i] == b'#' {
                hashes += 1;
                out.push(b' ');
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                out.push(b' ');
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && i + 1 + matched < bytes.len()
                            && bytes[i + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            out.push(b' ');
                            for _ in 0..hashes {
                                out.push(b' ');
                            }
                            i += 1 + hashes;
                            break;
                        }
                    }
                    out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
                continue;
            } else {
                // Not actually a raw string (unlikely); rewind not needed since already spaced
                let _ = start_hashes;
                continue;
            }
        }
        // Regular string literal
        if bytes[i] == b'"' {
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(b' ');
                    out.push(if bytes[i + 1] == b'\n' { b'\n' } else { b' ' });
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    out.push(b' ');
                    i += 1;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        // Char literal (avoid confusing lifetimes like `'a`)
        if bytes[i] == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                out.extend_from_slice(b"   ");
                i += 3;
                continue;
            }
            if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                out.extend_from_slice(b"    ");
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

fn strip_python_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Triple-quoted string
        if (bytes[i] == b'"' || bytes[i] == b'\'')
            && i + 2 < bytes.len()
            && bytes[i + 1] == bytes[i]
            && bytes[i + 2] == bytes[i]
        {
            let q = bytes[i];
            out.extend_from_slice(&[q, q, q]);
            i += 3;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i]);
                    out.push(bytes[i + 1]);
                    i += 2;
                    continue;
                }
                if bytes[i] == q && i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q {
                    out.extend_from_slice(&[q, q, q]);
                    i += 3;
                    break;
                }
                out.push(bytes[i]);
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            out.push(q);
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i]);
                    out.push(bytes[i + 1]);
                    i += 2;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
                if bytes[i - 1] == q {
                    break;
                }
            }
            continue;
        }
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

fn mask_python_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if (bytes[i] == b'"' || bytes[i] == b'\'')
            && i + 2 < bytes.len()
            && bytes[i + 1] == bytes[i]
            && bytes[i + 2] == bytes[i]
        {
            let q = bytes[i];
            out.extend_from_slice(b"   ");
            i += 3;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(b' ');
                    out.push(if bytes[i + 1] == b'\n' { b'\n' } else { b' ' });
                    i += 2;
                    continue;
                }
                if bytes[i] == q && i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q {
                    out.extend_from_slice(b"   ");
                    i += 3;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(b' ');
                    out.push(if bytes[i + 1] == b'\n' { b'\n' } else { b' ' });
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    out.push(b' ');
                    i += 1;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

// ---------------------------------------------------------------------------
// GtkBuilder `.ui` XML parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct XmlObjectFrame {
    class: String,
    id: Option<String>,
    label: Option<String>,
    title: Option<String>,
    tooltip: Option<String>,
    action_name: Option<String>,
    signals: Vec<(String, String, usize)>,
    line: usize,
    is_context: bool,
}

#[derive(Debug, Clone)]
struct XmlMenuItem {
    label: Option<String>,
    action: Option<String>,
    line: usize,
}

fn parse_gtk_ui_xml(rel: &str, src: &str, out: &mut Vec<UiTriggerDecl>) {
    let clean = strip_xml_comments(src);
    let mut obj_stack: Vec<XmlObjectFrame> = Vec::new();
    let mut menu_item: Option<XmlMenuItem> = None;
    let mut in_menu = false;

    let bytes = clean.as_bytes();
    let mut i = 0;
    let mut line = 1usize;

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let tag_start_line = line;
        let tag_start = i;
        let mut in_q: Option<u8> = None;
        i += 1;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\n' {
                line += 1;
            }
            if let Some(q) = in_q {
                if b == q {
                    in_q = None;
                }
            } else if b == b'"' || b == b'\'' {
                in_q = Some(b);
            } else if b == b'>' {
                i += 1;
                break;
            }
            i += 1;
        }
        let raw_tag = &clean[tag_start..i.min(clean.len())];
        let inner = raw_tag
            .trim_start_matches('<')
            .trim_end_matches('>')
            .trim();
        if inner.is_empty() || inner.starts_with('?') || inner.starts_with('!') {
            continue;
        }
        let is_closing = inner.starts_with('/');
        let is_self_closing = inner.ends_with('/');
        let body = inner
            .trim_start_matches('/')
            .trim_end_matches('/')
            .trim();
        let tag_name = body
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap_or("");

        match (tag_name, is_closing) {
            ("menu", false) => {
                in_menu = true;
            }
            ("menu", true) => {
                in_menu = false;
            }
            ("item", false) if in_menu => {
                menu_item = Some(XmlMenuItem {
                    label: None,
                    action: None,
                    line: tag_start_line,
                });
            }
            ("item", true) if in_menu => {
                if let Some(item) = menu_item.take() {
                    if let Some(act) = item.action {
                        let ctx = current_xml_context(&obj_stack);
                        out.push(UiTriggerDecl {
                            selector: act.clone(),
                            event: "activate".to_string(),
                            role: "menuitem".to_string(),
                            label: item.label,
                            context: ctx,
                            action_name: Some(act),
                            handler_name: None,
                            evidence: format!("{rel}:{}", item.line),
                            from_declarative: true,
                            kind: "gtk_action",
                        });
                    }
                }
            }
            ("attribute", false) if menu_item.is_some() => {
                let name = xml_attr(body, "name");
                let text = read_xml_text_until_close(&clean, &mut i, &mut line, "attribute");
                if let Some(item) = menu_item.as_mut() {
                    match name.as_deref() {
                        Some("label") if !text.is_empty() => item.label = Some(text),
                        Some("action") if !text.is_empty() => item.action = Some(text),
                        _ => {}
                    }
                }
            }
            ("object", false) | ("template", false) => {
                let class = xml_attr(body, "class").unwrap_or_default();
                let id = xml_attr(body, "id").or_else(|| {
                    if tag_name == "template" {
                        Some(class.clone())
                    } else {
                        None
                    }
                });
                let is_ctx = is_gtk_context_class(&class) || tag_name == "template";
                let frame = XmlObjectFrame {
                    class,
                    id,
                    label: None,
                    title: None,
                    tooltip: None,
                    action_name: None,
                    signals: Vec::new(),
                    line: tag_start_line,
                    is_context: is_ctx,
                };
                if is_self_closing {
                    flush_xml_object(rel, frame, &obj_stack, out);
                } else {
                    obj_stack.push(frame);
                }
            }
            ("object", true) | ("template", true) => {
                if let Some(frame) = obj_stack.pop() {
                    flush_xml_object(rel, frame, &obj_stack, out);
                }
            }
            ("property", false) if !is_self_closing => {
                let name = xml_attr(body, "name");
                let text = read_xml_text_until_close(&clean, &mut i, &mut line, "property");
                if let Some(frame) = obj_stack.last_mut() {
                    if !text.is_empty() {
                        match name.as_deref() {
                            Some("label") => frame.label = Some(text),
                            Some("title") => frame.title = Some(text),
                            Some("tooltip-text") => frame.tooltip = Some(text),
                            Some("action-name") => frame.action_name = Some(text),
                            _ => {}
                        }
                    }
                }
            }
            ("signal", false) => {
                let sig_name = xml_attr(body, "name");
                let handler = xml_attr(body, "handler");
                if let (Some(sig), Some(h)) = (sig_name, handler) {
                    if let Some(frame) = obj_stack.last_mut() {
                        frame.signals.push((sig, h, tag_start_line));
                    }
                }
            }
            _ => {}
        }
    }

    while let Some(frame) = obj_stack.pop() {
        flush_xml_object(rel, frame, &obj_stack, out);
    }
}

fn read_xml_text_until_close(
    src: &str,
    i: &mut usize,
    line: &mut usize,
    tag_name: &str,
) -> String {
    let bytes = src.as_bytes();
    let start = *i;
    let close_pat = format!("</{tag_name}");
    while *i < bytes.len() {
        if bytes[*i] == b'\n' {
            *line += 1;
        }
        if bytes[*i] == b'<' && src[*i..].starts_with(&close_pat) {
            let text = src[start..*i].trim().to_string();
            // Advance past closing tag '>'
            while *i < bytes.len() {
                if bytes[*i] == b'\n' {
                    *line += 1;
                }
                if bytes[*i] == b'>' {
                    *i += 1;
                    break;
                }
                *i += 1;
            }
            return decode_xml_entities(&text);
        }
        *i += 1;
    }
    decode_xml_entities(src[start..].trim())
}

fn xml_attr(tag_body: &str, attr_name: &str) -> Option<String> {
    let bytes = tag_body.as_bytes();
    let needle = attr_name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(needle) {
            let left_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
            let mut j = i + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if left_ok && j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    j += 1;
                    let val_start = j;
                    while j < bytes.len() && bytes[j] != q {
                        j += 1;
                    }
                    return Some(decode_xml_entities(&tag_body[val_start..j]));
                }
            }
        }
        i += 1;
    }
    None
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn is_gtk_context_class(class: &str) -> bool {
    let short = class.rsplit('.').next().unwrap_or(class);
    short.ends_with("Window") || short.ends_with("Dialog") || short == "AdwApplicationWindow"
}

fn current_xml_context(stack: &[XmlObjectFrame]) -> Option<String> {
    stack
        .iter()
        .rev()
        .find(|f| f.is_context)
        .map(|f| f.id.clone().unwrap_or_else(|| f.class.clone()))
}

fn flush_xml_object(
    rel: &str,
    frame: XmlObjectFrame,
    enclosing_stack: &[XmlObjectFrame],
    out: &mut Vec<UiTriggerDecl>,
) {
    let label = frame
        .label
        .or(frame.title)
        .or(frame.tooltip);
    let role = normalize_gtk_role(&frame.class);
    let ctx = current_xml_context(enclosing_stack);
    let base_selector = frame
        .id
        .clone()
        .or_else(|| frame.action_name.clone())
        .or_else(|| label.as_deref().map(sanitize_action_segment))
        .unwrap_or_else(|| frame.class.clone());

    if !frame.signals.is_empty() {
        for (sig, handler, sig_line) in frame.signals {
            out.push(UiTriggerDecl {
                selector: base_selector.clone(),
                event: sig,
                role: role.to_string(),
                label: label.clone(),
                context: ctx.clone(),
                action_name: frame.action_name.clone(),
                handler_name: Some(handler),
                evidence: format!("{rel}:{sig_line}"),
                from_declarative: true,
                kind: "gtk_signal_handler",
            });
        }
    } else if let Some(act) = frame.action_name {
        let ev = default_event_for_role(role);
        let selector = frame.id.unwrap_or_else(|| act.clone());
        out.push(UiTriggerDecl {
            selector,
            event: ev.to_string(),
            role: role.to_string(),
            label,
            context: ctx,
            action_name: Some(act),
            handler_name: None,
            evidence: format!("{rel}:{}", frame.line),
            from_declarative: true,
            kind: "gtk_action",
        });
    }
}

fn normalize_gtk_role(class: &str) -> &'static str {
    let short = class.rsplit('.').next().unwrap_or(class);
    match short {
        "GtkButton" | "Button" | "GtkToggleButton" | "ToggleButton" | "GtkLinkButton"
        | "LinkButton" | "AdwSplitButton" | "SplitButton" | "AdwButtonContent" => "button",
        "AdwActionRow" | "ActionRow" | "AdwExpanderRow" | "ExpanderRow" | "GtkMenuButton"
        | "MenuButton" | "item" => "menuitem",
        "GtkCheckButton" | "CheckButton" => "checkbox",
        "GtkSwitch" | "Switch" | "AdwSwitchRow" | "SwitchRow" => "switch",
        "GtkDialog" | "Dialog" | "AdwAlertDialog" | "AlertDialog" | "GtkAlertDialog"
        | "GtkMessageDialog" | "MessageDialog" | "AdwMessageDialog" | "GtkFileDialog"
        | "FileDialog" | "GtkFileChooserDialog" | "FileChooserDialog" => "dialog",
        "GtkEntry" | "Entry" | "GtkTextView" | "TextView" | "GtkSearchEntry" | "SearchEntry"
        | "AdwEntryRow" | "EntryRow" | "AdwPasswordEntryRow" | "GtkPasswordEntry" => "textbox",
        _ => "button",
    }
}

fn default_event_for_role(role: &str) -> &'static str {
    match role {
        "switch" | "checkbox" => "toggled",
        "menuitem" => "activate",
        _ => "clicked",
    }
}

// ---------------------------------------------------------------------------
// Blueprint `.blp` parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct BlpFrame {
    class: String,
    id: Option<String>,
    label: Option<String>,
    title: Option<String>,
    tooltip: Option<String>,
    action_name: Option<String>,
    signals: Vec<(String, String, usize)>,
    line: usize,
    is_context: bool,
    depth: usize,
}

fn parse_gtk_blueprint(rel: &str, src: &str, out: &mut Vec<UiTriggerDecl>) {
    let stripped = strip_c_style_comments(src);
    let mut stack: Vec<BlpFrame> = Vec::new();
    let mut depth = 0usize;

    for (idx, line) in stripped.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // menu item shorthand: item (_("Label"), "win.action")
        if trimmed.starts_with("item") && trimmed.contains('(') && trimmed.contains(')') {
            let lits = extract_string_literals(trimmed);
            if lits.len() >= 2 {
                let ctx = stack
                    .iter()
                    .rev()
                    .find(|f| f.is_context)
                    .map(|f| f.id.clone().unwrap_or_else(|| f.class.clone()));
                out.push(UiTriggerDecl {
                    selector: lits[1].clone(),
                    event: "activate".to_string(),
                    role: "menuitem".to_string(),
                    label: Some(lits[0].clone()),
                    context: ctx,
                    action_name: Some(lits[1].clone()),
                    handler_name: None,
                    evidence: format!("{rel}:{line_no}"),
                    from_declarative: true,
                    kind: "gtk_action",
                });
            }
        }

        // Object open: `Gtk.Button id {` or `template $Win : Adw.ApplicationWindow {`
        if trimmed.contains('{') {
            let before_brace = trimmed.split('{').next().unwrap_or("").trim();
            if let Some((class, id)) = parse_blp_header(before_brace) {
                let is_ctx = is_gtk_context_class(&class) || before_brace.starts_with("template ");
                depth += 1;
                stack.push(BlpFrame {
                    class,
                    id,
                    label: None,
                    title: None,
                    tooltip: None,
                    action_name: None,
                    signals: Vec::new(),
                    line: line_no,
                    is_context: is_ctx,
                    depth,
                });
            } else {
                depth += trimmed.matches('{').count();
            }
            if trimmed.contains('}') {
                parse_blp_properties_in_line(trimmed, line_no, stack.last_mut());
                let closes = trimmed.matches('}').count();
                for _ in 0..closes {
                    if stack.last().is_some_and(|f| f.depth == depth) {
                        if let Some(frame) = stack.pop() {
                            flush_blp_frame(rel, frame, &stack, out);
                        }
                    }
                    depth = depth.saturating_sub(1);
                }
            }
            continue;
        }

        parse_blp_properties_in_line(trimmed, line_no, stack.last_mut());

        if trimmed.contains('}') {
            let closes = trimmed.matches('}').count();
            for _ in 0..closes {
                if stack.last().is_some_and(|f| f.depth == depth) {
                    if let Some(frame) = stack.pop() {
                        flush_blp_frame(rel, frame, &stack, out);
                    }
                }
                depth = depth.saturating_sub(1);
            }
        }
    }

    while let Some(frame) = stack.pop() {
        flush_blp_frame(rel, frame, &stack, out);
    }
}

fn parse_blp_header(header: &str) -> Option<(String, Option<String>)> {
    if let Some(rest) = header.strip_prefix("template ") {
        let mut parts = rest.split(':');
        let tmpl_name = parts.next()?.trim().trim_start_matches('$').to_string();
        let parent = parts
            .next()
            .map(|p| p.trim().to_string())
            .unwrap_or_else(|| tmpl_name.clone());
        return Some((parent, Some(tmpl_name)));
    }
    let tokens: Vec<&str> = header.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let first = tokens[0];
    if first.starts_with("Gtk.") || first.starts_with("Adw.") {
        let id = tokens
            .get(1)
            .copied()
            .filter(|t| t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .map(|s| s.to_string());
        return Some((first.to_string(), id));
    }
    None
}

fn parse_blp_properties_in_line(trimmed: &str, line_no: usize, frame: Option<&mut BlpFrame>) {
    let Some(frame) = frame else {
        return;
    };
    // Property assignment: `label: _("...");` / `action-name: "win.trash";`
    for stmt in trimmed.split(';') {
        let s = stmt.trim();
        if s.is_empty() {
            continue;
        }
        if let Some((sig, rhs)) = s.split_once("=>") {
            let sig_name = sig.trim().to_string();
            let rhs_trim = rhs.trim();
            if let Some(after_dollar) = rhs_trim.strip_prefix('$') {
                let handler = take_ident(after_dollar);
                if !handler.is_empty() {
                    frame.signals.push((sig_name, handler, line_no));
                }
            }
            continue;
        }
        if let Some((prop, val)) = s.split_once(':') {
            let key = prop.trim();
            let val_lits = extract_string_literals(val);
            if let Some(first_lit) = val_lits.into_iter().last() {
                match key {
                    "label" => frame.label = Some(first_lit),
                    "title" => frame.title = Some(first_lit),
                    "tooltip-text" => frame.tooltip = Some(first_lit),
                    "action-name" => frame.action_name = Some(first_lit),
                    _ => {}
                }
            }
        }
    }
}

fn flush_blp_frame(
    rel: &str,
    frame: BlpFrame,
    enclosing: &[BlpFrame],
    out: &mut Vec<UiTriggerDecl>,
) {
    let label = frame.label.or(frame.title).or(frame.tooltip);
    let role = normalize_gtk_role(&frame.class);
    let ctx = enclosing
        .iter()
        .rev()
        .find(|f| f.is_context)
        .map(|f| f.id.clone().unwrap_or_else(|| f.class.clone()));
    let base_selector = frame
        .id
        .clone()
        .or_else(|| frame.action_name.clone())
        .or_else(|| label.as_deref().map(sanitize_action_segment))
        .unwrap_or_else(|| frame.class.clone());

    if !frame.signals.is_empty() {
        for (sig, handler, sig_line) in frame.signals {
            out.push(UiTriggerDecl {
                selector: base_selector.clone(),
                event: sig,
                role: role.to_string(),
                label: label.clone(),
                context: ctx.clone(),
                action_name: frame.action_name.clone(),
                handler_name: Some(handler),
                evidence: format!("{rel}:{sig_line}"),
                from_declarative: true,
                kind: "gtk_signal_handler",
            });
        }
    } else if let Some(act) = frame.action_name {
        out.push(UiTriggerDecl {
            selector: frame.id.unwrap_or_else(|| act.clone()),
            event: default_event_for_role(role).to_string(),
            role: role.to_string(),
            label,
            context: ctx,
            action_name: Some(act),
            handler_name: None,
            evidence: format!("{rel}:{}", frame.line),
            from_declarative: true,
            kind: "gtk_action",
        });
    }
}

// ---------------------------------------------------------------------------
// Function extraction (C, Rust, Python)
// ---------------------------------------------------------------------------

fn extract_c_functions(
    rel: &str,
    stripped_lines: &[&str],
    orig_lines: &[&str],
    out: &mut BTreeMap<String, FuncDef>,
) {
    let mut i = 0;
    while i < stripped_lines.len() {
        let line = stripped_lines[i].trim();
        // Skip preprocessor, struct/enum/GActionEntry tables, control keywords.
        if line.starts_with('#')
            || line.is_empty()
            || line.starts_with("typedef ")
            || line.starts_with("struct ")
            || line.starts_with("enum ")
            || line.contains("GActionEntry")
            || line.contains('=')
        {
            i += 1;
            continue;
        }
        // Look for `ident(...)` followed by `{` on this line or next line (and not ending in `;`).
        if let Some(name) = parse_c_func_header(stripped_lines, i) {
            if let Some((open_idx, close_idx)) = extract_brace_body(stripped_lines, i) {
                let mut body = Vec::new();
                for idx in (open_idx + 1)..close_idx {
                    let s = stripped_lines
                        .get(idx)
                        .copied()
                        .unwrap_or_else(|| orig_lines.get(idx).copied().unwrap_or(""));
                    body.push((idx + 1, s.to_string()));
                }
                out.insert(
                    name.clone(),
                    FuncDef {
                        name,
                        lang: CodeLang::C,
                        rel: rel.to_string(),
                        lines: body,
                    },
                );
                i = close_idx + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn parse_c_func_header(lines: &[&str], idx: usize) -> Option<String> {
    let line = lines[idx];
    let trimmed = line.trim();
    if trimmed.ends_with(';') || trimmed.starts_with('}') {
        return None;
    }
    // Require leading non-indented top-level declaration
    if line.starts_with(' ') || line.starts_with('\t') {
        return None;
    }
    let paren = trimmed.find('(')?;
    let before = trimmed[..paren].trim();
    let name = before
        .split(|c: char| c.is_whitespace() || c == '*')
        .filter(|s| !s.is_empty())
        .next_back()?;
    if matches!(
        name,
        "if" | "for" | "while" | "switch" | "else" | "do" | "return" | "sizeof" | "G_DEFINE_TYPE"
    ) || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || name.starts_with(|c: char| c.is_ascii_digit())
    {
        return None;
    }
    // Confirm the signature eventually has `{` before `;`.
    let mut joined = String::new();
    for j in idx..(idx + 6).min(lines.len()) {
        let t = lines[j].trim();
        joined.push(' ');
        joined.push_str(t);
        if t.contains('{') {
            return Some(name.to_string());
        }
        if t.contains(';') {
            return None;
        }
    }
    None
}

fn extract_rust_functions(
    rel: &str,
    stripped_lines: &[&str],
    orig_lines: &[&str],
    out: &mut BTreeMap<String, FuncDef>,
) {
    let mut i = 0;
    while i < stripped_lines.len() {
        let trimmed = stripped_lines[i].trim();
        if let Some(name) = parse_rust_fn_name(trimmed) {
            if let Some((open_idx, close_idx)) = extract_brace_body(stripped_lines, i) {
                let mut body = Vec::new();
                for idx in (open_idx + 1)..close_idx {
                    let s = stripped_lines
                        .get(idx)
                        .copied()
                        .unwrap_or_else(|| orig_lines.get(idx).copied().unwrap_or(""));
                    body.push((idx + 1, s.to_string()));
                }
                out.insert(
                    name.clone(),
                    FuncDef {
                        name,
                        lang: CodeLang::Rust,
                        rel: rel.to_string(),
                        lines: body,
                    },
                );
                i = close_idx + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn parse_rust_fn_name(trimmed: &str) -> Option<String> {
    let idx = trimmed.find("fn ")?;
    let prefix = trimmed[..idx].trim();
    // Allow empty, pub, pub(crate), async, const, etc.
    if !prefix.is_empty()
        && !prefix.split_whitespace().all(|tok| {
            tok == "pub"
                || tok.starts_with("pub(")
                || tok == "async"
                || tok == "const"
                || tok == "extern"
        })
    {
        return None;
    }
    let after = trimmed[idx + 3..].trim_start();
    let name = take_ident(after);
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn extract_python_functions(
    rel: &str,
    stripped_lines: &[&str],
    orig_lines: &[&str],
    out: &mut BTreeMap<String, FuncDef>,
) {
    let mut i = 0;
    while i < stripped_lines.len() {
        let trimmed = stripped_lines[i].trim();
        let rest = trimmed
            .strip_prefix("async def ")
            .or_else(|| trimmed.strip_prefix("def "));
        if let Some(after) = rest {
            let name = take_ident(after);
            if !name.is_empty() {
                let (def_idx, end_idx) = extract_python_indent_body(stripped_lines, i);
                let mut body = Vec::new();
                for idx in (def_idx + 1)..=end_idx {
                    let s = stripped_lines
                        .get(idx)
                        .copied()
                        .unwrap_or_else(|| orig_lines.get(idx).copied().unwrap_or(""));
                    body.push((idx + 1, s.to_string()));
                }
                out.insert(
                    name.clone(),
                    FuncDef {
                        name,
                        lang: CodeLang::Python,
                        rel: rel.to_string(),
                        lines: body,
                    },
                );
            }
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Programmatic binding extraction (C, Rust, Python)
// ---------------------------------------------------------------------------

fn extract_c_bindings(
    rel: &str,
    stripped_lines: &[&str],
    _orig_lines: &[&str],
    action_bindings: &mut BTreeMap<String, Vec<ActionBinding>>,
    prog_triggers: &mut Vec<UiTriggerDecl>,
    dbus_vars: &mut BTreeMap<String, String>,
    settings_vars: &mut BTreeSet<String>,
) {
    let mut i = 0;
    while i < stripped_lines.len() {
        let line = stripped_lines[i];
        let trimmed = line.trim();
        let line_no = i + 1;

        // Track GSettings variable assignments
        if trimmed.contains("g_settings_new") {
            if let Some(var) = lhs_var_name(trimmed) {
                settings_vars.insert(var);
            }
        }
        // Track GDBusProxy variable assignments
        if trimmed.contains("g_dbus_proxy_new") {
            let lits = extract_string_literals(trimmed);
            if let Some(iface) = lits.iter().find(|s| s.contains('.')) {
                if let Some(var) = lhs_var_name(trimmed) {
                    dbus_vars.insert(var, iface.clone());
                }
            }
        }

        // GActionEntry table
        if trimmed.contains("GActionEntry") && trimmed.contains('{') {
            if let Some((open_idx, close_idx)) = extract_brace_body(stripped_lines, i) {
                for j in open_idx..=close_idx {
                    let entry_line = stripped_lines[j];
                    if let Some(pos) = entry_line.find('{') {
                        // Skip the outer array opening brace on open_idx if no string literal follows on same line
                        let slice = &entry_line[pos + 1..];
                        if let Some(end) = slice.find('}') {
                            let inner = &slice[..end];
                            if let Some((act_name, handler)) = parse_gaction_entry(inner) {
                                record_action_binding(
                                    action_bindings,
                                    &act_name,
                                    &handler,
                                    format!("{rel}:{}", j + 1),
                                );
                            }
                        } else if j > open_idx {
                            if let Some((act_name, handler)) = parse_gaction_entry(slice) {
                                record_action_binding(
                                    action_bindings,
                                    &act_name,
                                    &handler,
                                    format!("{rel}:{}", j + 1),
                                );
                            }
                        }
                    }
                }
                i = close_idx + 1;
                continue;
            }
        }

        // gtk_widget_class_install_action(widget_class, "win.delete", NULL, handler_fn)
        if trimmed.contains("gtk_widget_class_install_action") {
            let call = collect_call_args_str(stripped_lines, i);
            let lits = extract_string_literals(&call);
            if let Some(act_name) = lits.first() {
                if let Some(args) = extract_paren_args(&call, "gtk_widget_class_install_action") {
                    let parts = split_top_level_commas(&args);
                    if let Some(h_raw) = parts.get(3) {
                        let handler = clean_c_callback_name(h_raw);
                        if !handler.is_empty() && handler != "NULL" {
                            record_action_binding(
                                action_bindings,
                                act_name,
                                &handler,
                                format!("{rel}:{line_no}"),
                            );
                        }
                    }
                }
            }
        }

        // g_signal_connect*(widget, "clicked", G_CALLBACK(handler_fn), ...)
        if trimmed.contains("g_signal_connect") && trimmed.contains("G_CALLBACK") {
            let call = collect_call_args_str(stripped_lines, i);
            if let Some(args) = extract_g_signal_connect_args(&call) {
                let parts = split_top_level_commas(&args);
                if parts.len() >= 3 {
                    let widget = clean_c_expr_ident(parts[0]);
                    let event = extract_string_literals(parts[1])
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| "clicked".to_string());
                    let handler = clean_c_callback_name(parts[2]);
                    if !handler.is_empty() && handler != "NULL" {
                        prog_triggers.push(UiTriggerDecl {
                            selector: if widget.is_empty() {
                                handler.clone()
                            } else {
                                widget
                            },
                            event,
                            role: "button".to_string(),
                            label: None,
                            context: None,
                            action_name: None,
                            handler_name: Some(handler),
                            evidence: format!("{rel}:{line_no}"),
                            from_declarative: false,
                            kind: "g_signal_connect",
                        });
                    }
                }
            }
        }

        i += 1;
    }
}

fn parse_gaction_entry(inner: &str) -> Option<(String, String)> {
    let parts = split_top_level_commas(inner);
    if parts.len() < 2 {
        return None;
    }
    let act_name = extract_string_literals(parts[0]).into_iter().next()?;
    let handler = clean_c_callback_name(parts[1]);
    if act_name.is_empty() || handler.is_empty() || handler == "NULL" {
        return None;
    }
    Some((act_name, handler))
}

fn extract_rust_bindings(
    rel: &str,
    stripped_lines: &[&str],
    _orig_lines: &[&str],
    action_bindings: &mut BTreeMap<String, Vec<ActionBinding>>,
    prog_triggers: &mut Vec<UiTriggerDecl>,
    functions: &mut BTreeMap<String, FuncDef>,
) {
    let mut widgets: BTreeMap<String, WidgetMeta> = BTreeMap::new();
    let mut simple_actions: BTreeMap<String, String> = BTreeMap::new();

    for (idx, line) in stripped_lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();

        // let act = gio::SimpleAction::new("name", None);
        if trimmed.contains("SimpleAction::new") {
            let lits = extract_string_literals(trimmed);
            if let (Some(var), Some(act)) = (lhs_var_name(trimmed), lits.first()) {
                simple_actions.insert(var, act.clone());
            }
        }

        // let btn = gtk4::Button::with_label("_Delete");
        if (trimmed.contains("Button::with_label") || trimmed.contains("Button::builder"))
            && trimmed.contains("let ")
        {
            if let Some(var) = lhs_var_name(trimmed) {
                let lits = extract_string_literals(trimmed);
                widgets.insert(
                    var,
                    WidgetMeta {
                        role: "button".to_string(),
                        label: lits.first().cloned(),
                        action_name: None,
                        context: None,
                    },
                );
            }
        }

        // act.connect_activate(handler_or_closure)
        for (method, event) in [
            ("connect_activate", "activate"),
            ("connect_clicked", "clicked"),
            ("connect_toggled", "toggled"),
            ("connect_active_notify", "notify::active"),
            ("connect_state_set", "state-set"),
        ] {
            let needle = format!(".{method}(");
            if let Some(pos) = trimmed.find(&needle) {
                let recv = clean_rust_receiver(&trimmed[..pos]);
                let after = trimmed[pos + needle.len()..].trim();
                let handler_name = if let Some(h) = parse_rust_callback_ident(after) {
                    h
                } else if after.contains('|') {
                    // Inline closure: synthesize a FuncDef from its brace body.
                    let synth = format!("{}_{}_{}", recv_or_anon(&recv), method, line_no);
                    if let Some((open_idx, close_idx)) = extract_brace_body(stripped_lines, idx) {
                        let mut body = Vec::new();
                        for bidx in (open_idx + 1)..close_idx {
                            body.push((bidx + 1, stripped_lines[bidx].to_string()));
                        }
                        functions.insert(
                            synth.clone(),
                            FuncDef {
                                name: synth.clone(),
                                lang: CodeLang::Rust,
                                rel: rel.to_string(),
                                lines: body,
                            },
                        );
                    }
                    synth
                } else {
                    continue;
                };

                if method == "connect_activate" {
                    if let Some(act_name) = simple_actions.get(&recv) {
                        record_action_binding(
                            action_bindings,
                            act_name,
                            &handler_name,
                            format!("{rel}:{line_no}"),
                        );
                        continue;
                    }
                }

                let meta = widgets.get(&recv);
                prog_triggers.push(UiTriggerDecl {
                    selector: meta
                        .and_then(|m| m.action_name.clone())
                        .unwrap_or_else(|| recv_or_anon(&recv)),
                    event: event.to_string(),
                    role: meta
                        .map(|m| m.role.clone())
                        .unwrap_or_else(|| "button".to_string()),
                    label: meta.and_then(|m| m.label.clone()),
                    context: meta.and_then(|m| m.context.clone()),
                    action_name: meta.and_then(|m| m.action_name.clone()),
                    handler_name: Some(handler_name),
                    evidence: format!("{rel}:{line_no}"),
                    from_declarative: false,
                    kind: "gtk_signal_handler",
                });
            }
        }
    }
}

fn extract_python_bindings(
    rel: &str,
    stripped_lines: &[&str],
    _orig_lines: &[&str],
    action_bindings: &mut BTreeMap<String, Vec<ActionBinding>>,
    prog_triggers: &mut Vec<UiTriggerDecl>,
    dbus_vars: &mut BTreeMap<String, String>,
    settings_vars: &mut BTreeSet<String>,
) {
    let mut widgets: BTreeMap<String, WidgetMeta> = BTreeMap::new();
    let mut simple_actions: BTreeMap<String, String> = BTreeMap::new();

    for (idx, line) in stripped_lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();

        // Track Gio.Settings / DBusProxy vars
        if trimmed.contains("Gio.Settings") {
            if let Some(var) = lhs_var_name(trimmed) {
                settings_vars.insert(var);
            }
        }
        if trimmed.contains("DBusProxy") {
            let lits = extract_string_literals(trimmed);
            if let Some(iface) = lits.iter().find(|s| s.contains('.')) {
                if let Some(var) = lhs_var_name(trimmed) {
                    dbus_vars.insert(var, iface.clone());
                }
            }
        }

        // action = Gio.SimpleAction.new("trash", None)
        if trimmed.contains("SimpleAction.new(") || trimmed.contains("SimpleAction(") {
            let lits = extract_string_literals(trimmed);
            if let (Some(var), Some(act)) = (lhs_var_name(trimmed), lits.first()) {
                simple_actions.insert(var, act.clone());
            }
        }

        // btn = Gtk.Button(label="_Delete")
        for (ctor, role) in [
            ("Gtk.Button(", "button"),
            ("Gtk.ToggleButton(", "button"),
            ("Gtk.CheckButton(", "checkbox"),
            ("Gtk.Switch(", "switch"),
            ("Adw.ActionRow(", "menuitem"),
            ("Adw.SwitchRow(", "switch"),
            ("Gtk.MenuButton(", "menuitem"),
        ] {
            if trimmed.contains(ctor) {
                if let Some(var) = lhs_var_name(trimmed) {
                    let label = extract_python_kw_string(trimmed, "label")
                        .or_else(|| extract_python_kw_string(trimmed, "title"))
                        .or_else(|| extract_string_literals(trimmed).into_iter().next());
                    let action_name = extract_python_kw_string(trimmed, "action_name");
                    widgets.insert(
                        var,
                        WidgetMeta {
                            role: role.to_string(),
                            label,
                            action_name,
                            context: None,
                        },
                    );
                }
            }
        }

        // var.connect("clicked", self.on_delete)
        if let Some(pos) = trimmed.find(".connect(") {
            let recv = clean_python_receiver(&trimmed[..pos]);
            let after = &trimmed[pos + ".connect(".len()..];
            let args_end = after.find(')').unwrap_or(after.len());
            let parts = split_top_level_commas(&after[..args_end]);
            if parts.len() >= 2 {
                let Some(event) = extract_string_literals(parts[0]).into_iter().next() else {
                    continue;
                };
                let handler = clean_python_callback(parts[1]);
                if handler.is_empty() {
                    continue;
                }
                if event == "activate" {
                    if let Some(act_name) = simple_actions.get(&recv) {
                        record_action_binding(
                            action_bindings,
                            act_name,
                            &handler,
                            format!("{rel}:{line_no}"),
                        );
                        continue;
                    }
                }
                let meta = widgets.get(&recv);
                let selector = meta
                    .and_then(|m| m.action_name.clone())
                    .unwrap_or_else(|| recv_or_anon(&recv));
                prog_triggers.push(UiTriggerDecl {
                    selector,
                    event,
                    role: meta
                        .map(|m| m.role.clone())
                        .unwrap_or_else(|| "button".to_string()),
                    label: meta.and_then(|m| m.label.clone()),
                    context: meta.and_then(|m| m.context.clone()),
                    action_name: meta.and_then(|m| m.action_name.clone()),
                    handler_name: Some(handler),
                    evidence: format!("{rel}:{line_no}"),
                    from_declarative: false,
                    kind: "gtk_signal_handler",
                });
            }
        }
    }
}

fn record_action_binding(
    map: &mut BTreeMap<String, Vec<ActionBinding>>,
    action_name: &str,
    handler_name: &str,
    evidence: String,
) {
    let binding = ActionBinding {
        action_name: action_name.to_string(),
        handler_name: handler_name.to_string(),
        evidence,
    };
    map.entry(action_name.to_string())
        .or_default()
        .push(binding.clone());
    if let Some((_, short)) = action_name.split_once('.') {
        map.entry(short.to_string()).or_default().push(binding);
    }
}

fn resolve_action_binding<'a>(
    action_name: &str,
    map: &'a BTreeMap<String, Vec<ActionBinding>>,
) -> Option<&'a ActionBinding> {
    if let Some(v) = map.get(action_name).and_then(|v| v.first()) {
        return Some(v);
    }
    if let Some((_, short)) = action_name.split_once('.') {
        if let Some(v) = map.get(short).and_then(|v| v.first()) {
            return Some(v);
        }
    } else {
        for prefix in ["win.", "app."] {
            let scoped = format!("{prefix}{action_name}");
            if let Some(v) = map.get(&scoped).and_then(|v| v.first()) {
                return Some(v);
            }
        }
    }
    None
}

fn build_deduped_triggers(mut decls: Vec<UiTriggerDecl>) -> Vec<Trigger> {
    // Declarative (.ui / .blp) triggers come first so richer role/label/context metadata wins.
    decls.sort_by(|a, b| {
        b.from_declarative
            .cmp(&a.from_declarative)
            .then(a.evidence.cmp(&b.evidence))
            .then(a.selector.cmp(&b.selector))
    });
    let mut seen: BTreeSet<(String, String, Option<String>)> = BTreeSet::new();
    let mut out = Vec::new();
    for d in decls {
        let key = (d.selector.clone(), d.event.clone(), d.label.clone());
        if !seen.insert(key) {
            continue;
        }
        out.push(gui_trigger(
            d.selector,
            d.event,
            Some(&d.role),
            d.label.as_deref(),
            d.context.as_deref(),
            vec![d.evidence],
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// Handler body lowering (C, Rust, Python) with 1-hop helper & async callback inlining
// ---------------------------------------------------------------------------

fn lower_function_body(
    func: &FuncDef,
    all_funcs: &BTreeMap<String, FuncDef>,
    global_dbus_vars: &BTreeMap<String, String>,
    global_settings_vars: &BTreeSet<String>,
    depth: usize,
    inside_confirm_cb: bool,
    visited: &mut BTreeSet<String>,
) -> Vec<IrStmt> {
    let mut stmts: Vec<IrStmt> = Vec::new();
    let mut local_dbus_vars = global_dbus_vars.clone();
    let mut local_settings_vars = global_settings_vars.clone();
    let mut confirm_dialog_vars: BTreeSet<String> = BTreeSet::new();
    let mut file_dialog_vars: BTreeSet<String> = BTreeSet::new();
    let mut emitted_confirm = inside_confirm_cb;
    let mut emitted_file_dialog = false;

    let mut i = 0;
    while i < func.lines.len() {
        let (line_no, raw_line) = &func.lines[i];
        let trimmed = raw_line.trim();
        let ev = format!("{}:{}", func.rel, line_no);

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Local var tracking for DBus proxy & GSettings
        if trimmed.contains("g_dbus_proxy_new") || trimmed.contains("DBusProxy") {
            let lits = extract_string_literals(trimmed);
            if let Some(iface) = lits.iter().find(|s| s.contains('.')) {
                if let Some(var) = lhs_var_name(trimmed) {
                    local_dbus_vars.insert(var, iface.clone());
                }
            }
        }
        if trimmed.contains("g_settings_new") || trimmed.contains("Gio.Settings") {
            if let Some(var) = lhs_var_name(trimmed) {
                local_settings_vars.insert(var);
            }
        }

        // 1. Confirmation dialog guard (+ optional async callback inlining)
        let is_confirm_method = confirm_dialog_vars.iter().any(|v| {
            trimmed.contains(&format!("{v}.choose("))
                || trimmed.contains(&format!("{v}.run("))
        });
        if is_confirm_dialog_trigger(trimmed) || is_confirm_method {
            let call_str = collect_func_call_str(&func.lines, i);
            let is_constructor_only = !is_confirm_method
                && ((trimmed.contains("alert_dialog_new")
                    || trimmed.contains("message_dialog_new"))
                    || (func.lang == CodeLang::Python
                        && (trimmed.contains("AlertDialog(")
                            || trimmed.contains("MessageDialog("))
                        && !trimmed.contains(".choose(")
                        && !trimmed.contains(".run(")))
                && !trimmed.contains("_choose");
            if is_constructor_only {
                if let Some(var) = lhs_var_name(trimmed) {
                    confirm_dialog_vars.insert(var);
                }
            }
            if !is_constructor_only && !emitted_confirm {
                stmts.push(confirm_dialog_guard(&ev, trimmed));
                emitted_confirm = true;
            } else if is_constructor_only && !emitted_confirm {
                let has_later_choose = func.lines[i + 1..].iter().any(|(_, l)| {
                    l.contains("alert_dialog_choose")
                        || l.contains("message_dialog_choose")
                        || confirm_dialog_vars.iter().any(|v| {
                            l.contains(&format!("{v}.choose("))
                                || l.contains(&format!("{v}.run("))
                        })
                });
                if !has_later_choose {
                    stmts.push(confirm_dialog_guard(&ev, trimmed));
                    emitted_confirm = true;
                }
            }
            if depth < 1 {
                if let Some(cb) = extract_async_dialog_callback(&call_str, func.lang) {
                    if let Some(cb_fn) = all_funcs.get(&cb) {
                        if visited.insert(cb.clone()) {
                            let inlined = lower_function_body(
                                cb_fn,
                                all_funcs,
                                &local_dbus_vars,
                                &local_settings_vars,
                                depth + 1,
                                true,
                                visited,
                            );
                            stmts.extend(inlined);
                        }
                    }
                }
            }
            i += 1;
            continue;
        }

        // 2. File chooser dialog guard (+ optional async callback inlining)
        let is_file_dialog_method = file_dialog_vars.iter().any(|v| {
            trimmed.contains(&format!("{v}.open("))
                || trimmed.contains(&format!("{v}.save("))
                || trimmed.contains(&format!("{v}.select_folder("))
        });
        if is_file_dialog_trigger(trimmed) || is_file_dialog_method {
            let call_str = collect_func_call_str(&func.lines, i);
            let is_ctor_only = !is_file_dialog_method
                && ((trimmed.contains("gtk_file_dialog_new")
                    && !trimmed.contains("_open")
                    && !trimmed.contains("_save"))
                    || (func.lang == CodeLang::Python
                        && (trimmed.contains("FileDialog(")
                            || trimmed.contains("FileChooserDialog("))
                        && !trimmed.contains(".open(")
                        && !trimmed.contains(".save(")
                        && !trimmed.contains(".select_folder(")));
            if is_ctor_only {
                if let Some(var) = lhs_var_name(trimmed) {
                    file_dialog_vars.insert(var);
                }
            }
            if !is_ctor_only && !emitted_file_dialog {
                stmts.push(file_dialog_guard(&ev, trimmed));
                emitted_file_dialog = true;
            } else if is_ctor_only && !emitted_file_dialog {
                let has_later = func.lines[i + 1..].iter().any(|(_, l)| {
                    l.contains("gtk_file_dialog_open")
                        || l.contains("gtk_file_dialog_save")
                        || l.contains("gtk_file_dialog_select_folder")
                        || file_dialog_vars.iter().any(|v| {
                            l.contains(&format!("{v}.open("))
                                || l.contains(&format!("{v}.save("))
                                || l.contains(&format!("{v}.select_folder("))
                        })
                });
                if !has_later {
                    stmts.push(file_dialog_guard(&ev, trimmed));
                    emitted_file_dialog = true;
                }
            }
            if depth < 1 {
                if let Some(cb) = extract_async_dialog_callback(&call_str, func.lang) {
                    if let Some(cb_fn) = all_funcs.get(&cb) {
                        if visited.insert(cb.clone()) {
                            let inlined = lower_function_body(
                                cb_fn,
                                all_funcs,
                                &local_dbus_vars,
                                &local_settings_vars,
                                depth + 1,
                                inside_confirm_cb,
                                visited,
                            );
                            stmts.extend(inlined);
                        }
                    }
                }
            }
            i += 1;
            continue;
        }

        // 3. Conditional guards (`if ...`)
        if is_if_stmt(trimmed, func.lang) {
            // Skip boilerplate dialog-response check inside an already-guarded confirm callback.
            if inside_confirm_cb
                && (trimmed.contains("resp")
                    || trimmed.contains("response")
                    || trimmed.contains("g_strcmp0")
                    || trimmed.contains("alert_dialog_choose_finish"))
            {
                // Skip the trivial early return line if it's on the next line.
                if !trimmed.contains("return")
                    && func
                        .lines
                        .get(i + 1)
                        .is_some_and(|(_, l)| l.trim().starts_with("return"))
                {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }

            // Skip obvious null/self/error boilerplate guards.
            if is_boilerplate_guard(trimmed) {
                if !trimmed.contains("return")
                    && !trimmed.contains('{')
                    && func
                        .lines
                        .get(i + 1)
                        .is_some_and(|(_, l)| l.trim().starts_with("return"))
                {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }

            // Recognize known predicates.
            if let Some((pred, exit_when, branch_id)) = classify_guard_predicate(trimmed) {
                if is_early_return_if(&func.lines, i, func.lang) {
                    stmts.push(bool_guard_exit(pred, exit_when, &ev, trimmed, branch_id));
                    if !trimmed.contains("return")
                        && !trimmed.contains('{')
                        && func
                            .lines
                            .get(i + 1)
                            .is_some_and(|(_, l)| l.trim().starts_with("return"))
                    {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                } else {
                    stmts.push(bool_guard_exit(pred, !exit_when, &ev, trimmed, branch_id));
                    i += 1;
                    continue;
                }
            }

            // Unrecognized guard around destructive/stateful branch -> UNKNOWN_CONDITION!
            let block_has_effect = lookahead_has_effect(&func.lines, i, &local_settings_vars);
            if block_has_effect {
                if is_early_return_if(&func.lines, i, func.lang) {
                    stmts.push(IrStmt::GuardReturn {
                        true_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(true),
                            &ev,
                            Some(trimmed.to_string()),
                        ),
                        false_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(false),
                            &ev,
                            Some(trimmed.to_string()),
                        ),
                        before_return: Vec::new(),
                        exit_outcome: Outcome::Noop,
                        branch_id: None,
                    });
                } else {
                    stmts.push(IrStmt::GuardReturn {
                        true_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(false),
                            &ev,
                            Some(trimmed.to_string()),
                        ),
                        false_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(true),
                            &ev,
                            Some(trimmed.to_string()),
                        ),
                        before_return: Vec::new(),
                        exit_outcome: Outcome::Noop,
                        branch_id: None,
                    });
                }
            }
            i += 1;
            continue;
        }

        // 4. Lower direct side effects on this line
        let call_ctx = collect_func_call_str(&func.lines, i);
        let line_effects = extract_effects_from_line(
            trimmed,
            &call_ctx,
            &ev,
            &local_dbus_vars,
            &local_settings_vars,
        );
        if !line_effects.is_empty() {
            for eff in line_effects {
                stmts.push(IrStmt::Emit(eff));
            }
            i += 1;
            continue;
        }

        // 5. 1-hop helper function inlining
        if depth < 1 {
            if let Some(callee) = find_called_helper(trimmed, all_funcs, &func.name) {
                if visited.insert(callee.clone()) {
                    if let Some(helper) = all_funcs.get(&callee) {
                        let inlined = lower_function_body(
                            helper,
                            all_funcs,
                            &local_dbus_vars,
                            &local_settings_vars,
                            depth + 1,
                            inside_confirm_cb,
                            visited,
                        );
                        stmts.extend(inlined);
                    }
                }
            }
        }

        i += 1;
    }

    stmts
}

fn is_confirm_dialog_trigger(trimmed: &str) -> bool {
    trimmed.contains("gtk_alert_dialog_choose")
        || trimmed.contains("adw_alert_dialog_choose")
        || trimmed.contains("gtk_message_dialog_new")
        || trimmed.contains("adw_message_dialog_new")
        || trimmed.contains("adw_alert_dialog_new")
        || trimmed.contains("gtk_alert_dialog_new")
        || trimmed.contains("Adw.AlertDialog")
        || trimmed.contains("Gtk.AlertDialog")
        || trimmed.contains("Gtk.MessageDialog")
        || trimmed.contains("Adw.MessageDialog")
        || trimmed.contains("adw::AlertDialog")
        || trimmed.contains("gtk4::AlertDialog")
        || trimmed.contains("gtk::AlertDialog")
        || trimmed.contains("gtk::MessageDialog")
}

fn is_file_dialog_trigger(trimmed: &str) -> bool {
    trimmed.contains("gtk_file_dialog_open")
        || trimmed.contains("gtk_file_dialog_save")
        || trimmed.contains("gtk_file_dialog_select_folder")
        || trimmed.contains("gtk_file_dialog_new")
        || trimmed.contains("GtkFileChooserDialog")
        || trimmed.contains("gtk_file_chooser_dialog_new")
        || trimmed.contains("Gtk.FileDialog")
        || trimmed.contains("Gtk.FileChooserDialog")
        || trimmed.contains("gtk4::FileDialog")
        || trimmed.contains("gtk::FileDialog")
        || trimmed.contains("gtk::FileChooserDialog")
}

fn extract_async_dialog_callback(call_str: &str, lang: CodeLang) -> Option<String> {
    match lang {
        CodeLang::C => {
            for fn_name in [
                "adw_alert_dialog_choose",
                "gtk_alert_dialog_choose",
                "gtk_file_dialog_open",
                "gtk_file_dialog_save",
                "gtk_file_dialog_select_folder",
            ] {
                if let Some(args) = extract_paren_args(call_str, fn_name) {
                    let parts = split_top_level_commas(&args);
                    // adw_alert_dialog_choose(dialog, parent, cancellable, callback, user_data)
                    if let Some(cb) = parts.get(3) {
                        let name = clean_c_callback_name(cb);
                        if !name.is_empty() && name != "NULL" {
                            return Some(name);
                        }
                    }
                }
            }
            if call_str.contains("G_CALLBACK") {
                if let Some(args) = extract_paren_args(call_str, "G_CALLBACK") {
                    let name = clean_c_callback_name(&args);
                    if !name.is_empty() && name != "NULL" {
                        return Some(name);
                    }
                }
            }
            None
        }
        CodeLang::Python => {
            for kw in ["callback", "cb"] {
                if let Some(pos) = call_str.find(&format!("{kw}=")) {
                    let after = &call_str[pos + kw.len() + 1..];
                    let name = clean_python_callback(after);
                    if !name.is_empty() {
                        return Some(name);
                    }
                }
            }
            for method in [".choose(", ".open(", ".save(", ".select_folder("] {
                if let Some(pos) = call_str.find(method) {
                    let after = &call_str[pos + method.len()..];
                    let end = after.find(')').unwrap_or(after.len());
                    let parts = split_top_level_commas(&after[..end]);
                    // dialog.save(parent, cancellable, self.on_save_finish)
                    if let Some(cb) = parts.get(2) {
                        let name = clean_python_callback(cb);
                        if !name.is_empty() && name != "None" {
                            return Some(name);
                        }
                    }
                }
            }
            None
        }
        CodeLang::Rust => None,
    }
}

fn is_if_stmt(trimmed: &str, lang: CodeLang) -> bool {
    match lang {
        CodeLang::Python => trimmed.starts_with("if ") || trimmed.starts_with("elif "),
        CodeLang::C | CodeLang::Rust => {
            trimmed.starts_with("if ")
                || trimmed.starts_with("if(")
                || trimmed.starts_with("} else if ")
        }
    }
}

fn is_boilerplate_guard(trimmed: &str) -> bool {
    let t = trimmed
        .trim_start_matches("if")
        .trim_start_matches("} else if")
        .trim()
        .trim_start_matches('(')
        .trim_end_matches('{')
        .trim_end_matches(':')
        .trim_end_matches(')')
        .trim();
    matches!(
        t,
        "!self" | "self == NULL" | "self is None" | "error != NULL" | "err != NULL" | "err"
    )
}

fn classify_guard_predicate(trimmed: &str) -> Option<(&'static str, bool, Option<&'static str>)> {
    let negated = is_negated_condition(trimmed);
    if trimmed.contains("is_modified")
        || trimmed.contains("get_modified")
        || trimmed.contains(".modified")
    {
        return Some(("ui.document_modified", !negated, None));
    }
    if trimmed.contains("get_selected")
        || trimmed.contains("selected_items")
        || trimmed.contains("selection")
    {
        let empty_check = negated
            || trimmed.contains("== NULL")
            || trimmed.contains("is None")
            || trimmed.contains("== 0")
            || trimmed.contains(".is_empty()");
        return Some(("ui.selection_non_empty", !empty_check, Some("empty_selection")));
    }
    if trimmed.contains("trash_supported") || trimmed.contains("g_file_trash") {
        return Some(("os.trash_supported", !negated, None));
    }
    if trimmed.contains("g_file_query_exists")
        || trimmed.contains("access(")
        || trimmed.contains("Path.exists")
        || trimmed.contains("os.path.exists")
        || trimmed.contains(".exists()")
    {
        return Some(("os.path_exists", !negated, None));
    }
    None
}

fn is_negated_condition(trimmed: &str) -> bool {
    let cond = trimmed
        .trim_start_matches("if")
        .trim_start_matches("elif")
        .trim()
        .trim_start_matches('(')
        .trim();
    cond.starts_with('!') || cond.starts_with("not ")
}

fn is_early_return_if(lines: &[(usize, String)], idx: usize, lang: CodeLang) -> bool {
    let cur = lines[idx].1.trim();
    if cur.contains("return") {
        return true;
    }
    if matches!(lang, CodeLang::Python) {
        let base_indent = lines[idx].1.len() - lines[idx].1.trim_start().len();
        for (_, l) in lines.iter().skip(idx + 1).take(4) {
            let t = l.trim();
            if t.is_empty() {
                continue;
            }
            let ind = l.len() - l.trim_start().len();
            if ind <= base_indent {
                break;
            }
            if t.starts_with("return") {
                return true;
            }
        }
        false
    } else {
        for (_, l) in lines.iter().skip(idx + 1).take(3) {
            let t = l.trim();
            if t.is_empty() {
                continue;
            }
            if t.starts_with("return") {
                return true;
            }
            if t.contains('}') {
                break;
            }
        }
        false
    }
}

fn lookahead_has_effect(
    lines: &[(usize, String)],
    idx: usize,
    settings_vars: &BTreeSet<String>,
) -> bool {
    lines.iter().skip(idx + 1).take(6).any(|(_, l)| {
        let t = l.trim();
        t.contains("g_file_delete")
            || t.contains("g_file_trash")
            || t.contains("g_file_replace_contents")
            || t.contains("g_file_set_contents")
            || t.contains("g_file_move")
            || t.contains("g_file_copy")
            || t.contains("unlink(")
            || t.contains("remove(")
            || t.contains("std::fs::remove")
            || t.contains("g_settings_set_")
            || t.contains("g_dbus_proxy_call")
            || t.contains("g_dbus_connection_call")
            || t.contains("g_subprocess_new")
            || t.contains("g_spawn_async")
            || t.contains("g_app_info_launch")
            || t.contains("gdk_clipboard_set")
            || t.contains("adw_toast_overlay_add_toast")
            || t.contains("g_application_send_notification")
            || t.contains("gtk_window_close")
            || t.contains("gtk_window_destroy")
            || settings_vars.iter().any(|v| t.contains(v))
    })
}

fn extract_effects_from_line(
    trimmed: &str,
    call_ctx: &str,
    ev: &str,
    dbus_vars: &BTreeMap<String, String>,
    settings_vars: &BTreeSet<String>,
) -> Vec<Effect> {
    let mut out = Vec::new();
    let evs = vec![ev.to_string()];

    // Trash (reversible)
    if trimmed.contains("g_file_trash") || trimmed.contains(".trash(") || trimmed.contains(".trash_async(") {
        let path = extract_first_path_hint(call_ctx).unwrap_or_else(|| "<file>".to_string());
        out.push(effect_fs_trash(&path, format!("move to trash: {trimmed}"), evs.clone()));
    }
    // Delete (irreversible)
    else if trimmed.contains("g_file_delete")
        || trimmed.contains("unlink(")
        || trimmed.contains("unlinkat(")
        || trimmed.contains("std::fs::remove_file")
        || trimmed.contains("std::fs::remove_dir")
        || trimmed.contains("os.remove(")
        || trimmed.contains("os.unlink(")
        || trimmed.contains("shutil.rmtree(")
        || (trimmed.contains("remove(") && !trimmed.contains(".remove("))
    {
        let scope = if trimmed.contains("remove_dir_all") || trimmed.contains("rmtree") {
            Scope::Cascade
        } else {
            Scope::Single
        };
        let path = extract_first_path_hint(call_ctx).unwrap_or_else(|| "<file>".to_string());
        out.push(effect_fs_delete(
            &path,
            scope,
            format!("permanent delete: {trimmed}"),
            evs.clone(),
        ));
    }

    // File write / move / copy
    if trimmed.contains("g_file_replace_contents")
        || trimmed.contains("g_file_set_contents")
        || trimmed.contains("g_file_move")
        || trimmed.contains("g_file_copy")
        || trimmed.contains("g_file_create")
        || trimmed.contains("std::fs::write")
        || trimmed.contains("write_text(")
        || trimmed.contains("write_bytes(")
    {
        let op = if trimmed.contains("g_file_create") {
            EffectOp::Create
        } else {
            EffectOp::Update
        };
        let path = extract_first_path_hint(call_ctx).unwrap_or_else(|| "<file>".to_string());
        out.push(effect_fs_write(
            &path,
            op,
            Reversibility::No,
            format!("filesystem write: {trimmed}"),
            evs.clone(),
        ));
    }

    // GSettings write
    let is_c_gsettings = trimmed.contains("g_settings_set_");
    let is_method_gsettings = (trimmed.contains(".set_boolean(")
        || trimmed.contains(".set_string(")
        || trimmed.contains(".set_int(")
        || trimmed.contains(".set_uint(")
        || trimmed.contains(".set_double(")
        || trimmed.contains(".set_enum(")
        || trimmed.contains(".set_strv("))
        && (trimmed.contains("settings")
            || settings_vars.iter().any(|v| trimmed.contains(v)));
    if is_c_gsettings || is_method_gsettings {
        let key = extract_string_literals(call_ctx)
            .into_iter()
            .next()
            .unwrap_or_else(|| "<key>".to_string());
        out.push(effect_settings_write(
            "gsettings",
            &key,
            format!("GSettings write '{key}'"),
            evs.clone(),
        ));
    }

    // D-Bus call
    if trimmed.contains("g_dbus_proxy_call")
        || trimmed.contains("g_dbus_connection_call")
        || trimmed.contains("dbus_proxy")
        || (trimmed.contains(".call_sync(") && (trimmed.contains("proxy") || trimmed.contains("dbus")))
    {
        let bus_target = extract_dbus_target(call_ctx, dbus_vars);
        out.push(effect_dbus_call(
            &bus_target,
            format!("D-Bus IPC call: {bus_target}"),
            evs.clone(),
        ));
    }

    // Subprocess / spawn / launch
    if trimmed.contains("g_subprocess_new")
        || trimmed.contains("g_spawn_async")
        || trimmed.contains("g_spawn_sync")
        || trimmed.contains("g_spawn_command_line_async")
        || trimmed.contains("g_app_info_launch")
        || trimmed.contains("subprocess.run")
        || trimmed.contains("subprocess.Popen")
        || trimmed.contains("Command::new")
    {
        let cmd_hint = extract_string_literals(call_ctx)
            .into_iter()
            .next()
            .filter(|s| !s.is_empty());
        out.push(effect_subprocess(
            cmd_hint.as_deref(),
            format!("spawn subprocess: {trimmed}"),
            evs.clone(),
        ));
    }

    // Clipboard
    if trimmed.contains("gdk_clipboard_set") || trimmed.contains("clipboard.set") {
        out.push(effect_clipboard_write(
            "write system clipboard",
            evs.clone(),
        ));
    }

    // Notifications & Toasts
    if trimmed.contains("adw_toast_overlay_add_toast") || trimmed.contains("add_toast(") {
        out.push(effect_ui_notify(
            "toast",
            "display in-app AdwToast notification",
            evs.clone(),
        ));
    }
    if trimmed.contains("g_application_send_notification")
        || trimmed.contains("send_notification(")
    {
        out.push(effect_ui_notify(
            "notification",
            "send desktop notification",
            evs.clone(),
        ));
    }

    // Window / dialog / application state
    if trimmed.contains("gtk_window_close")
        || trimmed.contains("gtk_window_destroy")
        || trimmed.contains("gtk_window_present")
        || trimmed.contains("adw_dialog_present")
        || trimmed.contains("adw_dialog_close")
        || trimmed.contains("g_application_quit")
        || trimmed.contains("app.quit(")
    {
        let suffix = if trimmed.contains("quit") {
            "app/quit"
        } else if trimmed.contains("dialog") {
            "dialog/state"
        } else {
            "window/state"
        };
        out.push(effect_ui_state(
            suffix,
            format!("UI lifecycle transition: {trimmed}"),
            evs,
        ));
    }

    out
}

fn extract_dbus_target(call_ctx: &str, dbus_vars: &BTreeMap<String, String>) -> String {
    let lits = extract_string_literals(call_ctx);
    let iface_from_lit = lits.iter().find(|s| s.contains('.')).cloned();
    let iface = iface_from_lit.or_else(|| {
        for (var, iface) in dbus_vars {
            if contains_word(call_ctx, var) {
                return Some(iface.clone());
            }
        }
        None
    });
    // Method name is typically the literal without '.' or '/' (e.g., "RestartUnit", "OpenURI").
    let method = lits
        .iter()
        .find(|s| !s.contains('.') && !s.contains('/') && !s.is_empty())
        .cloned();
    match (iface, method) {
        (Some(i), Some(m)) => format!("{i}/{m}"),
        (Some(i), None) => i,
        (None, Some(m)) => format!("dynamic/{m}"),
        (None, None) => "dynamic".to_string(),
    }
}

fn extract_first_path_hint(call_ctx: &str) -> Option<String> {
    extract_string_literals(call_ctx)
        .into_iter()
        .find(|s| s.contains('/') || s.contains('.'))
}

fn find_called_helper(
    trimmed: &str,
    all_funcs: &BTreeMap<String, FuncDef>,
    current_name: &str,
) -> Option<String> {
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if is_ident_char(bytes[i]) && !bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && is_ident_char(bytes[i]) {
                i += 1;
            }
            let ident = &trimmed[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len()
                && bytes[j] == b'('
                && ident != current_name
                && all_funcs.contains_key(ident)
            {
                return Some(ident.to_string());
            }
        } else {
            i += 1;
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Small pure-Rust string / argument helpers
// ---------------------------------------------------------------------------

fn extract_string_literals(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let mut buf = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    buf.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                buf.push(bytes[i] as char);
                i += 1;
            }
            out.push(buf);
        } else {
            i += 1;
        }
    }
    out
}

fn extract_python_kw_string(s: &str, kw: &str) -> Option<String> {
    let pat = format!("{kw}=");
    let pos = s.find(&pat)?;
    let after = s[pos + pat.len()..].trim_start();
    extract_string_literals(after).into_iter().next()
}

fn take_ident(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

fn lhs_var_name(trimmed: &str) -> Option<String> {
    let (lhs, _) = trimmed.split_once('=')?;
    if lhs.ends_with('!') || lhs.ends_with('<') || lhs.ends_with('>') || lhs.ends_with('=') {
        return None;
    }
    let cleaned = lhs
        .trim()
        .trim_start_matches("let ")
        .trim_start_matches("mut ")
        .trim_start_matches("self.")
        .split(':')
        .next()?
        .trim();
    cleaned
        .split(|c: char| c.is_whitespace() || c == '*')
        .filter(|t| !t.is_empty())
        .next_back()
        .map(|s| s.to_string())
}

fn collect_call_args_str(lines: &[&str], start_idx: usize) -> String {
    let mut out = String::new();
    for line in lines.iter().skip(start_idx).take(6) {
        out.push(' ');
        out.push_str(line.trim());
        if line.contains(';') {
            break;
        }
    }
    out
}

fn collect_func_call_str(lines: &[(usize, String)], start_idx: usize) -> String {
    let mut out = String::new();
    for (_, line) in lines.iter().skip(start_idx).take(4) {
        out.push(' ');
        out.push_str(line.trim());
        if line.contains(';') || line.contains(')') {
            let opens = out.matches('(').count();
            let closes = out.matches(')').count();
            if closes >= opens {
                break;
            }
        }
    }
    out
}

fn extract_paren_args(s: &str, fn_name: &str) -> Option<String> {
    let pos = s.find(fn_name)?;
    let after = &s[pos + fn_name.len()..];
    let open = after.find('(')?;
    let bytes = after.as_bytes();
    let mut depth = 0i32;
    let mut in_q: Option<u8> = None;
    let start = open + 1;
    for (idx, &b) in bytes.iter().enumerate().skip(open) {
        if let Some(q) = in_q {
            if b == q {
                in_q = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_q = Some(b);
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(after[start..idx].to_string());
            }
        }
    }
    None
}

fn extract_g_signal_connect_args(s: &str) -> Option<String> {
    for name in [
        "g_signal_connect_swapped",
        "g_signal_connect_data",
        "g_signal_connect_object",
        "g_signal_connect",
    ] {
        if let Some(args) = extract_paren_args(s, name) {
            return Some(args);
        }
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut in_q: Option<u8> = None;
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_q {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn clean_c_callback_name(raw: &str) -> String {
    let t = raw.trim();
    if let Some(inner) = extract_paren_args(t, "G_CALLBACK") {
        return take_ident(inner.trim());
    }
    if let Some(inner) = extract_paren_args(t, "G_ASYNC_READY_CALLBACK") {
        return take_ident(inner.trim());
    }
    let after_cast = t.rsplit(')').next().unwrap_or(t).trim();
    let after_amp = after_cast.trim_start_matches('&').trim();
    take_ident(after_amp)
}

fn clean_c_expr_ident(raw: &str) -> String {
    let t = raw.trim();
    let inner = t
        .rsplit("->")
        .next()
        .unwrap_or(t)
        .rsplit('.')
        .next()
        .unwrap_or(t)
        .trim()
        .trim_end_matches(')');
    take_ident(inner)
}

fn clean_rust_receiver(before: &str) -> String {
    let t = before.trim();
    t.rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string()
}

fn parse_rust_callback_ident(after: &str) -> Option<String> {
    let cleaned = after.trim().trim_end_matches(';').trim_end_matches(')').trim();
    if cleaned.contains('|') || cleaned.contains("move ") || cleaned.contains("clone!") {
        return None;
    }
    let ident = cleaned.rsplit("::").next().unwrap_or(cleaned).trim();
    if !ident.is_empty() && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some(ident.to_string())
    } else {
        None
    }
}

fn clean_python_receiver(before: &str) -> String {
    let t = before.trim();
    t.rsplit(['.', ' ', '('])
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string()
}

fn clean_python_callback(raw: &str) -> String {
    let t = raw.trim().trim_end_matches(')').trim();
    let tail = t.rsplit('.').next().unwrap_or(t).trim();
    take_ident(tail)
}

fn recv_or_anon(recv: &str) -> String {
    if recv.is_empty() {
        "widget".to_string()
    } else {
        recv.to_string()
    }
}
