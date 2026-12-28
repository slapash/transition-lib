//! Swappable Qt Widgets & QML native GUI frontend.
//!
//! Pure static Rust extractor supporting:
//! - C++ Qt5 / Qt6 (`connect(...)` PMF & SIGNAL/SLOT, lambdas, Qt widgets & actions)
//! - Qt Designer `.ui` XML (`<widget>`, `<action>`, `<connections>`, auto-connect slots)
//! - QML (`.qml` interactive components, inline single-line & braced handlers, local functions)
//! - Python PySide6 / PySide2 / PyQt6 / PyQt5 (`.clicked.connect`, lambdas, QThread workers,
//!   `sqlite3`, `subprocess`, `httpx`)
//!
//! Lowers all discovered triggers, guards, and native OS/GUI effects into language-neutral
//! `IrProgram` using shared helpers from `gui_common.rs` and valid predicates from `vocab.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::frontend::{LanguageFrontend, default_sources, lower_default};
use crate::frontends::gui_common::{
    bool_guard_exit, clean_mnemonic_label, gui_candidates, with_extensions, confirm_dialog_guard,
    effect_clipboard_write, effect_dbus_call, effect_deferred_worker, effect_fs_delete,
    effect_fs_trash, effect_fs_write, effect_settings_write, effect_subprocess, effect_ui_notify,
    effect_ui_state, effect_unknown, extract_brace_body, extract_python_indent_body,
    file_dialog_guard, gui_trigger, make_guard, rel_path, sanitize_action_segment,
    strip_c_style_comments,
};
use crate::ir::{IrEntry, IrProgram, IrStmt};
use crate::schema::{
    Effect, EffectOp, NotMappedSurface, Outcome, Reversibility, Scope, Surface, Timing,
    TimingPhase, Trigger,
};

const CPP_EXTS: &[&str] = &["cpp", "cc", "cxx", "h", "hpp"];
const UI_EXTS: &[&str] = &["ui"];
const QML_EXTS: &[&str] = &["qml"];
const PY_EXTS: &[&str] = &["py"];

const QT_UI_CLASSES: &[&str] = &[
    "QPushButton",
    "QToolButton",
    "QCheckBox",
    "QRadioButton",
    "QCommandLinkButton",
    "QAction",
];

const QT_SIGNALS: &[&str] = &[
    "clicked",
    "triggered",
    "toggled",
    "stateChanged",
    "checkStateChanged",
    "pressed",
    "released",
    "returnPressed",
    "accepted",
    "rejected",
    "currentIndexChanged",
    "currentChanged",
    "textChanged",
    "editingFinished",
    "activated",
];

const MAX_INLINE_DEPTH: usize = 2;

pub struct GuiQtFrontend;

impl LanguageFrontend for GuiQtFrontend {
    fn id(&self) -> &'static str {
        "gui-qt"
    }

    fn language(&self) -> &'static str {
        "qt-gui"
    }

    fn source_candidates(&self, repo_root: &Path) -> Vec<PathBuf> {
        let exts = [UI_EXTS, QML_EXTS, CPP_EXTS, PY_EXTS].concat();
        gui_candidates(repo_root, &exts)
    }

    fn supports(&self, root: &Path) -> bool {
        self.supports_sources(root, &default_sources(self.source_candidates(root)))
    }

    fn lower(&self, root: &Path) -> Result<IrProgram, String> {
        lower_default(self, root)
    }

    fn supports_sources(&self, _repo_root: &Path, files: &[PathBuf]) -> bool {
        // 1. Qt Designer .ui XML (must be <ui ...>, NOT GTK <interface>)
        for path in with_extensions(files, UI_EXTS) {
            if let Ok(raw) = fs::read_to_string(&path)
                && is_qt_designer_ui(&raw)
            {
                return true;
            }
        }
        // 2. QML files importing QtQuick or QtWidgets
        for path in with_extensions(files, QML_EXTS) {
            if let Ok(raw) = fs::read_to_string(&path)
                && is_qt_qml(&raw)
            {
                return true;
            }
        }
        // 3. C++ Qt headers / Q_OBJECT (outside comments & strings)
        for path in with_extensions(files, CPP_EXTS) {
            if let Ok(raw) = fs::read_to_string(&path)
                && is_qt_cpp(&raw)
            {
                return true;
            }
        }
        // 4. Python PySide6/PySide2/PyQt6/PyQt5 imports (outside comments & strings)
        for path in with_extensions(files, PY_EXTS) {
            if let Ok(raw) = fs::read_to_string(&path)
                && is_qt_python(&raw)
            {
                return true;
            }
        }
        false
    }

    fn lower_sources(&self, repo_root: &Path, files: &[PathBuf]) -> Result<IrProgram, String> {
        let ui_files = with_extensions(files, UI_EXTS);
        let qml_files = with_extensions(files, QML_EXTS);
        let cpp_files = with_extensions(files, CPP_EXTS);
        let py_files = with_extensions(files, PY_EXTS);

        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: Vec::new(),
            primary_source: String::new(),
        };

        let mut first_source: Option<String> = None;

        // ── 1. Parse Qt Designer .ui XML ─────────────────────────────────
        let mut ui_widgets: BTreeMap<String, UiWidgetInfo> = BTreeMap::new(); // name -> info
        let mut ui_widgets_by_ctx: BTreeMap<(String, String), UiWidgetInfo> = BTreeMap::new();
        let mut ui_connections: Vec<UiConnection> = Vec::new();

        for path in &ui_files {
            let Ok(raw) = fs::read_to_string(path) else {
                continue;
            };
            if !is_qt_designer_ui(&raw) {
                continue;
            }
            let rel = rel_path(repo_root, path);
            if first_source.is_none() {
                first_source = Some(rel.clone());
            }
            let parsed = parse_qt_ui_file(&rel, &raw);
            for w in parsed.widgets {
                if let Some(ctx) = &w.context {
                    ui_widgets_by_ctx.insert((ctx.clone(), w.name.clone()), w.clone());
                }
                ui_widgets.entry(w.name.clone()).or_insert(w);
            }
            ui_connections.extend(parsed.connections);
        }

        // ── 2. Parse C++ Qt files ────────────────────────────────────────
        let mut cpp_sources: Vec<(String, String, String)> = Vec::new(); // (rel, raw, stripped)
        let mut cpp_widgets: BTreeMap<String, WidgetVarInfo> = BTreeMap::new();
        let mut cpp_methods: BTreeMap<String, RawFunc> = BTreeMap::new(); // "Class::method" or "func"
        let mut cpp_methods_by_short: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut cpp_lambdas: BTreeMap<String, RawFunc> = BTreeMap::new();

        for path in &cpp_files {
            let Ok(raw) = fs::read_to_string(path) else {
                continue;
            };
            let rel = rel_path(repo_root, path);
            if first_source.is_none() && is_qt_cpp(&raw) {
                first_source = Some(rel.clone());
            }
            let stripped = strip_c_style_comments(&raw);
            extract_cpp_widgets(&rel, &stripped, &mut cpp_widgets);
            extract_cpp_functions(&rel, &stripped, &mut cpp_methods, &mut cpp_methods_by_short);
            cpp_sources.push((rel, raw, stripped));
        }

        // Lower C++ methods to IR functions (first pass: with calls preserved; second pass: inline helpers)
        let cpp_lowered = build_cpp_function_map(&cpp_methods, &cpp_methods_by_short);

        // Bind C++ connect(...) calls
        let mut connected_ui_slots: BTreeSet<String> = BTreeSet::new();
        let mut lambda_counter = 0usize;
        for (rel, _raw, stripped) in &cpp_sources {
            let connects = extract_cpp_connects(rel, stripped, &mut lambda_counter, &mut cpp_lambdas);
            for conn in connects {
                let widget_info = lookup_cpp_widget(
                    &conn.sender,
                    conn.enclosing_class.as_deref(),
                    &ui_widgets,
                    &ui_widgets_by_ctx,
                    &cpp_widgets,
                );
                let role = widget_info
                    .as_ref()
                    .map(|w| w.role.as_str())
                    .or_else(|| role_from_cpp_signal(&conn.signal_class, &conn.signal_name));
                let label = widget_info
                    .as_ref()
                    .and_then(|w| w.label.as_deref());
                let context = widget_info
                    .as_ref()
                    .and_then(|w| w.context.as_deref())
                    .or(conn.enclosing_class.as_deref());
                let mut evidence = vec![conn.evidence.clone()];
                if let Some(wi) = &widget_info
                    && !wi.evidence.is_empty()
                    && !evidence.contains(&wi.evidence)
                {
                    evidence.insert(0, wi.evidence.clone());
                }

                if let Some(lambda_key) = &conn.lambda_key {
                    let Some(lf) = cpp_lambdas.get(lambda_key) else {
                        continue;
                    };
                    let mut stmts = lower_c_like_body(
                        &lf.rel,
                        &lf.lines,
                        lf.body_start_line,
                        &cpp_methods,
                        &cpp_methods_by_short,
                        0,
                        &mut BTreeSet::new(),
                        Lang::Cpp,
                        &mut ir.not_mapped,
                    );
                    if stmts.is_empty() {
                        stmts.push(IrStmt::Emit(effect_ui_state(
                            "widget_state",
                            "lambda slot handler",
                            vec![conn.evidence.clone()],
                        )));
                    }
                    let fn_key = format!("__qt_cpp_{}", sanitize_action_segment(lambda_key));
                    ir.functions.insert(fn_key.clone(), stmts);
                    let action = build_ui_action_id(
                        context,
                        &sanitize_action_segment(&format!("{}_{}", conn.sender, conn.signal_name)),
                    );
                    let trigger = gui_trigger(
                        normalize_selector(&conn.sender),
                        &conn.signal_name,
                        role,
                        label,
                        context,
                        evidence,
                    );
                    insert_entry(&mut ir, action, fn_key, trigger);
                    continue;
                }

                let resolved_key = resolve_cpp_slot(
                    &conn.slot_class,
                    &conn.slot_name,
                    conn.enclosing_class.as_deref(),
                    &cpp_methods,
                    &cpp_methods_by_short,
                );
                if let Some(slot_key) = resolved_key {
                    connected_ui_slots.insert(slot_key.clone());
                    let fn_key = format!("__qt_cpp_{}", sanitize_action_segment(&slot_key));
                    let stmts = cpp_lowered.get(&slot_key).cloned().unwrap_or_default();
                    ir.functions.insert(fn_key.clone(), stmts);
                    let action = build_ui_action_id(
                        context,
                        &sanitize_action_segment(&conn.slot_name),
                    );
                    let trigger = gui_trigger(
                        normalize_selector(&conn.sender),
                        &conn.signal_name,
                        role,
                        label,
                        context,
                        evidence,
                    );
                    insert_entry(&mut ir, action, fn_key, trigger);
                } else {
                    ir.not_mapped.push(NotMappedSurface {
                        surface: Surface::Ui,
                        kind: "qt_slot_connection".to_string(),
                        selector: format!(
                            "{}.{} -> {}",
                            normalize_selector(&conn.sender),
                            conn.signal_name,
                            format_slot_name(&conn.slot_class, &conn.slot_name)
                        ),
                        evidence: conn.evidence.clone(),
                        reason: "connected C++ Qt slot definition not found statically".to_string(),
                    });
                }
            }
        }

        // Bind Qt Designer .ui <connections>
        for uconn in &ui_connections {
            let widget_info = lookup_cpp_widget(
                &uconn.sender,
                Some(&uconn.receiver),
                &ui_widgets,
                &ui_widgets_by_ctx,
                &cpp_widgets,
            );
            let role = widget_info.as_ref().map(|w| w.role.as_str());
            let label = widget_info.as_ref().and_then(|w| w.label.as_deref());
            let context = widget_info
                .as_ref()
                .and_then(|w| w.context.as_deref())
                .or(Some(uconn.receiver.as_str()));
            let mut evidence = vec![uconn.evidence.clone()];
            if let Some(wi) = &widget_info
                && !wi.evidence.is_empty()
                && !evidence.contains(&wi.evidence)
            {
                evidence.insert(0, wi.evidence.clone());
            }

            let resolved = resolve_cpp_slot(
                &Some(uconn.receiver.clone()),
                &uconn.slot_name,
                Some(&uconn.receiver),
                &cpp_methods,
                &cpp_methods_by_short,
            );
            if let Some(slot_key) = resolved {
                connected_ui_slots.insert(slot_key.clone());
                let fn_key = format!("__qt_cpp_{}", sanitize_action_segment(&slot_key));
                let stmts = cpp_lowered.get(&slot_key).cloned().unwrap_or_default();
                ir.functions.insert(fn_key.clone(), stmts);
                let action = build_ui_action_id(
                    context,
                    &sanitize_action_segment(&uconn.slot_name),
                );
                let trigger = gui_trigger(
                    format!("#{}", uconn.sender),
                    &uconn.signal_name,
                    role,
                    label,
                    context,
                    evidence,
                );
                insert_entry(&mut ir, action, fn_key, trigger);
            } else if matches!(
                uconn.slot_name.as_str(),
                "close" | "accept" | "reject" | "hide" | "show" | "quit"
            ) {
                let fn_key = format!(
                    "__qt_ui_builtin_{}_{}",
                    sanitize_action_segment(&uconn.receiver),
                    sanitize_action_segment(&uconn.slot_name)
                );
                ir.functions.insert(
                    fn_key.clone(),
                    vec![IrStmt::Emit(effect_ui_state(
                        if uconn.slot_name == "quit" {
                            "app_quit"
                        } else {
                            "window_state"
                        },
                        format!("built-in Qt slot {}()", uconn.slot_name),
                        vec![uconn.evidence.clone()],
                    ))],
                );
                let action = build_ui_action_id(
                    context,
                    &sanitize_action_segment(&format!("{}_{}", uconn.sender, uconn.slot_name)),
                );
                let trigger = gui_trigger(
                    format!("#{}", uconn.sender),
                    &uconn.signal_name,
                    role,
                    label,
                    context,
                    evidence,
                );
                insert_entry(&mut ir, action, fn_key, trigger);
            } else {
                ir.not_mapped.push(NotMappedSurface {
                    surface: Surface::Ui,
                    kind: "qt_ui_connection".to_string(),
                    selector: format!(
                        "#{}::{} -> {}::{}",
                        uconn.sender, uconn.signal_name, uconn.receiver, uconn.slot_name
                    ),
                    evidence: uconn.evidence.clone(),
                    reason: "Qt Designer .ui <connection> slot could not be resolved statically"
                        .to_string(),
                });
            }
        }

        // Auto-connect Qt Designer convention: on_<objectName>_<signal>()
        for w in ui_widgets.values() {
            for sig in &["clicked", "triggered", "toggled", "accepted", "rejected"] {
                let auto_name = format!("on_{}_{}", w.name, sig);
                if let Some(slot_key) = resolve_cpp_slot(
                    &w.context,
                    &auto_name,
                    w.context.as_deref(),
                    &cpp_methods,
                    &cpp_methods_by_short,
                ) && !connected_ui_slots.contains(&slot_key)
                {
                    let fn_key = format!("__qt_cpp_{}", sanitize_action_segment(&slot_key));
                    let stmts = cpp_lowered.get(&slot_key).cloned().unwrap_or_default();
                    ir.functions.insert(fn_key.clone(), stmts);
                    let action = build_ui_action_id(
                        w.context.as_deref(),
                        &sanitize_action_segment(&auto_name),
                    );
                    let trigger = gui_trigger(
                        format!("#{}", w.name),
                        *sig,
                        Some(&w.role),
                        w.label.as_deref(),
                        w.context.as_deref(),
                        vec![w.evidence.clone()],
                    );
                    insert_entry(&mut ir, action, fn_key, trigger);
                }
            }
        }

        // ── 3. Parse QML files ───────────────────────────────────────────
        for path in &qml_files {
            let Ok(raw) = fs::read_to_string(path) else {
                continue;
            };
            if !is_qt_qml(&raw) {
                continue;
            }
            let rel = rel_path(repo_root, path);
            if first_source.is_none() {
                first_source = Some(rel.clone());
            }
            lower_qml_file(&rel, &raw, &mut ir);
        }

        // ── 4. Parse Python PySide6 / PySide2 / PyQt6 / PyQt5 files ─────
        for path in &py_files {
            let Ok(raw) = fs::read_to_string(path) else {
                continue;
            };
            if !is_qt_python(&raw) {
                continue;
            }
            let rel = rel_path(repo_root, path);
            if first_source.is_none() {
                first_source = Some(rel.clone());
            }
            lower_qt_python_file(&rel, &raw, &mut ir);
        }

        ir.primary_source = first_source.unwrap_or_else(|| "mainwindow.cpp".to_string());
        ir.not_mapped.sort_by(|a, b| {
            a.evidence
                .cmp(&b.evidence)
                .then(a.selector.cmp(&b.selector))
                .then(a.kind.cmp(&b.kind))
        });
        ir.not_mapped
            .dedup_by(|a, b| a.evidence == b.evidence && a.selector == b.selector && a.kind == b.kind);

        Ok(ir)
    }
}

// ── Detection helpers (`supports`) ─────────────────────────────────────────

fn is_qt_designer_ui(raw: &str) -> bool {
    if raw.contains("<interface") && !raw.contains("<ui ") && !raw.contains("<ui>") {
        return false;
    }
    let has_ui_root = raw.contains("<ui ") || raw.contains("<ui>");
    if !has_ui_root {
        return false;
    }
    ["QWidget", "QMainWindow", "QDialog", "QPushButton", "QAction"]
        .iter()
        .any(|cls| raw.contains(cls))
}

fn is_qt_qml(raw: &str) -> bool {
    let stripped = strip_c_style_comments(raw);
    stripped.lines().any(|line| {
        let t = line.trim_start();
        t.starts_with("import QtQuick") || t.starts_with("import QtWidgets")
    })
}

fn is_qt_cpp(raw: &str) -> bool {
    let stripped = strip_c_style_comments(raw);
    let masked = mask_c_string_literals(&stripped);
    for line in masked.lines() {
        let t = line.trim_start();
        if t.starts_with("#include")
            && (t.contains("<QApplication>")
                || t.contains("<QMainWindow>")
                || t.contains("<QWidget>")
                || t.contains("<QPushButton>")
                || t.contains("<QtWidgets/")
                || t.contains("<QQuickView>")
                || t.contains("<QQmlApplicationEngine>"))
        {
            return true;
        }
        if contains_ident(t, "Q_OBJECT") {
            return true;
        }
    }
    false
}

fn is_qt_python(raw: &str) -> bool {
    let masked = mask_python_strings_and_comments(raw);
    for line in masked.lines() {
        let t = line.trim_start();
        for pkg in ["PySide6", "PySide2", "PyQt6", "PyQt5"] {
            if let Some(rest) = t.strip_prefix("from ")
                && starts_with_pkg(rest, pkg)
            {
                return true;
            }
            if let Some(rest) = t.strip_prefix("import ")
                && starts_with_pkg(rest, pkg)
            {
                return true;
            }
        }
    }
    false
}

fn starts_with_pkg(s: &str, pkg: &str) -> bool {
    let s = s.trim_start();
    if let Some(after) = s.strip_prefix(pkg) {
        after.is_empty()
            || matches!(
                after.as_bytes()[0],
                b'.' | b' ' | b'\t' | b',' | b':' | b';'
            )
    } else {
        false
    }
}

fn mask_c_string_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let quote = b;
            out.push(quote);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() {
                    out.push(b' ');
                    if bytes[i + 1] == b'\n' {
                        out.push(b'\n');
                    } else {
                        out.push(b' ');
                    }
                    i += 2;
                    continue;
                }
                if c == quote {
                    out.push(quote);
                    i += 1;
                    break;
                }
                out.push(if c == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

fn mask_python_strings_and_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if (b == b'"' || b == b'\'')
            && i + 2 < bytes.len()
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let q = b;
            out.extend_from_slice(&[b' ', b' ', b' ']);
            i += 3;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(b' ');
                    out.push(if bytes[i + 1] == b'\n' { b'\n' } else { b' ' });
                    i += 2;
                    continue;
                }
                if bytes[i] == q
                    && i + 2 < bytes.len()
                    && bytes[i + 1] == q
                    && bytes[i + 2] == q
                {
                    out.extend_from_slice(&[b' ', b' ', b' ']);
                    i += 3;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let q = b;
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
                if bytes[i] == b'\n' {
                    out.push(b'\n');
                    i += 1;
                    break;
                }
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

// ── Common types ───────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct UiWidgetInfo {
    name: String,
    role: String,
    label: Option<String>,
    context: Option<String>,
    evidence: String,
}

#[derive(Debug, Clone)]
struct UiConnection {
    sender: String,
    signal_name: String,
    receiver: String,
    slot_name: String,
    evidence: String,
}

#[derive(Debug, Clone)]
struct WidgetVarInfo {
    role: String,
    label: Option<String>,
    context: Option<String>,
    evidence: String,
}

#[derive(Debug, Clone)]
struct RawFunc {
    rel: String,
    lines: Vec<String>,
    body_start_line: usize, // 1-based line number of lines[0]
}

#[derive(Debug, Clone)]
struct CppConnect {
    sender: String,
    signal_class: Option<String>,
    signal_name: String,
    slot_class: Option<String>,
    slot_name: String,
    lambda_key: Option<String>,
    enclosing_class: Option<String>,
    evidence: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Cpp,
    Qml,
}

// ── Qt Designer .ui XML parser ─────────────────────────────────────────────

struct ParsedUiFile {
    widgets: Vec<UiWidgetInfo>,
    connections: Vec<UiConnection>,
}

fn parse_qt_ui_file(rel: &str, raw: &str) -> ParsedUiFile {
    let mut widgets = Vec::new();
    let mut connections = Vec::new();

    #[derive(Clone)]
    struct WidgetFrame {
        class: String,
        name: String,
        line: usize,
        label: Option<String>,
        is_action: bool,
    }

    let mut stack: Vec<WidgetFrame> = Vec::new();
    let mut in_text_prop_depth: Option<usize> = None;
    let mut capturing_string = false;
    let mut string_buf = String::new();

    let mut in_connection = false;
    let mut conn_line = 1usize;
    let mut conn_field: Option<&'static str> = None;
    let mut conn_buf = String::new();
    let mut conn_sender = String::new();
    let mut conn_signal = String::new();
    let mut conn_receiver = String::new();
    let mut conn_slot = String::new();

    // Tokenize tags and text while tracking 1-based line numbers
    let mut i = 0usize;
    let mut line = 1usize;
    let bytes = raw.as_bytes();

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Skip XML comments <!-- ... -->
            if raw[i..].starts_with("<!--") {
                if let Some(end) = raw[i + 4..].find("-->") {
                    line += raw[i..i + 4 + end + 3].bytes().filter(|&b| b == b'\n').count();
                    i += 4 + end + 3;
                    continue;
                } else {
                    break;
                }
            }
            let tag_line = line;
            let Some(rel_end) = raw[i + 1..].find('>') else {
                break;
            };
            let tag_inner = &raw[i + 1..i + 1 + rel_end];
            line += raw[i..i + 1 + rel_end + 1].bytes().filter(|&b| b == b'\n').count();
            i += 1 + rel_end + 1;

            let trimmed = tag_inner.trim();
            if trimmed.starts_with('?') || trimmed.starts_with('!') {
                continue;
            }
            let is_closing = trimmed.starts_with('/');
            let is_self_closing = !is_closing && trimmed.ends_with('/');
            let body = trimmed
                .trim_start_matches('/')
                .trim_end_matches('/')
                .trim();
            let tag_name = body
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("");

            if !is_closing {
                match tag_name {
                    "widget" => {
                        let class = xml_attr(body, "class").unwrap_or_default();
                        let name = xml_attr(body, "name").unwrap_or_default();
                        let frame = WidgetFrame {
                            class,
                            name,
                            line: tag_line,
                            label: None,
                            is_action: false,
                        };
                        if is_self_closing {
                            maybe_push_ui_widget(rel, &stack, &frame, &mut widgets);
                        } else {
                            stack.push(frame);
                        }
                    }
                    "action" => {
                        let name = xml_attr(body, "name").unwrap_or_default();
                        let frame = WidgetFrame {
                            class: "QAction".to_string(),
                            name,
                            line: tag_line,
                            label: None,
                            is_action: true,
                        };
                        if is_self_closing {
                            maybe_push_ui_widget(rel, &stack, &frame, &mut widgets);
                        } else {
                            stack.push(frame);
                        }
                    }
                    "property" => {
                        if !is_self_closing && xml_attr(body, "name").as_deref() == Some("text") {
                            in_text_prop_depth = Some(stack.len());
                        }
                    }
                    "string" => {
                        if !is_self_closing && in_text_prop_depth == Some(stack.len()) {
                            capturing_string = true;
                            string_buf.clear();
                        }
                    }
                    "connection" => {
                        in_connection = true;
                        conn_line = tag_line;
                        conn_sender.clear();
                        conn_signal.clear();
                        conn_receiver.clear();
                        conn_slot.clear();
                        conn_field = None;
                    }
                    "sender" if in_connection => {
                        conn_field = Some("sender");
                        conn_buf.clear();
                    }
                    "signal" if in_connection => {
                        conn_field = Some("signal");
                        conn_buf.clear();
                    }
                    "receiver" if in_connection => {
                        conn_field = Some("receiver");
                        conn_buf.clear();
                    }
                    "slot" if in_connection => {
                        conn_field = Some("slot");
                        conn_buf.clear();
                    }
                    _ => {}
                }
            } else {
                match tag_name {
                    "string" => {
                        if capturing_string {
                            let decoded = unescape_xml(string_buf.trim());
                            if let Some(top) = stack.last_mut()
                                && !decoded.is_empty()
                            {
                                top.label = Some(decoded);
                            }
                            capturing_string = false;
                            string_buf.clear();
                        }
                    }
                    "property" => {
                        if in_text_prop_depth == Some(stack.len()) {
                            in_text_prop_depth = None;
                        }
                    }
                    "widget" | "action" => {
                        if let Some(frame) = stack.pop() {
                            maybe_push_ui_widget(rel, &stack, &frame, &mut widgets);
                        }
                    }
                    "sender" | "signal" | "receiver" | "slot" if in_connection => {
                        let val = unescape_xml(conn_buf.trim());
                        match conn_field {
                            Some("sender") => conn_sender = val,
                            Some("signal") => conn_signal = val,
                            Some("receiver") => conn_receiver = val,
                            Some("slot") => conn_slot = val,
                            _ => {}
                        }
                        conn_field = None;
                        conn_buf.clear();
                    }
                    "connection" if in_connection => {
                        in_connection = false;
                        if !conn_sender.is_empty() && !conn_slot.is_empty() {
                            connections.push(UiConnection {
                                sender: conn_sender.clone(),
                                signal_name: strip_signature(&conn_signal),
                                receiver: if conn_receiver.is_empty() {
                                    "MainWindow".to_string()
                                } else {
                                    conn_receiver.clone()
                                },
                                slot_name: strip_signature(&conn_slot),
                                evidence: format!("{rel}:{conn_line}"),
                            });
                        }
                    }
                    _ => {}
                }
            }

            fn maybe_push_ui_widget(
                rel: &str,
                stack: &[WidgetFrame],
                frame: &WidgetFrame,
                out: &mut Vec<UiWidgetInfo>,
            ) {
                if frame.name.is_empty() {
                    return;
                }
                let is_interactive =
                    frame.is_action || QT_UI_CLASSES.iter().any(|c| *c == frame.class);
                if !is_interactive {
                    return;
                }
                let context = stack
                    .iter()
                    .rev()
                    .find(|f| matches!(f.class.as_str(), "QMainWindow" | "QDialog"))
                    .map(|f| {
                        if !f.name.is_empty() {
                            f.name.clone()
                        } else {
                            f.class.clone()
                        }
                    })
                    .or_else(|| stack.first().map(|f| f.name.clone()).filter(|s| !s.is_empty()));
                let role = role_from_qt_class(&frame.class).to_string();
                out.push(UiWidgetInfo {
                    name: frame.name.clone(),
                    role,
                    label: frame.label.clone(),
                    context,
                    evidence: format!("{rel}:{}", frame.line),
                });
            }
        } else {
            let next_lt = raw[i..].find('<').map(|p| i + p).unwrap_or(raw.len());
            let chunk = &raw[i..next_lt];
            if capturing_string {
                string_buf.push_str(chunk);
            }
            if conn_field.is_some() {
                conn_buf.push_str(chunk);
            }
            line += chunk.bytes().filter(|&b| b == b'\n').count();
            i = next_lt;
        }
    }

    ParsedUiFile {
        widgets,
        connections,
    }
}

fn xml_attr(tag_body: &str, attr: &str) -> Option<String> {
    let bytes = tag_body.as_bytes();
    let needle = attr.as_bytes();
    let mut i = 0;
    while i + needle.len() < bytes.len() {
        let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
        if prev_ok && &bytes[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    j += 1;
                    let start = j;
                    while j < bytes.len() && bytes[j] != q {
                        j += 1;
                    }
                    return Some(unescape_xml(&tag_body[start..j]));
                }
            }
        }
        i += 1;
    }
    None
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn strip_signature(sig: &str) -> String {
    sig.trim()
        .split('(')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

// ── C++ extraction ─────────────────────────────────────────────────────────

fn extract_cpp_widgets(
    rel: &str,
    stripped: &str,
    out: &mut BTreeMap<String, WidgetVarInfo>,
) {
    let mut current_class: Option<String> = None;
    for (idx, line) in stripped.lines().enumerate() {
        let t = line.trim();
        if let Some(cls) = parse_cpp_class_decl(t) {
            current_class = Some(cls);
        }
        // e.g. `auto *btn = new QPushButton("&Delete", this);`
        if let Some(new_pos) = t.find("new ") {
            let after_new = t[new_pos + 4..].trim_start();
            for cls in QT_UI_CLASSES {
                if let Some(rest) = after_new.strip_prefix(cls)
                    && rest.starts_with('(')
                {
                    let lhs = t[..new_pos].trim_end().trim_end_matches('=').trim();
                    let var = lhs
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '>' && c != '-')
                        .next_back()
                        .unwrap_or("")
                        .trim_start_matches('*');
                    if !var.is_empty() {
                        let label = extract_first_string_arg(&rest[1..]);
                        out.insert(
                            var.to_string(),
                            WidgetVarInfo {
                                role: role_from_qt_class(cls).to_string(),
                                label,
                                context: current_class.clone(),
                                evidence: format!("{rel}:{}", idx + 1),
                            },
                        );
                    }
                    break;
                }
            }
        }
        // e.g. `btn->setText(tr("&Save"));`
        if let Some(pos) = t.find("->setText(") {
            let var = t[..pos]
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '>' && c != '-')
                .next_back()
                .unwrap_or("");
            if let Some(label) = extract_first_string_arg(&t[pos + "->setText(".len()..])
                && let Some(info) = out.get_mut(var)
            {
                info.label = Some(label);
            }
        }
    }
}

fn extract_cpp_functions(
    rel: &str,
    stripped: &str,
    methods: &mut BTreeMap<String, RawFunc>,
    by_short: &mut BTreeMap<String, Vec<String>>,
) {
    let lines: Vec<&str> = stripped.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        // Look for `ClassName::methodName(` or free function definition ending in `{`
        if !t.is_empty()
            && !t.starts_with('#')
            && !t.starts_with("if ")
            && !t.starts_with("if(")
            && !t.starts_with("for ")
            && !t.starts_with("for(")
            && !t.starts_with("while ")
            && !t.starts_with("while(")
            && !t.starts_with("switch")
            && !t.starts_with("else")
            && !t.starts_with("namespace ")
            && !t.starts_with("class ")
            && !t.starts_with("struct ")
            && !t.starts_with("return ")
            && t.contains('(')
        {
            if let Some((key, short)) = parse_cpp_func_header(&lines, i) {
                // Verify it's a definition (next `{` appears before `;`)
                if is_cpp_func_definition(&lines, i)
                    && let Some((open_idx, close_idx)) = extract_brace_body(&lines, i)
                {
                    let body_lines: Vec<String> = lines[open_idx..=close_idx]
                        .iter()
                        .map(|s| s.to_string())
                        .collect();
                    let rf = RawFunc {
                        rel: rel.to_string(),
                        lines: body_lines,
                        body_start_line: open_idx + 1,
                    };
                    methods.insert(key.clone(), rf);
                    let list = by_short.entry(short).or_default();
                    if !list.contains(&key) {
                        list.push(key);
                    }
                    i = close_idx + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn parse_cpp_func_header(lines: &[&str], idx: usize) -> Option<(String, String)> {
    let line = lines[idx].trim();
    if line.ends_with(';') {
        return None;
    }
    let paren = line.find('(')?;
    let before = line[..paren].trim();
    if before.is_empty()
        || before.contains('=')
        || before.contains("->")
        || before.contains('.')
        || before.contains("<<")
    {
        return None;
    }
    // Extract trailing identifier or `Class::method`
    let token = before
        .split_whitespace()
        .next_back()?
        .trim_start_matches('*')
        .trim_start_matches('&');
    if token.is_empty() || token.starts_with('~') {
        return None;
    }
    if let Some((cls, method)) = token.rsplit_once("::") {
        let cls = cls.rsplit("::").next().unwrap_or(cls);
        if is_ident(cls) && is_ident(method) {
            return Some((format!("{cls}::{method}"), method.to_string()));
        }
    } else if is_ident(token)
        && !matches!(token, "if" | "for" | "while" | "switch" | "catch" | "connect")
    {
        return Some((token.to_string(), token.to_string()));
    }
    None
}

fn is_cpp_func_definition(lines: &[&str], start_idx: usize) -> bool {
    for line in lines.iter().skip(start_idx).take(6) {
        let t = line.trim();
        let brace = t.find('{');
        let semi = t.find(';');
        match (brace, semi) {
            (Some(b), Some(s)) => return b < s,
            (Some(_), None) => return true,
            (None, Some(_)) => return false,
            (None, None) => {}
        }
    }
    false
}

fn parse_cpp_class_decl(t: &str) -> Option<String> {
    let rest = t
        .strip_prefix("class ")
        .or_else(|| t.strip_prefix("struct "))?;
    let name = rest
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()?;
    if !name.is_empty() && !t.ends_with(';') {
        Some(name.to_string())
    } else {
        None
    }
}

fn extract_cpp_connects(
    rel: &str,
    stripped: &str,
    lambda_counter: &mut usize,
    lambdas: &mut BTreeMap<String, RawFunc>,
) -> Vec<CppConnect> {
    let lines: Vec<&str> = stripped.lines().collect();
    let mut out = Vec::new();
    let mut current_class: Option<String> = None;

    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let t = line.trim();
        if let Some((key, _)) = parse_cpp_func_header(&lines, i)
            && is_cpp_func_definition(&lines, i)
        {
            if let Some((cls, _)) = key.rsplit_once("::") {
                current_class = Some(cls.to_string());
            }
        } else if let Some(cls) = parse_cpp_class_decl(t) {
            current_class = Some(cls);
        }

        // Find `connect(` as a standalone call (or `QObject::connect(`)
        if let Some(pos) = find_call_pos(line, "connect") {
            let start_line = i + 1;
            let (call_text, end_idx) = collect_balanced_call(&lines, i, pos + "connect".len());
            if let Some(mut conn) = parse_cpp_connect_args(
                &call_text,
                rel,
                start_line,
                current_class.as_deref(),
                &lines,
                i,
                lambda_counter,
                lambdas,
            ) {
                conn.evidence = format!("{rel}:{start_line}");
                out.push(conn);
                let _ = end_idx;
            }
        }
        i += 1;
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn parse_cpp_connect_args(
    args_with_parens: &str,
    rel: &str,
    start_line: usize,
    enclosing_class: Option<&str>,
    lines: &[&str],
    line_idx: usize,
    lambda_counter: &mut usize,
    lambdas: &mut BTreeMap<String, RawFunc>,
) -> Option<CppConnect> {
    let inner = args_with_parens
        .trim()
        .strip_prefix('(')?
        .strip_suffix(')')?;
    let args = split_top_level_args(inner);
    if args.len() < 3 {
        return None;
    }

    let sender = args[0].trim().to_string();
    let (signal_class, signal_name) = parse_cpp_signal_arg(args[1].trim())?;

    // Skip non-UI thread/timer plumbing
    if matches!(
        signal_name.as_str(),
        "started" | "finished" | "destroyed" | "aboutToQuit" | "timeout"
    ) {
        return None;
    }

    // Lambda form: connect(sender, &QPushButton::clicked, this, [this]() { ... }) or 3-arg
    let slot_arg = if args.len() >= 4 {
        args[3].trim()
    } else {
        args[2].trim()
    };

    if slot_arg.starts_with('[')
        && let Some((open_idx, close_idx)) = extract_brace_body(lines, line_idx)
    {
        *lambda_counter += 1;
        let lkey = format!("lambda_{}_{}", sanitize_action_segment(&sender), *lambda_counter);
        let body_lines: Vec<String> = lines[open_idx..=close_idx]
            .iter()
            .map(|s| s.to_string())
            .collect();
        lambdas.insert(
            lkey.clone(),
            RawFunc {
                rel: rel.to_string(),
                lines: body_lines,
                body_start_line: open_idx + 1,
            },
        );
        return Some(CppConnect {
            sender,
            signal_class,
            signal_name,
            slot_class: None,
            slot_name: lkey.clone(),
            lambda_key: Some(lkey),
            enclosing_class: enclosing_class.map(|s| s.to_string()),
            evidence: format!("{rel}:{start_line}"),
        });
    }

    let (slot_class, slot_name) = parse_cpp_slot_arg(slot_arg, enclosing_class)?;
    Some(CppConnect {
        sender,
        signal_class,
        signal_name,
        slot_class,
        slot_name,
        lambda_key: None,
        enclosing_class: enclosing_class.map(|s| s.to_string()),
        evidence: format!("{rel}:{start_line}"),
    })
}

fn parse_cpp_signal_arg(arg: &str) -> Option<(Option<String>, String)> {
    // Old-style: SIGNAL(clicked())
    if let Some(rest) = arg.strip_prefix("SIGNAL(")
        && let Some(inner) = rest.strip_suffix(')')
    {
        let sig = strip_signature(inner);
        return if sig.is_empty() {
            None
        } else {
            Some((None, sig))
        };
    }
    // Modern PMF: &QPushButton::clicked
    let cleaned = arg.trim_start_matches('&').trim();
    if let Some((cls, name)) = cleaned.rsplit_once("::") {
        let cls = cls.rsplit("::").next().unwrap_or(cls).to_string();
        return Some((Some(cls), name.trim().to_string()));
    }
    None
}

fn parse_cpp_slot_arg(arg: &str, enclosing_class: Option<&str>) -> Option<(Option<String>, String)> {
    // Old-style: SLOT(onDelete())
    if let Some(rest) = arg.strip_prefix("SLOT(")
        && let Some(inner) = rest.strip_suffix(')')
    {
        let slot = strip_signature(inner);
        return if slot.is_empty() {
            None
        } else {
            Some((enclosing_class.map(|s| s.to_string()), slot))
        };
    }
    // Modern PMF: &MainWindow::onDelete
    let cleaned = arg.trim_start_matches('&').trim();
    if let Some((cls, name)) = cleaned.rsplit_once("::") {
        let cls = cls.rsplit("::").next().unwrap_or(cls).to_string();
        return Some((Some(cls), name.trim().to_string()));
    }
    if is_ident(cleaned) {
        return Some((enclosing_class.map(|s| s.to_string()), cleaned.to_string()));
    }
    None
}

fn resolve_cpp_slot(
    slot_class: &Option<String>,
    slot_name: &str,
    enclosing_class: Option<&str>,
    methods: &BTreeMap<String, RawFunc>,
    by_short: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    if let Some(cls) = slot_class {
        let k = format!("{cls}::{slot_name}");
        if methods.contains_key(&k) {
            return Some(k);
        }
    }
    if let Some(cls) = enclosing_class {
        let k = format!("{cls}::{slot_name}");
        if methods.contains_key(&k) {
            return Some(k);
        }
    }
    if methods.contains_key(slot_name) {
        return Some(slot_name.to_string());
    }
    if let Some(candidates) = by_short.get(slot_name)
        && candidates.len() == 1
    {
        return Some(candidates[0].clone());
    }
    None
}

fn build_cpp_function_map(
    methods: &BTreeMap<String, RawFunc>,
    by_short: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, Vec<IrStmt>> {
    let mut out = BTreeMap::new();
    let mut unused_not_mapped = Vec::new();
    for (key, rf) in methods {
        let mut visiting = BTreeSet::new();
        visiting.insert(key.clone());
        let stmts = lower_c_like_body(
            &rf.rel,
            &rf.lines,
            rf.body_start_line,
            methods,
            by_short,
            0,
            &mut visiting,
            Lang::Cpp,
            &mut unused_not_mapped,
        );
        out.insert(key.clone(), stmts);
    }
    out
}

// ── C++ / QML body lowering ────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn lower_c_like_body(
    rel: &str,
    lines: &[String],
    body_start_line: usize,
    funcs: &BTreeMap<String, RawFunc>,
    by_short: &BTreeMap<String, Vec<String>>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    lang: Lang,
    not_mapped: &mut Vec<NotMappedSurface>,
) -> Vec<IrStmt> {
    let line_refs: Vec<&str> = lines.iter().map(|s| s.as_str()).collect();
    // Strip outer `{` and `}` if present
    let (start_i, end_i) = trim_outer_braces(&line_refs);
    lower_c_like_slice(
        rel,
        &line_refs[start_i..=end_i],
        body_start_line + start_i,
        funcs,
        by_short,
        depth,
        visiting,
        lang,
        not_mapped,
    )
}

#[allow(clippy::too_many_arguments)]
fn lower_c_like_slice(
    rel: &str,
    lines: &[&str],
    start_line_1based: usize,
    funcs: &BTreeMap<String, RawFunc>,
    by_short: &BTreeMap<String, Vec<String>>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    lang: Lang,
    not_mapped: &mut Vec<NotMappedSurface>,
) -> Vec<IrStmt> {
    let mut stmts = Vec::new();
    let mut confirm_var: Option<(String, String, String)> = None; // (var, ev, raw)
    let mut file_dialog_var: Option<(String, String, String)> = None;

    let mut i = 0;
    while i < lines.len() {
        let raw_line = lines[i];
        let trimmed = raw_line.trim();
        let line_no = start_line_1based + i;
        let ev = format!("{rel}:{line_no}");

        if trimmed.is_empty() || trimmed == "{" || trimmed == "}" || trimmed == "return;" {
            i += 1;
            continue;
        }

        // Track `auto reply = QMessageBox::warning(...)` or `reply = QMessageBox.warning(...)`
        if is_confirm_dialog_call(trimmed) {
            // Collect multi-line call text
            let full_call = collect_stmt_text(lines, i);
            if !trimmed.starts_with("if") {
                if let Some(var) = extract_assigned_var(trimmed) {
                    confirm_var = Some((var, ev.clone(), full_call));
                } else {
                    // Bare confirmation dialog call without capture
                    stmts.push(confirm_dialog_guard(ev.clone(), full_call));
                }
                i += 1;
                continue;
            }
        }

        // Track `QString path = QFileDialog::getOpenFileName(...)`
        if is_file_dialog_call(trimmed) && !trimmed.starts_with("if") {
            let full_call = collect_stmt_text(lines, i);
            if let Some(var) = extract_assigned_var(trimmed) {
                file_dialog_var = Some((var, ev.clone(), full_call));
            } else {
                stmts.push(file_dialog_guard(ev.clone(), full_call));
            }
            i += 1;
            continue;
        }

        // Handle `if (...)` branches
        if let Some(cond) = extract_c_if_condition(trimmed) {
            let (then_slice, else_slice, next_i) = extract_c_if_else_slices(lines, i);
            let then_has_return = slice_has_return(&then_slice);
            let then_body = lower_c_like_slice(
                rel,
                &then_slice,
                start_line_1based + i,
                funcs,
                by_short,
                depth,
                visiting,
                lang,
                not_mapped,
            );
            let else_body = else_slice
                .as_ref()
                .map(|es| {
                    lower_c_like_slice(
                        rel,
                        es,
                        start_line_1based + i,
                        funcs,
                        by_short,
                        depth,
                        visiting,
                        lang,
                        not_mapped,
                    )
                })
                .unwrap_or_default();

            let classified = classify_c_condition(
                &cond,
                confirm_var.as_ref(),
                file_dialog_var.as_ref(),
                &ev,
            );

            if let Some(cls) = classified {
                match cls {
                    ClassifiedCond::ConfirmExitOnTrue(c_ev, c_raw) => {
                        if then_has_return && else_slice.is_none() {
                            stmts.push(confirm_dialog_guard(c_ev, c_raw));
                        } else {
                            stmts.push(IrStmt::BranchSplit {
                                then_guard: make_guard(
                                    "user.confirm_dialog",
                                    json!("cancelled"),
                                    c_ev.clone(),
                                    Some(c_raw.clone()),
                                ),
                                else_guard: make_guard(
                                    "user.confirm_dialog",
                                    json!("accepted"),
                                    c_ev,
                                    Some(c_raw),
                                ),
                                then_body,
                                else_body,
                            });
                        }
                    }
                    ClassifiedCond::ConfirmAcceptOnTrue(c_ev, c_raw) => {
                        stmts.push(IrStmt::BranchSplit {
                            then_guard: make_guard(
                                "user.confirm_dialog",
                                json!("accepted"),
                                c_ev.clone(),
                                Some(c_raw.clone()),
                            ),
                            else_guard: make_guard(
                                "user.confirm_dialog",
                                json!("cancelled"),
                                c_ev,
                                Some(c_raw),
                            ),
                            then_body,
                            else_body,
                        });
                    }
                    ClassifiedCond::FileDialogCancelOnTrue(f_ev, f_raw) => {
                        if then_has_return && else_slice.is_none() {
                            stmts.push(file_dialog_guard(f_ev, f_raw));
                        } else {
                            stmts.push(IrStmt::BranchSplit {
                                then_guard: make_guard(
                                    "user.file_dialog",
                                    json!("cancelled"),
                                    f_ev.clone(),
                                    Some(f_raw.clone()),
                                ),
                                else_guard: make_guard(
                                    "user.file_dialog",
                                    json!("selected"),
                                    f_ev,
                                    Some(f_raw),
                                ),
                                then_body,
                                else_body,
                            });
                        }
                    }
                    ClassifiedCond::FileDialogSelectedOnTrue(f_ev, f_raw) => {
                        stmts.push(IrStmt::BranchSplit {
                            then_guard: make_guard(
                                "user.file_dialog",
                                json!("selected"),
                                f_ev.clone(),
                                Some(f_raw.clone()),
                            ),
                            else_guard: make_guard(
                                "user.file_dialog",
                                json!("cancelled"),
                                f_ev,
                                Some(f_raw),
                            ),
                            then_body,
                            else_body,
                        });
                    }
                    ClassifiedCond::BoolPred {
                        predicate,
                        true_val,
                    } => {
                        if then_has_return && else_slice.is_none() {
                            stmts.push(bool_guard_exit(
                                predicate,
                                true_val,
                                ev.clone(),
                                cond.clone(),
                                None,
                            ));
                        } else {
                            stmts.push(IrStmt::BranchSplit {
                                then_guard: make_guard(
                                    predicate,
                                    json!(true_val),
                                    ev.clone(),
                                    Some(cond.clone()),
                                ),
                                else_guard: make_guard(
                                    predicate,
                                    json!(!true_val),
                                    ev.clone(),
                                    Some(cond.clone()),
                                ),
                                then_body,
                                else_body,
                            });
                        }
                    }
                }
            } else {
                // Unrecognized condition: only emit UNKNOWN_CONDITION if it guards a mutation
                let body_mutates =
                    stmts_have_mutation(&then_body) || stmts_have_mutation(&else_body);
                let rest_mutates = then_has_return
                    && else_slice.is_none()
                    && slice_likely_has_mutation(&lines[next_i..]);
                if then_has_return && else_slice.is_none() && rest_mutates {
                    stmts.push(IrStmt::GuardReturn {
                        true_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(true),
                            ev.clone(),
                            Some(cond.clone()),
                        ),
                        false_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(false),
                            ev.clone(),
                            Some(cond.clone()),
                        ),
                        before_return: then_body,
                        exit_outcome: Outcome::Noop,
                        branch_id: Some("unknown_guard_exit".to_string()),
                    });
                } else if body_mutates {
                    stmts.push(IrStmt::BranchSplit {
                        then_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(true),
                            ev.clone(),
                            Some(cond.clone()),
                        ),
                        else_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(false),
                            ev.clone(),
                            Some(cond.clone()),
                        ),
                        then_body,
                        else_body,
                    });
                } else {
                    stmts.extend(then_body);
                    stmts.extend(else_body);
                }
            }

            i = next_i;
            continue;
        }

        // Direct native/Qt effect sinks
        let line_effects = detect_c_like_effects(trimmed, &ev, lang, funcs, by_short, not_mapped);
        if !line_effects.is_empty() {
            for eff in line_effects {
                stmts.push(IrStmt::Emit(eff));
            }
            i += 1;
            continue;
        }

        // 1-hop helper inlining for local C++ / QML function calls
        if depth < MAX_INLINE_DEPTH
            && let Some(callee) = extract_local_call(trimmed, funcs, by_short)
            && !visiting.contains(&callee)
            && let Some(cf) = funcs.get(&callee)
        {
            visiting.insert(callee.clone());
            let inlined = lower_c_like_body(
                &cf.rel,
                &cf.lines,
                cf.body_start_line,
                funcs,
                by_short,
                depth + 1,
                visiting,
                lang,
                not_mapped,
            );
            visiting.remove(&callee);
            stmts.extend(inlined);
        }

        i += 1;
    }

    // If a confirmation or file dialog was assigned and never checked in an `if`, keep its guard
    if let Some((_, c_ev, c_raw)) = confirm_var
        && !stmts_have_predicate(&stmts, "user.confirm_dialog")
    {
        stmts.insert(0, confirm_dialog_guard(c_ev, c_raw));
    }
    if let Some((_, f_ev, f_raw)) = file_dialog_var
        && !stmts_have_predicate(&stmts, "user.file_dialog")
    {
        stmts.insert(0, file_dialog_guard(f_ev, f_raw));
    }

    stmts
}

fn detect_c_like_effects(
    line: &str,
    ev: &str,
    lang: Lang,
    funcs: &BTreeMap<String, RawFunc>,
    by_short: &BTreeMap<String, Vec<String>>,
    not_mapped: &mut Vec<NotMappedSurface>,
) -> Vec<Effect> {
    let mut effects = Vec::new();
    let evs = vec![ev.to_string()];

    // Trash (reversible)
    if line.contains("moveToTrash") {
        let target = extract_first_string_arg_after(line, "moveToTrash")
            .unwrap_or_else(|| "selected_path".to_string());
        effects.push(effect_fs_trash(
            &target,
            "QFile::moveToTrash",
            evs.clone(),
        ));
    }

    // Recursive delete (irreversible, Cascade)
    if line.contains("removeRecursively") {
        let target = extract_first_string_arg_after(line, "QDir")
            .or_else(|| extract_first_string_arg_after(line, "removeRecursively"))
            .unwrap_or_else(|| "directory".to_string());
        effects.push(effect_fs_delete(
            &target,
            Scope::Cascade,
            "QDir::removeRecursively",
            evs.clone(),
        ));
    } else if line.contains("QFile::remove") {
        let target = extract_first_string_arg_after(line, "QFile::remove")
            .unwrap_or_else(|| "file".to_string());
        effects.push(effect_fs_delete(
            &target,
            Scope::Single,
            "QFile::remove",
            evs.clone(),
        ));
    }

    // File writes
    if line.contains("QSaveFile") {
        let target = extract_first_string_arg_after(line, "QSaveFile")
            .unwrap_or_else(|| "file".to_string());
        effects.push(effect_fs_write(
            &target,
            EffectOp::Update,
            Reversibility::Yes,
            "QSaveFile atomic write",
            evs.clone(),
        ));
    } else if line.contains(".open(") && (line.contains("WriteOnly") || line.contains("Append")) {
        let target = extract_first_string_arg_after(line, "QFile")
            .unwrap_or_else(|| "file".to_string());
        let rev = if line.contains("Append") {
            Reversibility::Yes
        } else {
            Reversibility::No
        };
        effects.push(effect_fs_write(
            &target,
            EffectOp::Update,
            rev,
            "QFile::open write mode",
            evs.clone(),
        ));
    }

    // QSettings write
    if line.contains("setValue(") && (line.contains("QSettings") || line.to_ascii_lowercase().contains("setting")) {
        let key = extract_first_string_arg_after(line, "setValue")
            .unwrap_or_else(|| "key".to_string());
        effects.push(effect_settings_write(
            "qsettings",
            &key,
            "QSettings::setValue",
            evs.clone(),
        ));
    }

    // D-Bus call
    if line.contains("QDBusInterface")
        || line.contains("QDBusConnection")
        || (line.contains(".call(") && line.to_ascii_lowercase().contains("dbus"))
    {
        let target = extract_first_string_arg_after(line, "QDBusInterface")
            .or_else(|| extract_first_string_arg_after(line, "call"))
            .unwrap_or_else(|| "service".to_string());
        effects.push(effect_dbus_call(
            &target,
            "QDBusInterface / QDBusConnection call",
            evs.clone(),
        ));
    }

    // Subprocess
    if line.contains("QProcess::start")
        || line.contains("QProcess::execute")
        || line.contains("QProcess::startDetached")
        || (line.contains(".start(") && line.to_ascii_lowercase().contains("proc"))
    {
        let cmd = extract_first_string_arg_after(line, "start")
            .or_else(|| extract_first_string_arg_after(line, "execute"))
            .or_else(|| extract_first_string_arg_after(line, "startDetached"));
        effects.push(effect_subprocess(
            cmd.as_deref(),
            "QProcess execution",
            evs.clone(),
        ));
    }

    // DesktopServices openUrl
    if line.contains("QDesktopServices::openUrl") || line.contains("Qt.openUrlExternally") {
        effects.push(effect_subprocess(
            Some("open_url"),
            "QDesktopServices::openUrl / Qt.openUrlExternally",
            evs.clone(),
        ));
    }

    // Clipboard write
    if line.contains("clipboard") && line.contains("setText(")
        || line.contains("QClipboard::setText")
    {
        effects.push(effect_clipboard_write("QClipboard::setText", evs.clone()));
    }

    // Background worker / QThread
    if line.contains("->start()")
        && (line.to_ascii_lowercase().contains("thread")
            || line.to_ascii_lowercase().contains("worker"))
    {
        effects.push(effect_deferred_worker("QThread", "QThread::start", evs.clone()));
    } else if line.contains("emit ") && line.contains('(') {
        let sig = line
            .split("emit ")
            .nth(1)
            .and_then(|s| s.split('(').next())
            .map(str::trim)
            .unwrap_or("signal");
        if sig.to_ascii_lowercase().contains("job")
            || sig.to_ascii_lowercase().contains("start")
            || sig.to_ascii_lowercase().contains("request")
            || sig.to_ascii_lowercase().contains("refresh")
        {
            effects.push(effect_deferred_worker(sig, format!("emit {sig}(...)"), evs.clone()));
        }
    }

    // Notifications
    if line.contains("QMessageBox::information")
        || line.contains("QMessageBox::critical")
        || line.contains("showMessage(")
    {
        effects.push(effect_ui_notify(
            "notification",
            "QMessageBox / statusBar notification",
            evs.clone(),
        ));
    }

    // UI state transitions
    if line.contains("QApplication::quit") || line.contains("QCoreApplication::quit") || line.contains("Qt.quit(") {
        effects.push(effect_ui_state("app_quit", "application quit", evs.clone()));
    } else if line.contains("setCurrentIndex(")
        || line.contains("->close()")
        || line.contains("->accept()")
        || line.contains("->reject()")
        || line.contains(".close()")
        || line.contains(".accept()")
        || line.contains(".reject()")
        || line.contains("->show()")
        || line.contains("->hide()")
        || line.contains("close()")
        || line.contains("accept()")
        || line.contains("reject()")
    {
        effects.push(effect_ui_state("window_state", "UI state change", evs.clone()));
    }

    // QML unresolvable backend object calls (e.g. `backend.exportData()`)
    if lang == Lang::Qml
        && effects.is_empty()
        && let Some((obj, method)) = extract_qml_object_call(line)
        && !is_qml_builtin_object(&obj)
        && !funcs.contains_key(&method)
        && !by_short.contains_key(&method)
    {
        let selector = format!("{obj}.{method}");
        not_mapped.push(NotMappedSurface {
            surface: Surface::Ui,
            kind: "qml_backend_call".to_string(),
            selector: selector.clone(),
            evidence: ev.to_string(),
            reason: format!("QML handler calls unresolved backend object method {selector}"),
        });
        effects.push(effect_unknown(
            format!("call:{selector}"),
            format!("unresolved QML backend call {selector}"),
            evs,
        ));
    }

    effects
}

// ── QML extraction & lowering ──────────────────────────────────────────────

fn lower_qml_file(rel: &str, raw: &str, ir: &mut IrProgram) {
    let stripped = strip_c_style_comments(raw);
    let lines: Vec<&str> = stripped.lines().collect();

    // Determine default context from file stem or root component `id:`
    let file_stem = Path::new(rel)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "Qml".to_string());

    // Collect local QML `function foo(...) { ... }` definitions for 1-hop inlining
    let mut local_funcs: BTreeMap<String, RawFunc> = BTreeMap::new();
    let mut by_short: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("function ")
            && let Some(paren) = rest.find('(')
        {
            let name = rest[..paren].trim().to_string();
            if is_ident(&name)
                && let Some((open_idx, close_idx)) = extract_brace_body(&lines, idx)
            {
                local_funcs.insert(
                    name.clone(),
                    RawFunc {
                        rel: rel.to_string(),
                        lines: lines[open_idx..=close_idx]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                        body_start_line: open_idx + 1,
                    },
                );
                by_short.insert(name.clone(), vec![name]);
            }
        }
    }

    const QML_COMPONENTS: &[(&str, &str)] = &[
        ("Button", "button"),
        ("ToolButton", "tool_button"),
        ("RoundButton", "button"),
        ("TabButton", "tab"),
        ("MenuItem", "menu_item"),
        ("Action", "action"),
        ("Switch", "switch"),
        ("CheckBox", "checkbox"),
        ("RadioButton", "radio"),
        ("Dialog", "dialog"),
    ];

    const QML_HANDLERS: &[(&str, &str)] = &[
        ("onClicked:", "clicked"),
        ("onTriggered:", "triggered"),
        ("onAccepted:", "accepted"),
        ("onRejected:", "rejected"),
        ("onToggled:", "toggled"),
        ("onCheckedChanged:", "toggled"),
    ];

    let mut comp_counter = 0usize;
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        let matched = QML_COMPONENTS.iter().find(|(comp, _)| {
            t.starts_with(comp)
                && t[comp.len()..].trim_start().starts_with('{')
        });

        let Some((comp_name, role)) = matched else {
            i += 1;
            continue;
        };

        let Some((open_idx, close_idx)) = extract_brace_body(&lines, i) else {
            i += 1;
            continue;
        };

        comp_counter += 1;
        let comp_ev = format!("{rel}:{}", i + 1);
        let mut comp_id: Option<String> = None;
        let mut comp_label: Option<String> = None;

        // Scan direct metadata properties (id, text, title)
        let mut depth = 0i32;
        for line in &lines[open_idx..=close_idx] {
            let lt = line.trim();
            if depth == 1 {
                if comp_id.is_none()
                    && let Some(rest) = lt.strip_prefix("id:")
                {
                    let id = rest
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !id.is_empty() {
                        comp_id = Some(id.to_string());
                    }
                }
                if comp_label.is_none()
                    && let Some(rest) = lt
                        .strip_prefix("text:")
                        .or_else(|| lt.strip_prefix("title:"))
                {
                    comp_label = extract_first_string_arg(rest);
                }
            }
            for ch in line.chars() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
        }

        // Scan handlers at depth 1 inside this component
        let mut h_depth = 0i32;
        let mut j = open_idx;
        while j <= close_idx {
            let lt = lines[j].trim();
            if h_depth == 1
                && let Some((prefix, event_name)) = QML_HANDLERS
                    .iter()
                    .find(|(p, _)| lt.starts_with(p))
            {
                let h_ev = format!("{rel}:{}", j + 1);
                let after = lt[prefix.len()..].trim();
                let (body_lines, body_start_line, skip_to) = if after.starts_with('{') {
                    if let Some((bo, bc)) = extract_brace_body(&lines, j) {
                        let bl: Vec<String> = lines[bo..=bc]
                            .iter()
                            .enumerate()
                            .map(|(k, s)| {
                                if k == 0
                                    && let Some(p) = s.find(prefix)
                                {
                                    s[p + prefix.len()..].to_string()
                                } else {
                                    (*s).to_string()
                                }
                            })
                            .collect();
                        (bl, bo + 1, bc)
                    } else {
                        (vec![after.to_string()], j + 1, j)
                    }
                } else {
                    (vec![after.to_string()], j + 1, j)
                };

                let mut stmts = lower_c_like_body(
                    rel,
                    &body_lines,
                    body_start_line,
                    &local_funcs,
                    &by_short,
                    0,
                    &mut BTreeSet::new(),
                    Lang::Qml,
                    &mut ir.not_mapped,
                );
                if stmts.is_empty() {
                    stmts.push(IrStmt::Emit(effect_ui_state(
                        "qml_state",
                        format!("{comp_name} {event_name} handler"),
                        vec![h_ev.clone()],
                    )));
                }

                let seg_base = comp_id
                    .as_deref()
                    .or(comp_label.as_deref())
                    .map(clean_mnemonic_label)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("{comp_name}_{comp_counter}"));
                let seg = sanitize_action_segment(&format!("{seg_base}_{event_name}"));
                let action = build_ui_action_id(Some(&file_stem), &seg);
                let fn_key = format!("__qt_qml_{}_{}", sanitize_action_segment(&file_stem), seg);
                ir.functions.insert(fn_key.clone(), stmts);

                let selector = if let Some(id) = &comp_id {
                    format!("#{id}")
                } else {
                    format!("{comp_name}[{}]", sanitize_action_segment(&seg_base))
                };
                let trigger = gui_trigger(
                    selector,
                    *event_name,
                    Some(*role),
                    comp_label.as_deref(),
                    Some(&file_stem),
                    vec![comp_ev.clone(), h_ev],
                );
                insert_entry(ir, action, fn_key, trigger);

                // Update depth past skipped handler block
                for k in j..=skip_to {
                    for ch in lines[k].chars() {
                        if ch == '{' {
                            h_depth += 1;
                        } else if ch == '}' {
                            h_depth -= 1;
                        }
                    }
                }
                j = skip_to + 1;
                continue;
            }
            for ch in lines[j].chars() {
                if ch == '{' {
                    h_depth += 1;
                } else if ch == '}' {
                    h_depth -= 1;
                }
            }
            j += 1;
        }

        i += 1;
    }
}

fn extract_qml_object_call(line: &str) -> Option<(String, String)> {
    let paren = line.find('(')?;
    let prefix = line[..paren].trim();
    let expr = prefix
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
        .next_back()?;
    let (obj, method) = expr.rsplit_once('.')?;
    if is_ident(obj) && is_ident(method) {
        Some((obj.to_string(), method.to_string()))
    } else {
        None
    }
}

fn is_qml_builtin_object(obj: &str) -> bool {
    matches!(
        obj,
        "Qt" | "console" | "Math" | "JSON" | "Object" | "Array" | "String" | "Number" | "Date"
    )
}

// ── Python PySide6 / PySide2 / PyQt6 / PyQt5 lowering ──────────────────────

#[derive(Debug, Clone)]
struct PyDefInfo {
    name: String,
    class_name: Option<String>,
    body_start_idx: usize,
    body_end_idx: usize,
}

#[derive(Debug, Clone)]
struct PyConnect {
    widget_expr: String,
    signal_name: String,
    target_method: Option<String>,
    inline_call: Option<String>,
    class_name: Option<String>,
    evidence: String,
}

fn lower_qt_python_file(rel: &str, raw: &str, ir: &mut IrProgram) {
    let lines: Vec<&str> = raw.lines().collect();
    let file_stem = Path::new(rel)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "app".to_string());

    // 1. Index classes, methods, and top-level functions
    let mut defs: BTreeMap<String, PyDefInfo> = BTreeMap::new();
    let mut defs_by_short: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut class_stack: Vec<(usize, String)> = Vec::new(); // (indent, name)

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        while let Some((ci, _)) = class_stack.last() {
            if indent <= *ci {
                class_stack.pop();
            } else {
                break;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("class ") {
            let cls = rest
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or("")
                .to_string();
            if !cls.is_empty() {
                class_stack.push((indent, cls));
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("def ")
            && let Some(paren) = rest.find('(')
        {
            let name = rest[..paren].trim().to_string();
            if is_ident(&name) {
                let (_, end_idx) = extract_python_indent_body(&lines, idx);
                let class_name = class_stack.last().map(|(_, c)| c.clone());
                let key = match &class_name {
                    Some(c) => format!("{c}.{name}"),
                    None => name.clone(),
                };
                defs.insert(
                    key.clone(),
                    PyDefInfo {
                        name: name.clone(),
                        class_name,
                        body_start_idx: idx,
                        body_end_idx: end_idx,
                    },
                );
                defs_by_short.entry(name).or_default().push(key);
            }
        }
    }

    // 2. Track widget variables and `.connect(...)` bindings
    let mut widgets: BTreeMap<String, WidgetVarInfo> = BTreeMap::new();
    let mut connects: Vec<PyConnect> = Vec::new();
    class_stack.clear();

    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = strip_py_inline_comment(line).trim().to_string();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        while let Some((ci, _)) = class_stack.last() {
            if indent <= *ci {
                class_stack.pop();
            } else {
                break;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("class ") {
            let cls = rest
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or("")
                .to_string();
            if !cls.is_empty() {
                class_stack.push((indent, cls));
            }
            i += 1;
            continue;
        }
        let cur_class = class_stack.last().map(|(_, c)| c.clone());
        let ev = format!("{rel}:{}", i + 1);

        // Track widget creation: `btn = QPushButton("...")` / `self.refresh_btn = QPushButton("...")`
        if let Some(eq_pos) = find_assignment_eq(&trimmed) {
            let lhs = trimmed[..eq_pos].trim();
            let rhs = trimmed[eq_pos + 1..].trim();
            for cls in QT_UI_CLASSES {
                if let Some(after) = rhs.strip_prefix(cls)
                    && after.starts_with('(')
                {
                    let label = extract_first_string_arg(&after[1..]);
                    let winfo = WidgetVarInfo {
                        role: role_from_qt_class(cls).to_string(),
                        label,
                        context: cur_class.clone(),
                        evidence: ev.clone(),
                    };
                    if let Some(cls_name) = &cur_class {
                        widgets.insert(format!("{cls_name}::{lhs}"), winfo.clone());
                    }
                    widgets.insert(lhs.to_string(), winfo);
                    break;
                }
            }
        }

        // Track `.setText("...")`
        if let Some(pos) = trimmed.find(".setText(") {
            let var = trimmed[..pos].trim();
            if let Some(label) = extract_first_string_arg(&trimmed[pos + ".setText(".len()..]) {
                if let Some(cls_name) = &cur_class
                    && let Some(w) = widgets.get_mut(&format!("{cls_name}::{var}"))
                {
                    w.label = Some(label.clone());
                }
                if let Some(w) = widgets.get_mut(var) {
                    w.label = Some(label);
                }
            }
        }

        // Track `.signal.connect(...)`
        for sig in QT_SIGNALS {
            let pat = format!(".{sig}.connect(");
            if let Some(pos) = trimmed.find(&pat) {
                let widget_expr = trimmed[..pos].trim().to_string();
                let (call_text, _) =
                    collect_balanced_call(&lines, i, pos + pat.len() - 1);
                let inner = call_text
                    .trim()
                    .strip_prefix('(')
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or("")
                    .trim();
                let (target_method, inline_call) = parse_py_connect_target(inner);
                connects.push(PyConnect {
                    widget_expr,
                    signal_name: (*sig).to_string(),
                    target_method,
                    inline_call,
                    class_name: cur_class.clone(),
                    evidence: ev.clone(),
                });
                break;
            }
        }

        i += 1;
    }

    // 3. Lower each connected Python UI slot
    for conn in connects {
        let winfo = conn
            .class_name
            .as_deref()
            .and_then(|c| widgets.get(&format!("{c}::{}", conn.widget_expr)))
            .or_else(|| widgets.get(&conn.widget_expr));

        let context = conn
            .class_name
            .as_deref()
            .or_else(|| winfo.and_then(|w| w.context.as_deref()))
            .or(Some(file_stem.as_str()));
        let role = winfo.map(|w| w.role.as_str());
        let label = winfo.and_then(|w| w.label.as_deref());
        let mut evidence = vec![conn.evidence.clone()];
        if let Some(wi) = winfo
            && !wi.evidence.is_empty()
            && !evidence.contains(&wi.evidence)
        {
            evidence.insert(0, wi.evidence.clone());
        }

        let Some(target) = &conn.target_method else {
            if let Some(expr) = &conn.inline_call {
                let stmts = detect_py_line_effects(expr, &conn.evidence, &lines, 0, &defs, &defs_by_short);
                let seg = sanitize_action_segment(&format!("{}_{}", conn.widget_expr, conn.signal_name));
                let action = build_ui_action_id(context, &seg);
                let fn_key = format!("__qt_py_{}_{}", sanitize_action_segment(context.unwrap_or("py")), seg);
                let final_stmts = if stmts.is_empty() {
                    vec![IrStmt::Emit(effect_ui_state(
                        "widget_state",
                        format!("inline lambda: {expr}"),
                        vec![conn.evidence.clone()],
                    ))]
                } else {
                    stmts
                };
                ir.functions.insert(fn_key.clone(), final_stmts);
                let trigger = gui_trigger(
                    normalize_selector(&conn.widget_expr),
                    &conn.signal_name,
                    role,
                    label,
                    context,
                    evidence,
                );
                insert_entry(ir, action, fn_key, trigger);
            } else {
                ir.not_mapped.push(NotMappedSurface {
                    surface: Surface::Ui,
                    kind: "qt_python_connection".to_string(),
                    selector: format!("{}.{}", conn.widget_expr, conn.signal_name),
                    evidence: conn.evidence.clone(),
                    reason: "Python Qt signal connection target could not be resolved statically"
                        .to_string(),
                });
            }
            continue;
        };

        let resolved = resolve_py_method(target, conn.class_name.as_deref(), &defs, &defs_by_short);
        let Some(def_key) = resolved else {
            ir.not_mapped.push(NotMappedSurface {
                surface: Surface::Ui,
                kind: "qt_python_connection".to_string(),
                selector: format!("{}.{} -> {target}", conn.widget_expr, conn.signal_name),
                evidence: conn.evidence.clone(),
                reason: format!("Python Qt slot '{target}' definition not found statically"),
            });
            continue;
        };

        let mut visiting = BTreeSet::new();
        visiting.insert(def_key.clone());
        let mut stmts = lower_py_def(
            rel,
            &lines,
            &defs[&def_key],
            &defs,
            &defs_by_short,
            0,
            &mut visiting,
        );
        if stmts.is_empty() {
            stmts.push(IrStmt::Emit(effect_ui_state(
                "widget_state",
                format!("Python Qt slot {def_key}"),
                vec![conn.evidence.clone()],
            )));
        }

        let seg = sanitize_action_segment(&defs[&def_key].name);
        let owner_ctx = defs[&def_key].class_name.as_deref().or(context);
        let action = build_ui_action_id(owner_ctx, &seg);
        let fn_key = format!("__qt_py_{}", sanitize_action_segment(&def_key));
        ir.functions.insert(fn_key.clone(), stmts);
        let trigger = gui_trigger(
            normalize_selector(&conn.widget_expr),
            &conn.signal_name,
            role,
            label,
            owner_ctx,
            evidence,
        );
        insert_entry(ir, action, fn_key, trigger);
    }
}

fn parse_py_connect_target(inner: &str) -> (Option<String>, Option<String>) {
    let t = inner.trim();
    if t.is_empty() {
        return (None, None);
    }
    if let Some(after_lambda) = t.strip_prefix("lambda") {
        let Some((_, body)) = after_lambda.split_once(':') else {
            return (None, None);
        };
        let body = body.trim();
        if let Some(paren) = body.find('(') {
            let callee = body[..paren].trim();
            if let Some(method) = callee.rsplit('.').next()
                && is_ident(method)
            {
                return (Some(method.to_string()), Some(body.to_string()));
            }
        }
        return (None, Some(body.to_string()));
    }
    // `self.method` or `func`
    let ident_part = t.strip_prefix("self.").unwrap_or(t);
    if is_ident(ident_part) {
        return (Some(ident_part.to_string()), None);
    }
    if let Some((_, last)) = t.rsplit_once('.')
        && is_ident(last)
    {
        return (Some(last.to_string()), None);
    }
    (None, None)
}

fn resolve_py_method(
    name: &str,
    cur_class: Option<&str>,
    defs: &BTreeMap<String, PyDefInfo>,
    by_short: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    if let Some(cls) = cur_class {
        let k = format!("{cls}.{name}");
        if defs.contains_key(&k) {
            return Some(k);
        }
    }
    if defs.contains_key(name) {
        return Some(name.to_string());
    }
    if let Some(cands) = by_short.get(name)
        && cands.len() == 1
    {
        return Some(cands[0].clone());
    }
    None
}

fn lower_py_def(
    rel: &str,
    all_lines: &[&str],
    def: &PyDefInfo,
    defs: &BTreeMap<String, PyDefInfo>,
    by_short: &BTreeMap<String, Vec<String>>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
) -> Vec<IrStmt> {
    let body_start = def.body_start_idx + 1;
    if body_start > def.body_end_idx || body_start >= all_lines.len() {
        return Vec::new();
    }
    lower_py_range(
        rel,
        all_lines,
        body_start,
        def.body_end_idx.min(all_lines.len() - 1),
        def.class_name.as_deref(),
        defs,
        by_short,
        depth,
        visiting,
    )
}

#[allow(clippy::too_many_arguments)]
fn lower_py_range(
    rel: &str,
    all_lines: &[&str],
    start_idx: usize,
    end_idx: usize,
    cur_class: Option<&str>,
    defs: &BTreeMap<String, PyDefInfo>,
    by_short: &BTreeMap<String, Vec<String>>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
) -> Vec<IrStmt> {
    let mut stmts = Vec::new();
    let mut confirm_var: Option<(String, String, String)> = None;
    let mut file_dialog_var: Option<(String, String, String)> = None;

    let mut i = start_idx;
    while i <= end_idx && i < all_lines.len() {
        let raw_line = all_lines[i];
        let trimmed = strip_py_inline_comment(raw_line).trim().to_string();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let line_indent = raw_line.len() - raw_line.trim_start_matches([' ', '\t']).len();
        let ev = format!("{rel}:{}", i + 1);

        // Confirmation dialog call
        if trimmed.contains("QMessageBox.warning") || trimmed.contains("QMessageBox.question") {
            let (call_text, call_end) = collect_py_call_range(all_lines, i, end_idx);
            if !trimmed.starts_with("if ") {
                if let Some(var) = extract_py_assigned_var(&trimmed) {
                    confirm_var = Some((var, ev.clone(), call_text));
                } else {
                    stmts.push(confirm_dialog_guard(ev.clone(), call_text));
                }
                i = call_end + 1;
                continue;
            }
        }

        // File dialog call
        if trimmed.contains("QFileDialog.") && !trimmed.starts_with("if ") {
            let (call_text, call_end) = collect_py_call_range(all_lines, i, end_idx);
            if let Some(var) = extract_py_assigned_var(&trimmed) {
                file_dialog_var = Some((var, ev.clone(), call_text));
            } else {
                stmts.push(file_dialog_guard(ev.clone(), call_text));
            }
            i = call_end + 1;
            continue;
        }

        // Python `if <cond>:`
        if let Some(cond) = trimmed
            .strip_prefix("if ")
            .and_then(|s| s.strip_suffix(':'))
            .map(str::trim)
        {
            let (_, then_end) = extract_python_indent_body_bounded(all_lines, i, end_idx);
            let mut next_i = then_end + 1;
            let mut else_range: Option<(usize, usize)> = None;
            if next_i <= end_idx && next_i < all_lines.len() {
                let next_trim = strip_py_inline_comment(all_lines[next_i]).trim().to_string();
                let next_indent =
                    all_lines[next_i].len() - all_lines[next_i].trim_start_matches([' ', '\t']).len();
                if next_indent == line_indent && next_trim == "else:" {
                    let (_, ee) = extract_python_indent_body_bounded(all_lines, next_i, end_idx);
                    else_range = Some((next_i + 1, ee));
                    next_i = ee + 1;
                }
            }

            let then_has_return = py_range_has_return(all_lines, i + 1, then_end);
            let then_body = if i + 1 <= then_end {
                lower_py_range(
                    rel,
                    all_lines,
                    i + 1,
                    then_end,
                    cur_class,
                    defs,
                    by_short,
                    depth,
                    visiting,
                )
            } else {
                Vec::new()
            };
            let else_body = else_range
                .map(|(es, ee)| {
                    if es <= ee {
                        lower_py_range(
                            rel,
                            all_lines,
                            es,
                            ee,
                            cur_class,
                            defs,
                            by_short,
                            depth,
                            visiting,
                        )
                    } else {
                        Vec::new()
                    }
                })
                .unwrap_or_default();

            let classified = classify_c_condition(
                cond,
                confirm_var.as_ref(),
                file_dialog_var.as_ref(),
                &ev,
            );

            if let Some(cls) = classified {
                match cls {
                    ClassifiedCond::ConfirmExitOnTrue(c_ev, c_raw) => {
                        if then_has_return && else_range.is_none() {
                            stmts.push(confirm_dialog_guard(c_ev, c_raw));
                        } else {
                            stmts.push(IrStmt::BranchSplit {
                                then_guard: make_guard(
                                    "user.confirm_dialog",
                                    json!("cancelled"),
                                    c_ev.clone(),
                                    Some(c_raw.clone()),
                                ),
                                else_guard: make_guard(
                                    "user.confirm_dialog",
                                    json!("accepted"),
                                    c_ev,
                                    Some(c_raw),
                                ),
                                then_body,
                                else_body,
                            });
                        }
                    }
                    ClassifiedCond::ConfirmAcceptOnTrue(c_ev, c_raw) => {
                        stmts.push(IrStmt::BranchSplit {
                            then_guard: make_guard(
                                "user.confirm_dialog",
                                json!("accepted"),
                                c_ev.clone(),
                                Some(c_raw.clone()),
                            ),
                            else_guard: make_guard(
                                "user.confirm_dialog",
                                json!("cancelled"),
                                c_ev,
                                Some(c_raw),
                            ),
                            then_body,
                            else_body,
                        });
                    }
                    ClassifiedCond::FileDialogCancelOnTrue(f_ev, f_raw) => {
                        if then_has_return && else_range.is_none() {
                            stmts.push(file_dialog_guard(f_ev, f_raw));
                        } else {
                            stmts.push(IrStmt::BranchSplit {
                                then_guard: make_guard(
                                    "user.file_dialog",
                                    json!("cancelled"),
                                    f_ev.clone(),
                                    Some(f_raw.clone()),
                                ),
                                else_guard: make_guard(
                                    "user.file_dialog",
                                    json!("selected"),
                                    f_ev,
                                    Some(f_raw),
                                ),
                                then_body,
                                else_body,
                            });
                        }
                    }
                    ClassifiedCond::FileDialogSelectedOnTrue(f_ev, f_raw) => {
                        stmts.push(IrStmt::BranchSplit {
                            then_guard: make_guard(
                                "user.file_dialog",
                                json!("selected"),
                                f_ev.clone(),
                                Some(f_raw.clone()),
                            ),
                            else_guard: make_guard(
                                "user.file_dialog",
                                json!("cancelled"),
                                f_ev,
                                Some(f_raw),
                            ),
                            then_body,
                            else_body,
                        });
                    }
                    ClassifiedCond::BoolPred {
                        predicate,
                        true_val,
                    } => {
                        if then_has_return && else_range.is_none() {
                            stmts.push(bool_guard_exit(
                                predicate,
                                true_val,
                                ev.clone(),
                                cond.to_string(),
                                None,
                            ));
                        } else {
                            stmts.push(IrStmt::BranchSplit {
                                then_guard: make_guard(
                                    predicate,
                                    json!(true_val),
                                    ev.clone(),
                                    Some(cond.to_string()),
                                ),
                                else_guard: make_guard(
                                    predicate,
                                    json!(!true_val),
                                    ev.clone(),
                                    Some(cond.to_string()),
                                ),
                                then_body,
                                else_body,
                            });
                        }
                    }
                }
            } else {
                let body_mutates =
                    stmts_have_mutation(&then_body) || stmts_have_mutation(&else_body);
                if then_has_return && else_range.is_none() && py_range_has_mutation(all_lines, next_i, end_idx) {
                    stmts.push(IrStmt::GuardReturn {
                        true_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(true),
                            ev.clone(),
                            Some(cond.to_string()),
                        ),
                        false_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(false),
                            ev.clone(),
                            Some(cond.to_string()),
                        ),
                        before_return: then_body,
                        exit_outcome: Outcome::Noop,
                        branch_id: Some("unknown_guard_exit".to_string()),
                    });
                } else if body_mutates {
                    stmts.push(IrStmt::BranchSplit {
                        then_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(true),
                            ev.clone(),
                            Some(cond.to_string()),
                        ),
                        else_guard: make_guard(
                            "UNKNOWN_CONDITION",
                            json!(false),
                            ev.clone(),
                            Some(cond.to_string()),
                        ),
                        then_body,
                        else_body,
                    });
                } else {
                    stmts.extend(then_body);
                    stmts.extend(else_body);
                }
            }

            i = next_i;
            continue;
        }

        // Direct Python / Qt effects
        let direct = detect_py_line_effects(&trimmed, &ev, all_lines, i, defs, by_short);
        for s in direct {
            stmts.push(s);
        }

        // 1-hop (up to MAX_INLINE_DEPTH) local method/function call inlining
        if depth < MAX_INLINE_DEPTH
            && let Some(callee_name) = extract_py_local_callee(&trimmed)
            && let Some(def_key) = resolve_py_method(&callee_name, cur_class, defs, by_short)
            && !visiting.contains(&def_key)
        {
            visiting.insert(def_key.clone());
            let inlined = lower_py_def(
                rel,
                all_lines,
                &defs[&def_key],
                defs,
                by_short,
                depth + 1,
                visiting,
            );
            visiting.remove(&def_key);
            stmts.extend(inlined);
        }

        i += 1;
    }

    if let Some((_, c_ev, c_raw)) = confirm_var
        && !stmts_have_predicate(&stmts, "user.confirm_dialog")
    {
        stmts.insert(0, confirm_dialog_guard(c_ev, c_raw));
    }
    if let Some((_, f_ev, f_raw)) = file_dialog_var
        && !stmts_have_predicate(&stmts, "user.file_dialog")
    {
        stmts.insert(0, file_dialog_guard(f_ev, f_raw));
    }

    stmts
}

fn detect_py_line_effects(
    line: &str,
    ev: &str,
    all_lines: &[&str],
    line_idx: usize,
    _defs: &BTreeMap<String, PyDefInfo>,
    _by_short: &BTreeMap<String, Vec<String>>,
) -> Vec<IrStmt> {
    let mut out = Vec::new();
    let evs = vec![ev.to_string()];

    // Filesystem deletes
    if line.contains("shutil.rmtree(") {
        let target = extract_first_string_arg_after(line, "rmtree")
            .unwrap_or_else(|| "directory".to_string());
        out.push(IrStmt::Emit(effect_fs_delete(
            &target,
            Scope::Cascade,
            "shutil.rmtree",
            evs.clone(),
        )));
    } else if line.contains("os.remove(") || line.contains(".unlink(") {
        let target = extract_first_string_arg_after(line, "remove")
            .unwrap_or_else(|| "file".to_string());
        out.push(IrStmt::Emit(effect_fs_delete(
            &target,
            Scope::Single,
            "os.remove / Path.unlink",
            evs.clone(),
        )));
    }

    // Filesystem writes
    if line.contains(".write_text(") || line.contains(".write_bytes(") {
        out.push(IrStmt::Emit(effect_fs_write(
            "file",
            EffectOp::Update,
            Reversibility::No,
            "Path.write_text / write_bytes",
            evs.clone(),
        )));
    } else if line.contains("open(") && (line.contains("\"w\"") || line.contains("'w'") || line.contains("\"wb\"") || line.contains("'wb'")) {
        let target = extract_first_string_arg_after(line, "open")
            .unwrap_or_else(|| "file".to_string());
        out.push(IrStmt::Emit(effect_fs_write(
            &target,
            EffectOp::Update,
            Reversibility::No,
            "open(..., 'w')",
            evs.clone(),
        )));
    }

    // Subprocess
    if line.contains("subprocess.run(")
        || line.contains("subprocess.Popen(")
        || line.contains("subprocess.call(")
        || line.contains("subprocess.check_output(")
    {
        let next_line = all_lines.get(line_idx + 1).copied().unwrap_or("");
        let combined = format!("{line} {next_line}");
        let cmd = extract_first_string_arg_after(&combined, "[");
        out.push(IrStmt::Emit(effect_subprocess(
            cmd.as_deref(),
            "subprocess execution",
            evs.clone(),
        )));
    }

    // QSettings
    if line.contains(".setValue(") && line.to_ascii_lowercase().contains("setting") {
        let key = extract_first_string_arg_after(line, "setValue")
            .unwrap_or_else(|| "key".to_string());
        out.push(IrStmt::Emit(effect_settings_write(
            "qsettings",
            &key,
            "QSettings.setValue",
            evs.clone(),
        )));
    }

    // Clipboard
    if line.contains("clipboard") && line.contains(".setText(") {
        out.push(IrStmt::Emit(effect_clipboard_write(
            "QClipboard.setText",
            evs.clone(),
        )));
    }

    // Deferred worker / QThread / ThreadPoolExecutor
    if line.contains("QThread(")
        || (line.contains("_thread.start()") || line.contains("thread.start()"))
    {
        let worker_name = find_recent_worker_name(all_lines, line_idx)
            .unwrap_or_else(|| "QThread".to_string());
        out.push(IrStmt::Emit(effect_deferred_worker(
            &worker_name,
            format!("QThread background worker {worker_name}"),
            evs.clone(),
        )));
    } else if line.contains("ThreadPoolExecutor(") {
        out.push(IrStmt::Emit(effect_deferred_worker(
            "ThreadPoolExecutor",
            "ThreadPoolExecutor background pool",
            evs.clone(),
        )));
    }

    // SQLite mutations (only emit mutating ops for INSERT/UPDATE/DELETE)
    if line.contains("sqlite3.connect(") {
        let window_end = (line_idx + 12).min(all_lines.len());
        let window = all_lines[line_idx..window_end].join(" ").to_ascii_uppercase();
        let op = if window.contains("DELETE ") {
            Some(EffectOp::Delete)
        } else if window.contains("INSERT ") {
            Some(EffectOp::Create)
        } else if window.contains("UPDATE ") {
            Some(EffectOp::Update)
        } else {
            None
        };
        if let Some(op) = op {
            out.push(IrStmt::Emit(Effect {
                op,
                target: "db:sqlite/local".to_string(),
                reversible: if op == EffectOp::Delete {
                    Reversibility::No
                } else {
                    Reversibility::Unknown
                },
                timing: Timing::immediate(),
                evidence: evs.clone(),
                scope: Scope::Collection,
                detail: Some("sqlite3 mutation".to_string()),
                expires: None,
            }));
        }
    }

    // HTTP mutations (httpx)
    if let Some((op, url)) = detect_httpx_mutation(line, all_lines, line_idx) {
        out.push(IrStmt::Emit(Effect {
            op,
            target: format!("net:http/{url}"),
            reversible: if op == EffectOp::Delete {
                Reversibility::No
            } else {
                Reversibility::Unknown
            },
            timing: Timing {
                when: TimingPhase::Deferred,
                delay: Some("network_io".to_string()),
                cancellable_by: None,
                atomicity: Some(crate::schema::Atomicity::NonTransactionalSideEffect),
                on_cancel: None,
            },
            evidence: evs.clone(),
            scope: Scope::Global,
            detail: Some("httpx mutating request".to_string()),
            expires: None,
        }));
    }

    // UI notifications
    if line.contains("QMessageBox.information")
        || line.contains("QMessageBox.critical")
        || line.contains("showMessage(")
    {
        out.push(IrStmt::Emit(effect_ui_notify(
            "notification",
            "QMessageBox / statusBar notification",
            evs.clone(),
        )));
    }

    // UI state
    if line.contains("QApplication.quit")
        || line.contains("setEnabled(")
        || line.contains(".close()")
        || line.contains(".accept()")
        || line.contains(".reject()")
        || line.contains("setCurrentIndex(")
    {
        out.push(IrStmt::Emit(effect_ui_state(
            "widget_state",
            "PySide/PyQt UI state change",
            evs,
        )));
    }

    out
}

fn find_recent_worker_name(lines: &[&str], idx: usize) -> Option<String> {
    let start = idx.saturating_sub(6);
    for l in lines[start..=idx].iter().rev() {
        if let Some(pos) = l.find("Worker(") {
            let prefix = l[..pos]
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next_back()
                .unwrap_or("");
            return Some(format!("{prefix}Worker"));
        }
    }
    None
}

fn detect_httpx_mutation(line: &str, all_lines: &[&str], idx: usize) -> Option<(EffectOp, String)> {
    for (pat, op) in [
        ("httpx.post(", EffectOp::Create),
        ("httpx.put(", EffectOp::Update),
        ("httpx.patch(", EffectOp::Update),
        ("httpx.delete(", EffectOp::Delete),
        ("client.post(", EffectOp::Create),
        ("client.put(", EffectOp::Update),
        ("client.patch(", EffectOp::Update),
        ("client.delete(", EffectOp::Delete),
    ] {
        if line.contains(pat) {
            let next = all_lines.get(idx + 1).copied().unwrap_or("");
            let combined = format!("{line} {next}");
            let url = extract_first_string_arg_after(&combined, pat.trim_end_matches('('))
                .unwrap_or_else(|| "endpoint".to_string());
            let clean_url = url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .to_string();
            return Some((op, clean_url));
        }
    }
    None
}

fn extract_py_local_callee(line: &str) -> Option<String> {
    // Skip assignments to Qt classes or control flow
    if line.starts_with("if ")
        || line.starts_with("elif ")
        || line.starts_with("for ")
        || line.starts_with("while ")
        || line.starts_with("return ")
        || line.starts_with("with ")
        || line.starts_with("try:")
        || line.starts_with("except")
        || line.starts_with("class ")
        || line.starts_with("def ")
        || line.starts_with("import ")
        || line.starts_with("from ")
    {
        return None;
    }
    // Look for `self.<method>(` or `self.parent()....<method>(`
    if let Some(pos) = line.find("self.") {
        let rest = &line[pos..];
        let paren = rest.rfind('(')?;
        let before_paren = rest[..paren].trim();
        let method = before_paren.rsplit('.').next()?;
        if is_ident(method)
            && !matches!(
                method,
                "setEnabled" | "setText" | "setStyleSheet" | "show" | "hide" | "close" | "quit" | "start"
            )
        {
            return Some(method.to_string());
        }
    }
    None
}

// ── Condition classification ───────────────────────────────────────────────

enum ClassifiedCond {
    ConfirmExitOnTrue(String, String),
    ConfirmAcceptOnTrue(String, String),
    FileDialogCancelOnTrue(String, String),
    FileDialogSelectedOnTrue(String, String),
    BoolPred {
        predicate: &'static str,
        true_val: bool,
    },
}

fn classify_c_condition(
    cond: &str,
    confirm_var: Option<&(String, String, String)>,
    file_dialog_var: Option<&(String, String, String)>,
    ev: &str,
) -> Option<ClassifiedCond> {
    let lc = cond.to_ascii_lowercase();

    // Direct QMessageBox confirmation inside `if (...)`
    if is_confirm_dialog_call(cond) {
        let is_neg = cond.contains("!= QMessageBox::Yes")
            || cond.contains("!= QMessageBox.Yes")
            || cond.contains("!= QMessageBox::Ok")
            || cond.contains("!= QMessageBox.Ok")
            || cond.contains("== QMessageBox::No")
            || cond.contains("== QMessageBox.No")
            || cond.contains("== QMessageBox::Cancel")
            || cond.contains("== QMessageBox.Cancel");
        return Some(if is_neg {
            ClassifiedCond::ConfirmExitOnTrue(ev.to_string(), cond.to_string())
        } else {
            ClassifiedCond::ConfirmAcceptOnTrue(ev.to_string(), cond.to_string())
        });
    }

    // Tracked confirmation reply variable
    if let Some((var, c_ev, c_raw)) = confirm_var
        && contains_ident(cond, var)
    {
        let is_neg = cond.contains("!= QMessageBox::Yes")
            || cond.contains("!= QMessageBox.Yes")
            || cond.contains("!= QMessageBox::Ok")
            || cond.contains("!= QMessageBox.Ok")
            || cond.contains("== QMessageBox::No")
            || cond.contains("== QMessageBox.No")
            || cond.contains("== QMessageBox::Cancel")
            || cond.contains("== QMessageBox.Cancel")
            || cond.starts_with('!')
            || cond.starts_with("not ");
        return Some(if is_neg {
            ClassifiedCond::ConfirmExitOnTrue(c_ev.clone(), c_raw.clone())
        } else {
            ClassifiedCond::ConfirmAcceptOnTrue(c_ev.clone(), c_raw.clone())
        });
    }

    // Tracked file dialog variable
    if let Some((var, f_ev, f_raw)) = file_dialog_var
        && contains_ident(cond, var)
    {
        let is_cancel = cond.contains(".isEmpty()")
            || cond.starts_with('!')
            || cond.starts_with("not ");
        return Some(if is_cancel {
            ClassifiedCond::FileDialogCancelOnTrue(f_ev.clone(), f_raw.clone())
        } else {
            ClassifiedCond::FileDialogSelectedOnTrue(f_ev.clone(), f_raw.clone())
        });
    }

    // Document modified
    if cond.contains("isWindowModified")
        || cond.contains("isModified")
        || cond.contains("documentModified")
    {
        let negated = cond.trim_start().starts_with('!') || lc.starts_with("not ");
        return Some(ClassifiedCond::BoolPred {
            predicate: "ui.document_modified",
            true_val: !negated,
        });
    }

    // Selection non-empty
    if cond.contains("selectedItems")
        || cond.contains("hasSelection")
        || cond.contains("selectedIndexes")
    {
        let is_empty = cond.contains(".isEmpty()")
            || cond.contains(".empty()")
            || cond.trim_start().starts_with('!')
            || lc.starts_with("not ");
        return Some(ClassifiedCond::BoolPred {
            predicate: "ui.selection_non_empty",
            true_val: !is_empty,
        });
    }

    // Path exists
    if cond.contains("QFile::exists")
        || cond.contains("QDir::exists")
        || cond.contains("os.path.exists")
        || cond.contains(".exists(")
    {
        let negated = cond.trim_start().starts_with('!') || lc.starts_with("not ");
        return Some(ClassifiedCond::BoolPred {
            predicate: "os.path_exists",
            true_val: !negated,
        });
    }

    None
}

fn is_confirm_dialog_call(s: &str) -> bool {
    s.contains("QMessageBox::question")
        || s.contains("QMessageBox::warning")
        || s.contains("QMessageBox.question")
        || s.contains("QMessageBox.warning")
}

fn is_file_dialog_call(s: &str) -> bool {
    s.contains("QFileDialog::getOpenFileName")
        || s.contains("QFileDialog::getSaveFileName")
        || s.contains("QFileDialog::getExistingDirectory")
        || s.contains("QFileDialog.")
}

// ── Shared small helpers ───────────────────────────────────────────────────

fn build_ui_action_id(context: Option<&str>, seg: &str) -> String {
    match context.filter(|c| !c.is_empty()) {
        Some(ctx) => format!("ui.{}.{}", sanitize_action_segment(ctx), sanitize_action_segment(seg)),
        None => format!("ui.{}", sanitize_action_segment(seg)),
    }
}

fn insert_entry(ir: &mut IrProgram, action: String, handler_name: String, trigger: Trigger) {
    let entry = ir.entries.entry(action.clone()).or_insert_with(|| IrEntry {
        action,
        handler_name,
        triggers: Vec::new(),
    });
    if !entry.triggers.contains(&trigger) {
        entry.triggers.push(trigger);
        entry
            .triggers
            .sort_by(|a, b| a.selector.cmp(&b.selector).then(a.event.cmp(&b.event)));
    }
}

fn role_from_qt_class(cls: &str) -> &'static str {
    match cls {
        "QPushButton" | "QCommandLinkButton" => "button",
        "QToolButton" => "tool_button",
        "QCheckBox" => "checkbox",
        "QRadioButton" => "radio",
        "QAction" => "action",
        _ => "control",
    }
}

fn role_from_cpp_signal(sig_cls: &Option<String>, _sig_name: &str) -> Option<&'static str> {
    sig_cls.as_deref().map(role_from_qt_class)
}

fn format_slot_name(cls: &Option<String>, name: &str) -> String {
    match cls {
        Some(c) => format!("{c}::{name}"),
        None => name.to_string(),
    }
}

fn normalize_selector(raw: &str) -> String {
    let cleaned = raw
        .trim()
        .strip_prefix("ui->")
        .or_else(|| raw.trim().strip_prefix("this->"))
        .or_else(|| raw.trim().strip_prefix("self."))
        .unwrap_or(raw.trim());
    if cleaned.starts_with('#') {
        cleaned.to_string()
    } else {
        format!("#{cleaned}")
    }
}

fn lookup_cpp_widget<'a>(
    sender: &str,
    enclosing_class: Option<&str>,
    ui_widgets: &'a BTreeMap<String, UiWidgetInfo>,
    ui_by_ctx: &'a BTreeMap<(String, String), UiWidgetInfo>,
    cpp_widgets: &'a BTreeMap<String, WidgetVarInfo>,
) -> Option<UiWidgetInfo> {
    let bare = sender
        .trim()
        .strip_prefix("ui->")
        .or_else(|| sender.trim().strip_prefix("this->"))
        .unwrap_or(sender.trim());
    if let Some(ctx) = enclosing_class
        && let Some(w) = ui_by_ctx.get(&(ctx.to_string(), bare.to_string()))
    {
        return Some(w.clone());
    }
    if let Some(w) = ui_widgets.get(bare) {
        return Some(w.clone());
    }
    cpp_widgets.get(bare).or_else(|| cpp_widgets.get(sender.trim())).map(|w| UiWidgetInfo {
        name: bare.to_string(),
        role: w.role.clone(),
        label: w.label.clone(),
        context: w.context.clone(),
        evidence: w.evidence.clone(),
    })
}

fn extract_first_string_arg(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let mut out = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    return Some(out);
                }
                out.push(bytes[i] as char);
                i += 1;
            }
            return None;
        }
        i += 1;
    }
    None
}

fn extract_first_string_arg_after(line: &str, needle: &str) -> Option<String> {
    let pos = line.find(needle)?;
    extract_first_string_arg(&line[pos + needle.len()..])
}

fn extract_assigned_var(line: &str) -> Option<String> {
    let eq = find_assignment_eq(line)?;
    let lhs = line[..eq].trim();
    let ident = lhs
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next_back()?;
    if is_ident(ident) {
        Some(ident.to_string())
    } else {
        None
    }
}

fn extract_py_assigned_var(line: &str) -> Option<String> {
    let eq = find_assignment_eq(line)?;
    let lhs = line[..eq].trim();
    let ident = lhs.strip_prefix("self.").unwrap_or(lhs);
    if is_ident(ident) {
        Some(ident.to_string())
    } else {
        None
    }
}

fn find_assignment_eq(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_str: Option<u8> = None;
    let mut depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if matches!(b, b'(' | b'[' | b'{') {
            depth += 1;
        } else if matches!(b, b')' | b']' | b'}') {
            depth -= 1;
        } else if depth == 0 && b == b'=' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            if !matches!(prev, b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/') && next != b'=' {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_call_pos(line: &str, name: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let needle = name.as_bytes();
    let mut i = 0;
    while i + needle.len() < bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let after = i + needle.len();
            if prev_ok && bytes[after] == b'(' {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn collect_balanced_call(lines: &[&str], start_line: usize, start_col: usize) -> (String, usize) {
    let mut buf = String::new();
    let mut depth = 0i32;
    let mut started = false;
    for (idx, line) in lines.iter().enumerate().skip(start_line) {
        let slice = if idx == start_line {
            &line[start_col.min(line.len())..]
        } else {
            line
        };
        for ch in slice.chars() {
            if ch == '(' {
                started = true;
                depth += 1;
                buf.push(ch);
            } else if ch == ')' && started {
                depth -= 1;
                buf.push(ch);
                if depth == 0 {
                    return (buf, idx);
                }
            } else if started {
                buf.push(ch);
            }
        }
        if started {
            buf.push(' ');
        }
        if idx > start_line + 16 {
            break;
        }
    }
    (buf, start_line)
}

fn split_top_level_args(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_str: Option<u8> = None;
    let mut start = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if matches!(b, b'(' | b'[' | b'{') {
            depth += 1;
        } else if matches!(b, b')' | b']' | b'}') {
            depth -= 1;
        } else if b == b',' && depth == 0 {
            out.push(&s[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn contains_ident(haystack: &str, ident: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle = ident.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return false;
    }
    for i in 0..=bytes.len() - needle.len() {
        if &bytes[i..i + needle.len()] == needle {
            let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let next_ok = i + needle.len() == bytes.len()
                || (!bytes[i + needle.len()].is_ascii_alphanumeric()
                    && bytes[i + needle.len()] != b'_');
            if prev_ok && next_ok {
                return true;
            }
        }
    }
    false
}

fn trim_outer_braces(lines: &[&str]) -> (usize, usize) {
    if lines.is_empty() {
        return (0, 0);
    }
    let mut start = 0;
    let mut end = lines.len() - 1;
    if start < end && lines[start].trim() == "{" {
        start += 1;
    }
    if end > start && lines[end].trim() == "}" {
        end -= 1;
    }
    (start, end)
}

fn extract_c_if_condition(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("if ")
        .or_else(|| trimmed.strip_prefix("if("))?;
    let paren_start = if trimmed.starts_with("if(") {
        0
    } else {
        rest.find('(')?
    };
    let s = &rest[paren_start..];
    let mut depth = 0i32;
    let mut in_str: Option<u8> = None;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(s[1..i].trim().to_string());
            }
        }
        i += 1;
    }
    None
}

fn extract_c_if_else_slices<'a>(
    lines: &[&'a str],
    if_idx: usize,
) -> (Vec<&'a str>, Option<Vec<&'a str>>, usize) {
    let t = lines[if_idx].trim();
    if t.contains('{') {
        if let Some((open_idx, close_idx)) = extract_brace_body(lines, if_idx) {
            let then_lines: Vec<&str> = if open_idx == close_idx {
                let single = lines[open_idx];
                if let (Some(lb), Some(rb)) = (single.find('{'), single.rfind('}')) {
                    vec![&single[lb + 1..rb]]
                } else {
                    vec![]
                }
            } else {
                lines[open_idx + 1..close_idx].to_vec()
            };
            // Check for `else` on close line or next line
            let close_line = lines[close_idx];
            if let Some(rb) = close_line.rfind('}')
                && close_line[rb + 1..].trim().starts_with("else")
                && let Some((eo, ec)) = extract_brace_body(lines, close_idx)
            {
                let else_lines = if eo == ec {
                    vec![]
                } else {
                    lines[eo + 1..ec].to_vec()
                };
                return (then_lines, Some(else_lines), ec + 1);
            }
            if close_idx + 1 < lines.len()
                && lines[close_idx + 1].trim().starts_with("else")
                && let Some((eo, ec)) = extract_brace_body(lines, close_idx + 1)
            {
                let else_lines = if eo == ec {
                    vec![]
                } else {
                    lines[eo + 1..ec].to_vec()
                };
                return (then_lines, Some(else_lines), ec + 1);
            }
            return (then_lines, None, close_idx + 1);
        }
    }
    // Single-line `if (cond) return;`
    if let Some(pos) = t.find(')') {
        let after = t[pos + 1..].trim();
        if !after.is_empty() {
            return (vec![after], None, if_idx + 1);
        }
    }
    // Next-line unbraced body
    if if_idx + 1 < lines.len() {
        return (vec![lines[if_idx + 1]], None, if_idx + 2);
    }
    (Vec::new(), None, if_idx + 1)
}

fn collect_stmt_text(lines: &[&str], start_idx: usize) -> String {
    let mut out = String::new();
    for line in lines.iter().skip(start_idx).take(4) {
        let t = line.trim();
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(t);
        if t.ends_with(';') || t.ends_with(')') {
            break;
        }
    }
    out
}

fn collect_py_call_range(lines: &[&str], start_idx: usize, end_idx: usize) -> (String, usize) {
    let mut buf = String::new();
    let mut depth = 0i32;
    let mut started = false;
    let mut last_idx = start_idx;
    for (idx, line) in lines
        .iter()
        .enumerate()
        .take(end_idx + 1)
        .skip(start_idx)
    {
        last_idx = idx;
        let t = strip_py_inline_comment(line).trim().to_string();
        if !buf.is_empty() {
            buf.push(' ');
        }
        buf.push_str(&t);
        for ch in t.chars() {
            if ch == '(' {
                started = true;
                depth += 1;
            } else if ch == ')' && started {
                depth -= 1;
                if depth == 0 {
                    return (buf, idx);
                }
            }
        }
        if !started {
            return (buf, idx);
        }
    }
    (buf, last_idx)
}

fn extract_python_indent_body_bounded(
    lines: &[&str],
    header_idx: usize,
    max_idx: usize,
) -> (usize, usize) {
    let base_indent = lines[header_idx].len() - lines[header_idx].trim_start_matches([' ', '\t']).len();
    let mut end_idx = header_idx;
    for (idx, line) in lines
        .iter()
        .enumerate()
        .take(max_idx + 1)
        .skip(header_idx + 1)
    {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        if indent <= base_indent {
            break;
        }
        end_idx = idx;
    }
    (header_idx, end_idx)
}

fn strip_py_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn slice_has_return(lines: &[&str]) -> bool {
    lines.iter().any(|l| {
        let t = l.trim();
        t == "return;" || t == "return" || t.starts_with("return ")
    })
}

fn py_range_has_return(lines: &[&str], start: usize, end: usize) -> bool {
    if start > end {
        return false;
    }
    lines
        .iter()
        .take(end + 1)
        .skip(start)
        .any(|l| {
            let t = strip_py_inline_comment(l).trim();
            t == "return" || t.starts_with("return ")
        })
}

fn slice_likely_has_mutation(lines: &[&str]) -> bool {
    lines.iter().any(|l| {
        l.contains("removeRecursively")
            || l.contains("QFile::remove")
            || l.contains("moveToTrash")
            || l.contains("QSaveFile")
            || l.contains("WriteOnly")
            || l.contains("setValue(")
            || l.contains("QDBusInterface")
            || l.contains("QProcess::")
            || l.contains("setText(")
    })
}

fn py_range_has_mutation(lines: &[&str], start: usize, end: usize) -> bool {
    if start > end {
        return false;
    }
    lines.iter().take(end + 1).skip(start).any(|l| {
        l.contains("os.remove")
            || l.contains("shutil.rmtree")
            || l.contains(".unlink(")
            || l.contains(".write_text(")
            || l.contains("subprocess.")
            || l.contains("setValue(")
            || l.contains("sqlite3.connect")
            || l.contains("httpx.post")
            || l.contains("httpx.delete")
            || l.contains("QThread(")
    })
}

fn stmts_have_mutation(stmts: &[IrStmt]) -> bool {
    stmts.iter().any(|s| match s {
        IrStmt::Emit(e) => matches!(
            e.op,
            EffectOp::Create | EffectOp::Update | EffectOp::Delete | EffectOp::Publish
        ),
        IrStmt::BranchSplit {
            then_body,
            else_body,
            ..
        } => stmts_have_mutation(then_body) || stmts_have_mutation(else_body),
        IrStmt::GuardReturn { before_return, .. } => stmts_have_mutation(before_return),
        IrStmt::TryMutation { .. } => true,
        IrStmt::Call { .. } => false,
    })
}

fn stmts_have_predicate(stmts: &[IrStmt], pred: &str) -> bool {
    stmts.iter().any(|s| match s {
        IrStmt::GuardReturn {
            true_guard,
            false_guard,
            ..
        } => true_guard.predicate == pred || false_guard.predicate == pred,
        IrStmt::BranchSplit {
            then_guard,
            else_guard,
            then_body,
            else_body,
        } => {
            then_guard.predicate == pred
                || else_guard.predicate == pred
                || stmts_have_predicate(then_body, pred)
                || stmts_have_predicate(else_body, pred)
        }
        _ => false,
    })
}

fn extract_local_call(
    line: &str,
    funcs: &BTreeMap<String, RawFunc>,
    by_short: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    let paren = line.find('(')?;
    let before = line[..paren].trim();
    let token = before
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != ':')
        .next_back()?;
    if funcs.contains_key(token) {
        return Some(token.to_string());
    }
    let short = token.rsplit("::").next().unwrap_or(token);
    if let Some(cands) = by_short.get(short)
        && cands.len() == 1
    {
        return Some(cands[0].clone());
    }
    None
}
