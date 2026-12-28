//! Shared primitives for swappable native GUI language/toolkit frontends
//! (`gui-gtk`, `gui-qt`, `gui-desktop-ipc`, and any future GUI toolkit frontend).
//!
//! Keeps trigger normalization (AT-SPI2 / accessibility roles + mnemonic cleaning),
//! deterministic source walking, comment stripping, and native OS/GUI effect lowering
//! consistent across every GUI toolkit without duplicating boilerplate.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::ir::IrStmt;
use crate::schema::{
    Atomicity, ConditionGuard, Effect, EffectOp, Outcome, Reversibility, Scope, Surface, Timing,
    TimingPhase, Trigger,
};

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    "out",
    "vendor",
    "third_party",
    "coverage",
    "playwright-report",
    ".cache",
    "__pycache__",
    ".venv",
    "venv",
    "repos",
    ".next",
    ".gradle",
    ".kotlin",
    "CMakeFiles",
];

fn is_minified_bundle_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".min.js")
        || lower.ends_with(".min.mjs")
        || lower.ends_with(".bundle.js")
        || lower.ends_with("_compressed.js")
}

/// Deterministically collect files under `root` whose extension matches one of `extensions`
/// (case-insensitive, without leading dot).
pub fn collect_gui_files(root: &Path, extensions: &[&str]) -> Vec<PathBuf> {
    crate::frontend::default_sources(gui_candidates(root, extensions))
}

pub(crate) fn gui_candidates(root: &Path, extensions: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_recursive(root, extensions, &mut out);
    out.sort();
    out
}

fn collect_recursive(dir: &Path, extensions: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if IGNORED_DIRS.contains(&name) {
                    continue;
                }
            }
            collect_recursive(&path, extensions, out);
        } else if path.is_file() {
            if let Some(fname) = path.file_name().and_then(|n| n.to_str())
                && is_minified_bundle_name(fname)
            {
                continue;
            }
            if matches_extension(&path, extensions) {
                out.push(path);
            }
        }
    }
}

fn matches_extension(path: &Path, extensions: &[&str]) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
        extensions.iter().any(|wanted| wanted.eq_ignore_ascii_case(ext))
    })
}

pub(crate) fn with_extensions(files: &[PathBuf], extensions: &[&str]) -> Vec<PathBuf> {
    files.iter().filter(|p| matches_extension(p, extensions)).cloned().collect()
}

/// Canonical `/` relative path string from `root`.
pub fn rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Strip GTK `_` and Qt `&` keyboard mnemonic markers from user-visible widget labels
/// without corrupting snake_case identifiers or escaped `&&` / `__`.
pub fn clean_mnemonic_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let mut out = String::with_capacity(trimmed.len());
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '&' {
            if i + 1 < chars.len() && chars[i + 1] == '&' {
                out.push('&');
                i += 2;
                continue;
            }
            if i + 1 < chars.len() && chars[i + 1].is_alphanumeric() {
                i += 1;
                continue;
            }
        } else if ch == '_' {
            if i + 1 < chars.len() && chars[i + 1] == '_' {
                out.push('_');
                i += 2;
                continue;
            }
            let prev_is_word = i > 0 && (chars[i - 1].is_alphanumeric() || chars[i - 1] == '_');
            let next_is_alpha = i + 1 < chars.len() && chars[i + 1].is_alphabetic();
            if !prev_is_word && next_is_alpha {
                i += 1;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out.trim().to_string()
}

/// Sanitize a widget/action/channel identifier into a deterministic action-ID segment.
pub fn sanitize_action_segment(raw: &str) -> String {
    let mut out = String::new();
    let mut last_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_sep = false;
        } else if matches!(ch, '_' | '-' | '.' | ':' | '/' | ' ') && !out.is_empty() && !last_sep {
            out.push('_');
            last_sep = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed
    }
}

/// Build a canonical `Surface::Ui` trigger with normalized role and cleaned mnemonic label.
pub fn gui_trigger(
    selector: impl Into<String>,
    event: impl Into<String>,
    role: Option<&str>,
    label: Option<&str>,
    context: Option<&str>,
    evidence: Vec<String>,
) -> Trigger {
    let cleaned_label = label
        .map(clean_mnemonic_label)
        .filter(|s| !s.is_empty());
    Trigger {
        surface: Surface::Ui,
        selector: selector.into(),
        event: event.into(),
        evidence,
        role: role.map(|r| r.to_string()),
        label: cleaned_label,
        context: context.filter(|c| !c.is_empty()).map(|c| c.to_string()),
    }
}

/// Replace `// ...` and `/* ... */` comments with spaces while preserving every `\n`
/// so 1-indexed line numbers match the original file exactly.
pub fn strip_c_style_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_string: Option<u8> = None;

    while i < bytes.len() {
        if let Some(q) = in_string {
            out.push(bytes[i]);
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if bytes[i] == q {
                in_string = None;
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'"' || bytes[i] == b'\'' {
            in_string = Some(bytes[i]);
            out.push(bytes[i]);
            i += 1;
            continue;
        }

        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push(b' ');
            out.push(b' ');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push(b'\n');
                } else {
                    out.push(b' ');
                }
                i += 1;
            }
            continue;
        }

        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

/// Find the balanced `{ ... }` block starting at or within a few lines of `start_line_idx`.
/// Expects comment-stripped lines. Returns `(open_line_idx, close_line_idx)` inclusive.
pub fn extract_brace_body(lines: &[&str], start_line_idx: usize) -> Option<(usize, usize)> {
    let mut depth: i32 = 0;
    let mut opened_at: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate().skip(start_line_idx) {
        if opened_at.is_none() && idx > start_line_idx + 12 {
            return None;
        }
        let bytes = line.as_bytes();
        let mut i = 0;
        let mut in_str: Option<u8> = None;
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
            if b == b'"' || b == b'\'' || b == b'`' {
                in_str = Some(b);
            } else if b == b'{' {
                if opened_at.is_none() {
                    opened_at = Some(idx);
                }
                depth += 1;
            } else if b == b'}' && opened_at.is_some() {
                depth -= 1;
                if depth == 0 {
                    return Some((opened_at.unwrap(), idx));
                }
            }
            i += 1;
        }
    }
    opened_at.map(|start| (start, lines.len().saturating_sub(1)))
}

/// Extract an indented Python `def` block starting at `def_line_idx`.
/// Returns `(def_line_idx, body_end_idx)` inclusive.
pub fn extract_python_indent_body(lines: &[&str], def_line_idx: usize) -> (usize, usize) {
    let base_indent = lines
        .get(def_line_idx)
        .map(|l| l.len() - l.trim_start_matches([' ', '\t']).len())
        .unwrap_or(0);
    let mut end_idx = def_line_idx;

    for (idx, line) in lines.iter().enumerate().skip(def_line_idx + 1) {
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
    (def_line_idx, end_idx)
}

pub fn make_guard(
    predicate: impl Into<String>,
    value: serde_json::Value,
    evidence: impl Into<String>,
    raw_expr: Option<String>,
) -> ConditionGuard {
    ConditionGuard {
        predicate: predicate.into(),
        value,
        evidence: evidence.into(),
        raw_expr,
    }
}

/// Standard native confirmation dialog guard (`user.confirm_dialog`: cancelled -> noop, accepted -> continue).
pub fn confirm_dialog_guard(evidence: impl Into<String>, raw_expr: impl Into<String>) -> IrStmt {
    let ev = evidence.into();
    let raw = raw_expr.into();
    IrStmt::GuardReturn {
        true_guard: make_guard("user.confirm_dialog", json!("cancelled"), ev.clone(), Some(raw.clone())),
        false_guard: make_guard("user.confirm_dialog", json!("accepted"), ev, Some(raw)),
        before_return: Vec::new(),
        exit_outcome: Outcome::Noop,
        branch_id: Some("confirm_cancelled".to_string()),
    }
}

/// Standard native file chooser dialog guard (`user.file_dialog`: cancelled -> noop, selected -> continue).
pub fn file_dialog_guard(evidence: impl Into<String>, raw_expr: impl Into<String>) -> IrStmt {
    let ev = evidence.into();
    let raw = raw_expr.into();
    IrStmt::GuardReturn {
        true_guard: make_guard("user.file_dialog", json!("cancelled"), ev.clone(), Some(raw.clone())),
        false_guard: make_guard("user.file_dialog", json!("selected"), ev, Some(raw)),
        before_return: Vec::new(),
        exit_outcome: Outcome::Noop,
        branch_id: Some("file_dialog_cancelled".to_string()),
    }
}

/// Standard boolean early-exit guard (e.g., `ui.selection_non_empty == false` -> noop).
pub fn bool_guard_exit(
    predicate: &str,
    exit_when: bool,
    evidence: impl Into<String>,
    raw_expr: impl Into<String>,
    branch_id: Option<&str>,
) -> IrStmt {
    let ev = evidence.into();
    let raw = raw_expr.into();
    IrStmt::GuardReturn {
        true_guard: make_guard(predicate, json!(exit_when), ev.clone(), Some(raw.clone())),
        false_guard: make_guard(predicate, json!(!exit_when), ev, Some(raw)),
        before_return: Vec::new(),
        exit_outcome: Outcome::Noop,
        branch_id: branch_id.map(|s| s.to_string()),
    }
}

pub fn effect_fs_delete(
    path_hint: &str,
    scope: Scope,
    detail: impl Into<String>,
    evidence: Vec<String>,
) -> Effect {
    Effect {
        op: EffectOp::Delete,
        target: format!("fs:{}", path_hint.trim_start_matches("fs:")),
        scope,
        reversible: Reversibility::No,
        timing: Timing {
            when: TimingPhase::Immediate,
            delay: None,
            cancellable_by: None,
            atomicity: Some(Atomicity::NonTransactionalSideEffect),
            on_cancel: None,
        },
        detail: Some(detail.into()),
        expires: None,
        evidence,
    }
}

pub fn effect_fs_trash(path_hint: &str, detail: impl Into<String>, evidence: Vec<String>) -> Effect {
    Effect {
        op: EffectOp::Update,
        target: format!("fs:trash/{}", path_hint.trim_start_matches("fs:")),
        scope: Scope::Single,
        reversible: Reversibility::Yes,
        timing: Timing::immediate(),
        detail: Some(detail.into()),
        expires: None,
        evidence,
    }
}

pub fn effect_fs_write(
    path_hint: &str,
    op: EffectOp,
    reversible: Reversibility,
    detail: impl Into<String>,
    evidence: Vec<String>,
) -> Effect {
    Effect {
        op,
        target: format!("fs:{}", path_hint.trim_start_matches("fs:")),
        scope: Scope::Single,
        reversible,
        timing: Timing {
            when: TimingPhase::Immediate,
            delay: None,
            cancellable_by: None,
            atomicity: Some(Atomicity::NonTransactionalSideEffect),
            on_cancel: None,
        },
        detail: Some(detail.into()),
        expires: None,
        evidence,
    }
}

pub fn effect_settings_write(
    namespace: &str,
    key: &str,
    detail: impl Into<String>,
    evidence: Vec<String>,
) -> Effect {
    Effect {
        op: EffectOp::Update,
        target: format!("config:{namespace}/{key}"),
        scope: Scope::Session,
        reversible: Reversibility::Yes,
        timing: Timing::immediate(),
        detail: Some(detail.into()),
        expires: None,
        evidence,
    }
}

pub fn effect_dbus_call(
    bus_target: &str,
    detail: impl Into<String>,
    evidence: Vec<String>,
) -> Effect {
    Effect {
        op: EffectOp::Publish,
        target: format!("dbus:{}", bus_target.trim_start_matches("dbus:")),
        scope: Scope::Global,
        reversible: Reversibility::Unknown,
        timing: Timing {
            when: TimingPhase::Deferred,
            delay: Some("dbus_ipc".to_string()),
            cancellable_by: None,
            atomicity: None,
            on_cancel: None,
        },
        detail: Some(detail.into()),
        expires: None,
        evidence,
    }
}

pub fn effect_subprocess(
    cmd_hint: Option<&str>,
    detail: impl Into<String>,
    evidence: Vec<String>,
) -> Effect {
    match cmd_hint {
        Some(cmd) if !cmd.trim().is_empty() => Effect {
            op: EffectOp::Create,
            target: format!("proc:{}", cmd.trim()),
            scope: Scope::Global,
            reversible: Reversibility::Unknown,
            timing: Timing {
                when: TimingPhase::Deferred,
                delay: Some("child_process".to_string()),
                cancellable_by: None,
                atomicity: Some(Atomicity::NonTransactionalSideEffect),
                on_cancel: None,
            },
            detail: Some(detail.into()),
            expires: None,
            evidence,
        },
        _ => Effect {
            op: EffectOp::UnknownEffect,
            target: "proc:dynamic".to_string(),
            scope: Scope::Unknown,
            reversible: Reversibility::Unknown,
            timing: Timing::immediate(),
            detail: Some(detail.into()),
            expires: None,
            evidence,
        },
    }
}

pub fn effect_clipboard_write(detail: impl Into<String>, evidence: Vec<String>) -> Effect {
    Effect {
        op: EffectOp::Update,
        target: "ui:clipboard".to_string(),
        scope: Scope::Global,
        reversible: Reversibility::Yes,
        timing: Timing::immediate(),
        detail: Some(detail.into()),
        expires: None,
        evidence,
    }
}

pub fn effect_ui_state(
    target_suffix: &str,
    detail: impl Into<String>,
    evidence: Vec<String>,
) -> Effect {
    Effect {
        op: EffectOp::StateChange,
        target: format!("ui:{}", target_suffix.trim_start_matches("ui:")),
        scope: Scope::Single,
        reversible: Reversibility::Yes,
        timing: Timing::immediate(),
        detail: Some(detail.into()),
        expires: None,
        evidence,
    }
}

pub fn effect_ui_notify(
    target_suffix: &str,
    detail: impl Into<String>,
    evidence: Vec<String>,
) -> Effect {
    Effect {
        op: EffectOp::UiNotify,
        target: format!("ui:{}", target_suffix.trim_start_matches("ui:")),
        scope: Scope::Session,
        reversible: Reversibility::Yes,
        timing: Timing::immediate(),
        detail: Some(detail.into()),
        expires: None,
        evidence,
    }
}

pub fn effect_deferred_worker(
    worker_name: &str,
    detail: impl Into<String>,
    evidence: Vec<String>,
) -> Effect {
    Effect {
        op: EffectOp::Create,
        target: format!("proc:worker/{worker_name}"),
        scope: Scope::Session,
        reversible: Reversibility::Yes,
        timing: Timing {
            when: TimingPhase::Deferred,
            delay: Some("background_thread".to_string()),
            cancellable_by: None,
            atomicity: None,
            on_cancel: None,
        },
        detail: Some(detail.into()),
        expires: None,
        evidence,
    }
}

pub fn effect_unknown(
    target: impl Into<String>,
    detail: impl Into<String>,
    evidence: Vec<String>,
) -> Effect {
    Effect {
        op: EffectOp::UnknownEffect,
        target: target.into(),
        scope: Scope::Unknown,
        reversible: Reversibility::Unknown,
        timing: Timing::immediate(),
        detail: Some(detail.into()),
        expires: None,
        evidence,
    }
}
