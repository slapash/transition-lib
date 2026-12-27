//! Swappable POSIX/Bash shell script frontend (pure Rust, zero execution).
//!
//! Discovers `*.sh` scripts in a repo (root, `scripts/`, `deploy/`), parses line
//! continuations, `if [[ ... ]] ... else ... fi`, `trap '...' EXIT`, and classifies
//! commands via the shared `posix_cmd` sink adapter into `IrProgram`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::adapters::posix_cmd::classify_posix_command;
use crate::frontend::LanguageFrontend;
use crate::ir::{IrEntry, IrProgram, IrStmt};
use crate::schema::{ConditionGuard, Surface, Timing, TimingPhase, Trigger};

pub struct ShellPosixFrontend;

impl LanguageFrontend for ShellPosixFrontend {
    fn id(&self) -> &'static str {
        "shell-posix"
    }

    fn language(&self) -> &'static str {
        "POSIX / Bash Shell (native Rust)"
    }

    fn supports(&self, repo_root: &Path) -> bool {
        !collect_shell_scripts(repo_root).is_empty()
    }

    fn lower(&self, repo_root: &Path) -> Result<IrProgram, String> {
        let scripts = collect_shell_scripts(repo_root);
        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: Vec::new(),
            primary_source: scripts
                .first()
                .and_then(|p| p.strip_prefix(repo_root).ok())
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "script.sh".into()),
        };

        for path in scripts {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .to_string();
            let src = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let slug = rel
                .trim_end_matches(".sh")
                .replace(['/', '-', '.'], "_");
            let action = format!("shell.{slug}");
            let fn_key = format!("__sh_{slug}");

            let logical = build_shell_logical_lines(&src);
            let (stmts, _) = parse_shell_block(&logical, 0, &rel);

            ir.functions.insert(fn_key.clone(), stmts);
            ir.entries.insert(
                action.clone(),
                IrEntry {
                    action,
                    handler_name: fn_key,
                    triggers: vec![Trigger {
                        surface: Surface::Cli,
                        selector: format!("./{rel}"),
                        event: "exec".into(),
                        evidence: vec![format!("{rel}:1")],
                        role: Some("shell_script".into()),
                        label: extract_shell_header_doc(&src),
                        context: Some("posix-shell".into()),
                    }],
                },
            );
        }

        Ok(ir)
    }
}

fn collect_shell_scripts(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let dirs = [
        repo_root.to_path_buf(),
        repo_root.join("scripts"),
        repo_root.join("deploy"),
    ];
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file() && p.extension().is_some_and(|e| e == "sh") {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn extract_shell_header_doc(src: &str) -> Option<String> {
    for line in src.lines().skip(1).take(5) {
        let t = line.trim();
        if let Some(doc) = t.strip_prefix('#') {
            let clean = doc.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        } else if !t.is_empty() {
            break;
        }
    }
    None
}

#[derive(Debug)]
struct ShLine {
    line_no: usize,
    text: String,
}

fn extract_heredoc_delim(line: &str) -> Option<(String, bool)> {
    // Match `<<EOF`, `<<'EOF'`, `<<"EOF"`, `<<-EOF`, `<<-'EOF'` (but NOT `<<<` herestring).
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && !in_sq {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_dq {
            in_sq = !in_sq;
        } else if b == b'"' && !in_sq {
            in_dq = !in_dq;
        } else if !in_sq && !in_dq && b == b'<' && bytes[i + 1] == b'<' {
            if i + 2 < bytes.len() && bytes[i + 2] == b'<' {
                i += 3;
                continue;
            }
            let mut rest = &line[i + 2..];
            let strip_tabs = if let Some(r) = rest.strip_prefix('-') {
                rest = r;
                true
            } else {
                false
            };
            let tok = rest.trim_start().split_whitespace().next()?;
            let delim = tok
                .trim_matches('\'')
                .trim_matches('"')
                .trim_end_matches(';');
            if !delim.is_empty()
                && delim
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Some((delim.to_string(), strip_tabs));
            }
        }
        i += 1;
    }
    None
}

fn build_shell_logical_lines(src: &str) -> Vec<ShLine> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start_line = 0usize;
    let mut open_dquote = false;
    let mut open_squote = false;
    let mut heredoc_end: Option<(String, bool)> = None;

    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        if let Some((ref delim, strip_tabs)) = heredoc_end {
            let candidate = if strip_tabs {
                raw.trim_start_matches('\t').trim_end()
            } else {
                raw.trim_end()
            };
            if candidate == delim {
                heredoc_end = None;
            }
            continue;
        }
        let trimmed = raw.trim();
        if cur.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if cur.is_empty() {
            start_line = line_no;
        }

        let continued = !open_squote && trimmed.ends_with('\\');
        let piece = if continued {
            trimmed.trim_end_matches('\\').trim_end()
        } else {
            trimmed
        };
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(piece);

        // Track unescaped quotes so multi-line `ssh "$HOST" "..."` stays one command
        let mut chars = piece.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\\' && !open_squote {
                chars.next();
                continue;
            }
            if c == '"' && !open_squote {
                open_dquote = !open_dquote;
            } else if c == '\'' && !open_dquote {
                open_squote = !open_squote;
            }
        }

        if !continued && !open_dquote && !open_squote {
            if let Some(hd) = extract_heredoc_delim(&cur) {
                heredoc_end = Some(hd);
            }
            out.push(ShLine {
                line_no: start_line,
                text: std::mem::take(&mut cur),
            });
        }
    }

    if !cur.is_empty() {
        out.push(ShLine {
            line_no: start_line,
            text: cur,
        });
    }
    out
}

fn parse_shell_block(lines: &[ShLine], mut i: usize, rel: &str) -> (Vec<IrStmt>, usize) {
    let mut out = Vec::new();
    while i < lines.len() {
        let l = &lines[i];
        let txt = l.text.as_str();

        if txt == "else" || txt == "fi" || txt.starts_with("elif ") {
            break;
        }

        if txt.starts_with("if ") {
            let cond_raw = txt
                .trim_start_matches("if ")
                .trim_end_matches("; then")
                .trim_end_matches("then")
                .trim();
            let ev = format!("{rel}:{}", l.line_no);
            let (then_g, else_g) = normalize_shell_guard(cond_raw, &ev);
            i += 1;
            let (then_body, mut next_i) = parse_shell_block(lines, i, rel);
            let mut else_body = Vec::new();
            if next_i < lines.len() && lines[next_i].text == "else" {
                next_i += 1;
                let (eb, after_else) = parse_shell_block(lines, next_i, rel);
                else_body = eb;
                next_i = after_else;
            }
            if next_i < lines.len() && lines[next_i].text == "fi" {
                next_i += 1;
            }
            if !then_body.is_empty() || !else_body.is_empty() {
                out.push(IrStmt::BranchSplit {
                    then_guard: then_g,
                    else_guard: else_g,
                    then_body,
                    else_body,
                });
            }
            i = next_i;
            continue;
        }

        // `trap 'rm -rf "$STAGE"' EXIT` -> on_event timing!
        if let Some(rest) = txt.strip_prefix("trap ") {
            let ev = format!("{rel}:{}", l.line_no);
            if let Some((trap_cmd, signal)) = parse_trap(rest) {
                for mut eff in classify_posix_command(trap_cmd, &ev) {
                    eff.timing = Timing {
                        when: TimingPhase::OnEvent,
                        delay: Some(format!("on_{}", signal.to_ascii_lowercase())),
                        cancellable_by: None,
                        atomicity: None,
                        on_cancel: None,
                    };
                    out.push(IrStmt::Emit(eff));
                }
            }
            i += 1;
            continue;
        }

        // Skip plain variable assignments (`FOO="bar"`) that don't invoke side-effectful commands
        if is_plain_var_assignment(txt) {
            i += 1;
            continue;
        }

        let ev = format!("{rel}:{}", l.line_no);
        for eff in classify_posix_command(txt, &ev) {
            out.push(IrStmt::Emit(eff));
        }
        i += 1;
    }
    (out, i)
}

fn parse_trap(rest: &str) -> Option<(&str, &str)> {
    let trimmed = rest.trim();
    let q = trimmed.as_bytes().first().copied()?;
    if q != b'\'' && q != b'"' {
        return None;
    }
    let after = &trimmed[1..];
    let end = after.find(q as char)?;
    let cmd = &after[..end];
    let sig = after[end + 1..].trim().split_whitespace().next().unwrap_or("EXIT");
    Some((cmd, sig))
}

fn is_plain_var_assignment(txt: &str) -> bool {
    let first = txt.split_whitespace().next().unwrap_or("");
    if let Some((lhs, _)) = first.split_once('=') {
        return !lhs.is_empty()
            && lhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !txt.contains(" >")
            && !txt.contains(">>");
    }
    false
}

fn normalize_shell_guard(cond: &str, ev: &str) -> (ConditionGuard, ConditionGuard) {
    let raw = Some(cond.to_string());
    let mk = |pred: &str, tv: serde_json::Value, fv: serde_json::Value| {
        (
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
        )
    };

    if cond.contains("! -f ")
        || cond.contains("! -e ")
        || cond.contains("! -d ")
        || cond.contains("! -x ")
        || cond.contains("! -r ")
        || cond.contains("! -s ")
    {
        return mk("os.path_exists", json!(false), json!(true));
    }
    if cond.contains("-f ")
        || cond.contains("-e ")
        || cond.contains("-d ")
        || cond.contains("-x ")
        || cond.contains("-r ")
        || cond.contains("-s ")
    {
        return mk("os.path_exists", json!(true), json!(false));
    }
    if cond.contains("-n ") {
        return mk("os.env_set", json!(true), json!(false));
    }
    if cond.contains("-z ") {
        return mk("os.env_set", json!(false), json!(true));
    }
    if cond.contains("EUID") {
        return mk("os.is_root", json!(false), json!(true));
    }

    (
        ConditionGuard {
            predicate: "UNKNOWN_CONDITION".into(),
            value: json!(format!("({cond})")),
            evidence: ev.to_string(),
            raw_expr: raw.clone(),
        },
        ConditionGuard {
            predicate: "UNKNOWN_CONDITION".into(),
            value: json!(format!("NOT ({cond})")),
            evidence: ev.to_string(),
            raw_expr: raw,
        },
    )
}
