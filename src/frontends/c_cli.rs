//! Swappable C CLI-driver frontend (`OptionDef` / `getopt_long` / POSIX I/O sinks).
//!
//! Statically scans `.c` files in repo root, `src/`, and `fftools/` (zero execution):
//! - Strips `//` and `/* ... */` comments while preserving exact 1-based line numbers
//! - Extracts static option tables: FFmpeg `OptionDef[]`, GNU `struct option[]`,
//!   and `getopt` / `getopt_long` / `getopt_long_only` short-option strings
//! - Detects POSIX / FFmpeg I/O sinks (`unlink`/`unlinkat`/`remove`, `avio_open`/`avio_open2`,
//!   write-mode `fopen`/`open`, `rename`/`renameat`, `chmod`/`fchmod`/`chown`), dynamic exec
//!   sinks (`system`/`popen`/`exec*`/`dlopen` -> `UNKNOWN_EFFECT`), and interactive stdin prompts
//!   (`yesno(`, `"Overwrite?"`, `fgets(..., stdin)`, `getchar()` + `isatty(`)
//! - Lowers each driver into canonical `IrProgram` branches using `vocab.rs` predicates.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::frontend::LanguageFrontend;
use crate::ir::{IrEntry, IrProgram, IrStmt};
use crate::schema::{
    Atomicity, ConditionGuard, Effect, EffectOp, NotMappedSurface, Reversibility, Scope,
    Surface, Timing, TimingPhase, Trigger,
};

pub struct CCliFrontend;

impl LanguageFrontend for CCliFrontend {
    fn id(&self) -> &'static str {
        "c-cli"
    }

    fn language(&self) -> &'static str {
        "C CLI Driver (OptionDef / getopt_long / POSIX I/O)"
    }

    fn supports(&self, repo_root: &Path) -> bool {
        collect_c_files(repo_root).into_iter().any(|path| {
            let Ok(raw) = fs::read_to_string(&path) else {
                return false;
            };
            let cleaned = strip_c_comments(&raw);
            let masked = mask_c_literals(&cleaned);
            has_cli_signature(&masked)
        })
    }

    fn lower(&self, repo_root: &Path) -> Result<IrProgram, String> {
        let files = collect_c_files(repo_root);
        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: Vec::new(),
            primary_source: files
                .first()
                .and_then(|p| p.strip_prefix(repo_root).ok())
                .map(|p| normalize_rel_path(p))
                .unwrap_or_else(|| "main.c".into()),
        };

        // Group `fftools/` by binary prefix (`ffmpeg`, `ffprobe`, `ffplay`), skipping shared helpers
        // (`cmdutils.c`, `opt_common.c`, etc.); group root/`src/` files by `<stem>`.
        let mut groups: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        let mut raw_by_rel: BTreeMap<String, (String, String)> = BTreeMap::new(); // rel -> (cleaned, raw)
        let mut helper_rels: BTreeSet<String> = BTreeSet::new();

        for path in files {
            let rel_path = path.strip_prefix(repo_root).unwrap_or(&path);
            let rel = normalize_rel_path(rel_path);
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let Some(tool) = infer_tool_name(rel_path) else {
                continue;
            };
            if !rel.starts_with("fftools/") {
                let cleaned = strip_c_comments(&raw);
                let masked = mask_c_literals(&cleaned);
                if !has_main_definition(&cleaned, &masked) && !has_cli_signature(&masked) {
                    helper_rels.insert(rel.clone());
                }
                raw_by_rel.insert(rel.clone(), (cleaned, raw.clone()));
            }
            groups.entry(tool).or_default().push((rel, raw));
        }

        for (tool, mut units) in groups {
            units.sort_by(|a, b| a.0.cmp(&b.0));
            let is_fftools = units.first().is_some_and(|(r, _)| r.starts_with("fftools/"));
            // Skip standalone library/helper units that have no main() and no CLI option table.
            if !is_fftools && units.iter().all(|(r, _)| helper_rels.contains(r)) {
                continue;
            }
            // Pull in 1-hop sibling helper `.c` files referenced via `#include "<name>.h"`.
            let mut scan_units = units.clone();
            if !is_fftools {
                let mut seen: BTreeSet<String> = units.iter().map(|(r, _)| r.clone()).collect();
                let mut extra = Vec::new();
                for (rel, _) in &units {
                    if let Some((cleaned, _)) = raw_by_rel.get(rel) {
                        let parent = Path::new(rel).parent();
                        for header in collect_local_includes(cleaned) {
                            let Some(stem) = header.strip_suffix(".h") else {
                                continue;
                            };
                            if stem.contains("..") {
                                continue;
                            }
                            let candidate_path = match parent {
                                Some(dir) if !dir.as_os_str().is_empty() => {
                                    dir.join(format!("{stem}.c"))
                                }
                                _ => PathBuf::from(format!("{stem}.c")),
                            };
                            let cand_rel = normalize_rel_path(&candidate_path);
                            if helper_rels.contains(&cand_rel)
                                && seen.insert(cand_rel.clone())
                                && let Some((_, helper_raw)) = raw_by_rel.get(&cand_rel)
                            {
                                extra.push((cand_rel, helper_raw.clone()));
                            }
                        }
                    }
                }
                extra.sort_by(|a, b| a.0.cmp(&b.0));
                scan_units.extend(extra);
            }
            let scan = scan_tool_units(&tool, &scan_units);
            if scan.is_empty() {
                continue;
            }
            if !scan.has_options && !scan.has_any_sink() && !scan.has_prompt() {
                if let Some(main_ev) = scan.main_evidence.first() {
                    ir.not_mapped.push(NotMappedSurface {
                        surface: Surface::Cli,
                        kind: "c_main".into(),
                        selector: tool,
                        evidence: main_ev.clone(),
                        reason: "C main() present without recognized CLI options or I/O sinks"
                            .into(),
                    });
                }
                continue;
            }
            lower_tool_scan(&tool, &scan, &mut ir);
        }

        ir.not_mapped
            .sort_by(|a, b| a.evidence.cmp(&b.evidence).then(a.selector.cmp(&b.selector)));
        Ok(ir)
    }
}

fn normalize_rel_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn collect_c_files(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let dirs = [
        repo_root.to_path_buf(),
        repo_root.join("src"),
        repo_root.join("fftools"),
    ];
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file() && p.extension().is_some_and(|e| e == "c") {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn infer_tool_name(rel_path: &Path) -> Option<String> {
    let rel = normalize_rel_path(rel_path);
    let stem = rel_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("cli_tool");
    if rel.starts_with("fftools/") {
        if stem == "ffmpeg" || stem.starts_with("ffmpeg_") {
            return Some("ffmpeg".into());
        }
        if stem == "ffprobe" || stem.starts_with("ffprobe_") {
            return Some("ffprobe".into());
        }
        if stem == "ffplay" || stem.starts_with("ffplay_") {
            return Some("ffplay".into());
        }
        return None;
    }
    Some(sanitize_id(stem))
}

fn has_main_definition(cleaned: &str, masked: &str) -> bool {
    for pos in find_call_positions(masked, "main") {
        let Some((_, after)) = extract_call_args(cleaned, pos) else {
            continue;
        };
        if is_function_definition(masked, pos, after) {
            return true;
        }
    }
    false
}

fn collect_local_includes(cleaned: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in cleaned.lines() {
        let trimmed = line.trim_start();
        let Some(rest) = trimmed.strip_prefix('#') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(after_inc) = rest.strip_prefix("include") else {
            continue;
        };
        if !after_inc.starts_with(|c: char| c.is_ascii_whitespace() || c == '"') {
            continue;
        }
        if let Some(start) = after_inc.find('"') {
            let tail = &after_inc[start + 1..];
            if let Some(end) = tail.find('"') {
                let header = tail[..end].trim();
                if !header.is_empty() {
                    out.push(header.to_string());
                }
            }
        }
    }
    out
}

fn sanitize_id(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_us = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "cli_tool".into()
    } else {
        out
    }
}

fn has_cli_signature(cleaned: &str) -> bool {
    contains_ident(cleaned, "OptionDef")
        || contains_struct_option(cleaned)
        || find_call_positions(cleaned, "getopt_long").next().is_some()
        || find_call_positions(cleaned, "getopt_long_only")
            .next()
            .is_some()
        || find_call_positions(cleaned, "getopt").next().is_some()
}

fn contains_struct_option(s: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = find_ident_from(s, "struct", start) {
        let rest = &s[pos + "struct".len()..];
        let trimmed = rest.trim_start();
        if trimmed.starts_with("option")
            && trimmed
                .as_bytes()
                .get("option".len())
                .is_none_or(|b| !is_ident_char(*b))
        {
            return true;
        }
        start = pos + "struct".len();
    }
    false
}

// --- Comment stripping preserving exact 1-based line numbers ---

fn strip_c_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        // String literal
        if b == b'"' {
            out.push(b);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                out.push(c);
                i += 1;
                if c == b'\\' && i < bytes.len() {
                    out.push(bytes[i]);
                    i += 1;
                } else if c == b'"' {
                    break;
                }
            }
            continue;
        }
        // Char literal
        if b == b'\'' {
            out.push(b);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                out.push(c);
                i += 1;
                if c == b'\\' && i < bytes.len() {
                    out.push(bytes[i]);
                    i += 1;
                } else if c == b'\'' {
                    break;
                }
            }
            continue;
        }
        // Line comment `// ...` (respecting trailing `\` line continuation)
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            out.push(b' ');
            out.push(b' ');
            i += 2;
            let mut prev_non_cr = b' ';
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\n' {
                    out.push(b'\n');
                    i += 1;
                    if prev_non_cr == b'\\' {
                        prev_non_cr = b' ';
                        continue;
                    }
                    break;
                }
                if c == b'\r' {
                    out.push(b'\r');
                } else {
                    out.push(b' ');
                    prev_non_cr = c;
                }
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push(b' ');
            out.push(b' ');
            i += 2;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    break;
                }
                if c == b'\n' || c == b'\r' {
                    out.push(c);
                } else {
                    out.push(b' ');
                }
                i += 1;
            }
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn line_number_at(src: &str, byte_offset: usize) -> usize {
    let end = byte_offset.min(src.len());
    src.as_bytes()[..end]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

// --- Lexing helpers (ignoring string/char literal contents for code matching) ---

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Replace string and char literal contents with spaces (preserving quotes and newlines)
/// so identifier/call scans never match inside string literals.
fn mask_c_literals(cleaned: &str) -> String {
    let bytes = cleaned.as_bytes();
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
                    let next = bytes[i + 1];
                    out.push(b' ');
                    if next == b'\n' || next == b'\r' {
                        out.push(next);
                    } else {
                        out.push(b' ');
                    }
                    i += 2;
                } else if c == quote {
                    out.push(quote);
                    i += 1;
                    break;
                } else if c == b'\n' || c == b'\r' {
                    out.push(c);
                    i += 1;
                } else {
                    out.push(b' ');
                    i += 1;
                }
            }
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_ident_from(hay: &str, ident: &str, mut from: usize) -> Option<usize> {
    let bytes = hay.as_bytes();
    let nb = ident.as_bytes();
    while from + nb.len() <= bytes.len() {
        let rel = hay[from..].find(ident)?;
        let pos = from + rel;
        let before_ok = pos == 0 || !is_ident_char(bytes[pos - 1]);
        let after = pos + nb.len();
        let after_ok = after == bytes.len() || !is_ident_char(bytes[after]);
        if before_ok && after_ok {
            return Some(pos);
        }
        from = pos + 1;
    }
    None
}

fn contains_ident(hay: &str, ident: &str) -> bool {
    find_ident_from(hay, ident, 0).is_some()
}

struct CallPosIter<'a> {
    masked: &'a str,
    name: &'a str,
    cursor: usize,
}

impl<'a> Iterator for CallPosIter<'a> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let pos = find_ident_from(self.masked, self.name, self.cursor)?;
            let after_name = pos + self.name.len();
            self.cursor = after_name;
            let rest = &self.masked[after_name..];
            let ws_len = rest.len() - rest.trim_start().len();
            let paren_pos = after_name + ws_len;
            if self.masked.as_bytes().get(paren_pos) == Some(&b')') {
                continue;
            }
            if self.masked.as_bytes().get(paren_pos) == Some(&b'(') {
                return Some(pos);
            }
        }
    }
}

fn find_call_positions<'a>(masked: &'a str, name: &'a str) -> CallPosIter<'a> {
    CallPosIter {
        masked,
        name,
        cursor: 0,
    }
}

/// Extract the balanced argument list inside `(...)` starting at the call identifier `pos`.
fn extract_call_args<'a>(cleaned: &'a str, call_pos: usize) -> Option<(&'a str, usize)> {
    let bytes = cleaned.as_bytes();
    let open = cleaned[call_pos..].find('(')? + call_pos;
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some((&cleaned[open + 1..i], i + 1));
            }
        }
        i += 1;
    }
    None
}

fn split_top_level_args(args: &str) -> Vec<&str> {
    let bytes = args.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut bracket = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        match b {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b',' if paren == 0 && brace == 0 && bracket == 0 => {
                out.push(args[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = args[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Concatenates one or more adjacent C string literals inside `expr`.
fn parse_c_string_literal(expr: &str) -> Option<String> {
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    let mut result = String::new();
    let mut found_any = false;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            break;
        }
        found_any = true;
        i += 1;
        while i < bytes.len() {
            let c = bytes[i];
            if c == b'\\' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                match next {
                    b'n' => result.push('\n'),
                    b't' => result.push('\t'),
                    b'r' => result.push('\r'),
                    b'\\' => result.push('\\'),
                    b'"' => result.push('"'),
                    b'\'' => result.push('\''),
                    other => result.push(other as char),
                }
                i += 2;
            } else if c == b'"' {
                i += 1;
                break;
            } else {
                result.push(c as char);
                i += 1;
            }
        }
    }
    if found_any { Some(result) } else { None }
}

fn parse_c_char_literal(expr: &str) -> Option<char> {
    let t = expr.trim();
    let inner = t.strip_prefix('\'')?.strip_suffix('\'')?;
    if inner.len() == 1 {
        let ch = inner.chars().next()?;
        if ch.is_ascii_alphanumeric() {
            return Some(ch);
        }
    }
    None
}

/// Iterates over all string literals `(decoded_value, byte_offset)` in comment-stripped C source.
fn collect_string_literals(cleaned: &str) -> Vec<(String, usize)> {
    let bytes = cleaned.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            let start = i;
            i += 1;
            let mut s = String::new();
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() {
                    match bytes[i + 1] {
                        b'n' => s.push('\n'),
                        b't' => s.push('\t'),
                        b'r' => s.push('\r'),
                        b'\\' => s.push('\\'),
                        b'"' => s.push('"'),
                        other => s.push(other as char),
                    }
                    i += 2;
                } else if c == b'"' {
                    i += 1;
                    break;
                } else {
                    s.push(c as char);
                    i += 1;
                }
            }
            out.push((s, start));
            continue;
        }
        i += 1;
    }
    out
}

/// Returns true if the call at `call_pos` looks like a C function definition header (`ret fn(...) {`).
fn is_function_definition(masked: &str, call_pos: usize, after_paren: usize) -> bool {
    let after = masked[after_paren..].trim_start();
    if after.starts_with('{') {
        // Guard against `if (yesno()) {` — check if preceded by `if`/`while`/`for`/`switch`/`return`
        let before = masked[..call_pos].trim_end();
        if before.ends_with('(') || before.ends_with('!') || before.ends_with('=') {
            return false;
        }
        if let Some(prev_tok) = before
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            && matches!(prev_tok, "if" | "while" | "for" | "switch" | "return" | "else")
        {
            return false;
        }
        return true;
    }
    false
}

// --- Option table extraction ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagStyle {
    Short,
    FfmpegOption,
    GnuLong,
}

#[derive(Debug, Clone)]
struct DiscoveredFlag {
    name: String,
    style: FlagStyle,
    evidence: String,
}

impl DiscoveredFlag {
    fn display(&self) -> String {
        match self.style {
            FlagStyle::GnuLong if self.name.len() > 1 => format!("--{}", self.name),
            _ => format!("-{}", self.name),
        }
    }
}

fn find_matching_brace(s: &str, open_brace: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = open_brace;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn extract_option_table_entries(
    cleaned: &str,
    rel: &str,
    body_start: usize,
    body_end: usize,
    long_style: FlagStyle,
    also_extract_short_field: bool,
    flags: &mut BTreeMap<String, DiscoveredFlag>,
) {
    let bytes = cleaned.as_bytes();
    let mut i = body_start;
    while i < body_end {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < body_end {
                if bytes[i] == b'\\' && i + 1 < body_end {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            let Some(close) = find_matching_brace(cleaned, i) else {
                break;
            };
            if close > body_end {
                break;
            }
            let entry = &cleaned[i + 1..close];
            let fields = split_top_level_args(entry);
            if let Some(first) = fields.first()
                && let Some(opt_name) = parse_c_string_literal(first)
                && !opt_name.is_empty()
            {
                // Skip undocumented GNU internal test hooks (`{"-presume-input-tty", ...}`).
                if long_style == FlagStyle::GnuLong && opt_name.starts_with('-') {
                    i = close + 1;
                    continue;
                }
                let line = line_number_at(cleaned, i);
                let ev = format!("{rel}:{line}");
                let style = if opt_name.len() == 1 {
                    FlagStyle::Short
                } else {
                    long_style
                };
                // In FFmpeg, `{ "stdin", OPT_TYPE_BOOL, ... }` automatically accepts `-nostdin`.
                let is_bool_stdin = long_style == FlagStyle::FfmpegOption
                    && opt_name == "stdin"
                    && fields
                        .get(1)
                        .is_some_and(|t| contains_ident(t, "OPT_TYPE_BOOL") || contains_ident(t, "OPT_BOOL"));
                flags
                    .entry(opt_name.clone())
                    .or_insert_with(|| DiscoveredFlag {
                        name: opt_name,
                        style,
                        evidence: ev.clone(),
                    });
                if is_bool_stdin {
                    flags
                        .entry("nostdin".into())
                        .or_insert_with(|| DiscoveredFlag {
                            name: "nostdin".into(),
                            style: FlagStyle::FfmpegOption,
                            evidence: ev.clone(),
                        });
                }
                if also_extract_short_field
                    && let Some(fourth) = fields.get(3)
                    && let Some(ch) = parse_c_char_literal(fourth)
                {
                    let key = ch.to_string();
                    flags.entry(key.clone()).or_insert(DiscoveredFlag {
                        name: key,
                        style: FlagStyle::Short,
                        evidence: ev,
                    });
                }
            }
            i = close + 1;
            continue;
        }
        i += 1;
    }
}

fn scan_option_def_tables(
    cleaned: &str,
    masked: &str,
    rel: &str,
    flags: &mut BTreeMap<String, DiscoveredFlag>,
    table_evidence: &mut Vec<String>,
) -> bool {
    let mut found = false;
    let mut cursor = 0usize;
    while let Some(pos) = find_ident_from(masked, "OptionDef", cursor) {
        cursor = pos + "OptionDef".len();
        if let Some((open_brace, close_brace)) = find_array_initializer_after(cleaned, masked, cursor)
        {
            found = true;
            let line = line_number_at(cleaned, pos);
            table_evidence.push(format!("{rel}:{line}"));
            extract_option_table_entries(
                cleaned,
                rel,
                open_brace + 1,
                close_brace,
                FlagStyle::FfmpegOption,
                false,
                flags,
            );
            cursor = close_brace + 1;
        }
    }
    found
}

fn scan_option_group_def_tables(
    cleaned: &str,
    masked: &str,
    rel: &str,
    flags: &mut BTreeMap<String, DiscoveredFlag>,
    table_evidence: &mut Vec<String>,
) -> bool {
    let mut found = false;
    let mut cursor = 0usize;
    while let Some(pos) = find_ident_from(masked, "OptionGroupDef", cursor) {
        cursor = pos + "OptionGroupDef".len();
        if let Some((open_brace, close_brace)) = find_array_initializer_after(cleaned, masked, cursor)
        {
            found = true;
            let line = line_number_at(cleaned, pos);
            table_evidence.push(format!("{rel}:{line}"));
            let bytes = cleaned.as_bytes();
            let mut i = open_brace + 1;
            while i < close_brace {
                let b = bytes[i];
                if b == b'"' || b == b'\'' {
                    let q = b;
                    i += 1;
                    while i < close_brace {
                        if bytes[i] == b'\\' && i + 1 < close_brace {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == q {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                if b == b'{' {
                    let Some(close) = find_matching_brace(cleaned, i) else {
                        break;
                    };
                    if close > close_brace {
                        break;
                    }
                    let entry = &cleaned[i + 1..close];
                    let fields = split_top_level_args(entry);
                    if let Some(second) = fields.get(1)
                        && let Some(opt_name) = parse_c_string_literal(second)
                        && !opt_name.is_empty()
                    {
                        let ev = format!("{rel}:{}", line_number_at(cleaned, i));
                        let style = if opt_name.len() == 1 {
                            FlagStyle::Short
                        } else {
                            FlagStyle::FfmpegOption
                        };
                        flags.entry(opt_name.clone()).or_insert(DiscoveredFlag {
                            name: opt_name,
                            style,
                            evidence: ev,
                        });
                    }
                    i = close + 1;
                    continue;
                }
                i += 1;
            }
            cursor = close_brace + 1;
        }
    }
    found
}

fn scan_struct_option_tables(
    cleaned: &str,
    masked: &str,
    rel: &str,
    flags: &mut BTreeMap<String, DiscoveredFlag>,
    table_evidence: &mut Vec<String>,
) -> bool {
    let mut found = false;
    let mut cursor = 0usize;
    while let Some(pos) = find_ident_from(masked, "struct", cursor) {
        cursor = pos + "struct".len();
        let after_struct = &masked[cursor..];
        let ws = after_struct.len() - after_struct.trim_start().len();
        let opt_pos = cursor + ws;
        if !masked[opt_pos..].starts_with("option") {
            continue;
        }
        let after_opt = opt_pos + "option".len();
        if masked
            .as_bytes()
            .get(after_opt)
            .is_some_and(|b| is_ident_char(*b))
        {
            continue;
        }
        cursor = after_opt;
        if let Some((open_brace, close_brace)) = find_array_initializer_after(cleaned, masked, cursor)
        {
            found = true;
            let line = line_number_at(cleaned, pos);
            table_evidence.push(format!("{rel}:{line}"));
            extract_option_table_entries(
                cleaned,
                rel,
                open_brace + 1,
                close_brace,
                FlagStyle::GnuLong,
                true,
                flags,
            );
            cursor = close_brace + 1;
        }
    }
    found
}

/// Finds `ident [ ... ] = { ... }` shortly after an option type name.
fn find_array_initializer_after(cleaned: &str, masked: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = masked.as_bytes();
    let mut i = start;
    let mut saw_bracket = false;
    let mut saw_eq = false;
    // Bound lookahead so a type forward-declaration never gobbles a later function body.
    let limit = (start + 240).min(bytes.len());
    while i < limit {
        let b = bytes[i];
        if b == b';' || b == b'(' || b == b')' {
            return None;
        }
        if b == b'[' {
            saw_bracket = true;
        } else if b == b'=' {
            if !saw_bracket {
                return None;
            }
            saw_eq = true;
        } else if b == b'{' {
            if saw_bracket && saw_eq {
                let close = find_matching_brace(cleaned, i)?;
                return Some((i, close));
            }
            return None;
        }
        i += 1;
    }
    None
}

fn scan_getopt_calls(
    cleaned: &str,
    masked: &str,
    rel: &str,
    flags: &mut BTreeMap<String, DiscoveredFlag>,
    table_evidence: &mut Vec<String>,
) -> bool {
    let mut found = false;
    for fn_name in ["getopt_long_only", "getopt_long", "getopt"] {
        for pos in find_call_positions(masked, fn_name) {
            let Some((args_str, after)) = extract_call_args(cleaned, pos) else {
                continue;
            };
            if is_function_definition(masked, pos, after) {
                continue;
            }
            let args = split_top_level_args(args_str);
            let Some(optstr_expr) = args.get(2) else {
                continue;
            };
            let Some(optstr) = parse_c_string_literal(optstr_expr) else {
                continue;
            };
            found = true;
            let ev = format!("{rel}:{}", line_number_at(cleaned, pos));
            table_evidence.push(ev.clone());
            for ch in optstr.chars() {
                if ch == ':' || ch == ';' || ch == '+' || ch == '-' {
                    continue;
                }
                if ch.is_ascii_alphanumeric() {
                    let key = ch.to_string();
                    flags.entry(key.clone()).or_insert(DiscoveredFlag {
                        name: key,
                        style: FlagStyle::Short,
                        evidence: ev.clone(),
                    });
                }
            }
        }
    }
    found
}

// --- Sink scanning ---

#[derive(Debug, Default)]
struct ToolScan {
    flags: BTreeMap<String, DiscoveredFlag>,
    option_evidence: Vec<String>,
    main_evidence: Vec<String>,
    has_options: bool,
    has_option_def: bool,
    has_struct_option: bool,
    has_getopt: bool,
    has_isatty: bool,
    has_getchar: bool,
    unlink_ev: Vec<String>,
    avio_ev: Vec<String>,
    file_write_ev: Vec<String>,
    rename_ev: Vec<String>,
    perm_ev: Vec<String>,
    mkdir_ev: Vec<String>,
    link_ev: Vec<String>,
    dynamic_exec: Vec<(String, String)>, // (detail, file:line)
    prompt_ev: Vec<String>,
    network_schemes: BTreeSet<String>,
    first_file: String,
}

impl ToolScan {
    fn is_empty(&self) -> bool {
        self.first_file.is_empty()
    }

    fn has_any_sink(&self) -> bool {
        !self.unlink_ev.is_empty()
            || !self.avio_ev.is_empty()
            || !self.file_write_ev.is_empty()
            || !self.rename_ev.is_empty()
            || !self.perm_ev.is_empty()
            || !self.mkdir_ev.is_empty()
            || !self.link_ev.is_empty()
            || !self.dynamic_exec.is_empty()
    }

    fn has_prompt(&self) -> bool {
        !self.prompt_ev.is_empty() || (self.has_getchar && self.has_isatty)
    }

    fn has_flag(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }

    fn has_any_flag(&self, names: &[&str]) -> bool {
        names.iter().any(|n| self.has_flag(n))
    }

    fn is_ffmpeg_style(&self) -> bool {
        let has_overwrite_pair =
            self.has_flag("y") && (self.has_flag("n") || !self.avio_ev.is_empty());
        !self.avio_ev.is_empty() || (self.has_option_def && has_overwrite_pair)
    }

    fn is_rm_style(&self) -> bool {
        !self.unlink_ev.is_empty() && self.rename_ev.is_empty()
    }

    fn has_recursive_flag(&self) -> bool {
        self.has_any_flag(&["r", "R", "recursive"])
    }

    fn has_interactive_flag(&self) -> bool {
        self.has_any_flag(&["i", "I", "interactive"]) || self.has_prompt()
    }

    fn trigger_evidence(&self) -> Vec<String> {
        let mut ev = self.option_evidence.clone();
        if ev.is_empty() {
            ev.extend(self.main_evidence.iter().cloned());
        }
        if ev.is_empty() {
            ev.extend(self.avio_ev.iter().cloned());
            ev.extend(self.unlink_ev.iter().cloned());
            ev.extend(self.file_write_ev.iter().cloned());
            ev.extend(self.rename_ev.iter().cloned());
            ev.extend(self.perm_ev.iter().cloned());
            ev.extend(self.mkdir_ev.iter().cloned());
            ev.extend(self.link_ev.iter().cloned());
            ev.extend(self.dynamic_exec.iter().map(|(_, e)| e.clone()));
        }
        if ev.is_empty() {
            ev.push(format!("{}:1", self.first_file));
        }
        ev.sort();
        ev.dedup();
        ev
    }

    fn trigger_label(&self, tool: &str) -> String {
        if self.flags.is_empty() {
            return format!("C CLI binary ({tool})");
        }
        let formatted: Vec<String> = self.flags.values().map(DiscoveredFlag::display).collect();
        format!("C CLI binary (flags: {})", formatted.join(", "))
    }
}

fn scan_tool_units(tool: &str, units: &[(String, String)]) -> ToolScan {
    let mut scan = ToolScan {
        first_file: units.first().map(|(r, _)| r.clone()).unwrap_or_default(),
        ..Default::default()
    };
    let _ = tool;

    for (rel, raw) in units {
        let cleaned = strip_c_comments(raw);
        let masked = mask_c_literals(&cleaned);

        // Option tables & getopt
        if scan_option_def_tables(
            &cleaned,
            &masked,
            rel,
            &mut scan.flags,
            &mut scan.option_evidence,
        ) {
            scan.has_option_def = true;
            scan.has_options = true;
        }
        if scan_option_group_def_tables(
            &cleaned,
            &masked,
            rel,
            &mut scan.flags,
            &mut scan.option_evidence,
        ) {
            scan.has_option_def = true;
            scan.has_options = true;
        }
        if scan_struct_option_tables(
            &cleaned,
            &masked,
            rel,
            &mut scan.flags,
            &mut scan.option_evidence,
        ) {
            scan.has_struct_option = true;
            scan.has_options = true;
        }
        if scan_getopt_calls(
            &cleaned,
            &masked,
            rel,
            &mut scan.flags,
            &mut scan.option_evidence,
        ) {
            scan.has_getopt = true;
            scan.has_options = true;
        }

        // `main(` entry detection
        for pos in find_call_positions(&masked, "main") {
            let Some((_, after)) = extract_call_args(&cleaned, pos) else {
                continue;
            };
            if is_function_definition(&masked, pos, after) {
                scan.main_evidence
                    .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
            }
        }

        // POSIX / FFmpeg delete sinks
        for fn_name in ["unlinkat", "unlink", "remove", "rmdir"] {
            for pos in find_call_positions(&masked, fn_name) {
                let Some((_, after)) = extract_call_args(&cleaned, pos) else {
                    continue;
                };
                if !is_function_definition(&masked, pos, after) {
                    scan.unlink_ev
                        .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
                }
            }
        }

        // FFmpeg output muxer / network I/O sinks (skip explicit read-only AVIO_FLAG_READ opens)
        for fn_name in ["avio_open2", "avio_open"] {
            for pos in find_call_positions(&masked, fn_name) {
                let Some((args_str, after)) = extract_call_args(&cleaned, pos) else {
                    continue;
                };
                if is_function_definition(&masked, pos, after) {
                    continue;
                }
                let args = split_top_level_args(args_str);
                let is_read_only = args.get(2).is_some_and(|flag_expr| {
                    contains_ident(flag_expr, "AVIO_FLAG_READ")
                        && !contains_ident(flag_expr, "AVIO_FLAG_WRITE")
                        && !contains_ident(flag_expr, "AVIO_FLAG_READ_WRITE")
                });
                if !is_read_only {
                    scan.avio_ev
                        .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
                }
            }
        }

        // Write-mode `fopen(..., "w"|"wb"|"a"|...)`
        for pos in find_call_positions(&masked, "fopen") {
            let Some((args_str, after)) = extract_call_args(&cleaned, pos) else {
                continue;
            };
            if is_function_definition(&masked, pos, after) {
                continue;
            }
            let args = split_top_level_args(args_str);
            if let Some(mode_expr) = args.get(1)
                && let Some(mode) = parse_c_string_literal(mode_expr)
                && (mode.contains('w') || mode.contains('a') || mode.contains('+'))
            {
                scan.file_write_ev
                    .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
            }
        }

        // Write-mode `open` / `openat` / `ifd_reopen` / `fd_reopen`
        for (fn_name, flag_idx) in [
            ("open", 1usize),
            ("openat", 2usize),
            ("ifd_reopen", 2usize),
            ("fd_reopen", 2usize),
        ] {
            for pos in find_call_positions(&masked, fn_name) {
                let Some((args_str, after)) = extract_call_args(&cleaned, pos) else {
                    continue;
                };
                if is_function_definition(&masked, pos, after) {
                    continue;
                }
                let args = split_top_level_args(args_str);
                if let Some(flag_expr) = args.get(flag_idx)
                    && (contains_ident(flag_expr, "O_WRONLY")
                        || contains_ident(flag_expr, "O_RDWR")
                        || contains_ident(flag_expr, "O_CREAT")
                        || contains_ident(flag_expr, "O_TRUNC")
                        || contains_ident(flag_expr, "O_APPEND"))
                {
                    scan.file_write_ev
                        .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
                }
            }
        }

        // `ftruncate` / `truncate`
        for fn_name in ["ftruncate", "truncate"] {
            for pos in find_call_positions(&masked, fn_name) {
                let Some((_, after)) = extract_call_args(&cleaned, pos) else {
                    continue;
                };
                if !is_function_definition(&masked, pos, after) {
                    scan.file_write_ev
                        .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
                }
            }
        }

        // `renameat2` / `renameatu` / `renameat` / `rename`
        for fn_name in ["renameat2", "renameatu", "renameat", "rename"] {
            for pos in find_call_positions(&masked, fn_name) {
                let Some((_, after)) = extract_call_args(&cleaned, pos) else {
                    continue;
                };
                if !is_function_definition(&masked, pos, after) {
                    scan.rename_ev
                        .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
                }
            }
        }

        // `chmod` / `fchmodat` / `fchmod` / `lchmod` / `chown` / `fchownat` / `fchown` / `lchownat` / `lchown`
        for fn_name in [
            "chmod", "fchmodat", "fchmod", "lchmod", "chown", "fchownat", "fchown", "lchownat",
            "lchown",
        ] {
            for pos in find_call_positions(&masked, fn_name) {
                let Some((_, after)) = extract_call_args(&cleaned, pos) else {
                    continue;
                };
                if !is_function_definition(&masked, pos, after) {
                    scan.perm_ev
                        .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
                }
            }
        }

        // `mkdir` / `mkdirat`
        for fn_name in ["mkdir", "mkdirat"] {
            for pos in find_call_positions(&masked, fn_name) {
                let Some((_, after)) = extract_call_args(&cleaned, pos) else {
                    continue;
                };
                if !is_function_definition(&masked, pos, after) {
                    scan.mkdir_ev
                        .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
                }
            }
        }

        // `link` / `linkat` / `symlink` / `symlinkat`
        for fn_name in ["link", "linkat", "symlink", "symlinkat"] {
            for pos in find_call_positions(&masked, fn_name) {
                let Some((_, after)) = extract_call_args(&cleaned, pos) else {
                    continue;
                };
                if !is_function_definition(&masked, pos, after) {
                    scan.link_ev
                        .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
                }
            }
        }

        // Dynamic execution / dlopen -> UNKNOWN_EFFECT
        for fn_name in [
            "system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve", "execvpe",
            "dlopen",
        ] {
            for pos in find_call_positions(&masked, fn_name) {
                let Some((args_str, after)) = extract_call_args(&cleaned, pos) else {
                    continue;
                };
                if is_function_definition(&masked, pos, after) {
                    continue;
                }
                let ev = format!("{rel}:{}", line_number_at(&cleaned, pos));
                let snippet = format!("{fn_name}({})", compact_whitespace(args_str));
                scan.dynamic_exec
                    .push((format!("dynamic call: {snippet}"), ev));
            }
        }

        // Interactive prompts: `yesno(`, `read_yesno(`, `fgets(..., stdin)`, `getchar()` + `isatty(`
        for fn_name in ["yesno", "read_yesno"] {
            for pos in find_call_positions(&masked, fn_name) {
                let Some((_, after)) = extract_call_args(&cleaned, pos) else {
                    continue;
                };
                if !is_function_definition(&masked, pos, after) {
                    scan.prompt_ev
                        .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
                }
            }
        }
        for pos in find_call_positions(&masked, "fgets") {
            let Some((args_str, after)) = extract_call_args(&cleaned, pos) else {
                continue;
            };
            if is_function_definition(&masked, pos, after) {
                continue;
            }
            let args = split_top_level_args(args_str);
            if args.get(2).is_some_and(|s| s.trim() == "stdin") {
                scan.prompt_ev
                    .push(format!("{rel}:{}", line_number_at(&cleaned, pos)));
            }
        }
        if find_call_positions(&masked, "isatty").next().is_some() {
            scan.has_isatty = true;
        }
        if find_call_positions(&masked, "getchar").next().is_some() {
            scan.has_getchar = true;
        }

        // String literal scans: `"Overwrite?"` prompt & network protocol schemes
        for (lit, offset) in collect_string_literals(&cleaned) {
            let lower = lit.to_ascii_lowercase();
            if lower.contains("overwrite?") {
                scan.prompt_ev
                    .push(format!("{rel}:{}", line_number_at(&cleaned, offset)));
            }
            for scheme in [
                "rtmp://", "rtsp://", "http://", "https://", "udp://", "tcp://", "srt://",
                "rtp://", "mms://",
            ] {
                if lower.contains(scheme) {
                    scan.network_schemes
                        .insert(scheme.trim_end_matches("://").to_string());
                }
            }
        }
    }

    sort_dedup(&mut scan.option_evidence);
    sort_dedup(&mut scan.main_evidence);
    sort_dedup(&mut scan.unlink_ev);
    sort_dedup(&mut scan.avio_ev);
    sort_dedup(&mut scan.file_write_ev);
    sort_dedup(&mut scan.rename_ev);
    sort_dedup(&mut scan.perm_ev);
    sort_dedup(&mut scan.mkdir_ev);
    sort_dedup(&mut scan.link_ev);
    sort_dedup(&mut scan.prompt_ev);
    scan.dynamic_exec
        .sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    scan.dynamic_exec.dedup();
    scan
}

fn sort_dedup(v: &mut Vec<String>) {
    v.sort();
    v.dedup();
}

fn compact_whitespace(s: &str) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    for ch in s.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.len() > 64 {
        out.truncate(64);
        out.push_str("...");
    }
    out
}

// --- Lowering scanned C drivers into canonical IR ---

fn guard(predicate: &str, value: serde_json::Value, evidence: &str, raw_expr: &str) -> ConditionGuard {
    ConditionGuard {
        predicate: predicate.into(),
        value,
        evidence: evidence.into(),
        raw_expr: Some(raw_expr.into()),
    }
}

fn partial_output_timing(atomicity: Option<Atomicity>) -> Timing {
    Timing {
        when: TimingPhase::Immediate,
        delay: None,
        cancellable_by: None,
        atomicity,
        on_cancel: Some("leaves_partial_output".into()),
    }
}

fn unknown_exec_effects(scan: &ToolScan) -> Vec<IrStmt> {
    scan.dynamic_exec
        .iter()
        .map(|(detail, ev)| {
            IrStmt::Emit(Effect {
                op: EffectOp::UnknownEffect,
                target: "proc:exec/dynamic".into(),
                reversible: Reversibility::Unknown,
                timing: Timing::immediate(),
                evidence: vec![ev.clone()],
                scope: Scope::Unknown,
                detail: Some(detail.clone()),
                expires: None,
            })
        })
        .collect()
}

fn supplemental_io_effects(scan: &ToolScan, include_file_write: bool) -> Vec<IrStmt> {
    let mut stmts = Vec::new();
    if include_file_write && !scan.file_write_ev.is_empty() {
        stmts.push(IrStmt::Emit(Effect {
            op: EffectOp::Update,
            target: "fs:<out>".into(),
            reversible: Reversibility::No,
            timing: partial_output_timing(Some(Atomicity::NonTransactionalSideEffect)),
            evidence: scan.file_write_ev.clone(),
            scope: Scope::Single,
            detail: Some("fopen/open write-mode output".into()),
            expires: None,
        }));
    }
    if !scan.rename_ev.is_empty() {
        stmts.push(IrStmt::Emit(Effect {
            op: EffectOp::Update,
            target: "fs:<dest>".into(),
            reversible: Reversibility::No,
            timing: Timing::immediate(),
            evidence: scan.rename_ev.clone(),
            scope: Scope::Single,
            detail: Some("rename/renameat destination update".into()),
            expires: None,
        }));
    }
    if !scan.unlink_ev.is_empty() && !scan.rename_ev.is_empty() {
        stmts.push(IrStmt::Emit(Effect {
            op: EffectOp::Delete,
            target: "fs:<path>".into(),
            reversible: Reversibility::No,
            timing: Timing::immediate(),
            evidence: scan.unlink_ev.clone(),
            scope: Scope::Single,
            detail: Some("unlink/unlinkat cleanup or overwrite".into()),
            expires: None,
        }));
    }
    if !scan.perm_ev.is_empty() {
        stmts.push(IrStmt::Emit(Effect {
            op: EffectOp::Update,
            target: "fs:<path>".into(),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: scan.perm_ev.clone(),
            scope: Scope::Single,
            detail: Some("chmod/fchmodat/chown/lchownat metadata update".into()),
            expires: None,
        }));
    }
    if !scan.mkdir_ev.is_empty() {
        stmts.push(IrStmt::Emit(Effect {
            op: EffectOp::Create,
            target: "fs:<dir>".into(),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: scan.mkdir_ev.clone(),
            scope: Scope::Single,
            detail: Some("mkdir/mkdirat directory creation".into()),
            expires: None,
        }));
    }
    if !scan.link_ev.is_empty() {
        stmts.push(IrStmt::Emit(Effect {
            op: EffectOp::Create,
            target: "fs:<dest>".into(),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: scan.link_ev.clone(),
            scope: Scope::Single,
            detail: Some("link/symlink creation".into()),
            expires: None,
        }));
    }
    stmts.extend(unknown_exec_effects(scan));
    stmts
}

fn lower_tool_scan(tool: &str, scan: &ToolScan, ir: &mut IrProgram) {
    let action = format!("cli.{tool}");
    let fn_key = format!("__c_cli_{tool}");
    let trig_ev = scan.trigger_evidence();
    let label = scan.trigger_label(tool);

    let trigger = Trigger {
        surface: Surface::Cli,
        selector: tool.to_string(),
        event: "exec".into(),
        evidence: trig_ev.clone(),
        role: Some("c_cli_binary".into()),
        label: Some(label),
        context: Some("c-cli".into()),
    };

    if scan.is_ffmpeg_style() {
        let stmts = build_ffmpeg_stmts(scan);
        ir.functions.insert(fn_key.clone(), stmts);
        ir.entries.insert(
            action.clone(),
            IrEntry {
                action,
                handler_name: fn_key,
                triggers: vec![trigger.clone()],
            },
        );

        // Emit separate streaming action so `cli.output_kind == "stream"` stays
        // consistent with `walker.rs` single-value-per-predicate path checking.
        if !scan.avio_ev.is_empty() || !scan.network_schemes.is_empty() {
            let stream_action = format!("cli.{tool}.stream");
            let stream_fn = format!("__c_cli_{tool}_stream");
            let stream_ev = if !scan.avio_ev.is_empty() {
                scan.avio_ev.clone()
            } else {
                trig_ev.clone()
            };
            let primary_ev = stream_ev.first().cloned().unwrap_or_else(|| format!("{}:1", scan.first_file));
            let scheme_note = if scan.network_schemes.is_empty() {
                "avio_open/avio_open2 network stream output".into()
            } else {
                let schemes: Vec<&str> = scan.network_schemes.iter().map(String::as_str).collect();
                format!("avio_open network stream output (schemes: {})", schemes.join(", "))
            };
            let stream_stmts = vec![IrStmt::BranchSplit {
                then_guard: guard("cli.output_kind", json!("stream"), &primary_ev, "network URL / stream muxer"),
                else_guard: guard("cli.output_kind", json!("stdout"), &primary_ev, "stdout pipe output"),
                then_body: vec![IrStmt::Emit(Effect {
                    op: EffectOp::Publish,
                    target: "net:stream/<url>".into(),
                    reversible: Reversibility::No,
                    timing: partial_output_timing(Some(Atomicity::NonTransactionalSideEffect)),
                    evidence: stream_ev.clone(),
                    scope: Scope::Global,
                    detail: Some(scheme_note),
                    expires: None,
                })],
                else_body: vec![IrStmt::Emit(Effect {
                    op: EffectOp::Publish,
                    target: "net:stream/<url>".into(),
                    reversible: Reversibility::No,
                    timing: partial_output_timing(Some(Atomicity::NonTransactionalSideEffect)),
                    evidence: stream_ev,
                    scope: Scope::Session,
                    detail: Some("stdout stream pipe output".into()),
                    expires: None,
                })],
            }];
            ir.functions.insert(stream_fn.clone(), stream_stmts);
            ir.entries.insert(
                stream_action.clone(),
                IrEntry {
                    action: stream_action,
                    handler_name: stream_fn,
                    triggers: vec![trigger],
                },
            );
        }
        return;
    }

    if scan.is_rm_style() {
        let stmts = build_rm_stmts(scan);
        ir.functions.insert(fn_key.clone(), stmts);
        ir.entries.insert(
            action.clone(),
            IrEntry {
                action,
                handler_name: fn_key,
                triggers: vec![trigger],
            },
        );
        return;
    }

    // Generic C CLI driver (stdio writes, rename, chmod/chown, dynamic exec, or prompt-only).
    let mut stmts = supplemental_io_effects(scan, true);
    if stmts.is_empty() && scan.has_prompt() {
        let ev = scan
            .prompt_ev
            .first()
            .cloned()
            .unwrap_or_else(|| format!("{}:1", scan.first_file));
        stmts.push(IrStmt::BranchSplit {
            then_guard: guard("user.confirm_dialog", json!("cancelled"), &ev, "interactive stdin cancelled"),
            else_guard: guard("user.confirm_dialog", json!("accepted"), &ev, "interactive stdin accepted"),
            then_body: vec![],
            else_body: vec![IrStmt::Emit(Effect {
                op: EffectOp::UnknownEffect,
                target: "cli:stdin_prompt".into(),
                reversible: Reversibility::Unknown,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Unknown,
                detail: Some("blocks on interactive stdin confirmation; effect unresolved".into()),
                expires: None,
            })],
        });
    } else if stmts.is_empty() {
        let ev = trig_ev
            .first()
            .cloned()
            .unwrap_or_else(|| format!("{}:1", scan.first_file));
        stmts.push(IrStmt::Emit(Effect {
            op: EffectOp::UnknownEffect,
            target: format!("cli:{tool}"),
            reversible: Reversibility::Unknown,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Unknown,
            detail: Some("CLI options discovered without statically recognized I/O sink".into()),
            expires: None,
        }));
    }

    ir.functions.insert(fn_key.clone(), stmts);
    ir.entries.insert(
        action.clone(),
        IrEntry {
            action,
            handler_name: fn_key,
            triggers: vec![trigger],
        },
    );
}

fn build_ffmpeg_stmts(scan: &ToolScan) -> Vec<IrStmt> {
    let io_ev = if !scan.avio_ev.is_empty() {
        scan.avio_ev.clone()
    } else if !scan.file_write_ev.is_empty() {
        scan.file_write_ev.clone()
    } else {
        scan.trigger_evidence()
    };
    let primary_io_ev = io_ev[0].clone();
    let flag_y_ev = scan
        .flags
        .get("y")
        .map(|f| f.evidence.clone())
        .unwrap_or_else(|| primary_io_ev.clone());
    let flag_n_ev = scan
        .flags
        .get("n")
        .map(|f| f.evidence.clone())
        .unwrap_or_else(|| primary_io_ev.clone());
    let prompt_ev = scan
        .prompt_ev
        .first()
        .cloned()
        .unwrap_or_else(|| primary_io_ev.clone());
    let stdin_ev = scan
        .flags
        .get("nostdin")
        .map(|f| f.evidence.clone())
        .unwrap_or_else(|| prompt_ev.clone());
    let null_ev = scan
        .flags
        .get("f")
        .map(|f| f.evidence.clone())
        .unwrap_or_else(|| primary_io_ev.clone());

    let mut create_body = vec![IrStmt::Emit(Effect {
        op: EffectOp::Create,
        target: "fs:<out>".into(),
        reversible: Reversibility::No,
        timing: partial_output_timing(Some(Atomicity::NonTransactionalSideEffect)),
        evidence: io_ev.clone(),
        scope: Scope::Single,
        detail: Some("creates new output file via avio_open/write; partial output on cancel".into()),
        expires: None,
    })];
    create_body.extend(supplemental_io_effects(scan, false));

    let mut overwrite_prompt_body = vec![IrStmt::Emit(Effect {
        op: EffectOp::Update,
        target: "fs:<out>".into(),
        reversible: Reversibility::No,
        timing: partial_output_timing(Some(Atomicity::NonTransactionalSideEffect)),
        evidence: {
            let mut ev = vec![prompt_ev.clone()];
            ev.extend(io_ev.iter().cloned());
            sort_dedup(&mut ev);
            ev
        },
        scope: Scope::Single,
        detail: Some(
            "overwrites existing output after interactive stdin confirmation; partial output on cancel"
                .into(),
        ),
        expires: None,
    })];
    overwrite_prompt_body.extend(supplemental_io_effects(scan, false));

    let mut overwrite_force_body = vec![IrStmt::Emit(Effect {
        op: EffectOp::Update,
        target: "fs:<out>".into(),
        reversible: Reversibility::No,
        timing: partial_output_timing(Some(Atomicity::NonTransactionalSideEffect)),
        evidence: {
            let mut ev = vec![flag_y_ev.clone()];
            ev.extend(io_ev.iter().cloned());
            sort_dedup(&mut ev);
            ev
        },
        scope: Scope::Single,
        detail: Some("silent irreversible overwrite (-y); partial output on cancel".into()),
        expires: None,
    })];
    overwrite_force_body.extend(supplemental_io_effects(scan, false));

    let reject_never_body = vec![IrStmt::Emit(Effect {
        op: EffectOp::Rejected,
        target: "fs:<out>".into(),
        reversible: Reversibility::Yes,
        timing: Timing::immediate(),
        evidence: vec![flag_n_ev.clone(), primary_io_ev.clone()],
        scope: Scope::Single,
        detail: Some("never overwrite (-n) when output already exists; no write performed".into()),
        expires: None,
    })];

    let confirm_split = IrStmt::BranchSplit {
        then_guard: guard("user.confirm_dialog", json!("cancelled"), &prompt_ev, "prompt response != y"),
        else_guard: guard("user.confirm_dialog", json!("accepted"), &prompt_ev, "prompt response == y"),
        then_body: vec![],
        else_body: overwrite_prompt_body,
    };

    let prompt_body = if scan.has_flag("nostdin") || scan.has_isatty {
        vec![IrStmt::BranchSplit {
            then_guard: guard("cli.stdin_tty", json!(false), &stdin_ev, "-nostdin or !isatty(0)"),
            else_guard: guard("cli.stdin_tty", json!(true), &stdin_ev, "interactive TTY stdin"),
            then_body: vec![],
            else_body: vec![confirm_split],
        }]
    } else {
        vec![confirm_split]
    };

    // Decompose 3-way `cli.overwrite_mode` cleanly via `cli.interactive` using `BranchSplit`
    // (never `GuardReturn::before_return`, which `walker.rs` only walks linearly):
    //   interactive == true  -> `prompt` (confirm dialog / non-TTY abort) or `never` (REJECTED)
    //   interactive == false -> `never` (REJECTED) or `force` (silent irreversible UPDATE)
    let overwrite_split = IrStmt::BranchSplit {
        then_guard: guard("cli.interactive", json!(true), &prompt_ev, "prompt overwrite mode"),
        else_guard: guard("cli.interactive", json!(false), &flag_y_ev, "non-interactive overwrite mode"),
        then_body: vec![IrStmt::BranchSplit {
            then_guard: guard("cli.overwrite_mode", json!("prompt"), &prompt_ev, "no -y / -n flag"),
            else_guard: guard("cli.overwrite_mode", json!("never"), &flag_n_ev, "-n flag"),
            then_body: prompt_body,
            else_body: reject_never_body.clone(),
        }],
        else_body: vec![IrStmt::BranchSplit {
            then_guard: guard("cli.overwrite_mode", json!("never"), &flag_n_ev, "-n flag"),
            else_guard: guard("cli.overwrite_mode", json!("force"), &flag_y_ev, "-y flag"),
            then_body: reject_never_body,
            else_body: overwrite_force_body,
        }],
    };

    let file_body = vec![IrStmt::BranchSplit {
        then_guard: guard("os.path_exists", json!(false), &primary_io_ev, "output does not exist"),
        else_guard: guard("os.path_exists", json!(true), &primary_io_ev, "output already exists"),
        then_body: create_body,
        else_body: vec![overwrite_split],
    }];

    vec![IrStmt::BranchSplit {
        then_guard: guard("cli.output_kind", json!("null"), &null_ev, "-f null"),
        else_guard: guard("cli.output_kind", json!("file"), &primary_io_ev, "file muxer output"),
        then_body: vec![],
        else_body: file_body,
    }]
}

fn build_rm_stmts(scan: &ToolScan) -> Vec<IrStmt> {
    let unlink_ev = scan.unlink_ev.clone();
    let primary_ev = unlink_ev[0].clone();
    let rec_ev = scan
        .flags
        .get("r")
        .or_else(|| scan.flags.get("R"))
        .or_else(|| scan.flags.get("recursive"))
        .map(|f| f.evidence.clone())
        .unwrap_or_else(|| primary_ev.clone());
    let prompt_ev = scan
        .prompt_ev
        .first()
        .or_else(|| scan.flags.get("i").map(|f| &f.evidence))
        .or_else(|| scan.flags.get("interactive").map(|f| &f.evidence))
        .cloned()
        .unwrap_or_else(|| primary_ev.clone());

    let make_delete = |scope: Scope, detail: &str| {
        let mut body = vec![IrStmt::Emit(Effect {
            op: EffectOp::Delete,
            target: "fs:<path>".into(),
            reversible: Reversibility::No,
            timing: Timing::immediate(),
            evidence: unlink_ev.clone(),
            scope,
            detail: Some(detail.into()),
            expires: None,
        })];
        body.extend(supplemental_io_effects(scan, true));
        body
    };

    let delete_body = if scan.has_recursive_flag() {
        vec![IrStmt::BranchSplit {
            then_guard: guard("cli.recursive", json!(true), &rec_ev, "-r / -R / --recursive"),
            else_guard: guard("cli.recursive", json!(false), &rec_ev, "non-recursive removal"),
            then_body: make_delete(Scope::Cascade, "recursive irreversible delete (unlink/unlinkat)"),
            else_body: make_delete(Scope::Single, "single-entry irreversible delete (unlink/unlinkat)"),
        }]
    } else {
        make_delete(Scope::Single, "single-entry irreversible delete (unlink/unlinkat)")
    };

    if scan.has_interactive_flag() {
        vec![IrStmt::BranchSplit {
            then_guard: guard("cli.interactive", json!(true), &prompt_ev, "-i / --interactive / yesno()"),
            else_guard: guard("cli.interactive", json!(false), &prompt_ev, "non-interactive (-f / default)"),
            then_body: vec![IrStmt::BranchSplit {
                then_guard: guard("user.confirm_dialog", json!("cancelled"), &prompt_ev, "yesno() == false"),
                else_guard: guard("user.confirm_dialog", json!("accepted"), &prompt_ev, "yesno() == true"),
                then_body: vec![],
                else_body: delete_body.clone(),
            }],
            else_body: delete_body,
        }]
    } else {
        delete_body
    }
}
