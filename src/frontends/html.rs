//! Deterministic HTML DOM scanner with exact 1-based line numbers and dialog/form context.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomElement {
    pub id: String,
    pub tag: String,
    pub line: usize,
    pub role: String,
    pub label: String,
    pub context: Option<String>,
    pub rel_path: String,
}

#[derive(Debug)]
struct OpenCapture {
    id: String,
    tag: String,
    line: usize,
    role: String,
    aria_label: String,
    text_parts: Vec<String>,
    context: Option<String>,
}

pub fn parse_html_file(repo_root: &Path, rel_path: &str) -> Result<BTreeMap<String, DomElement>, String> {
    let full = repo_root.join(rel_path);
    let src = fs::read_to_string(&full)
        .map_err(|e| format!("failed to read {}: {e}", full.display()))?;
    Ok(parse_html_str(&src, rel_path))
}

pub fn parse_html_str(src: &str, rel_path: &str) -> BTreeMap<String, DomElement> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut stack: Vec<(String, Option<String>)> = Vec::new();
    let mut captures: BTreeMap<String, OpenCapture> = BTreeMap::new();
    let mut active_ids: Vec<String> = Vec::new();
    let mut elements: BTreeMap<String, DomElement> = BTreeMap::new();

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let tag_line = line;
            // Comment: <!-- ... -->
            if src[i..].starts_with("<!--") {
                if let Some(end) = src[i + 4..].find("-->") {
                    line += count_newlines(&src[i..i + 4 + end + 3]);
                    i += 4 + end + 3;
                    continue;
                } else {
                    break;
                }
            }
            // Doctype / PI: <! ... > or <? ... >
            if i + 1 < bytes.len() && matches!(bytes[i + 1], b'!' | b'?') {
                if let Some(end) = src[i..].find('>') {
                    line += count_newlines(&src[i..i + end + 1]);
                    i += end + 1;
                    continue;
                } else {
                    break;
                }
            }
            // Find end of tag respecting quotes
            let Some(end_rel) = find_tag_end(&src[i..]) else {
                break;
            };
            let raw_tag = &src[i..i + end_rel + 1];
            line += count_newlines(raw_tag);
            i += end_rel + 1;

            let inner = raw_tag[1..raw_tag.len() - 1].trim();
            if inner.is_empty() {
                continue;
            }
            if let Some(closing) = inner.strip_prefix('/') {
                let tag = closing.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
                if VOID_TAGS.contains(&tag.as_str()) {
                    continue;
                }
                if !stack.iter().any(|(t, _)| t == &tag) {
                    continue;
                }
                while let Some((popped_tag, popped_id)) = stack.pop() {
                    if let Some(pid) = popped_id {
                        finalize_capture(&pid, &mut captures, &mut active_ids, &mut elements, rel_path);
                    }
                    if popped_tag == tag {
                        break;
                    }
                }
            } else {
                let self_closing = inner.ends_with('/');
                let body = inner.trim_end_matches('/').trim();
                let (tag, attrs) = parse_tag_and_attrs(body);
                if tag.is_empty() {
                    continue;
                }

                let context = stack
                    .iter()
                    .rev()
                    .find_map(|(pt, pid)| {
                        if pt == "dialog" {
                            pid.as_ref().map(|id| format!("dialog#{id}"))
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        stack.iter().rev().find_map(|(pt, pid)| {
                            if pt == "form" {
                                pid.as_ref().map(|id| format!("form#{id}"))
                            } else {
                                None
                            }
                        })
                    });

                let el_id = attrs.get("id").filter(|s| !s.is_empty()).cloned();
                if let Some(ref id_val) = el_id {
                    let role = attrs
                        .get("role")
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .unwrap_or_else(|| {
                            default_role(&tag, attrs.get("type").map(String::as_str).unwrap_or(""))
                                .to_string()
                        });
                    let aria_label = attrs
                        .get("aria-label")
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    captures.insert(
                        id_val.clone(),
                        OpenCapture {
                            id: id_val.clone(),
                            tag: tag.clone(),
                            line: tag_line,
                            role,
                            aria_label,
                            text_parts: Vec::new(),
                            context,
                        },
                    );
                    active_ids.push(id_val.clone());
                }

                if VOID_TAGS.contains(&tag.as_str()) || self_closing {
                    if let Some(ref id_val) = el_id {
                        finalize_capture(id_val, &mut captures, &mut active_ids, &mut elements, rel_path);
                    }
                } else {
                    stack.push((tag, el_id));
                }
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            let text = src[start..i].trim();
            if !text.is_empty()
                && let Some(active) = active_ids.last()
                && let Some(cap) = captures.get_mut(active)
            {
                cap.text_parts.push(decode_entities(text));
            }
        }
    }

    elements
}

fn finalize_capture(
    el_id: &str,
    captures: &mut BTreeMap<String, OpenCapture>,
    active_ids: &mut Vec<String>,
    elements: &mut BTreeMap<String, DomElement>,
    rel_path: &str,
) {
    if let Some(info) = captures.remove(el_id) {
        if let Some(pos) = active_ids.iter().rposition(|x| x == el_id) {
            active_ids.remove(pos);
        }
        let label = if !info.aria_label.is_empty() {
            info.aria_label
        } else {
            info.text_parts.join(" ").trim().to_string()
        };
        elements.insert(
            format!("#{}", info.id),
            DomElement {
                id: format!("#{}", info.id),
                tag: info.tag,
                line: info.line,
                role: info.role,
                label,
                context: info.context,
                rel_path: rel_path.to_string(),
            },
        );
    }
}

fn find_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, &b) in s.as_bytes().iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            None => {}
        }
    }
    None
}

fn parse_tag_and_attrs(body: &str) -> (String, BTreeMap<String, String>) {
    let mut attrs = BTreeMap::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let tag = body[..i].to_ascii_lowercase();

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let k_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let key = body[k_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let v = &body[v_start..i];
                if i < bytes.len() {
                    i += 1;
                }
                decode_entities(v)
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                decode_entities(&body[v_start..i])
            }
        } else {
            String::new()
        };
        if !key.is_empty() {
            attrs.insert(key, val);
        }
    }

    (tag, attrs)
}

fn default_role<'a>(tag: &'a str, input_type: &str) -> &'a str {
    match tag {
        "button" => "button",
        "form" => "form",
        "dialog" => "dialog",
        "a" => "link",
        "input" => match input_type {
            "submit" | "button" => "button",
            _ => "textbox",
        },
        other => other,
    }
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn count_newlines(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}
