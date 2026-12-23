//! Deterministic canonical YAML emitter (zero external YAML crate dependencies).

use serde::Serialize;
use serde_json::Value;

pub fn to_canonical_yaml<T: Serialize>(value: &T) -> String {
    let json = serde_json::to_value(value).expect("transition serialization cannot fail");
    let mut out = String::new();
    write_value(&json, 0, &mut out);
    out
}

const KEY_ORDER: &[&str] = &[
    "dsl_version",
    "app",
    "commit",
    "frontends",
    "summary",
    "total_entry_points",
    "total_actions",
    "mapped_actions",
    "partial_actions",
    "not_mapped_surfaces",
    "actions_with_irreversible_effects",
    "total_unknowns",
    "source_hashes",
    "actions",
    "not_mapped",
    "action",
    "status",
    "kind",
    "reason",
    "risk_level",
    "added_actions",
    "removed_actions",
    "new_irreversible_effects",
    "removed_irreversible_effects",
    "dropped_guards",
    "added_guards",
    "new_unknowns",
    "new_not_mapped",
    "triggers",
    "surface",
    "selector",
    "event",
    "role",
    "label",
    "context",
    "branches",
    "id",
    "outcome",
    "blocks_on_stdin",
    "guards",
    "predicate",
    "value",
    "effects",
    "op",
    "target",
    "scope",
    "reversible",
    "detail",
    "expires",
    "timing",
    "when",
    "delay",
    "cancellable_by",
    "atomicity",
    "on_cancel",
    "next_actions",
    "evidence",
    "raw_expr",
    "unknown_count",
    "given",
    "matching_branches",
    "missing_conditions",
    "possible_values",
    "observe",
    "has_irreversible",
    "has_unknown",
];

fn ordered_entries(map: &serde_json::Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_by_key(|(k, _)| {
        let rank = KEY_ORDER
            .iter()
            .position(|&x| x == k.as_str())
            .unwrap_or(KEY_ORDER.len());
        (rank, k.as_str())
    });
    entries
}

fn write_value(val: &Value, indent: usize, out: &mut String) {
    match val {
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}\n");
                return;
            }
            for (k, v) in ordered_entries(map) {
                push_indent(indent, out);
                out.push_str(k);
                out.push(':');
                match v {
                    Value::Object(m) if !m.is_empty() => {
                        out.push('\n');
                        write_value(v, indent + 2, out);
                    }
                    Value::Array(a) if !a.is_empty() => {
                        out.push('\n');
                        write_value(v, indent, out);
                    }
                    _ => {
                        out.push(' ');
                        write_scalar_or_empty(v, out);
                        out.push('\n');
                    }
                }
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]\n");
                return;
            }
            for item in arr {
                push_indent(indent, out);
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        out.push_str("- ");
                        let entries = ordered_entries(map);
                        let mut iter = entries.into_iter();
                        if let Some((first_k, first_v)) = iter.next() {
                            out.push_str(first_k);
                            out.push(':');
                            match first_v {
                                Value::Object(m) if !m.is_empty() => {
                                    out.push('\n');
                                    write_value(first_v, indent + 4, out);
                                }
                                Value::Array(a) if !a.is_empty() => {
                                    out.push('\n');
                                    write_value(first_v, indent + 2, out);
                                }
                                _ => {
                                    out.push(' ');
                                    write_scalar_or_empty(first_v, out);
                                    out.push('\n');
                                }
                            }
                        }
                        for (k, v) in iter {
                            push_indent(indent + 2, out);
                            out.push_str(k);
                            out.push(':');
                            match v {
                                Value::Object(m) if !m.is_empty() => {
                                    out.push('\n');
                                    write_value(v, indent + 4, out);
                                }
                                Value::Array(a) if !a.is_empty() => {
                                    out.push('\n');
                                    write_value(v, indent + 2, out);
                                }
                                _ => {
                                    out.push(' ');
                                    write_scalar_or_empty(v, out);
                                    out.push('\n');
                                }
                            }
                        }
                    }
                    _ => {
                        out.push_str("- ");
                        write_scalar_or_empty(item, out);
                        out.push('\n');
                    }
                }
            }
        }
        _ => {
            write_scalar_or_empty(val, out);
            out.push('\n');
        }
    }
}

fn write_scalar_or_empty(val: &Value, out: &mut String) {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::Array(a) if a.is_empty() => out.push_str("[]"),
        Value::Object(m) if m.is_empty() => out.push_str("{}"),
        Value::String(s) => write_yaml_string(s, out),
        _ => out.push_str(&val.to_string()),
    }
}

fn write_yaml_string(s: &str, out: &mut String) {
    if needs_quoting(s) {
        out.push('\'');
        for ch in s.chars() {
            if ch == '\'' {
                out.push_str("''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
    } else {
        out.push_str(s);
    }
}

fn needs_quoting(s: &str) -> bool {
    if s.is_empty()
        || matches!(s, "yes" | "no" | "true" | "false" | "null" | "on" | "off" | "~")
        || s.starts_with(['#', '!', '@', '`', '{', '}', '[', ']', '&', '*', '?', '|', '>', '%', '-', '\'', '"', ' '])
        || s.ends_with(' ')
        || s.contains('\n')
        || s.contains(": ")
        || s.contains(" #")
        || s.parse::<f64>().is_ok()
    {
        return true;
    }
    false
}

fn push_indent(indent: usize, out: &mut String) {
    for _ in 0..indent {
        out.push(' ');
    }
}
