//! Swappable Linux OS frontend (pure Rust, zero execution).
//!
//! Statically lowers real Linux OS configuration and unit files into `IrProgram`:
//! - `systemd` `.service` units (`[Unit]` `Condition*` guards, `[Service]` `User`, `ExecStart*`, `Restart`, sandboxing)
//! - `systemd` `.timer` units (`[Timer]` `OnCalendar`/`OnUnitActiveSec`/`OnBootSec` -> `timing: recurring`)
//! - Polkit `.policy` XML action authorization rules (`<action id="...">`, `<allow_active>`, `org.freedesktop.policykit.exec.path`)
//! - D-Bus `.service` activation files (`[D-BUS Service]`, `Name=`, `Exec=`, `User=`, `SystemdService=`)
//! - D-Bus interface introspection `.xml` files (`<interface>`, `<method>` -> `UNKNOWN_EFFECT`)
//! - `udev` `.rules` device event hooks (`ACTION==`, `RUN+=`, `SYMLINK+=`, `TAG+="systemd"`, `ENV{SYSTEMD_WANTS}`)
//! - XDG `.desktop` application launchers (`[Desktop Entry]` + `[Desktop Action *]`)
//! - `docker-compose.yml` / `compose*.yaml` container definitions

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::adapters::posix_cmd::classify_posix_command;
use crate::frontend::LanguageFrontend;
use crate::ir::{IrEntry, IrProgram, IrStmt};
use crate::schema::{
    ConditionGuard, Effect, EffectOp, NotMappedSurface, Outcome, Reversibility, Scope, Surface,
    Timing, TimingPhase, Trigger,
};

pub struct LinuxOsFrontend;

impl LanguageFrontend for LinuxOsFrontend {
    fn id(&self) -> &'static str {
        "linux-os"
    }

    fn language(&self) -> &'static str {
        "Linux OS (systemd / Polkit / D-Bus / udev / XDG .desktop / compose)"
    }

    fn supports(&self, repo_root: &Path) -> bool {
        !collect_os_files(repo_root).is_empty()
    }

    fn lower(&self, repo_root: &Path) -> Result<IrProgram, String> {
        let files = collect_os_files(repo_root);
        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: Vec::new(),
            primary_source: files
                .first()
                .and_then(|p| p.strip_prefix(repo_root).ok())
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "os".into()),
        };

        for path in files {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .to_string();
            let Ok(src) = fs::read_to_string(&path) else {
                continue;
            };
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

            match ext {
                "service" => {
                    if is_dbus_service_file(&src) {
                        lower_dbus_service(&rel, fname, &src, &mut ir);
                    } else {
                        lower_systemd_service(&rel, fname, &src, &mut ir);
                    }
                }
                "timer" => lower_systemd_timer(&rel, fname, &src, &mut ir),
                "desktop" => lower_desktop_entry(&rel, fname, &src, &mut ir),
                "policy" => lower_polkit_policy(&rel, &src, &mut ir),
                "xml" => lower_dbus_interface_xml(&rel, &src, &mut ir),
                "rules" => lower_udev_rules(&rel, fname, &src, &mut ir),
                "yml" | "yaml" if fname.contains("compose") => {
                    lower_docker_compose(&rel, &src, &mut ir);
                }
                _ => {}
            }
        }

        Ok(ir)
    }
}

fn collect_os_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let dirs = [root.to_path_buf(), root.join("deploy")];
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let wanted = match ext {
                    "service" | "timer" | "desktop" | "policy" | "rules" => true,
                    "xml" => is_dbus_interface_xml(&p),
                    "yml" | "yaml" => fname.contains("compose"),
                    _ => false,
                };
                if wanted {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn is_dbus_interface_xml(path: &Path) -> bool {
    let Ok(src) = fs::read_to_string(path) else {
        return false;
    };
    let masked = mask_xml_comments(&src);
    has_interface_tag(&masked)
}

fn has_interface_tag(masked: &str) -> bool {
    masked.contains("<interface ")
        || masked.contains("<interface\t")
        || masked.contains("<interface\n")
        || masked.contains("<interface\r")
        || masked.contains("<interface>")
        || masked.contains("<interface/")
}

fn is_dbus_service_file(src: &str) -> bool {
    parse_ini(src).sections.contains_key("D-BUS Service")
}

fn slugify(s: &str) -> String {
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
    out
}

#[derive(Debug, Default)]
struct IniDoc {
    sections: BTreeMap<String, Vec<(String, String, usize)>>,
}

fn parse_ini(src: &str) -> IniDoc {
    let mut doc = IniDoc::default();
    let mut cur_sec = String::new();
    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            cur_sec = t[1..t.len() - 1].trim().to_string();
            doc.sections.entry(cur_sec.clone()).or_default();
        } else if let Some((k, v)) = t.split_once('=') {
            doc.sections
                .entry(cur_sec.clone())
                .or_default()
                .push((k.trim().to_string(), v.trim().to_string(), line_no));
        }
    }
    doc
}

fn lower_systemd_service(rel: &str, fname: &str, src: &str, ir: &mut IrProgram) {
    let ini = parse_ini(src);
    let unit_sec = ini.sections.get("Unit").map(Vec::as_slice).unwrap_or(&[]);
    let svc_sec = ini.sections.get("Service").map(Vec::as_slice).unwrap_or(&[]);

    let desc = unit_sec
        .iter()
        .find(|(k, _, _)| k == "Description")
        .map(|(_, v, _)| v.clone());

    let slug = fname.trim_end_matches(".service").replace(['-', '.', '@'], "_");
    let action = format!("os.systemd.service.{slug}");
    let fn_key = format!("__systemd_svc_{slug}");

    let mut stmts = Vec::new();

    // 1. `[Unit]` Condition*= guards
    for (k, v, line) in unit_sec {
        let ev = format!("{rel}:{line}");
        if k == "ConditionVirtualization" && v == "!container" {
            stmts.push(IrStmt::GuardReturn {
                true_guard: ConditionGuard {
                    predicate: "os.is_container".into(),
                    value: json!(true),
                    evidence: ev.clone(),
                    raw_expr: Some(format!("{k}={v}")),
                },
                false_guard: ConditionGuard {
                    predicate: "os.is_container".into(),
                    value: json!(false),
                    evidence: ev,
                    raw_expr: Some(format!("{k}={v}")),
                },
                before_return: vec![],
                exit_outcome: Outcome::Noop,
                branch_id: Some("skipped_in_container".into()),
            });
        } else if k == "ConditionPathExists" {
            let negated = v.starts_with('!');
            stmts.push(IrStmt::GuardReturn {
                true_guard: ConditionGuard {
                    predicate: "os.path_exists".into(),
                    value: json!(negated),
                    evidence: ev.clone(),
                    raw_expr: Some(format!("{k}={v}")),
                },
                false_guard: ConditionGuard {
                    predicate: "os.path_exists".into(),
                    value: json!(!negated),
                    evidence: ev,
                    raw_expr: Some(format!("{k}={v}")),
                },
                before_return: vec![],
                exit_outcome: Outcome::Noop,
                branch_id: Some("skipped_path_condition".into()),
            });
        }
    }

    // 2. `[Service]` User= & Restart= & ExecStart*
    let restart_policy = svc_sec
        .iter()
        .find(|(k, _, _)| k == "Restart")
        .map(|(_, v, _)| v.as_str())
        .unwrap_or("no");
    let svc_type = svc_sec
        .iter()
        .find(|(k, _, _)| k == "Type")
        .map(|(_, v, _)| v.as_str())
        .unwrap_or("simple");

    let mut has_exec = false;
    for (k, v, line) in svc_sec {
        if matches!(k.as_str(), "ExecStart" | "ExecStartPre" | "ExecStop") && !v.is_empty() {
            has_exec = true;
            let ev = format!("{rel}:{line}");
            let mut effects = classify_posix_command(v, &ev);
            if effects.is_empty() {
                effects.push(Effect {
                    op: EffectOp::StateChange,
                    target: format!("proc:systemd/{fname}"),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev.clone()],
                    scope: Scope::Global,
                    detail: Some(format!("{k}={v}")),
                    expires: None,
                });
            }
            for mut eff in effects {
                if k == "ExecStart" && (restart_policy != "no" || svc_type != "oneshot") {
                    eff.timing = Timing {
                        when: TimingPhase::Recurring,
                        delay: Some(format!("service_type:{svc_type},restart:{restart_policy}")),
                        cancellable_by: Some(format!("systemctl stop {fname}")),
                        atomicity: None,
                        on_cancel: None,
                    };
                }
                stmts.push(IrStmt::Emit(eff));
            }
        }
    }

    if !has_exec {
        ir.not_mapped.push(NotMappedSurface {
            surface: Surface::Cli,
            kind: "systemd.service".into(),
            selector: fname.to_string(),
            evidence: format!("{rel}:1"),
            reason: "service unit defines no ExecStart command".into(),
        });
        return;
    }

    ir.functions.insert(fn_key.clone(), stmts);
    ir.entries.insert(
        action.clone(),
        IrEntry {
            action,
            handler_name: fn_key,
            triggers: vec![Trigger {
                surface: Surface::Cli,
                selector: format!("systemctl start {fname}"),
                event: "systemd_start".into(),
                evidence: vec![format!("{rel}:1")],
                role: Some("systemd_service".into()),
                label: desc,
                context: Some(rel.to_string()),
            }],
        },
    );
}

fn lower_systemd_timer(rel: &str, fname: &str, src: &str, ir: &mut IrProgram) {
    let ini = parse_ini(src);
    let unit_sec = ini.sections.get("Unit").map(Vec::as_slice).unwrap_or(&[]);
    let timer_sec = ini.sections.get("Timer").map(Vec::as_slice).unwrap_or(&[]);

    let desc = unit_sec
        .iter()
        .find(|(k, _, _)| k == "Description")
        .map(|(_, v, _)| v.clone());
    let target_unit = timer_sec
        .iter()
        .find(|(k, _, _)| k == "Unit")
        .map(|(_, v, _)| v.clone())
        .unwrap_or_else(|| fname.replace(".timer", ".service"));

    let schedule = timer_sec
        .iter()
        .find(|(k, _, _)| {
            matches!(
                k.as_str(),
                "OnCalendar" | "OnUnitActiveSec" | "OnBootSec" | "OnStartupSec"
            )
        })
        .map(|(k, v, line)| (format!("{k}={v}"), format!("{rel}:{line}")));

    let slug = fname.trim_end_matches(".timer").replace(['-', '.', '@'], "_");
    let action = format!("os.systemd.timer.{slug}");
    let fn_key = format!("__systemd_timer_{slug}");

    let (sched_str, ev) = schedule.unwrap_or_else(|| ("unknown".into(), format!("{rel}:1")));
    let stmts = vec![IrStmt::Emit(Effect {
        op: EffectOp::StateChange,
        target: format!("proc:systemd/{target_unit}"),
        reversible: Reversibility::Yes,
        timing: Timing {
            when: TimingPhase::Recurring,
            delay: Some(sched_str),
            cancellable_by: Some(format!("systemctl stop {fname}")),
            atomicity: None,
            on_cancel: None,
        },
        evidence: vec![ev.clone()],
        scope: Scope::Global,
        detail: Some(format!("scheduled trigger for {target_unit}")),
        expires: None,
    })];

    ir.functions.insert(fn_key.clone(), stmts);
    ir.entries.insert(
        action.clone(),
        IrEntry {
            action,
            handler_name: fn_key,
            triggers: vec![Trigger {
                surface: Surface::Hook,
                selector: format!("systemd.timer:{fname}"),
                event: "timer_tick".into(),
                evidence: vec![ev],
                role: Some("systemd_timer".into()),
                label: desc,
                context: Some(rel.to_string()),
            }],
        },
    );
}

fn lower_desktop_entry(rel: &str, fname: &str, src: &str, ir: &mut IrProgram) {
    let ini = parse_ini(src);
    let Some(entry) = ini.sections.get("Desktop Entry") else {
        return;
    };
    let name = entry
        .iter()
        .find(|(k, _, _)| k == "Name")
        .map(|(_, v, _)| v.clone())
        .unwrap_or_else(|| fname.trim_end_matches(".desktop").to_string());
    let Some((_, exec_cmd, exec_line)) = entry.iter().find(|(k, _, _)| k == "Exec") else {
        return;
    };

    let slug = fname
        .trim_end_matches(".desktop")
        .replace(['-', '.', ' '], "_");
    let action = format!("os.desktop.{slug}");
    let fn_key = format!("__desktop_{slug}");
    let ev = format!("{rel}:{exec_line}");

    // Strip XDG field codes (%u, %U, %f, %F)
    let clean_cmd = exec_cmd
        .split_whitespace()
        .filter(|t| !t.starts_with('%'))
        .collect::<Vec<_>>()
        .join(" ");
    let effects = classify_posix_command(&clean_cmd, &ev);
    let stmts: Vec<IrStmt> = effects.into_iter().map(IrStmt::Emit).collect();

    ir.functions.insert(fn_key.clone(), stmts);
    ir.entries.insert(
        action.clone(),
        IrEntry {
            action,
            handler_name: fn_key,
            triggers: vec![Trigger {
                surface: Surface::Ui,
                selector: format!("desktop:{fname}"),
                event: "launch".into(),
                evidence: vec![ev],
                role: Some("application".into()),
                label: Some(name),
                context: Some(rel.to_string()),
            }],
        },
    );
}

fn lower_docker_compose(rel: &str, src: &str, ir: &mut IrProgram) {
    // Parse top-level `services:` keys with exact line numbers
    let mut in_services = false;
    let mut service_indent: Option<usize> = None;

    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        if indent == 0 {
            in_services = trimmed == "services:";
            service_indent = None;
            continue;
        }
        if !in_services {
            continue;
        }
        if service_indent.is_none() {
            service_indent = Some(indent);
        }
        if Some(indent) == service_indent && trimmed.ends_with(':') {
            let svc_name = trimmed.trim_end_matches(':').trim();
            let slug = svc_name.replace(['-', '.'], "_");
            let action = format!("os.compose.service.{slug}");
            let fn_key = format!("__compose_{slug}");
            let ev = format!("{rel}:{line_no}");
            ir.functions.insert(
                fn_key.clone(),
                vec![IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target: format!("proc:docker/{svc_name}"),
                    reversible: Reversibility::Yes,
                    timing: Timing {
                        when: TimingPhase::Recurring,
                        delay: Some("container_service".into()),
                        cancellable_by: Some(format!("docker compose stop {svc_name}")),
                        atomicity: None,
                        on_cancel: None,
                    },
                    evidence: vec![ev.clone()],
                    scope: Scope::Global,
                    detail: Some(format!("start/restart compose container {svc_name}")),
                    expires: None,
                })],
            );
            ir.entries.insert(
                action.clone(),
                IrEntry {
                    action,
                    handler_name: fn_key,
                    triggers: vec![Trigger {
                        surface: Surface::Cli,
                        selector: format!("docker compose up {svc_name}"),
                        event: "compose_up".into(),
                        evidence: vec![ev],
                        role: Some("container_service".into()),
                        label: Some(format!("Compose service {svc_name}")),
                        context: Some(rel.to_string()),
                    }],
                },
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Polkit `.policy` XML extraction
// ---------------------------------------------------------------------------

const CANONICAL_POLKIT_VALUES: &[&str] = &[
    "yes",
    "no",
    "auth_self",
    "auth_self_keep",
    "auth_admin",
    "auth_admin_keep",
];

#[derive(Debug, Default)]
struct PolkitAction {
    id: String,
    line: usize,
    desc_unlocalized: Option<String>,
    desc_fallback: Option<String>,
    allow_any: Option<String>,
    allow_inactive: Option<String>,
    allow_active: Option<(String, usize)>,
    exec_path: Option<(String, usize)>,
}

fn lower_polkit_policy(rel: &str, src: &str, ir: &mut IrProgram) {
    let masked = mask_xml_comments(src);
    let tags = parse_xml_tags(&masked);
    let mut current: Option<PolkitAction> = None;
    let mut i = 0usize;

    while i < tags.len() {
        let tag = &tags[i];
        if !tag.is_close && tag.name == "action" {
            if let Some(id) = tag.attr("id").filter(|s| !s.trim().is_empty()) {
                current = Some(PolkitAction {
                    id: id.trim().to_string(),
                    line: tag.line,
                    ..Default::default()
                });
            }
            if tag.is_self_closing {
                current = None;
            }
            i += 1;
            continue;
        }

        if tag.is_close && tag.name == "action" {
            if let Some(act) = current.take() {
                emit_polkit_action(rel, act, ir);
            }
            i += 1;
            continue;
        }

        if let Some(act) = current.as_mut()
            && !tag.is_close
            && !tag.is_self_closing
        {
            match tag.name.as_str() {
                "description" => {
                    if let Some((text, next_i)) = read_xml_element_text(&masked, &tags, i) {
                        let clean = normalize_ws(&unescape_xml(&text));
                        if !clean.is_empty() {
                            if tag.attr("xml:lang").is_none() {
                                if act.desc_unlocalized.is_none() {
                                    act.desc_unlocalized = Some(clean);
                                }
                            } else if act.desc_fallback.is_none() {
                                act.desc_fallback = Some(clean);
                            }
                        }
                        i = next_i;
                        continue;
                    }
                }
                "allow_any" => {
                    if let Some((text, next_i)) = read_xml_element_text(&masked, &tags, i) {
                        act.allow_any = Some(unescape_xml(&text).trim().to_string());
                        i = next_i;
                        continue;
                    }
                }
                "allow_inactive" => {
                    if let Some((text, next_i)) = read_xml_element_text(&masked, &tags, i) {
                        act.allow_inactive = Some(unescape_xml(&text).trim().to_string());
                        i = next_i;
                        continue;
                    }
                }
                "allow_active" => {
                    if let Some((text, next_i)) = read_xml_element_text(&masked, &tags, i) {
                        let val = unescape_xml(&text).trim().to_string();
                        act.allow_active = Some((val, tag.line));
                        i = next_i;
                        continue;
                    }
                }
                "annotate" => {
                    if tag.attr("key") == Some("org.freedesktop.policykit.exec.path")
                        && let Some((text, next_i)) = read_xml_element_text(&masked, &tags, i)
                    {
                        let val = unescape_xml(&text).trim().to_string();
                        if !val.is_empty() {
                            act.exec_path = Some((val, tag.line));
                        }
                        i = next_i;
                        continue;
                    }
                }
                _ => {}
            }
        }

        i += 1;
    }

    if let Some(act) = current {
        emit_polkit_action(rel, act, ir);
    }
}

fn emit_polkit_action(rel: &str, act: PolkitAction, ir: &mut IrProgram) {
    let slug = slugify(&act.id);
    let action = format!("os.polkit.{slug}");
    let fn_key = format!("__polkit_{slug}");

    let allow_any = act.allow_any.as_deref().unwrap_or("unspecified");
    let allow_inactive = act.allow_inactive.as_deref().unwrap_or("unspecified");
    let (allow_active, auth_line) = match &act.allow_active {
        Some((v, l)) if !v.is_empty() => (v.as_str(), *l),
        _ => (act.allow_any.as_deref().unwrap_or("no"), act.line),
    };
    let auth_ev = format!("{rel}:{auth_line}");
    let desc = act.desc_unlocalized.or(act.desc_fallback);

    let mut allowed_effects = vec![Effect {
        op: EffectOp::StateChange,
        target: format!("polkit:{}", act.id),
        reversible: Reversibility::Unknown,
        timing: Timing::immediate(),
        evidence: vec![auth_ev.clone()],
        scope: Scope::Global,
        detail: Some(format!(
            "polkit authorized (allow_active={allow_active}, allow_inactive={allow_inactive}, allow_any={allow_any})"
        )),
        expires: None,
    }];
    if let Some((exec_path, exec_line)) = &act.exec_path {
        let exec_ev = format!("{rel}:{exec_line}");
        allowed_effects.extend(classify_posix_command(exec_path, &exec_ev));
    }

    let stmts = match allow_active {
        "no" => {
            let mut detail = format!(
                "polkit denied for active session (allow_active=no, allow_inactive={allow_inactive}, allow_any={allow_any})"
            );
            if let Some((exec_path, _)) = &act.exec_path {
                detail.push_str(&format!("; exec.path={exec_path}"));
            }
            vec![IrStmt::GuardReturn {
                true_guard: ConditionGuard {
                    predicate: "os.polkit_auth".into(),
                    value: json!("no"),
                    evidence: auth_ev.clone(),
                    raw_expr: Some("<allow_active>no</allow_active>".into()),
                },
                false_guard: ConditionGuard {
                    predicate: "os.polkit_auth".into(),
                    value: json!("yes"),
                    evidence: auth_ev.clone(),
                    raw_expr: Some("<allow_active>no</allow_active>".into()),
                },
                before_return: vec![IrStmt::Emit(Effect {
                    op: EffectOp::Rejected,
                    target: format!("polkit:{}", act.id),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![auth_ev],
                    scope: Scope::Global,
                    detail: Some(detail),
                    expires: None,
                })],
                exit_outcome: Outcome::Rejected,
                branch_id: Some("polkit_denied".into()),
            }]
        }
        "yes" => {
            vec![IrStmt::GuardReturn {
                true_guard: ConditionGuard {
                    predicate: "os.polkit_auth".into(),
                    value: json!("yes"),
                    evidence: auth_ev.clone(),
                    raw_expr: Some("<allow_active>yes</allow_active>".into()),
                },
                false_guard: ConditionGuard {
                    predicate: "os.polkit_auth".into(),
                    value: json!("no"),
                    evidence: auth_ev,
                    raw_expr: Some("<allow_active>yes</allow_active>".into()),
                },
                before_return: allowed_effects.into_iter().map(IrStmt::Emit).collect(),
                exit_outcome: Outcome::Mutated,
                branch_id: Some("polkit_permitted".into()),
            }]
        }
        other if CANONICAL_POLKIT_VALUES.contains(&other) => {
            let mut out = vec![IrStmt::GuardReturn {
                true_guard: ConditionGuard {
                    predicate: "os.polkit_auth".into(),
                    value: json!("no"),
                    evidence: auth_ev.clone(),
                    raw_expr: Some(format!("<allow_active>{other}</allow_active>")),
                },
                false_guard: ConditionGuard {
                    predicate: "os.polkit_auth".into(),
                    value: json!(other),
                    evidence: auth_ev.clone(),
                    raw_expr: Some(format!("<allow_active>{other}</allow_active>")),
                },
                before_return: vec![IrStmt::Emit(Effect {
                    op: EffectOp::Rejected,
                    target: format!("polkit:{}", act.id),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![auth_ev],
                    scope: Scope::Global,
                    detail: Some(format!(
                        "polkit authorization denied or cancelled (requires {other})"
                    )),
                    expires: None,
                })],
                exit_outcome: Outcome::Rejected,
                branch_id: Some("polkit_denied".into()),
            }];
            for eff in allowed_effects {
                out.push(IrStmt::Emit(eff));
            }
            out
        }
        unknown_val => {
            vec![IrStmt::GuardReturn {
                true_guard: ConditionGuard {
                    predicate: "UNKNOWN_CONDITION".into(),
                    value: json!(unknown_val),
                    evidence: auth_ev.clone(),
                    raw_expr: Some(format!("<allow_active>{unknown_val}</allow_active>")),
                },
                false_guard: ConditionGuard {
                    predicate: "os.polkit_auth".into(),
                    value: json!("no"),
                    evidence: auth_ev,
                    raw_expr: Some(format!("<allow_active>{unknown_val}</allow_active>")),
                },
                before_return: allowed_effects.into_iter().map(IrStmt::Emit).collect(),
                exit_outcome: Outcome::Unknown,
                branch_id: Some("polkit_unknown_policy".into()),
            }]
        }
    };

    ir.functions.insert(fn_key.clone(), stmts);
    ir.entries.insert(
        action.clone(),
        IrEntry {
            action,
            handler_name: fn_key,
            triggers: vec![Trigger {
                surface: Surface::Dbus,
                selector: format!("polkit:{}", act.id),
                event: "polkit_authorize".into(),
                evidence: vec![format!("{rel}:{}", act.line)],
                role: Some("polkit_action".into()),
                label: desc,
                context: Some(rel.to_string()),
            }],
        },
    );
}

// ---------------------------------------------------------------------------
// D-Bus `.service` activation files
// ---------------------------------------------------------------------------

fn lower_dbus_service(rel: &str, fname: &str, src: &str, ir: &mut IrProgram) {
    let ini = parse_ini(src);
    let Some(sec) = ini.sections.get("D-BUS Service") else {
        return;
    };

    let find = |key: &str| sec.iter().find(|(k, _, _)| k == key);
    let fallback_name = fname.trim_end_matches(".service");
    let (name, name_line) = find("Name")
        .map(|(_, v, l)| (v.as_str(), *l))
        .unwrap_or((fallback_name, 1));
    let user = find("User").map(|(_, v, _)| v.as_str()).filter(|v| !v.is_empty());
    let systemd_svc = find("SystemdService")
        .map(|(_, v, l)| (v.as_str(), *l))
        .filter(|(v, _)| !v.is_empty());
    let exec = find("Exec")
        .map(|(_, v, l)| (v.as_str(), *l))
        .filter(|(v, _)| !v.is_empty());

    let mut stmts = Vec::new();
    if let Some((unit, sysd_line)) = systemd_svc {
        let ev = format!("{rel}:{sysd_line}");
        stmts.push(IrStmt::Emit(Effect {
            op: EffectOp::StateChange,
            target: format!("proc:systemd/{unit}"),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Global,
            detail: Some(match user {
                Some(u) => format!("D-Bus activation delegates to systemd unit {unit} (User={u})"),
                None => format!("D-Bus activation delegates to systemd unit {unit}"),
            }),
            expires: None,
        }));
    }

    if let Some((cmd, exec_line)) = exec {
        let cmd_trim = cmd.trim();
        if cmd_trim != "/bin/false" && cmd_trim != "false" {
            let ev = format!("{rel}:{exec_line}");
            for mut eff in classify_posix_command(cmd_trim, &ev) {
                if let Some(u) = user {
                    eff.detail = Some(match eff.detail {
                        Some(d) => format!("{d} (User={u})"),
                        None => format!("User={u}"),
                    });
                }
                stmts.push(IrStmt::Emit(eff));
            }
        }
    }

    if stmts.is_empty() {
        ir.not_mapped.push(NotMappedSurface {
            surface: Surface::Dbus,
            kind: "dbus.service".into(),
            selector: name.to_string(),
            evidence: format!("{rel}:{name_line}"),
            reason: "D-Bus service defines neither SystemdService nor runnable Exec".into(),
        });
        return;
    }

    let slug = slugify(name);
    let action = format!("os.dbus.service.{slug}");
    let fn_key = format!("__dbus_svc_{slug}");

    ir.functions.insert(fn_key.clone(), stmts);
    ir.entries.insert(
        action.clone(),
        IrEntry {
            action,
            handler_name: fn_key,
            triggers: vec![Trigger {
                surface: Surface::Dbus,
                selector: format!("dbus:{name}"),
                event: "dbus_activate".into(),
                evidence: vec![format!("{rel}:{name_line}")],
                role: Some("dbus_service".into()),
                label: Some(match user {
                    Some(u) => format!("D-Bus service {name} (User={u})"),
                    None => format!("D-Bus service {name}"),
                }),
                context: Some(rel.to_string()),
            }],
        },
    );
}

// ---------------------------------------------------------------------------
// D-Bus interface introspection `.xml` files
// ---------------------------------------------------------------------------

fn lower_dbus_interface_xml(rel: &str, src: &str, ir: &mut IrProgram) {
    let masked = mask_xml_comments(src);
    if !has_interface_tag(&masked) {
        return;
    }

    let tags = parse_xml_tags(&masked);
    let mut current_iface: Option<String> = None;

    for tag in &tags {
        if !tag.is_close && tag.name == "interface" {
            if !tag.is_self_closing {
                current_iface = tag
                    .attr("name")
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().to_string());
            }
            continue;
        }
        if tag.is_close && tag.name == "interface" {
            current_iface = None;
            continue;
        }
        if !tag.is_close
            && tag.name == "method"
            && let Some(iface) = &current_iface
            && let Some(method) = tag.attr("name").filter(|s| !s.trim().is_empty())
        {
            let method = method.trim();
            let iface_slug = slugify(iface);
            let method_slug = slugify(method);
            let action = format!("os.dbus.method.{iface_slug}.{method_slug}");
            let fn_key = format!("__dbus_method_{iface_slug}_{method_slug}");
            let ev = format!("{rel}:{}", tag.line);

            ir.functions.insert(
                fn_key.clone(),
                vec![IrStmt::Emit(Effect {
                    op: EffectOp::UnknownEffect,
                    target: format!("dbus:{iface}/{method}"),
                    reversible: Reversibility::Unknown,
                    timing: Timing::immediate(),
                    evidence: vec![ev.clone()],
                    scope: Scope::Unknown,
                    detail: Some(
                        "D-Bus interface declaration only; implementation lives in service binary"
                            .into(),
                    ),
                    expires: None,
                })],
            );
            ir.entries.insert(
                action.clone(),
                IrEntry {
                    action,
                    handler_name: fn_key,
                    triggers: vec![Trigger {
                        surface: Surface::Dbus,
                        selector: format!("dbus:{iface}/{method}"),
                        event: "dbus_call".into(),
                        evidence: vec![ev],
                        role: Some("dbus_method".into()),
                        label: Some(format!("{iface}.{method}")),
                        context: Some(rel.to_string()),
                    }],
                },
            );
        }
    }
}

// ---------------------------------------------------------------------------
// `udev` `.rules` files
// ---------------------------------------------------------------------------

const CANONICAL_UDEV_ACTIONS: &[&str] = &["add", "remove", "change", "bind", "unbind", "any"];

fn udev_timing() -> Timing {
    Timing {
        when: TimingPhase::OnEvent,
        delay: Some("on_udev_event".into()),
        cancellable_by: None,
        atomicity: None,
        on_cancel: None,
    }
}

fn lower_udev_rules(rel: &str, fname: &str, src: &str, ir: &mut IrProgram) {
    let file_slug = slugify(fname.trim_end_matches(".rules"));

    for (line_no, rule) in iter_udev_logical_rules(src) {
        let trimmed = rule.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens = parse_udev_assignments(trimmed);
        if tokens.is_empty() {
            continue;
        }

        let ev = format!("{rel}:{line_no}");
        let mut action_match: Option<String> = None;
        let mut match_parts: Vec<String> = Vec::new();
        let mut effects: Vec<Effect> = Vec::new();
        let mut has_systemd_tag = false;
        let mut has_systemd_wants = false;

        for (key, op, val) in tokens {
            match (key.as_str(), op.as_str()) {
                ("ACTION", "==") => {
                    action_match = Some(val);
                }
                ("SUBSYSTEM" | "KERNEL", "==") => {
                    match_parts.push(format!("{key}==\"{val}\""));
                }
                ("RUN" | "RUN{program}", "+=" | "=") => {
                    for mut eff in classify_posix_command(&val, &ev) {
                        eff.timing = udev_timing();
                        effects.push(eff);
                    }
                }
                ("SYMLINK", "+=" | "=") => {
                    for sym in val.split_whitespace() {
                        let clean = sym.strip_prefix("/dev/").unwrap_or(sym).trim_start_matches('/');
                        if clean.is_empty() {
                            continue;
                        }
                        effects.push(Effect {
                            op: EffectOp::Create,
                            target: format!("fs:/dev/{clean}"),
                            reversible: Reversibility::Yes,
                            timing: udev_timing(),
                            evidence: vec![ev.clone()],
                            scope: Scope::Single,
                            detail: Some(format!("udev symlink /dev/{clean}")),
                            expires: None,
                        });
                    }
                }
                ("ENV{SYSTEMD_WANTS}", "+=" | "=") => {
                    for unit in val.split_whitespace() {
                        if unit.is_empty() {
                            continue;
                        }
                        has_systemd_wants = true;
                        effects.push(Effect {
                            op: EffectOp::StateChange,
                            target: format!("proc:systemd/{unit}"),
                            reversible: Reversibility::Yes,
                            timing: udev_timing(),
                            evidence: vec![ev.clone()],
                            scope: Scope::Global,
                            detail: Some(format!("udev triggers systemd unit {unit}")),
                            expires: None,
                        });
                    }
                }
                ("TAG", "+=" | "=") if val == "systemd" => {
                    has_systemd_tag = true;
                }
                _ => {}
            }
        }

        if has_systemd_tag && !has_systemd_wants {
            effects.push(Effect {
                op: EffectOp::StateChange,
                target: "proc:systemd/device-unit".into(),
                reversible: Reversibility::Yes,
                timing: udev_timing(),
                evidence: vec![ev.clone()],
                scope: Scope::Single,
                detail: Some("udev TAG+=\"systemd\" exposes device to systemd".into()),
                expires: None,
            });
        }

        if effects.is_empty() {
            continue;
        }

        let stmts = if let Some(raw_act) = action_match.as_deref() {
            let norm_act = if CANONICAL_UDEV_ACTIONS.contains(&raw_act) {
                raw_act
            } else {
                "any"
            };
            let other_act = if norm_act == "any" { "add" } else { "any" };
            let exit_outcome = if effects.iter().all(|e| e.op == EffectOp::UnknownEffect) {
                Outcome::Unknown
            } else {
                Outcome::Mutated
            };
            vec![IrStmt::GuardReturn {
                true_guard: ConditionGuard {
                    predicate: "os.udev_action".into(),
                    value: json!(norm_act),
                    evidence: ev.clone(),
                    raw_expr: Some(format!("ACTION==\"{raw_act}\"")),
                },
                false_guard: ConditionGuard {
                    predicate: "os.udev_action".into(),
                    value: json!(other_act),
                    evidence: ev.clone(),
                    raw_expr: None,
                },
                before_return: effects.into_iter().map(IrStmt::Emit).collect(),
                exit_outcome,
                branch_id: Some(format!("udev_{norm_act}")),
            }]
        } else {
            effects.into_iter().map(IrStmt::Emit).collect()
        };

        let action = format!("os.udev.{file_slug}.l{line_no}");
        let fn_key = format!("__udev_{file_slug}_l{line_no}");
        let label = if match_parts.is_empty() {
            action_match.map(|a| format!("udev rule (ACTION==\"{a}\")"))
        } else {
            Some(match_parts.join(", "))
        };

        ir.functions.insert(fn_key.clone(), stmts);
        ir.entries.insert(
            action.clone(),
            IrEntry {
                action,
                handler_name: fn_key,
                triggers: vec![Trigger {
                    surface: Surface::Hook,
                    selector: format!("udev:{fname}:{line_no}"),
                    event: "udev_event".into(),
                    evidence: vec![ev],
                    role: Some("udev_rule".into()),
                    label,
                    context: Some(rel.to_string()),
                }],
            },
        );
    }
}

fn iter_udev_logical_rules(src: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start_line = 0usize;

    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        if cur.is_empty() {
            start_line = line_no;
        }
        let no_cr = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(prefix) = no_cr.strip_suffix('\\') {
            cur.push_str(prefix);
        } else {
            cur.push_str(no_cr);
            out.push((start_line, std::mem::take(&mut cur)));
        }
    }
    if !cur.is_empty() {
        out.push((start_line, cur));
    }
    out
}

fn parse_udev_assignments(line: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut part = String::new();
    let mut in_quote = false;
    let mut chars = line.chars().peekable();

    let mut raw_parts = Vec::new();
    while let Some(c) = chars.next() {
        if in_quote {
            if c == '\\'
                && let Some(&next) = chars.peek()
            {
                part.push(c);
                part.push(next);
                chars.next();
                continue;
            }
            if c == '"' {
                in_quote = false;
            }
            part.push(c);
        } else if c == '"' {
            in_quote = true;
            part.push(c);
        } else if c == ',' {
            raw_parts.push(std::mem::take(&mut part));
        } else {
            part.push(c);
        }
    }
    if !part.is_empty() {
        raw_parts.push(part);
    }

    for seg in raw_parts {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        let Some((key, op, rest)) = split_udev_op(s) else {
            continue;
        };
        let val = unquote_udev_value(rest.trim());
        out.push((key.trim().to_string(), op.to_string(), val));
    }
    out
}

fn split_udev_op(s: &str) -> Option<(&str, &'static str, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                return Some((&s[..i], "+=", &s[i + 2..]));
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                return Some((&s[..i], "-=", &s[i + 2..]));
            }
            b':' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                return Some((&s[..i], ":=", &s[i + 2..]));
            }
            b'!' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                return Some((&s[..i], "!=", &s[i + 2..]));
            }
            b'=' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                return Some((&s[..i], "==", &s[i + 2..]));
            }
            b'=' => {
                return Some((&s[..i], "=", &s[i + 1..]));
            }
            _ => i += 1,
        }
    }
    None
}

fn unquote_udev_value(s: &str) -> String {
    let inner = if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                if next == '"' || next == '\\' {
                    out.push(next);
                } else {
                    out.push('\\');
                    out.push(next);
                }
            } else {
                out.push('\\');
            }
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal deterministic XML tag parser (zero external crates)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct XmlTag {
    name: String,
    attrs: Vec<(String, String)>,
    is_close: bool,
    is_self_closing: bool,
    end_offset: usize,
    start_offset: usize,
    line: usize,
}

impl XmlTag {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

fn mask_xml_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after_start = &rest[start..];
        let (comment, next_rest) = match after_start.find("-->") {
            Some(end_rel) => (&after_start[..end_rel + 3], &after_start[end_rel + 3..]),
            None => (after_start, ""),
        };
        for ch in comment.chars() {
            out.push(if ch == '\n' { '\n' } else { ' ' });
        }
        rest = next_rest;
    }
    out.push_str(rest);
    out
}

fn parse_xml_tags(masked: &str) -> Vec<XmlTag> {
    let mut tags = Vec::new();
    let bytes = masked.as_bytes();
    let mut i = 0usize;
    let mut cur_line = 1usize;
    let mut line_pos = 0usize;

    let mut line_at = |offset: usize| -> usize {
        let end = offset.min(bytes.len());
        if end > line_pos {
            cur_line += bytes[line_pos..end].iter().filter(|&&b| b == b'\n').count();
            line_pos = end;
        }
        cur_line
    };

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let start = i;
        if i + 1 >= bytes.len() {
            break;
        }
        let next = bytes[i + 1];
        // Skip XML declarations / processing instructions / DOCTYPE
        if next == b'?' || next == b'!' {
            let mut j = i + 2;
            let mut quote: Option<u8> = None;
            while j < bytes.len() {
                let b = bytes[j];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }

        // Find matching '>' outside quotes
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        let mut found_end = false;
        while j < bytes.len() {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                found_end = true;
                break;
            }
            j += 1;
        }
        if !found_end {
            break;
        }

        let inner = masked[start + 1..j].trim();
        let line = line_at(start);
        let end_offset = j + 1;
        i = end_offset;

        if inner.is_empty() {
            continue;
        }
        let (is_close, body) = if let Some(rest) = inner.strip_prefix('/') {
            (true, rest.trim())
        } else {
            (false, inner)
        };
        let (is_self_closing, body) = if !is_close && let Some(rest) = body.strip_suffix('/') {
            (true, rest.trim())
        } else {
            (false, body)
        };

        let name_end = body
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(body.len());
        let name = body[..name_end].to_string();
        if name.is_empty() {
            continue;
        }
        let attrs = if is_close || name_end >= body.len() {
            Vec::new()
        } else {
            parse_xml_attrs(&body[name_end..])
        };

        tags.push(XmlTag {
            name,
            attrs,
            is_close,
            is_self_closing,
            start_offset: start,
            end_offset,
            line,
        });
    }

    tags
}

fn parse_xml_attrs(src: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let key = src[key_start..i].trim().to_string();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let v_start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let v = &src[v_start..i];
            if i < bytes.len() {
                i += 1;
            }
            unescape_xml(v)
        } else {
            let v_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            unescape_xml(&src[v_start..i])
        };
        if !key.is_empty() {
            attrs.push((key, val));
        }
    }

    attrs
}

fn read_xml_element_text(masked: &str, tags: &[XmlTag], open_idx: usize) -> Option<(String, usize)> {
    let open = &tags[open_idx];
    let mut depth = 1usize;
    let mut j = open_idx + 1;
    while j < tags.len() {
        let t = &tags[j];
        if t.name == open.name {
            if t.is_close {
                depth -= 1;
                if depth == 0 {
                    let text = masked[open.end_offset..t.start_offset].to_string();
                    return Some((text, j + 1));
                }
            } else if !t.is_self_closing {
                depth += 1;
            }
        }
        j += 1;
    }
    None
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
