//! Deterministic static security, atomicity, IPC, and shared-state auditor (`trans-state audit`).
//!
//! Consumes any `TransitionLibrary` (from any of the 14 frontends) and emits
//! severity-ranked findings in human-readable text, JSON, or SARIF 2.1.0.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::schema::{Atomicity, EffectOp, Reversibility, TransitionLibrary};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl AuditSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditSeverity::Info => "info",
            AuditSeverity::Low => "low",
            AuditSeverity::Medium => "medium",
            AuditSeverity::High => "high",
            AuditSeverity::Critical => "critical",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            AuditSeverity::Critical | AuditSeverity::High => "error",
            AuditSeverity::Medium => "warning",
            AuditSeverity::Low | AuditSeverity::Info => "note",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: AuditSeverity,
    pub action: String,
    pub message: String,
    pub evidence: Vec<String>,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSummary {
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub shared_state_hotspots: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub app: String,
    pub commit: String,
    pub frontends: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub summary: AuditSummary,
    pub findings: Vec<AuditFinding>,
}

fn normalize_target_stem(target: &str) -> String {
    let t = target
        .strip_prefix("fs:")
        .or_else(|| target.strip_prefix("file:"))
        .unwrap_or(target);
    t.trim().trim_matches('"').trim_matches('\'').to_string()
}

fn parse_evidence_loc(ev: &str) -> (&str, usize) {
    if let Some((file, line_str)) = ev.rsplit_once(':')
        && let Ok(line) = line_str.parse::<usize>()
    {
        return (file, line.max(1));
    }
    (ev, 1)
}

/// Run all deterministic static transition audit rules over `lib`.
pub fn audit_library(lib: &TransitionLibrary) -> AuditReport {
    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut seen_keys: BTreeSet<(String, String, String)> = BTreeSet::new();

    // Shared-state access: `state:<mod>:<var>` -> writers/readers/clearers mapped by action -> evidence
    #[derive(Default)]
    struct StateAccess {
        writers: BTreeMap<String, Vec<String>>,
        readers: BTreeMap<String, Vec<String>>,
        clearers: BTreeMap<String, Vec<String>>,
    }
    let mut state_access: BTreeMap<String, StateAccess> = BTreeMap::new();

    let mut push_unique = |mut f: AuditFinding| {
        f.evidence = f
            .evidence
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let key = (
            f.rule_id.clone(),
            f.action.clone(),
            f.evidence.first().cloned().unwrap_or_default(),
        );
        if seen_keys.insert(key) {
            findings.push(f);
        }
    };

    for action in &lib.actions {
        let is_ipc = action.action.starts_with("ui.ipc.") || action.action.starts_with("ui.tauri.");

        // TLIB004: IPC invoke/on or send/handle mismatch
        if is_ipc {
            let events: BTreeSet<&str> = action.triggers.iter().map(|t| t.event.as_str()).collect();
            let evs: Vec<String> = action
                .triggers
                .iter()
                .flat_map(|t| t.evidence.iter().cloned())
                .collect();
            if events.contains("invoke") && events.contains("on") && !events.contains("handle") {
                push_unique(AuditFinding {
                    rule_id: "TLIB004".into(),
                    rule_name: "IPC_MODE_MISMATCH".into(),
                    severity: AuditSeverity::High,
                    action: action.action.clone(),
                    message: "ipcRenderer.invoke() is paired with ipcMain.on() instead of ipcMain.handle(); renderer Promise will hang indefinitely.".into(),
                    evidence: evs.clone(),
                    remediation: "Register the main-process listener with ipcMain.handle() or switch the caller to ipcRenderer.send().".into(),
                });
            } else if events.contains("send") && events.contains("handle") && !events.contains("on") {
                push_unique(AuditFinding {
                    rule_id: "TLIB004".into(),
                    rule_name: "IPC_MODE_MISMATCH".into(),
                    severity: AuditSeverity::High,
                    action: action.action.clone(),
                    message: "ipcRenderer.send() is paired with ipcMain.handle() instead of ipcMain.on(); fire-and-forget messages will not match.".into(),
                    evidence: evs,
                    remediation: "Switch the caller to ipcRenderer.invoke() or register the listener with ipcMain.on().".into(),
                });
            }
        }

        let mut has_unknown_effect = false;
        let mut has_mutating_effect = false;
        let mut unknown_evidence: Vec<String> = Vec::new();

        for branch in &action.branches {
            let unguarded = branch.guards.is_empty();
            let mut deleted_targets: BTreeMap<String, Vec<String>> = BTreeMap::new();

            for (eff_idx, eff) in branch.effects.iter().enumerate() {
                if eff.op == EffectOp::UnknownEffect {
                    has_unknown_effect = true;
                    unknown_evidence.extend(eff.evidence.iter().cloned());
                }
                if matches!(eff.op, EffectOp::Create | EffectOp::Update | EffectOp::Delete) {
                    has_mutating_effect = true;
                }

                // Collect shared-state writers, readers, and clearers (`state:<module>:<var>`)
                if eff.op == EffectOp::StateChange && eff.target.starts_with("state:") {
                    let detail = eff.detail.as_deref().unwrap_or("");
                    let entry = state_access.entry(eff.target.clone()).or_default();
                    if detail.starts_with("read ") {
                        entry
                            .readers
                            .entry(action.action.clone())
                            .or_default()
                            .extend(eff.evidence.iter().cloned());
                    } else {
                        entry
                            .writers
                            .entry(action.action.clone())
                            .or_default()
                            .extend(eff.evidence.iter().cloned());
                        if detail.starts_with("clear ")
                            || detail.contains(".delete")
                            || detail.contains(".clear")
                        {
                            entry
                                .clearers
                                .entry(action.action.clone())
                                .or_default()
                                .extend(eff.evidence.iter().cloned());
                        }
                    }
                }

                // TS104: State mutation before early-return guard / fallible I/O
                if eff.target.starts_with("pattern:mutate_before_guard:") {
                    push_unique(AuditFinding {
                        rule_id: "TS104".into(),
                        rule_name: "MUTATE_BEFORE_GUARD".into(),
                        severity: AuditSeverity::High,
                        action: action.action.clone(),
                        message: format!(
                            "State mutation precedes an early-return guard or fallible operation ({}) in branch '{}'.",
                            eff.detail.as_deref().unwrap_or(&eff.target),
                            branch.id
                        ),
                        evidence: eff.evidence.clone(),
                        remediation: "Evaluate all early-return guards and complete fallible I/O before mutating in-memory or on-disk state.".into(),
                    });
                }

                // TS201: Unsettled timeout kill risking serial queue deadlock
                if eff.target.starts_with("pattern:unsettled_timeout_kill:") {
                    push_unique(AuditFinding {
                        rule_id: "TS201".into(),
                        rule_name: "UNSETTLED_TIMEOUT_KILL".into(),
                        severity: AuditSeverity::High,
                        action: action.action.clone(),
                        message: format!(
                            "Timeout kill handler does not guarantee SIGKILL escalation, stdio cleanup, and Promise settlement ({}) in branch '{}'.",
                            eff.detail.as_deref().unwrap_or(&eff.target),
                            branch.id
                        ),
                        evidence: eff.evidence.clone(),
                        remediation: "Escalate SIGTERM to SIGKILL, close stdio pipes, and settle the Promise on timeout so serial queues cannot deadlock.".into(),
                    });
                }

                // TS202: Optimistic UI mutation without catch/rollback
                if eff.target.starts_with("pattern:optimistic_no_catch:") {
                    push_unique(AuditFinding {
                        rule_id: "TS202".into(),
                        rule_name: "OPTIMISTIC_UI_NO_ROLLBACK".into(),
                        severity: AuditSeverity::High,
                        action: action.action.clone(),
                        message: format!(
                            "Optimistic UI/route state mutation invokes async IPC/network without catch/rollback ({}) in branch '{}'.",
                            eff.detail.as_deref().unwrap_or(&eff.target),
                            branch.id
                        ),
                        evidence: eff.evidence.clone(),
                        remediation: "Wrap async IPC/network invokes in try/catch and roll back optimistic UI/route state on rejection.".into(),
                    });
                }

                // TLIB002: Delete followed by Create/Update on the same target
                if eff.op == EffectOp::Delete {
                    let norm = normalize_target_stem(&eff.target);
                    deleted_targets
                        .entry(norm)
                        .or_default()
                        .extend(eff.evidence.iter().cloned());
                } else if matches!(eff.op, EffectOp::Create | EffectOp::Update) {
                    let norm = normalize_target_stem(&eff.target);
                    if let Some(del_ev) = deleted_targets.get(&norm) {
                        let mut ev = del_ev.clone();
                        ev.extend(eff.evidence.iter().cloned());
                        push_unique(AuditFinding {
                            rule_id: "TLIB002".into(),
                            rule_name: "DESTRUCTIVE_BEFORE_RENAME".into(),
                            severity: AuditSeverity::High,
                            action: action.action.clone(),
                            message: format!(
                                "Destructive DELETE precedes {:?} on '{}' in branch '{}'; failure mid-sequence loses the prior valid file/state.",
                                eff.op, eff.target, branch.id
                            ),
                            evidence: ev,
                            remediation: "Use atomic rename/replace (POSIX rename(2) or Windows MoveFileExW MOVEFILE_REPLACE_EXISTING) instead of deleting before replacing.".into(),
                        });
                    }
                }

                // TLIB003: Non-transactional direct overwrite
                // Skip temp-file / fd staging writes that are followed by an atomic rename in the same branch.
                if eff.op == EffectOp::Update
                    && eff.timing.atomicity == Some(Atomicity::NonTransactionalSideEffect)
                    && !is_staged_temp_write_before_atomic_rename(&branch.effects, eff_idx, eff)
                {
                    push_unique(AuditFinding {
                        rule_id: "TLIB003".into(),
                        rule_name: "NON_TRANSACTIONAL_WRITE".into(),
                        severity: AuditSeverity::Medium,
                        action: action.action.clone(),
                        message: format!(
                            "Non-transactional direct overwrite on '{}' ({}); a crash or disk-full mid-write can truncate/corrupt the file.",
                            eff.target,
                            eff.detail.as_deref().unwrap_or("direct write")
                        ),
                        evidence: eff.evidence.clone(),
                        remediation: "Write to a sibling temporary file, fsync, and atomically rename into place before mutating in-memory state.".into(),
                    });
                }

                // TLIB001: Unguarded irreversible effect (skip synthetic pattern:* markers handled by TS104/TS201/TS202)
                if eff.reversible == Reversibility::No
                    && unguarded
                    && !eff.target.starts_with("pattern:")
                {
                    push_unique(AuditFinding {
                        rule_id: "TLIB001".into(),
                        rule_name: "UNGUARDED_IRREVERSIBLE".into(),
                        severity: AuditSeverity::High,
                        action: action.action.clone(),
                        message: format!(
                            "Irreversible {:?} on '{}' in branch '{}' has zero confirmation, auth, or validation guards.",
                            eff.op, eff.target, branch.id
                        ),
                        evidence: eff.evidence.clone(),
                        remediation: "Add an explicit confirmation/auth/validation guard before executing irreversible mutations.".into(),
                    });
                }

                // TLIB006: High-risk IPC handler with zero guards (trash, clipboard, subprocess, shell)
                if is_ipc
                    && unguarded
                    && (eff.target.starts_with("fs:trash/")
                        || eff.target == "ui:clipboard"
                        || eff.target.starts_with("proc:")
                        || eff.target.starts_with("shell:"))
                {
                    push_unique(AuditFinding {
                        rule_id: "TLIB006".into(),
                        rule_name: "HIGH_RISK_IPC_NO_GUARD".into(),
                        severity: AuditSeverity::Medium,
                        action: action.action.clone(),
                        message: format!(
                            "Sensitive IPC effect ({}) exposed with no sender/origin/confirmation guard.",
                            eff.detail.as_deref().unwrap_or(&eff.target)
                        ),
                        evidence: eff.evidence.clone(),
                        remediation: "Validate event.senderFrame / trusted window origin and path/input bounds before performing OS-level actions.".into(),
                    });
                }
            }
        }

        if has_unknown_effect && has_mutating_effect {
            push_unique(AuditFinding {
                rule_id: "TLIB008".into(),
                rule_name: "UNKNOWN_EFFECT_ON_MUTATING_ACTION".into(),
                severity: AuditSeverity::Low,
                action: action.action.clone(),
                message: "Action mixes mutating effects with unresolved UNKNOWN_EFFECT calls; verify dynamic targets manually.".into(),
                evidence: unknown_evidence,
                remediation: "Replace dynamic command/file sinks with static allowlisted operations where possible.".into(),
            });
        }
    }

    // TLIB005: Orphan IPC channels
    for nm in &lib.not_mapped {
        if nm.kind == "ipc_orphan_channel" || nm.kind == "tauri_orphan_invoke" {
            push_unique(AuditFinding {
                rule_id: "TLIB005".into(),
                rule_name: "IPC_ORPHAN_CHANNEL".into(),
                severity: AuditSeverity::Medium,
                action: nm.selector.clone(),
                message: nm.reason.clone(),
                evidence: vec![nm.evidence.clone()],
                remediation: "Register the missing backend handler or remove the dead renderer/preload bridge method.".into(),
            });
        }
    }

    // Shared-state rules: TS101 (>=4 writers), TLIB007 (2..=3 writers), TS102 (asymmetric flag), TS103 (blind overwrite)
    let mut shared_state_hotspots = 0usize;
    for (state_target, access) in &state_access {
        let writer_names: Vec<String> = access.writers.keys().cloned().collect();
        let writer_evs: Vec<String> = access
            .writers
            .values()
            .flat_map(|v| v.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        if access.writers.len() >= 4 {
            shared_state_hotspots += 1;
            let severity = if access.writers.len() >= 5 {
                AuditSeverity::High
            } else {
                AuditSeverity::Medium
            };
            push_unique(AuditFinding {
                rule_id: "TS101".into(),
                rule_name: "SPAGHETTI_STATE_HUB".into(),
                severity,
                action: writer_names.join(", "),
                message: format!(
                    "Shared mutable state '{}' is written by {} distinct actions ({}); state transitions are fragmented across too many handlers.",
                    state_target,
                    writer_names.len(),
                    writer_names.join(", ")
                ),
                evidence: writer_evs,
                remediation: "Extract this shared state into a dedicated reducer/FSM module owning all transitions.".into(),
            });
        } else if access.writers.len() >= 2 {
            shared_state_hotspots += 1;
            push_unique(AuditFinding {
                rule_id: "TLIB007".into(),
                rule_name: "SHARED_STATE_CONTENTION".into(),
                severity: AuditSeverity::Medium,
                action: writer_names.join(", "),
                message: format!(
                    "Shared mutable state '{}' is written by {} distinct actions ({}); verify ordering, multi-window isolation, and race safety.",
                    state_target,
                    writer_names.len(),
                    writer_names.join(", ")
                ),
                evidence: writer_evs,
                remediation: "Consolidate writes through a single state reducer/lock or verify that concurrent/interleaved invocations cannot clobber each other.".into(),
            });
        }

        // TS102: Asymmetric state flag (written and read, never cleared)
        if !access.writers.is_empty() && !access.readers.is_empty() && access.clearers.is_empty() {
            let all_actions: Vec<String> = access
                .writers
                .keys()
                .chain(access.readers.keys())
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let evs: Vec<String> = access
                .writers
                .values()
                .chain(access.readers.values())
                .flat_map(|v| v.iter().cloned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            push_unique(AuditFinding {
                rule_id: "TS102".into(),
                rule_name: "ASYMMETRIC_STATE_FLAG".into(),
                severity: AuditSeverity::Medium,
                action: all_actions.join(", "),
                message: format!(
                    "Shared state '{}' is written ({}) and read ({}), but no action clears/resets it.",
                    state_target,
                    writer_names.join(", "),
                    access
                        .readers
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                evidence: evs,
                remediation: "Ensure terminal, cancel, and completion transitions explicitly clear/reset this state.".into(),
            });
        }

        // TS103: Blind state overwrite (2+ writers, at least one writes without reading first)
        if access.writers.len() >= 2 {
            let blind_writers: Vec<String> = access
                .writers
                .keys()
                .filter(|w| !access.readers.contains_key(*w))
                .cloned()
                .collect();
            if !blind_writers.is_empty() {
                let evs: Vec<String> = blind_writers
                    .iter()
                    .filter_map(|w| access.writers.get(w))
                    .flat_map(|v| v.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                push_unique(AuditFinding {
                    rule_id: "TS103".into(),
                    rule_name: "BLIND_STATE_OVERWRITE".into(),
                    severity: AuditSeverity::Medium,
                    action: blind_writers.join(", "),
                    message: format!(
                        "Shared state '{}' has {} writers and {} write(s) without reading existing state first ({}).",
                        state_target,
                        access.writers.len(),
                        blind_writers.len(),
                        blind_writers.join(", ")
                    ),
                    evidence: evs,
                    remediation: "Merge or compare existing state before overwriting, or isolate state per window/session.".into(),
                });
            }
        }
    }

    // Sort highest severity first, then rule_id, then action
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.action.cmp(&b.action))
    });

    let count = |sev: AuditSeverity| findings.iter().filter(|f| f.severity == sev).count();
    let summary = AuditSummary {
        total_findings: findings.len(),
        critical: count(AuditSeverity::Critical),
        high: count(AuditSeverity::High),
        medium: count(AuditSeverity::Medium),
        low: count(AuditSeverity::Low),
        info: count(AuditSeverity::Info),
        shared_state_hotspots,
    };

    AuditReport {
        app: lib.app.clone(),
        commit: lib.commit.clone(),
        frontends: lib.frontends.clone(),
        warnings: lib.coverage_warnings(),
        summary,
        findings,
    }
}

/// Render human-readable terminal audit summary.
pub fn format_audit_text(report: &AuditReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "trans-state audit: {} (commit {}, frontends: {})\n",
        report.app,
        report.commit,
        report.frontends.join(", ")
    ));
    out.push_str(&format!(
        "Findings: {} total (critical: {}, high: {}, medium: {}, low: {}, info: {}) | shared-state hotspots: {}\n\n",
        report.summary.total_findings,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
        report.summary.info,
        report.summary.shared_state_hotspots
    ));
    for warning in &report.warnings {
        out.push_str(&format!("warning: {warning}\n"));
    }
    if report.findings.is_empty() {
        out.push_str("No transition audit findings.\n");
        return out;
    }
    for f in &report.findings {
        let ev = if f.evidence.is_empty() {
            "-".to_string()
        } else {
            f.evidence.join(", ")
        };
        out.push_str(&format!(
            "[{}] {} {} — {}\n  message: {}\n  evidence: {}\n  fix: {}\n\n",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            f.rule_name,
            f.action,
            f.message,
            ev,
            f.remediation
        ));
    }
    out
}

/// Render SARIF 2.1.0 JSON for GitHub Code Scanning / IDE integration.
pub fn format_audit_sarif(report: &AuditReport) -> Value {
    let mut rules_map: BTreeMap<String, (&str, &str)> = BTreeMap::new();
    for f in &report.findings {
        rules_map
            .entry(f.rule_id.clone())
            .or_insert((f.rule_name.as_str(), f.remediation.as_str()));
    }

    let rules: Vec<Value> = rules_map
        .into_iter()
        .map(|(id, (name, help))| {
            json!({
                "id": id,
                "name": name,
                "shortDescription": { "text": name },
                "help": { "text": help }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let locations: Vec<Value> = f
                .evidence
                .iter()
                .map(|ev| {
                    let (uri, line) = parse_evidence_loc(ev);
                    json!({
                        "physicalLocation": {
                            "artifactLocation": { "uri": uri },
                            "region": { "startLine": line }
                        }
                    })
                })
                .collect();
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("[{}] {}", f.action, f.message) },
                "locations": locations
            })
        })
        .collect();

    let mut sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "trans-state",
                        "informationUri": "https://github.com/slapash/transition-lib",
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    });
    if !report.warnings.is_empty() {
        let notifications: Vec<_> = report.warnings.iter().map(|warning| {
            json!({"level": "warning", "message": {"text": warning}})
        }).collect();
        sarif["runs"][0]["invocations"] = json!([{
            "executionSuccessful": true,
            "toolExecutionNotifications": notifications
        }]);
    }
    sarif
}

fn is_staged_temp_write_before_atomic_rename(
    effects: &[crate::schema::Effect],
    idx: usize,
    eff: &crate::schema::Effect,
) -> bool {
    if !eff.target.starts_with("fs:") {
        return false;
    }
    let target_lower = eff.target.to_ascii_lowercase();
    let looks_temp_or_fd = target_lower == "fs:fd"
        || target_lower.contains("tmp")
        || target_lower.contains("temp");
    if !looks_temp_or_fd {
        return false;
    }
    effects[idx + 1..].iter().any(|later| {
        later.op == EffectOp::Update
            && later.target.starts_with("fs:")
            && later.timing.atomicity == Some(Atomicity::Atomic)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Effect, Reversibility, Scope, Timing};

    fn make_fs_effect(target: &str, atomicity: Atomicity) -> Effect {
        let mut timing = Timing::immediate();
        timing.atomicity = Some(atomicity);
        Effect {
            op: EffectOp::Update,
            target: target.into(),
            reversible: Reversibility::No,
            timing,
            evidence: vec!["test.ts:1".into()],
            scope: Scope::Single,
            detail: None,
            expires: None,
        }
    }

    #[test]
    fn staged_temp_write_before_atomic_rename_is_suppressed() {
        let effects = vec![
            make_fs_effect("fs:fd", Atomicity::NonTransactionalSideEffect),
            make_fs_effect("fs:target", Atomicity::Atomic),
        ];
        assert!(is_staged_temp_write_before_atomic_rename(&effects, 0, &effects[0]));

        // Direct write without a subsequent atomic rename must still be flagged.
        let direct = vec![make_fs_effect("fs:config.json", Atomicity::NonTransactionalSideEffect)];
        assert!(!is_staged_temp_write_before_atomic_rename(&direct, 0, &direct[0]));

        // Temp write without a subsequent atomic rename must still be flagged.
        let orphan_tmp = vec![make_fs_effect("fs:tmp", Atomicity::NonTransactionalSideEffect)];
        assert!(!is_staged_temp_write_before_atomic_rename(&orphan_tmp, 0, &orphan_tmp[0]));
    }
}
