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

    // Shared-state writers: `state:<mod>:<var>` -> set of `(action, evidence)`
    let mut state_writers: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();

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

            for eff in &branch.effects {
                if eff.op == EffectOp::UnknownEffect {
                    has_unknown_effect = true;
                    unknown_evidence.extend(eff.evidence.iter().cloned());
                }
                if matches!(eff.op, EffectOp::Create | EffectOp::Update | EffectOp::Delete) {
                    has_mutating_effect = true;
                }

                // Collect shared-state writers (`state:<module>:<var>`)
                if eff.op == EffectOp::StateChange && eff.target.starts_with("state:") {
                    state_writers
                        .entry(eff.target.clone())
                        .or_default()
                        .entry(action.action.clone())
                        .or_default()
                        .extend(eff.evidence.iter().cloned());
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
                if eff.op == EffectOp::Update
                    && eff.timing.atomicity == Some(Atomicity::NonTransactionalSideEffect)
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

                // TLIB001: Unguarded irreversible effect
                if eff.reversible == Reversibility::No && unguarded {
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

    // TLIB007: Shared-state contention (2+ distinct actions mutating the same module-level state)
    let mut shared_state_hotspots = 0usize;
    for (state_target, writers) in &state_writers {
        if writers.len() >= 2 {
            shared_state_hotspots += 1;
            let action_names: Vec<String> = writers.keys().cloned().collect();
            let evs: Vec<String> = writers
                .values()
                .flat_map(|v| v.iter().cloned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            push_unique(AuditFinding {
                rule_id: "TLIB007".into(),
                rule_name: "SHARED_STATE_CONTENTION".into(),
                severity: AuditSeverity::Medium,
                action: action_names.join(", "),
                message: format!(
                    "Shared mutable state '{}' is written by {} distinct actions ({}); verify ordering, multi-window isolation, and race safety.",
                    state_target,
                    action_names.len(),
                    action_names.join(", ")
                ),
                evidence: evs,
                remediation: "Consolidate writes through a single state reducer/lock or verify that concurrent/interleaved invocations cannot clobber each other.".into(),
            });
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

    json!({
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
    })
}
