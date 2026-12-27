//! Integration tests for cross-file JS/TS resolution, shared-state tracking, and `trans-state audit` (text/JSON/SARIF).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use trans_state::audit::{AuditSeverity, audit_library, format_audit_sarif, format_audit_text};
use trans_state::extract_repo_with_registry;
use trans_state::frontend::FrontendRegistry;
use trans_state::schema::{Atomicity, Branch, Effect, EffectOp, MappingStatus, Outcome, Reversibility, Scope, Surface, Timing, TransitionLibrary, ActionTransition, Trigger};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trans_state_audit_{pid}_{n}_{label}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cross_file_const_helper_inlining_and_shared_state_audit() {
    let dir = make_temp_dir("crossfile");
    let _guard = TempDirGuard(dir.clone());

    fs::write(
        dir.join("package.json"),
        r#"{ "name": "crossfile-app", "dependencies": { "electron": "^35.0.0" } }"#,
    )
    .unwrap();

    fs::write(
        dir.join("channels.ts"),
        r#"export const CH_SAVE = 'app:config:save';
export const CH_START = 'app:work:start';
export const CH_RESET = 'app:work:reset';
export const CH_MISMATCH = 'app:broken:hang';
"#,
    )
    .unwrap();

    fs::write(
        dir.join("fs-helpers.ts"),
        r#"import fs from 'node:fs';
export function writeConfigDirect(p: string, data: string) {
  fs.writeFileSync(p, data);
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("preload.ts"),
        r#"import { contextBridge, ipcRenderer } from 'electron';
import { CH_SAVE, CH_START, CH_RESET, CH_MISMATCH } from './channels.js';

contextBridge.exposeInMainWorld('api', {
  save: (d: string) => ipcRenderer.invoke(CH_SAVE, d),
  start: () => ipcRenderer.send(CH_START),
  reset: () => ipcRenderer.send(CH_RESET),
  hang: () => ipcRenderer.invoke(CH_MISMATCH),
});
"#,
    )
    .unwrap();

    fs::write(
        dir.join("main.ts"),
        r#"import { ipcMain } from 'electron';
import { CH_SAVE, CH_START, CH_RESET, CH_MISMATCH } from './channels';
import { writeConfigDirect } from './fs-helpers';

let activeWorkCount = 0;

ipcMain.handle(CH_SAVE, async (_e, data) => {
  writeConfigDirect('/tmp/app.json', data);
});

ipcMain.on(CH_START, () => {
  activeWorkCount = 1;
});

ipcMain.on(CH_RESET, () => {
  activeWorkCount = 0;
});

// Intentional invoke/on mismatch bug
ipcMain.on(CH_MISMATCH, () => {});
"#,
    )
    .unwrap();

    let reg = FrontendRegistry::default();
    let lib = extract_repo_with_registry(&reg, &dir, Some("gui-electron"), Some("crossfile-app"))
        .expect("extract crossfile-app");

    // 1. Cross-file imported helper effect surfaced on `app:config:save`
    let save = lib
        .actions
        .iter()
        .find(|a| a.action == "ui.ipc.app_config_save")
        .expect("missing ui.ipc.app_config_save");
    assert!(
        save.branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.op == EffectOp::Update && e.reversible == Reversibility::No),
        "expected cross-file fs.writeFileSync effect on ui.ipc.app_config_save, got: {:?}",
        save.branches
    );

    // 2. Audit catches TLIB001 (unguarded irreversible), TLIB003 (non-transactional write),
    //    TLIB004 (IPC invoke/on mismatch), and TLIB007 (shared state contention on activeWorkCount)
    let report = audit_library(&lib);
    let rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rule_ids.contains(&"TLIB001"), "missing TLIB001: {rule_ids:?}");
    assert!(rule_ids.contains(&"TLIB003"), "missing TLIB003: {rule_ids:?}");
    assert!(rule_ids.contains(&"TLIB004"), "missing TLIB004: {rule_ids:?}");
    assert!(rule_ids.contains(&"TLIB007"), "missing TLIB007: {rule_ids:?}");
    assert_eq!(report.summary.shared_state_hotspots, 1);

    // 3. SARIF 2.1.0 & text renderers produce valid output
    let text = format_audit_text(&report);
    assert!(text.contains("TLIB004 IPC_MODE_MISMATCH"));
    assert!(text.contains("TLIB007 SHARED_STATE_CONTENTION"));

    let sarif = format_audit_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "trans-state");
    assert!(sarif["runs"][0]["results"].as_array().unwrap().len() >= 4);
}

#[test]
fn audit_detects_destructive_delete_before_rename() {
    let lib = TransitionLibrary {
        dsl_version: "0.1".into(),
        app: "installer".into(),
        commit: "abc1234".into(),
        frontends: vec!["gui-desktop-ipc".into()],
        summary: trans_state::schema::LibrarySummary {
            total_entry_points: 1,
            total_actions: 1,
            mapped_actions: 1,
            partial_actions: 0,
            not_mapped_surfaces: 0,
            actions_with_irreversible_effects: 1,
            total_unknowns: 0,
        },
        source_hashes: Default::default(),
        actions: vec![ActionTransition {
            dsl_version: "0.1".into(),
            app: "installer".into(),
            commit: "abc1234".into(),
            action: "ui.tauri.start_bootstrap".into(),
            status: MappingStatus::Mapped,
            triggers: vec![Trigger {
                surface: Surface::Ui,
                selector: "tauri:start_bootstrap".into(),
                event: "command".into(),
                evidence: vec!["src-tauri/src/bootstrap.rs:95".into()],
                role: Some("ipc_command".into()),
                label: None,
                context: None,
            }],
            branches: vec![Branch {
                id: "completed".into(),
                guards: vec![],
                effects: vec![
                    Effect {
                        op: EffectOp::Delete,
                        target: "fs:&marker_path".into(),
                        reversible: Reversibility::No,
                        timing: Timing {
                            when: trans_state::schema::TimingPhase::Immediate,
                            delay: None,
                            cancellable_by: None,
                            atomicity: Some(Atomicity::NonTransactionalSideEffect),
                            on_cancel: None,
                        },
                        evidence: vec!["src-tauri/src/bootstrap.rs:549".into()],
                        scope: Scope::Single,
                        detail: Some("remove_file(&marker_path)".into()),
                        expires: None,
                    },
                    Effect {
                        op: EffectOp::Create,
                        target: "fs:&marker_path".into(),
                        reversible: Reversibility::Yes,
                        timing: Timing::immediate(),
                        evidence: vec!["src-tauri/src/bootstrap.rs:554".into()],
                        scope: Scope::Single,
                        detail: Some("rename(&tmp_path, &marker_path)".into()),
                        expires: None,
                    },
                ],
                outcome: Outcome::Mutated,
                evidence: vec!["src-tauri/src/bootstrap.rs:554".into()],
                next_actions: vec![],
                blocks_on_stdin: None,
            }],
            unknown_count: 0,
        }],
        not_mapped: vec![],
    };

    let report = audit_library(&lib);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "TLIB002" && f.severity == AuditSeverity::High),
        "expected TLIB002 High finding, got: {:?}",
        report.findings
    );
}

#[test]
fn shell_posix_skips_heredocs_parses_systemctl_user_and_exec_guards() {
    let dir = make_temp_dir("shell_fixes");
    let _guard = TempDirGuard(dir.clone());

    fs::write(
        dir.join("verify.sh"),
        r#"#!/usr/bin/env bash
set -eu
if [ ! -x /usr/bin/python3 ]; then
  exit 1
fi
python3 - <<'PY'
assert 12 >= 11
assert 20 > 10
PY
systemctl --user daemon-reload
systemctl --user enable --now forgejo-sync.timer
systemctl --user is-active forgejo-sync.timer
systemctl --user list-timers
"#,
    )
    .unwrap();

    let reg = FrontendRegistry::default();
    let lib = extract_repo_with_registry(&reg, &dir, Some("shell-posix"), Some("shell-fixes"))
        .expect("extract shell-fixes");

    let act = lib
        .actions
        .iter()
        .find(|a| a.action == "shell.verify")
        .expect("missing shell.verify");

    for b in &act.branches {
        for g in &b.guards {
            assert_ne!(
                g.predicate, "UNKNOWN_CONDITION",
                "unexpected UNKNOWN_CONDITION: {:?}",
                g
            );
        }
        for e in &b.effects {
            assert_ne!(
                e.op,
                EffectOp::UnknownEffect,
                "unexpected UNKNOWN_EFFECT: {:?}",
                e
            );
            assert!(
                !e.target.contains("=11") && !e.target.contains("10"),
                "heredoc body leaked into shell effects: {:?}",
                e
            );
        }
    }

    let report = audit_library(&lib);
    assert_eq!(
        report.summary.high, 0,
        "expected 0 high findings on clean script, got: {:?}",
        report.findings
    );
}
