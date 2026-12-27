//! Integration tests for `trans_state::cli_bind` and auto-populated `next_actions` in `trans_state::compose`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::{Value, json};

use trans_state::cli_bind::{before_command, parse_cli_command};
use trans_state::compose::ServiceIndex;
use trans_state::schema::{
    ActionTransition, Atomicity, Branch, ConditionGuard, Effect, EffectOp, LibrarySummary,
    MappingStatus, Outcome, Reversibility, Scope, Surface, Timing, TimingPhase, TransitionLibrary,
    Trigger,
};

const MANIFESTS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/manifests");

fn load_manifest(name: &str) -> TransitionLibrary {
    let path = Path::new(MANIFESTS_DIR).join(name);
    let raw = fs::read_to_string(&path).expect("failed to read manifest");
    serde_json::from_str(&raw).expect("failed to parse manifest")
}

fn given_map(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect()
}

fn make_library(app: &str, commit: &str, actions: Vec<ActionTransition>) -> TransitionLibrary {
    let total = actions.len();
    TransitionLibrary {
        dsl_version: "0.1".into(),
        app: app.into(),
        commit: commit.into(),
        frontends: vec!["test".into()],
        summary: LibrarySummary {
            total_entry_points: total,
            total_actions: total,
            mapped_actions: actions
                .iter()
                .filter(|a| a.status == MappingStatus::Mapped)
                .count(),
            partial_actions: actions
                .iter()
                .filter(|a| a.status == MappingStatus::Partial)
                .count(),
            not_mapped_surfaces: 0,
            actions_with_irreversible_effects: 0,
            total_unknowns: 0,
        },
        source_hashes: BTreeMap::new(),
        actions,
        not_mapped: Vec::new(),
    }
}

#[test]
fn ffmpeg_force_overwrite_binds_target_and_on_cancel() {
    let index = ServiceIndex::new();
    let res = before_command(&index, "ffmpeg -y -i in.mp4 out.mp4", &BTreeMap::new(), 0);

    assert_eq!(res.binary, "ffmpeg");
    assert_eq!(res.status, MappingStatus::Partial);
    assert!(res.has_irreversible);
    assert!(!res.has_unknown);
    assert!(!res.blocks_on_stdin);
    assert_eq!(res.bound_given.get("cli.overwrite_mode"), Some(&json!("force")));
    assert_eq!(res.bound_given.get("cli.output_kind"), Some(&json!("file")));

    let overwrite = res
        .matching_branches
        .iter()
        .find(|b| b.id == "file_force_overwrite")
        .expect("expected file_force_overwrite branch");
    assert_eq!(overwrite.effects.len(), 1);
    assert_eq!(overwrite.effects[0].op, EffectOp::Update);
    assert_eq!(overwrite.effects[0].target, "fs:out.mp4");
    assert_eq!(overwrite.effects[0].reversible, Reversibility::No);
    assert_eq!(
        overwrite.effects[0].timing.atomicity,
        Some(Atomicity::NonTransactionalSideEffect)
    );
    assert_eq!(
        overwrite.effects[0].timing.on_cancel.as_deref(),
        Some("leaves_partial_output")
    );
    assert!(
        res.missing_conditions
            .iter()
            .any(|m| m.predicate == "os.path_exists"),
        "expected os.path_exists in missing_conditions when stat is unknown"
    );
}

#[test]
fn ffmpeg_never_overwrite_rejects_existing_file() {
    let index = ServiceIndex::new();
    let extra = given_map(&[("os.path_exists", json!(true))]);
    let res = before_command(&index, "ffmpeg -n -i in.mp4 out.mp4", &extra, 0);

    assert_eq!(res.matching_branches.len(), 1);
    assert_eq!(res.matching_branches[0].outcome, Outcome::Rejected);
    assert_eq!(res.matching_branches[0].effects[0].op, EffectOp::Rejected);
    assert_eq!(res.matching_branches[0].effects[0].target, "fs:out.mp4");
    assert!(!res.has_irreversible);
    assert!(!res.blocks_on_stdin);
}

#[test]
fn ffmpeg_default_prompt_blocks_on_stdin_when_output_exists() {
    let index = ServiceIndex::new();
    let extra = given_map(&[("os.path_exists", json!(true))]);
    let res = before_command(&index, "ffmpeg -i in.mp4 out.mp4", &extra, 0);

    assert!(res.blocks_on_stdin);
    assert!(res.has_irreversible);
    assert!(
        res.missing_conditions
            .iter()
            .any(|m| m.predicate == "user.confirm_dialog"),
        "expected user.confirm_dialog in missing_conditions, got {:?}",
        res.missing_conditions
    );
    let accepted = res
        .matching_branches
        .iter()
        .find(|b| b.id == "file_prompt_overwrite_accepted")
        .expect("expected accepted prompt branch");
    assert_eq!(accepted.blocks_on_stdin, Some(true));
    assert_eq!(accepted.effects[0].target, "fs:out.mp4");
    assert_eq!(
        accepted.effects[0].timing.on_cancel.as_deref(),
        Some("leaves_partial_output")
    );

    // With -nostdin, ffmpeg must NOT report blocks_on_stdin = true.
    let nostdin = before_command(&index, "ffmpeg -nostdin -i in.mp4 out.mp4", &extra, 0);
    assert!(!nostdin.blocks_on_stdin);
    assert_eq!(nostdin.bound_given.get("cli.stdin_tty"), Some(&json!(false)));
    assert_eq!(nostdin.matching_branches.len(), 1);
    assert_eq!(nostdin.matching_branches[0].outcome, Outcome::Rejected);
    assert!(!nostdin.has_irreversible);
}

#[test]
fn ffmpeg_create_new_file_when_absent_is_reversible() {
    let index = ServiceIndex::new();
    let extra = given_map(&[("os.path_exists", json!(false))]);
    let res = before_command(&index, "ffmpeg -i in.mp4 new.mp4", &extra, 0);

    assert_eq!(res.matching_branches.len(), 1);
    assert!(!res.has_irreversible);
    assert!(!res.blocks_on_stdin);
    assert_eq!(res.matching_branches[0].effects[0].op, EffectOp::Create);
    assert_eq!(res.matching_branches[0].effects[0].target, "fs:new.mp4");
    assert_eq!(res.matching_branches[0].effects[0].reversible, Reversibility::Yes);
    assert_eq!(
        res.matching_branches[0].effects[0].timing.on_cancel.as_deref(),
        Some("leaves_partial_output")
    );
}

#[test]
fn ffmpeg_null_output_is_readonly_noop() {
    let index = ServiceIndex::new();
    let res = before_command(&index, "ffmpeg -i in.mp4 -f null -", &BTreeMap::new(), 0);

    assert_eq!(res.bound_given.get("cli.output_kind"), Some(&json!("null")));
    assert_eq!(res.matching_branches.len(), 1);
    assert_eq!(res.matching_branches[0].outcome, Outcome::Noop);
    assert!(res.matching_branches[0].effects.is_empty());
    assert!(!res.has_irreversible);
    assert!(!res.blocks_on_stdin);
}

#[test]
fn ffmpeg_stream_output_publishes_with_stream_interrupted_on_cancel() {
    let index = ServiceIndex::new();
    let res = before_command(
        &index,
        "ffmpeg -i in.mp4 rtmp://live.example/app",
        &BTreeMap::new(),
        0,
    );

    assert_eq!(res.bound_given.get("cli.output_kind"), Some(&json!("stream")));
    assert_eq!(res.matching_branches.len(), 1);
    assert_eq!(res.matching_branches[0].effects[0].op, EffectOp::Publish);
    assert_eq!(
        res.matching_branches[0].effects[0].target,
        "net:stream/rtmp://live.example/app"
    );
    assert_eq!(
        res.matching_branches[0].effects[0].timing.on_cancel.as_deref(),
        Some("stream_interrupted")
    );
    assert!(!res.blocks_on_stdin);
}

#[test]
fn parse_prefixes_rm_rsync_dd_and_generic_out_flag() {
    let sudo_rm = parse_cli_command("FOO=bar sudo rm -rf /tmp/scratch");
    assert_eq!(sudo_rm.binary, "rm");
    assert_eq!(sudo_rm.derived_given.get("os.is_root"), Some(&json!(true)));
    assert_eq!(sudo_rm.derived_given.get("cli.recursive"), Some(&json!(true)));
    assert_eq!(
        sudo_rm.derived_given.get("cli.overwrite_mode"),
        Some(&json!("force"))
    );
    assert_eq!(sudo_rm.derived_given.get("cli.interactive"), Some(&json!(false)));
    assert_eq!(
        sudo_rm.bound_targets.get("<path>").map(String::as_str),
        Some("fs:/tmp/scratch")
    );

    let index = ServiceIndex::new();
    let rm_res = before_command(
        &index,
        "rm -i /tmp/important.txt",
        &given_map(&[("os.path_exists", json!(true))]),
        0,
    );
    assert!(rm_res.blocks_on_stdin);
    assert!(rm_res.has_irreversible);
    assert_eq!(
        rm_res.matching_branches[0].effects[0].target,
        "fs:/tmp/important.txt"
    );

    let rm_rf = before_command(
        &index,
        "rm -rf /tmp/scratch",
        &given_map(&[("os.path_exists", json!(true))]),
        0,
    );
    assert!(!rm_rf.blocks_on_stdin);
    assert!(rm_rf.has_irreversible);
    assert_eq!(rm_rf.matching_branches[0].effects[0].scope, Scope::Cascade);

    let rsync = parse_cli_command("rsync -avz --delete ./dist/ user@host:/srv/app");
    assert_eq!(rsync.binary, "rsync");
    assert_eq!(
        rsync.derived_given.get("cli.overwrite_mode"),
        Some(&json!("force"))
    );
    assert_eq!(rsync.derived_given.get("cli.recursive"), Some(&json!(true)));
    assert_eq!(
        rsync.bound_targets.get("<dest>").map(String::as_str),
        Some("net:ssh/user@host:/srv/app")
    );

    let dd_res = before_command(&index, "dd if=/dev/zero of=/tmp/img.bin", &BTreeMap::new(), 0);
    assert!(dd_res.has_irreversible);
    assert_eq!(dd_res.matching_branches[0].effects[0].target, "fs:/tmp/img.bin");

    let ts_cmd = parse_cli_command("trans-state extract --out foo.json");
    assert_eq!(ts_cmd.binary, "trans-state");
    assert_eq!(ts_cmd.args, vec!["extract"]);
    assert_eq!(
        ts_cmd.bound_targets.get("<out>").map(String::as_str),
        Some("fs:foo.json")
    );
}

#[test]
fn before_command_resolves_bundled_manifest_indexed_commands() {
    let mut index = ServiceIndex::new();
    index.add_library(load_manifest("ffmpeg.transitions.json"));
    index.add_library(load_manifest("trans-state.transitions.json"));

    // Bundled trans-state self-audit manifest resolves its own CLI subcommand.
    let ts_res = before_command(&index, "trans-state extract --out foo.json", &BTreeMap::new(), 0);
    assert_eq!(ts_res.matched_app.as_deref(), Some("trans-state"));
    assert_eq!(ts_res.matched_action.as_deref(), Some("cli.trans-state.extract"));
    assert!(!ts_res.blocks_on_stdin);

    // Bundled ffmpeg manifest takes precedence over built-in heuristics.
    let ffmpeg_res = before_command(&index, "ffmpeg -y -i in.mp4 out.mp4", &BTreeMap::new(), 0);
    assert_eq!(ffmpeg_res.matched_app.as_deref(), Some("ffmpeg"));
    assert_eq!(ffmpeg_res.matched_action.as_deref(), Some("cli.ffmpeg"));
    assert_ne!(ffmpeg_res.status, MappingStatus::NotMapped);
}

#[test]
fn manifest_ffmpeg_takes_precedence_and_substitutes_placeholders() {
    let ffmpeg_action = ActionTransition {
        dsl_version: "0.1".into(),
        app: "ffmpeg-src".into(),
        commit: "abc1234".into(),
        action: "cli.ffmpeg".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Cli,
            selector: "ffmpeg".into(),
            event: "exec".into(),
            evidence: vec!["fftools/ffmpeg.c:1".into()],
            role: None,
            label: Some("ffmpeg".into()),
            context: None,
        }],
        branches: vec![Branch {
            id: "prompt_overwrite".into(),
            guards: vec![
                ConditionGuard {
                    predicate: "cli.output_kind".into(),
                    value: json!("file"),
                    evidence: "fftools/ffmpeg_opt.c:10".into(),
                    raw_expr: None,
                },
                ConditionGuard {
                    predicate: "cli.overwrite_mode".into(),
                    value: json!("prompt"),
                    evidence: "fftools/ffmpeg_opt.c:11".into(),
                    raw_expr: None,
                },
                ConditionGuard {
                    predicate: "os.path_exists".into(),
                    value: json!(true),
                    evidence: "fftools/ffmpeg_opt.c:12".into(),
                    raw_expr: None,
                },
            ],
            effects: vec![Effect {
                op: EffectOp::Update,
                target: "fs:<out>".into(),
                reversible: Reversibility::No,
                timing: Timing {
                    when: TimingPhase::Immediate,
                    delay: None,
                    cancellable_by: None,
                    atomicity: Some(Atomicity::NonTransactionalSideEffect),
                    on_cancel: Some("leaves_partial_output".into()),
                },
                evidence: vec!["fftools/ffmpeg_opt.c:15".into()],
                scope: Scope::Single,
                detail: Some("manifest-driven overwrite".into()),
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: vec!["fftools/ffmpeg_opt.c:10".into()],
            next_actions: Vec::new(),
            blocks_on_stdin: Some(true),
        }],
        unknown_count: 0,
    };

    let mut index = ServiceIndex::new();
    index.add_library(make_library("ffmpeg-src", "abc1234", vec![ffmpeg_action]));

    let res = before_command(
        &index,
        "ffmpeg -i in.mp4 clip.mp4",
        &given_map(&[("os.path_exists", json!(true))]),
        0,
    );
    assert_eq!(res.matched_app.as_deref(), Some("ffmpeg-src"));
    assert_eq!(res.matched_action.as_deref(), Some("cli.ffmpeg"));
    assert_eq!(res.status, MappingStatus::Mapped);
    assert!(res.blocks_on_stdin);
    assert!(res.has_irreversible);
    assert_eq!(res.matching_branches[0].effects[0].target, "fs:clip.mp4");
}

#[test]
fn unknown_command_returns_not_mapped_and_has_unknown() {
    let index = ServiceIndex::new();

    let res = before_command(&index, "mysterytool --zap", &BTreeMap::new(), 0);
    assert_eq!(res.binary, "mysterytool");
    assert_eq!(res.matched_app, None);
    assert_eq!(res.matched_action, None);
    assert_eq!(res.status, MappingStatus::NotMapped);
    assert!(res.has_unknown);
    assert!(!res.has_irreversible);
    assert!(!res.blocks_on_stdin);
    assert!(res.matching_branches.is_empty());
}

#[test]
fn cancellable_by_populates_next_actions_and_preserves_existing() {
    let mut index = ServiceIndex::new();

    // A manifest timer effect carries cancellable_by; indexing must surface it as a next action.
    let timer = ActionTransition {
        dsl_version: "0.1".into(),
        app: "system-app".into(),
        commit: "1".into(),
        action: "os.systemd.timer.demo".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Cli,
            selector: "systemctl start demo.timer".into(),
            event: "exec".into(),
            evidence: vec!["demo.timer:1".into()],
            role: None,
            label: None,
            context: None,
        }],
        branches: vec![Branch {
            id: "run".into(),
            guards: Vec::new(),
            effects: vec![Effect {
                op: EffectOp::StateChange,
                target: "proc:systemd/demo.timer".into(),
                reversible: Reversibility::Yes,
                timing: Timing {
                    when: TimingPhase::Recurring,
                    delay: None,
                    cancellable_by: Some("systemctl stop demo.timer".into()),
                    atomicity: None,
                    on_cancel: None,
                },
                evidence: vec!["demo.timer:5".into()],
                scope: Scope::Single,
                detail: None,
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: vec!["demo.timer:5".into()],
            next_actions: Vec::new(),
            blocks_on_stdin: None,
        }],
        unknown_count: 0,
    };
    index.add_library(make_library("system-app", "1", vec![timer]));

    let timer = index
        .get_action("system-app", "os.systemd.timer.demo")
        .expect("missing demo timer");
    assert!(
        timer.branches[0]
            .next_actions
            .contains(&"systemctl stop demo.timer".to_string()),
        "expected cancellable_by command in next_actions, got {:?}",
        timer.branches[0].next_actions
    );

    // Also test resolving cancellable_by to another indexed action while preserving existing entries.
    let stop_action = ActionTransition {
        dsl_version: "0.1".into(),
        app: "job-app".into(),
        commit: "1".into(),
        action: "cli.job.cancel".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Cli,
            selector: "job cancel".into(),
            event: "exec".into(),
            evidence: vec!["job.c:10".into()],
            role: None,
            label: None,
            context: None,
        }],
        branches: vec![Branch {
            id: "cancel".into(),
            guards: Vec::new(),
            effects: Vec::new(),
            outcome: Outcome::Mutated,
            evidence: vec!["job.c:10".into()],
            next_actions: Vec::new(),
            blocks_on_stdin: None,
        }],
        unknown_count: 0,
    };
    let start_action = ActionTransition {
        dsl_version: "0.1".into(),
        app: "job-app".into(),
        commit: "1".into(),
        action: "cli.job.start".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Cli,
            selector: "job start".into(),
            event: "exec".into(),
            evidence: vec!["job.c:1".into()],
            role: None,
            label: None,
            context: None,
        }],
        branches: vec![Branch {
            id: "run".into(),
            guards: Vec::new(),
            effects: vec![Effect {
                op: EffectOp::StateChange,
                target: "proc:job/runner".into(),
                reversible: Reversibility::Yes,
                timing: Timing {
                    when: TimingPhase::Deferred,
                    delay: None,
                    cancellable_by: Some("job cancel".into()),
                    atomicity: None,
                    on_cancel: None,
                },
                evidence: vec!["job.c:5".into()],
                scope: Scope::Single,
                detail: None,
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: vec!["job.c:5".into()],
            next_actions: vec!["cli.job.status".into()],
            blocks_on_stdin: None,
        }],
        unknown_count: 0,
    };

    index.add_library(make_library("job-app", "1", vec![start_action, stop_action]));
    let started = index
        .get_action("job-app", "cli.job.start")
        .expect("missing cli.job.start");
    assert_eq!(
        started.branches[0].next_actions,
        vec!["cli.job.cancel".to_string(), "cli.job.status".to_string()]
    );
}
