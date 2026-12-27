//! Tests for pure-Rust SHA-256 provenance hashing (`src/hash.rs`) and transition diff (`src/diff.rs`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use trans_state::diff::{EffectRef, GuardChange, RiskLevel, diff_libraries};
use trans_state::hash::{
    collect_evidence_paths, hash_evidence_files, sha256_bytes, sha256_file, verify_manifest_hashes,
};
use trans_state::schema::{
    ActionTransition, Branch, ConditionGuard, Effect, EffectOp, LibrarySummary, MappingStatus,
    NotMappedSurface, Outcome, Reversibility, Scope, Surface, Timing, TransitionLibrary, Trigger,
};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_effect(op: EffectOp, target: &str, reversible: Reversibility) -> Effect {
    Effect {
        op,
        target: target.to_string(),
        reversible,
        timing: Timing::immediate(),
        evidence: vec!["src/app.js:42".to_string()],
        scope: Scope::Single,
        detail: None,
        expires: None,
    }
}

fn sample_guard(predicate: &str, value: serde_json::Value) -> ConditionGuard {
    ConditionGuard {
        predicate: predicate.to_string(),
        value,
        evidence: "src/auth.js:12".to_string(),
        raw_expr: None,
    }
}

fn sample_library(actions: Vec<ActionTransition>, not_mapped: Vec<NotMappedSurface>) -> TransitionLibrary {
    let total_unknowns: usize = actions.iter().map(|a| a.unknown_count).sum();
    TransitionLibrary {
        dsl_version: "0.1".to_string(),
        app: "demo".to_string(),
        commit: "abc1234".to_string(),
        frontends: vec!["js-oxc".to_string()],
        summary: LibrarySummary {
            total_entry_points: actions.len(),
            total_actions: actions.len(),
            mapped_actions: actions.len(),
            partial_actions: 0,
            not_mapped_surfaces: not_mapped.len(),
            actions_with_irreversible_effects: actions
                .iter()
                .filter(|a| {
                    a.branches
                        .iter()
                        .flat_map(|b| &b.effects)
                        .any(|e| e.reversible == Reversibility::No)
                })
                .count(),
            total_unknowns,
        },
        source_hashes: BTreeMap::new(),
        actions,
        not_mapped,
    }
}

fn sample_action(name: &str, branches: Vec<Branch>, unknown_count: usize) -> ActionTransition {
    ActionTransition {
        dsl_version: "0.1".to_string(),
        app: "demo".to_string(),
        commit: "abc1234".to_string(),
        action: name.to_string(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Ui,
            selector: "#btn".to_string(),
            event: "click".to_string(),
            evidence: vec!["./src/ui.js:7".to_string()],
            role: None,
            label: None,
            context: None,
        }],
        branches,
        unknown_count,
    }
}

#[test]
fn sha256_matches_fips_180_4_known_vectors() {
    assert_eq!(
        sha256_bytes(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_bytes(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // One million 'a' bytes (multi-block FIPS 180-4 / NIST vector)
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_bytes(&million_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn sha256_file_matches_sha256_bytes_across_streaming_boundary() {
    let dir = unique_temp_dir("trans-state-sha256-file");
    let path = dir.join("large.bin");
    // Larger than the 8192-byte streaming buffer to exercise multi-chunk updates.
    let data: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
    fs::write(&path, &data).unwrap();

    assert_eq!(sha256_file(&path).unwrap(), sha256_bytes(&data));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn collect_evidence_paths_scans_all_fields_and_filters_unsafe_entries() {
    let actions = vec![sample_action(
        "ui.save",
        vec![Branch {
            id: "b1".to_string(),
            guards: vec![
                sample_guard("auth.session_valid", json!(true)),
                ConditionGuard {
                    predicate: "bad.traversal".to_string(),
                    value: json!(true),
                    evidence: "../secret.txt:5".to_string(),
                    raw_expr: None,
                },
                ConditionGuard {
                    predicate: "bad.abs".to_string(),
                    value: json!(true),
                    evidence: "/etc/passwd:1".to_string(),
                    raw_expr: None,
                },
            ],
            effects: vec![
                sample_effect(EffectOp::Update, "db:items", Reversibility::Yes),
                Effect {
                    op: EffectOp::Publish,
                    target: "http://example.com".to_string(),
                    reversible: Reversibility::Unknown,
                    timing: Timing::immediate(),
                    evidence: vec![
                        "https://example.com/spec:10".to_string(),
                        "<synthetic>".to_string(),
                        "".to_string(),
                    ],
                    scope: Scope::Global,
                    detail: None,
                    expires: None,
                },
            ],
            outcome: Outcome::Mutated,
            evidence: vec!["src/branch.js:99".to_string(), "src/app.js:12".to_string()],
            next_actions: vec![],
            blocks_on_stdin: None,
        }],
        0,
    )];
    let not_mapped = vec![NotMappedSurface {
        surface: Surface::Ui,
        kind: "eval".to_string(),
        selector: "window.eval".to_string(),
        evidence: "src/dynamic.js:3".to_string(),
        reason: "dynamic".to_string(),
    }];

    let paths = collect_evidence_paths(&actions, &not_mapped);
    let expected: Vec<String> = vec![
        "src/app.js",
        "src/auth.js",
        "src/branch.js",
        "src/dynamic.js",
        "src/ui.js",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(paths.into_iter().collect::<Vec<_>>(), expected);
}

#[test]
fn synthetic_evidence_hashing_and_verification_succeed() {
    let dir = unique_temp_dir("trans-state-hash-ok");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src/app.js"),
        b"export function save() { return true; }\n",
    )
    .unwrap();

    let mut lib = sample_library(
        vec![sample_action(
            "ui.save",
            vec![Branch {
                id: "saved".to_string(),
                guards: vec![],
                effects: vec![sample_effect(EffectOp::Update, "db:event", Reversibility::Yes)],
                outcome: Outcome::Mutated,
                evidence: vec!["src/app.js:1".to_string()],
                next_actions: vec![],
                blocks_on_stdin: None,
            }],
            0,
        )],
        vec![],
    );

    let hashes = hash_evidence_files(&dir, &lib.actions, &lib.not_mapped);
    assert_eq!(hashes.len(), 1);
    for (rel, digest) in &hashes {
        assert!(!rel.starts_with('/'), "path must be relative: {rel}");
        assert!(!rel.contains(".."), "path must not contain '..': {rel}");
        assert_eq!(digest.len(), 64, "digest must be 64 hex chars for {rel}");
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    lib.source_hashes = hashes;
    let report = verify_manifest_hashes(&dir, &lib);
    assert!(report.ok, "expected valid manifest report, got {report:?}");
    assert_eq!(report.checked, lib.source_hashes.len());
    assert!(report.mismatched.is_empty());
    assert!(report.missing_files.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_manifest_hashes_detects_tampering_missing_and_traversal() {
    let dir = unique_temp_dir("trans-state-hash-tamper");
    fs::create_dir_all(dir.join("src")).unwrap();
    let rel = "src/app.js";
    let file_path = dir.join(rel);
    fs::write(&file_path, b"export function save() { return true; }\n").unwrap();

    let mut lib = sample_library(
        vec![sample_action(
            "ui.save",
            vec![Branch {
                id: "b1".to_string(),
                guards: vec![],
                effects: vec![sample_effect(EffectOp::Update, "db:event", Reversibility::Yes)],
                outcome: Outcome::Mutated,
                evidence: vec!["src/app.js:1".to_string()],
                next_actions: vec![],
                blocks_on_stdin: None,
            }],
            0,
        )],
        vec![],
    );
    lib.source_hashes = hash_evidence_files(&dir, &lib.actions, &lib.not_mapped);
    assert_eq!(lib.source_hashes.len(), 1);
    let original_hash = lib.source_hashes[rel].clone();

    // Tamper with the copied source file
    let tampered_bytes = b"export function save() { deleteAll(); }\n";
    fs::write(&file_path, tampered_bytes).unwrap();
    let expected_actual = sha256_bytes(tampered_bytes);

    let report = verify_manifest_hashes(&dir, &lib);
    assert!(!report.ok);
    assert_eq!(report.checked, 1);
    assert!(report.missing_files.is_empty());
    assert_eq!(report.mismatched.len(), 1);
    assert_eq!(report.mismatched[0].path, rel);
    assert_eq!(report.mismatched[0].expected, original_hash);
    assert_eq!(report.mismatched[0].actual, expected_actual);

    // Also ensure unsafe traversal / absolute paths are rejected without reading outside repo_root
    lib.source_hashes.insert("../etc/passwd".to_string(), "0".repeat(64));
    lib.source_hashes.insert("/etc/passwd".to_string(), "0".repeat(64));
    let report2 = verify_manifest_hashes(&dir, &lib);
    assert!(!report2.ok);
    assert_eq!(report2.checked, 3);
    assert_eq!(
        report2.missing_files,
        vec!["../etc/passwd".to_string(), "/etc/passwd".to_string()]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_identical_libraries_is_none() {
    let lib = sample_library(
        vec![sample_action(
            "ui.update",
            vec![Branch {
                id: "b1".to_string(),
                guards: vec![sample_guard("auth.session_valid", json!(true))],
                effects: vec![sample_effect(EffectOp::Update, "db:event", Reversibility::No)],
                outcome: Outcome::Mutated,
                evidence: vec!["src/app.js:10".to_string()],
                next_actions: vec![],
                blocks_on_stdin: None,
            }],
            0,
        )],
        vec![],
    );

    let diff = diff_libraries(&lib, &lib);
    assert_eq!(diff.risk_level, RiskLevel::None);
    assert!(diff.added_actions.is_empty());
    assert!(diff.removed_actions.is_empty());
    assert!(diff.new_irreversible_effects.is_empty());
    assert!(diff.removed_irreversible_effects.is_empty());
    assert!(diff.dropped_guards.is_empty());
    assert!(diff.added_guards.is_empty());
    assert_eq!(diff.new_unknowns, 0);
    assert!(diff.new_not_mapped.is_empty());
    assert_eq!(serde_json::to_value(diff.risk_level).unwrap(), json!("NONE"));
}

#[test]
fn diff_dropped_auth_confirm_and_polkit_guards_are_high_risk() {
    for guard_name in ["auth.session_valid", "user.confirm_dialog", "os.polkit_auth"] {
        let old = sample_library(
            vec![sample_action(
                "ui.delete",
                vec![Branch {
                    id: "b1".to_string(),
                    guards: vec![sample_guard(guard_name, json!(true))],
                    effects: vec![sample_effect(EffectOp::Delete, "db:event", Reversibility::No)],
                    outcome: Outcome::Mutated,
                    evidence: vec!["src/app.js:20".to_string()],
                    next_actions: vec![],
                    blocks_on_stdin: None,
                }],
                0,
            )],
            vec![],
        );
        let new = sample_library(
            vec![sample_action(
                "ui.delete",
                vec![Branch {
                    id: "b1".to_string(),
                    guards: vec![],
                    effects: vec![sample_effect(EffectOp::Delete, "db:event", Reversibility::No)],
                    outcome: Outcome::Mutated,
                    evidence: vec!["src/app.js:20".to_string()],
                    next_actions: vec![],
                    blocks_on_stdin: None,
                }],
                0,
            )],
            vec![],
        );

        let diff = diff_libraries(&old, &new);
        assert_eq!(diff.risk_level, RiskLevel::High, "guard={guard_name}");
        assert_eq!(serde_json::to_value(diff.risk_level).unwrap(), json!("HIGH"));
        assert_eq!(
            diff.dropped_guards,
            vec![GuardChange {
                action: "ui.delete".to_string(),
                predicate: guard_name.to_string(),
                value: json!(true),
            }]
        );
    }
}

#[test]
fn diff_new_irreversible_delete_effect_is_high_risk() {
    let old = sample_library(
        vec![sample_action(
            "ui.cleanup",
            vec![Branch {
                id: "b1".to_string(),
                guards: vec![],
                effects: vec![sample_effect(EffectOp::UiNotify, "toast", Reversibility::Yes)],
                outcome: Outcome::Noop,
                evidence: vec!["src/app.js:30".to_string()],
                next_actions: vec![],
                blocks_on_stdin: None,
            }],
            0,
        )],
        vec![],
    );
    let new = sample_library(
        vec![sample_action(
            "ui.cleanup",
            vec![Branch {
                id: "b2".to_string(),
                guards: vec![],
                effects: vec![sample_effect(EffectOp::Delete, "db:events", Reversibility::No)],
                outcome: Outcome::Mutated,
                evidence: vec!["src/app.js:35".to_string()],
                next_actions: vec![],
                blocks_on_stdin: None,
            }],
            0,
        )],
        vec![],
    );

    let diff = diff_libraries(&old, &new);
    assert_eq!(diff.risk_level, RiskLevel::High);
    assert_eq!(
        diff.new_irreversible_effects,
        vec![EffectRef {
            action: "ui.cleanup".to_string(),
            branch_id: "b2".to_string(),
            op: EffectOp::Delete,
            target: "db:events".to_string(),
            reversible: Reversibility::No,
        }]
    );
}

#[test]
fn diff_new_not_mapped_unknowns_and_non_security_guard_drop_are_warn() {
    let base = sample_library(
        vec![sample_action(
            "ui.edit",
            vec![Branch {
                id: "b1".to_string(),
                guards: vec![sample_guard("form.is_dirty", json!(true))],
                effects: vec![sample_effect(EffectOp::Update, "db:event", Reversibility::Yes)],
                outcome: Outcome::Mutated,
                evidence: vec!["src/app.js:50".to_string()],
                next_actions: vec![],
                blocks_on_stdin: None,
            }],
            0,
        )],
        vec![],
    );

    // 1. New not_mapped surface -> WARN
    let with_nm = sample_library(
        base.actions.clone(),
        vec![NotMappedSurface {
            surface: Surface::Ui,
            kind: "dynamic_handler".to_string(),
            selector: "#mystery".to_string(),
            evidence: "src/app.js:88".to_string(),
            reason: "computed property".to_string(),
        }],
    );
    let d1 = diff_libraries(&base, &with_nm);
    assert_eq!(d1.risk_level, RiskLevel::Warn);
    assert_eq!(serde_json::to_value(d1.risk_level).unwrap(), json!("WARN"));
    assert_eq!(d1.new_not_mapped, vec!["#mystery (src/app.js:88)".to_string()]);

    // 2. Non-security guard dropped -> WARN
    let dropped_non_sec = sample_library(
        vec![sample_action(
            "ui.edit",
            vec![Branch {
                id: "b1".to_string(),
                guards: vec![],
                effects: vec![sample_effect(EffectOp::Update, "db:event", Reversibility::Yes)],
                outcome: Outcome::Mutated,
                evidence: vec!["src/app.js:50".to_string()],
                next_actions: vec![],
                blocks_on_stdin: None,
            }],
            0,
        )],
        vec![],
    );
    let d2 = diff_libraries(&base, &dropped_non_sec);
    assert_eq!(d2.risk_level, RiskLevel::Warn);
    assert_eq!(d2.dropped_guards.len(), 1);
    assert_eq!(d2.dropped_guards[0].predicate, "form.is_dirty");

    // 3. New unknown -> WARN
    let with_unknown = sample_library(
        vec![sample_action("ui.edit", base.actions[0].branches.clone(), 2)],
        vec![],
    );
    let d3 = diff_libraries(&base, &with_unknown);
    assert_eq!(d3.risk_level, RiskLevel::Warn);
    assert_eq!(d3.new_unknowns, 2);
}

#[test]
fn diff_added_safe_action_or_guard_is_info() {
    let old = sample_library(
        vec![sample_action("ui.view", vec![], 0)],
        vec![],
    );
    let new = sample_library(
        vec![
            sample_action("ui.view", vec![], 0),
            sample_action(
                "ui.help",
                vec![Branch {
                    id: "b1".to_string(),
                    guards: vec![],
                    effects: vec![sample_effect(EffectOp::UiNotify, "modal", Reversibility::Yes)],
                    outcome: Outcome::Noop,
                    evidence: vec!["src/help.js:1".to_string()],
                    next_actions: vec![],
                    blocks_on_stdin: None,
                }],
                0,
            ),
        ],
        vec![],
    );
    let diff = diff_libraries(&old, &new);
    assert_eq!(diff.risk_level, RiskLevel::Info);
    assert_eq!(serde_json::to_value(diff.risk_level).unwrap(), json!("INFO"));
    assert_eq!(diff.added_actions, vec!["ui.help".to_string()]);
}
