//! Stress tests for `CCliFrontend` against real upstream C codebases:
//! - `/home/omar/workspace/transition-lib/repos/FFmpeg`
//! - `/home/omar/workspace/transition-lib/repos/coreutils`

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::json;
use tlib::cli_bind::before_command;
use tlib::compose::ServiceIndex;
use tlib::frontend::LanguageFrontend;
use tlib::frontends::c_cli::CCliFrontend;
use tlib::schema::{
    Atomicity, ConditionGuard, EffectOp, MappingStatus, Outcome, Reversibility, Scope,
    TransitionLibrary,
};
use tlib::vocab::validate_predicate;
use tlib::walker::compile_library;
use tlib::yaml::to_canonical_yaml;

const FFMPEG_REPO: &str = "/home/omar/workspace/transition-lib/repos/FFmpeg";
const COREUTILS_REPO: &str = "/home/omar/workspace/transition-lib/repos/coreutils";

fn compile_real(root: &Path, app: &str) -> TransitionLibrary {
    let fe = CCliFrontend;
    assert!(fe.supports(root), "c-cli should support {}", root.display());
    let ir = fe.lower(root).expect("c-cli lowering succeeds");
    compile_library(&ir, app, "real-repo", vec![fe.id().to_string()])
}

fn assert_all_guards_valid(lib: &TransitionLibrary) {
    for action in &lib.actions {
        for br in &action.branches {
            for g in &br.guards {
                assert!(
                    validate_predicate(&g.predicate, &g.value),
                    "invalid guard in {}:{} -> {} = {}",
                    action.action,
                    br.id,
                    g.predicate,
                    g.value
                );
            }
        }
    }
}

fn has_guard(guards: &[ConditionGuard], pred: &str, val: serde_json::Value) -> bool {
    guards.iter().any(|g| g.predicate == pred && g.value == val)
}

#[test]
fn real_ffmpeg_extracts_clean_options_overwrite_stream_and_before_command() {
    let root = Path::new(FFMPEG_REPO);
    assert!(root.is_dir(), "missing FFmpeg repo at {FFMPEG_REPO}");

    let lib = compile_real(root, "ffmpeg");
    assert_all_guards_valid(&lib);

    let ffmpeg = lib
        .actions
        .iter()
        .find(|a| a.action == "cli.ffmpeg")
        .expect("cli.ffmpeg action present");
    assert_eq!(ffmpeg.status, MappingStatus::Mapped);
    assert_eq!(ffmpeg.unknown_count, 0);

    let trig = &ffmpeg.triggers[0];
    assert_eq!(trig.selector, "ffmpeg");
    let label = trig.label.as_deref().expect("cli.ffmpeg trigger label");
    for expected in ["-y", "-n", "-nostdin", "-stdin", "-f", "-i"] {
        assert!(
            label.contains(expected),
            "cli.ffmpeg label missing {expected}: {label}"
        );
    }
    for polluted in [
        "-alwaysontop",
        "-window_title",
        "-show_chapters",
        "-show_packets",
        "-print_format",
    ] {
        assert!(
            !label.contains(polluted),
            "cli.ffmpeg label polluted by ffplay/ffprobe flag {polluted}: {label}"
        );
    }
    assert!(
        trig.evidence.iter().any(|e| e == "fftools/ffmpeg_opt.c:1418"),
        "expected OptionGroupDef evidence, got {:?}",
        trig.evidence
    );
    assert!(
        trig.evidence.iter().any(|e| e == "fftools/ffmpeg_opt.c:1588"),
        "expected OptionDef evidence, got {:?}",
        trig.evidence
    );

    // Real write-only avio_open2 sinks & Overwrite? prompt; no AVIO_FLAG_READ false positives.
    let create_br = ffmpeg
        .branches
        .iter()
        .find(|b| has_guard(&b.guards, "os.path_exists", json!(false)))
        .expect("missing create branch");
    let create_eff = create_br
        .effects
        .iter()
        .find(|e| e.op == EffectOp::Create && e.target == "fs:<out>")
        .expect("missing CREATE fs:<out>");
    assert_eq!(
        create_eff.timing.on_cancel.as_deref(),
        Some("leaves_partial_output")
    );
    assert!(
        create_eff
            .evidence
            .iter()
            .any(|e| e == "fftools/ffmpeg_mux_init.c:3763"),
        "missing ffmpeg_mux_init.c:3763 write sink, got {:?}",
        create_eff.evidence
    );
    assert!(
        create_eff
            .evidence
            .iter()
            .any(|e| e == "fftools/ffmpeg_opt.c:1549"),
        "missing ffmpeg_opt.c:1549 write sink, got {:?}",
        create_eff.evidence
    );
    for read_only in ["fftools/cmdutils.c:1575", "fftools/ffmpeg_filter.c:477"] {
        assert!(
            !create_eff.evidence.iter().any(|e| e == read_only),
            "read-only avio_open {read_only} should be excluded from write evidence"
        );
    }

    // Prompt overwrite branch cites real Overwrite? prompt (ffmpeg_opt.c:859) and stdin flag (1692).
    assert!(
        ffmpeg.branches.iter().any(|b| {
            has_guard(&b.guards, "cli.overwrite_mode", json!("prompt"))
                && has_guard(&b.guards, "cli.stdin_tty", json!(true))
                && has_guard(&b.guards, "user.confirm_dialog", json!("accepted"))
                && b.guards
                    .iter()
                    .any(|g| g.evidence == "fftools/ffmpeg_opt.c:859")
                && b.guards
                    .iter()
                    .any(|g| g.evidence == "fftools/ffmpeg_opt.c:1692")
                && b.effects.iter().any(|e| {
                    e.op == EffectOp::Update
                        && e.target == "fs:<out>"
                        && e.reversible == Reversibility::No
                        && e.timing.on_cancel.as_deref() == Some("leaves_partial_output")
                })
        }),
        "missing real FFmpeg prompt overwrite branch"
    );

    // Stream output action present and mapped.
    let stream = lib
        .actions
        .iter()
        .find(|a| a.action == "cli.ffmpeg.stream")
        .expect("cli.ffmpeg.stream action present");
    assert_eq!(stream.status, MappingStatus::Mapped);
    assert!(stream.branches.iter().any(|b| {
        has_guard(&b.guards, "cli.output_kind", json!("stream"))
            && b.effects.iter().any(|e| {
                e.op == EffectOp::Publish
                    && e.target == "net:stream/<url>"
                    && e.reversible == Reversibility::No
                    && e.timing.on_cancel.as_deref() == Some("leaves_partial_output")
            })
    }));

    // ffplay and ffprobe stay cleanly separated from cli.ffmpeg.
    assert!(lib.actions.iter().any(|a| a.action == "cli.ffplay"));
    assert!(lib.actions.iter().any(|a| a.action == "cli.ffprobe"));

    // beforeCommand matches the REAL extracted FFmpeg manifest (not the built-in fallback).
    let mut index = ServiceIndex::new();
    index.add_library(lib.clone());
    let res = before_command(&index, "ffmpeg -y -i in.mp4 out.mp4", &BTreeMap::new(), 0);
    assert_eq!(res.matched_app.as_deref(), Some("ffmpeg"));
    assert_eq!(res.matched_action.as_deref(), Some("cli.ffmpeg"));
    assert!(res.has_irreversible);
    assert!(
        res.matching_branches.iter().any(|b| {
            b.effects.iter().any(|e| {
                e.op == EffectOp::Update
                    && e.target == "fs:out.mp4"
                    && e.reversible == Reversibility::No
                    && e.timing.atomicity == Some(Atomicity::NonTransactionalSideEffect)
                    && e.timing.on_cancel.as_deref() == Some("leaves_partial_output")
            })
        }),
        "expected UPDATE fs:out.mp4 with on_cancel=leaves_partial_output, got {:?}",
        res.matching_branches
    );

    // Determinism on real FFmpeg.
    let lib2 = compile_real(root, "ffmpeg");
    assert_eq!(to_canonical_yaml(&lib), to_canonical_yaml(&lib2));
}

#[test]
fn real_coreutils_extracts_rm_delegation_key_tools_and_is_deterministic() {
    let root = Path::new(COREUTILS_REPO);
    assert!(root.is_dir(), "missing coreutils repo at {COREUTILS_REPO}");

    let lib = compile_real(root, "coreutils");
    assert_all_guards_valid(&lib);
    assert!(
        lib.actions.len() >= 70,
        "expected >= 70 coreutils actions, got {}",
        lib.actions.len()
    );

    // cli.rm delegates unlinkat()/yesno() into src/remove.c.
    let rm = lib
        .actions
        .iter()
        .find(|a| a.action == "cli.rm")
        .expect("cli.rm action present");
    assert_eq!(rm.status, MappingStatus::Mapped);
    assert_eq!(rm.unknown_count, 0);

    let rm_label = rm.triggers[0].label.as_deref().expect("cli.rm label");
    for expected in [
        "-f",
        "-i",
        "-r",
        "-R",
        "--force",
        "--interactive",
        "--recursive",
        "--preserve-root",
    ] {
        assert!(
            rm_label.contains(expected),
            "cli.rm label missing {expected}: {rm_label}"
        );
    }
    assert!(
        !rm_label.contains("---presume-input-tty"),
        "undocumented internal test flag should be omitted: {rm_label}"
    );
    assert!(rm.branches.iter().any(|b| {
        has_guard(&b.guards, "cli.interactive", json!(true))
            && has_guard(&b.guards, "user.confirm_dialog", json!("cancelled"))
            && b.outcome == Outcome::Noop
            && b.guards.iter().any(|g| g.evidence == "src/remove.c:321")
    }));
    assert!(rm.branches.iter().any(|b| {
        has_guard(&b.guards, "cli.recursive", json!(true))
            && b.effects.iter().any(|e| {
                e.op == EffectOp::Delete
                    && e.target == "fs:<path>"
                    && e.scope == Scope::Cascade
                    && e.reversible == Reversibility::No
                    && e.evidence.iter().any(|ev| ev == "src/remove.c:394")
            })
    }));
    assert!(rm.branches.iter().any(|b| {
        has_guard(&b.guards, "cli.recursive", json!(false))
            && b.effects.iter().any(|e| {
                e.op == EffectOp::Delete
                    && e.target == "fs:<path>"
                    && e.scope == Scope::Single
                    && e.reversible == Reversibility::No
                    && e.evidence.iter().any(|ev| ev == "src/remove.c:394")
            })
    }));

    // Helper `.c` files must not appear as bogus standalone CLI actions.
    for helper_action in ["cli.remove", "cli.copy", "cli.force_link", "cli.temp_stream"] {
        assert!(
            !lib.actions.iter().any(|a| a.action == helper_action),
            "helper module {helper_action} should not be emitted as a standalone CLI action"
        );
    }

    // Key coreutils drivers are cleanly extracted and mapped with real file:line evidence.
    for (action, expected_ev) in [
        ("cli.chmod", "src/chmod.c:276"),
        ("cli.chown", "src/chown-core.c:263"),
        ("cli.dd", "src/dd.c:2507"),
        ("cli.mv", "src/mv.c:480"),
        ("cli.cp", "src/copy.c:1661"),
        ("cli.mkdir", "src/mkdir.c:147"),
        ("cli.ln", "src/ln.c:412"),
        ("cli.rmdir", "src/rmdir.c:133"),
        ("cli.unlink", "src/unlink.c:82"),
    ] {
        let act = lib
            .actions
            .iter()
            .find(|a| a.action == action)
            .unwrap_or_else(|| panic!("missing {action}"));
        assert_eq!(
            act.status,
            MappingStatus::Mapped,
            "expected {action} to be MAPPED"
        );
        let has_ev = act
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .flat_map(|e| &e.evidence)
            .any(|ev| ev == expected_ev);
        assert!(has_ev, "{action} missing expected evidence {expected_ev}");
    }

    // Determinism on real coreutils.
    let lib2 = compile_real(root, "coreutils");
    assert_eq!(to_canonical_yaml(&lib), to_canonical_yaml(&lib2));
}
