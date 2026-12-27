use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use trans_state::frontend::LanguageFrontend;
use trans_state::frontends::c_cli::CCliFrontend;
use trans_state::schema::{
    Atomicity, EffectOp, MappingStatus, Outcome, Reversibility, Scope, Surface, TransitionLibrary,
};
use trans_state::vocab::validate_predicate;
use trans_state::walker::compile_library;
use trans_state::yaml::to_canonical_yaml;

static NEXT_TMP_ID: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "trans_state_c_cli_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write fixture file");
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn compile_c_cli(root: &Path, app: &str) -> TransitionLibrary {
    let fe = CCliFrontend;
    let ir = fe.lower(root).expect("c-cli lowering succeeds");
    compile_library(&ir, app, "testsha", vec![fe.id().to_string()])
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

fn has_guard(guards: &[trans_state::schema::ConditionGuard], pred: &str, val: serde_json::Value) -> bool {
    guards.iter().any(|g| g.predicate == pred && g.value == val)
}

#[test]
fn ffmpeg_fixture_extracts_options_overwrite_branches_stream_and_exact_lines() {
    let tmp = TempDir::new("ffmpeg");
    // Line numbers in comments below are deliberate to verify comment preservation.
    tmp.write(
        "fftools/ffmpeg_opt.c",
        "\
/* FFmpeg option table excerpt
 * multi-line header comment
 */
const OptionDef options[] = {
    { \"y\", OPT_BOOL, { &file_overwrite }, \"overwrite output files\" },
    { \"n\", OPT_BOOL, { &no_file_overwrite }, \"never overwrite output files\" },
    { \"nostdin\", OPT_BOOL | OPT_EXPERT, { &stdin_interaction }, \"disable interaction on stdin\" },
    { \"f\", HAS_ARG | OPT_STRING, { .off = 0 }, \"force format\", \"fmt\" },
    { NULL, },
};
",
    );
    tmp.write(
        "fftools/ffmpeg_mux_init.c",
        "\
#include <stdio.h>
#include <unistd.h>

// Fake commented-out unlink(\"nope\"); should not fire
int open_output(const char *filename, AVIOContext **pb) {
    if (file_exists(filename) && !file_overwrite) {
        if (no_file_overwrite)
            return -1;
        if (!stdin_interaction || !isatty(0))
            return -1;
        fprintf(stderr, \"File '%s' already exists. Overwrite? [y/N] \", filename);
        char buf[16];
        if (!fgets(buf, sizeof(buf), stdin) || buf[0] != 'y')
            return -1;
    }
    const char *proto = \"rtmp://example.com/live/stream\";
    (void)proto;
    return avio_open2(pb, filename, AVIO_FLAG_WRITE, NULL, NULL);
}
",
    );

    let fe = CCliFrontend;
    assert!(fe.supports(tmp.path()));

    let lib = compile_c_cli(tmp.path(), "ffmpeg");
    assert_all_guards_valid(&lib);

    let main_act = lib
        .actions
        .iter()
        .find(|a| a.action == "cli.ffmpeg")
        .expect("cli.ffmpeg action present");
    assert_eq!(main_act.status, MappingStatus::Mapped);
    assert_eq!(main_act.unknown_count, 0);

    let trig = &main_act.triggers[0];
    assert_eq!(trig.surface, Surface::Cli);
    assert_eq!(trig.selector, "ffmpeg");
    assert_eq!(trig.event, "exec");
    assert_eq!(trig.role.as_deref(), Some("c_cli_binary"));
    let label = trig.label.as_deref().expect("trigger label present");
    for expected in ["-y", "-n", "-nostdin", "-f"] {
        assert!(label.contains(expected), "label missing {expected}: {label}");
    }
    assert!(
        trig.evidence.iter().any(|e| e == "fftools/ffmpeg_opt.c:4"),
        "expected OptionDef table line evidence, got {:?}",
        trig.evidence
    );

    // 1. cli.output_kind == "null" -> noop
    assert!(
        main_act.branches.iter().any(|b| {
            has_guard(&b.guards, "cli.output_kind", json!("null"))
                && b.outcome == Outcome::Noop
                && b.effects.is_empty()
        }),
        "missing null-output noop branch"
    );

    // 2. os.path_exists == false -> CREATE fs:<out> with on_cancel: leaves_partial_output
    let create_br = main_act
        .branches
        .iter()
        .find(|b| has_guard(&b.guards, "os.path_exists", json!(false)))
        .expect("missing create branch");
    assert!(create_br.effects.iter().any(|e| {
        e.op == EffectOp::Create
            && e.target == "fs:<out>"
            && e.timing.on_cancel.as_deref() == Some("leaves_partial_output")
            && e.evidence.iter().any(|ev| ev == "fftools/ffmpeg_mux_init.c:18")
    }));

    // 3. cli.overwrite_mode == "never" + os.path_exists == true -> REJECTED
    assert!(
        main_act.branches.iter().any(|b| {
            has_guard(&b.guards, "cli.overwrite_mode", json!("never"))
                && has_guard(&b.guards, "os.path_exists", json!(true))
                && b.outcome == Outcome::Rejected
                && b.effects.iter().any(|e| e.op == EffectOp::Rejected)
        }),
        "missing overwrite=never rejected branch"
    );

    // 4. cli.overwrite_mode == "prompt" + os.path_exists == true + non-TTY -> noop
    assert!(
        main_act.branches.iter().any(|b| {
            has_guard(&b.guards, "cli.overwrite_mode", json!("prompt"))
                && has_guard(&b.guards, "os.path_exists", json!(true))
                && has_guard(&b.guards, "cli.stdin_tty", json!(false))
                && b.outcome == Outcome::Noop
        }),
        "missing non-TTY prompt noop branch"
    );

    // 5. cli.overwrite_mode == "prompt" + os.path_exists == true + cancelled -> noop
    assert!(
        main_act.branches.iter().any(|b| {
            has_guard(&b.guards, "cli.overwrite_mode", json!("prompt"))
                && has_guard(&b.guards, "os.path_exists", json!(true))
                && has_guard(&b.guards, "user.confirm_dialog", json!("cancelled"))
                && b.outcome == Outcome::Noop
        }),
        "missing prompt cancelled noop branch"
    );

    // 6. cli.overwrite_mode == "prompt" + os.path_exists == true + accepted -> UPDATE fs:<out>
    assert!(
        main_act.branches.iter().any(|b| {
            has_guard(&b.guards, "cli.overwrite_mode", json!("prompt"))
                && has_guard(&b.guards, "os.path_exists", json!(true))
                && has_guard(&b.guards, "user.confirm_dialog", json!("accepted"))
                && b.effects.iter().any(|e| {
                    e.op == EffectOp::Update
                        && e.target == "fs:<out>"
                        && e.reversible == Reversibility::No
                        && e.timing.atomicity == Some(Atomicity::NonTransactionalSideEffect)
                        && e.timing.on_cancel.as_deref() == Some("leaves_partial_output")
                        && e.evidence.iter().any(|ev| ev == "fftools/ffmpeg_mux_init.c:11")
                        && e.evidence.iter().any(|ev| ev == "fftools/ffmpeg_mux_init.c:18")
                })
        }),
        "missing prompt accepted overwrite branch"
    );

    // 7. cli.overwrite_mode == "force" + os.path_exists == true -> silent irreversible UPDATE fs:<out>
    assert!(
        main_act.branches.iter().any(|b| {
            has_guard(&b.guards, "cli.overwrite_mode", json!("force"))
                && has_guard(&b.guards, "os.path_exists", json!(true))
                && b.effects.iter().any(|e| {
                    e.op == EffectOp::Update
                        && e.target == "fs:<out>"
                        && e.reversible == Reversibility::No
                        && e.timing.atomicity == Some(Atomicity::NonTransactionalSideEffect)
                        && e.timing.on_cancel.as_deref() == Some("leaves_partial_output")
                })
        }),
        "missing overwrite=force branch"
    );

    // 8. Stream publish action via avio_open2 / rtmp://
    let stream_act = lib
        .actions
        .iter()
        .find(|a| a.action == "cli.ffmpeg.stream")
        .expect("cli.ffmpeg.stream action present");
    assert!(stream_act.branches.iter().any(|b| {
        has_guard(&b.guards, "cli.output_kind", json!("stream"))
            && b.effects.iter().any(|e| {
                e.op == EffectOp::Publish
                    && e.target == "net:stream/<url>"
                    && e.reversible == Reversibility::No
                    && e.timing.on_cancel.as_deref() == Some("leaves_partial_output")
            })
    }));

    // Ensure no phantom delete from commented-out unlink("nope")
    assert!(
        !lib.actions
            .iter()
            .flat_map(|a| &a.branches)
            .flat_map(|b| &b.effects)
            .any(|e| e.op == EffectOp::Delete),
        "commented-out unlink must not emit Delete"
    );
}

#[test]
fn gnu_coreutils_rm_fixture_extracts_longopts_getopt_prompt_and_cascade_delete() {
    let tmp = TempDir::new("rm");
    tmp.write(
        "src/rm.c",
        "\
#include <getopt.h>
#include <unistd.h>

static struct option const longopts[] = {
    {\"force\", no_argument, NULL, 'f'},
    {\"interactive\", optional_argument, NULL, 'i'},
    {\"recursive\", no_argument, NULL, 'r'},
    {NULL, 0, NULL, 0}
};

int main(int argc, char **argv) {
    int c;
    while ((c = getopt_long(argc, argv, \"+fiRr\", longopts, NULL)) != -1) {
        (void)c;
    }
    if (!yesno())
        return 0;
    return unlinkat(AT_FDCWD, argv[optind], 0);
}
",
    );

    let fe = CCliFrontend;
    assert!(fe.supports(tmp.path()));

    let lib = compile_c_cli(tmp.path(), "coreutils");
    assert_all_guards_valid(&lib);

    let rm_act = lib
        .actions
        .iter()
        .find(|a| a.action == "cli.rm")
        .expect("cli.rm action present");
    assert_eq!(rm_act.status, MappingStatus::Mapped);
    assert_eq!(rm_act.unknown_count, 0);

    let trig = &rm_act.triggers[0];
    assert_eq!(trig.selector, "rm");
    let label = trig.label.as_deref().expect("label present");
    for expected in ["-f", "-i", "-r", "-R", "--force", "--interactive", "--recursive"] {
        assert!(label.contains(expected), "label missing {expected}: {label}");
    }
    assert!(trig.evidence.iter().any(|e| e == "src/rm.c:4"));
    assert!(trig.evidence.iter().any(|e| e == "src/rm.c:13"));

    // Interactive cancelled -> noop
    assert!(rm_act.branches.iter().any(|b| {
        has_guard(&b.guards, "cli.interactive", json!(true))
            && has_guard(&b.guards, "user.confirm_dialog", json!("cancelled"))
            && b.outcome == Outcome::Noop
    }));

    // Recursive true -> DELETE fs:<path> (Cascade, No)
    assert!(rm_act.branches.iter().any(|b| {
        has_guard(&b.guards, "cli.recursive", json!(true))
            && b.effects.iter().any(|e| {
                e.op == EffectOp::Delete
                    && e.target == "fs:<path>"
                    && e.scope == Scope::Cascade
                    && e.reversible == Reversibility::No
                    && e.evidence.iter().any(|ev| ev == "src/rm.c:18")
            })
    }));

    // Recursive false -> DELETE fs:<path> (Single, No)
    assert!(rm_act.branches.iter().any(|b| {
        has_guard(&b.guards, "cli.recursive", json!(false))
            && b.effects.iter().any(|e| {
                e.op == EffectOp::Delete
                    && e.target == "fs:<path>"
                    && e.scope == Scope::Single
                    && e.reversible == Reversibility::No
                    && e.evidence.iter().any(|ev| ev == "src/rm.c:18")
            })
    }));
}

#[test]
fn dynamic_system_call_emits_unknown_effect_with_exact_evidence() {
    let tmp = TempDir::new("system");
    tmp.write(
        "src/runner.c",
        "\
#include <stdlib.h>

int main(int argc, char **argv) {
    const char *user_cmd = argc > 1 ? argv[1] : \"true\";
    return system(user_cmd);
}
",
    );

    let lib = compile_c_cli(tmp.path(), "runner");
    assert_all_guards_valid(&lib);

    let act = lib
        .actions
        .iter()
        .find(|a| a.action == "cli.runner")
        .expect("cli.runner action present");
    assert_eq!(act.status, MappingStatus::Partial);
    assert!(act.unknown_count >= 1);

    let unk = act
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .find(|e| e.op == EffectOp::UnknownEffect)
        .expect("UNKNOWN_EFFECT must be emitted for system()");
    assert_eq!(unk.target, "proc:exec/dynamic");
    assert_eq!(unk.reversible, Reversibility::Unknown);
    assert_eq!(unk.scope, Scope::Unknown);
    assert!(
        unk.evidence.iter().any(|e| e == "src/runner.c:5"),
        "expected exact line src/runner.c:5, got {:?}",
        unk.evidence
    );
    assert!(
        unk.detail.as_deref().is_some_and(|d| d.contains("system(")),
        "expected detail mentioning system(, got {:?}",
        unk.detail
    );
}

#[test]
fn commented_out_cli_signatures_do_not_trigger_supports() {
    let tmp = TempDir::new("comments_only");
    tmp.write(
        "src/lib.c",
        "\
// OptionDef fake[] = { { \"y\", } };
/*
 * struct option longopts[] = { { \"force\", 0, NULL, 'f' } };
 * getopt_long(argc, argv, \"fi\", longopts, NULL);
 */
int add(int a, int b) {
    const char *msg = \"getopt(argc, argv, \\\"x\\\")\";
    (void)msg;
    return a + b;
}
",
    );
    let fe = CCliFrontend;
    assert!(!fe.supports(tmp.path()));
}

#[test]
fn posix_write_rename_chmod_and_readonly_open_distinguished() {
    let tmp = TempDir::new("posix_sinks");
    tmp.write(
        "src/tool.c",
        "\
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/stat.h>

int main(int argc, char **argv) {
    int c;
    while ((c = getopt(argc, argv, \"o:\")) != -1) {}
    FILE *r = fopen(\"in.txt\", \"rb\");
    (void)r;
    int rfd = open(\"in.txt\", O_RDONLY);
    (void)rfd;
    FILE *w = fopen(\"out.txt\", \"wb\");
    (void)w;
    rename(\"tmp\", \"dest\");
    chmod(\"dest\", 0644);
    return 0;
}
",
    );

    let fe = CCliFrontend;
    assert!(fe.supports(tmp.path()));
    let lib = compile_c_cli(tmp.path(), "tool");
    assert_all_guards_valid(&lib);

    let act = lib
        .actions
        .iter()
        .find(|a| a.action == "cli.tool")
        .expect("cli.tool action present");
    let effects: Vec<_> = act.branches.iter().flat_map(|b| &b.effects).collect();

    // Only write-mode fopen (line 13) should appear, NOT read-only fopen (line 9) or O_RDONLY open (line 11).
    let out_eff = effects
        .iter()
        .find(|e| e.op == EffectOp::Update && e.target == "fs:<out>")
        .expect("write-mode fopen emitted");
    assert_eq!(out_eff.evidence, vec!["src/tool.c:13"]);
    assert_eq!(
        out_eff.timing.on_cancel.as_deref(),
        Some("leaves_partial_output")
    );
    assert_eq!(out_eff.reversible, Reversibility::No);

    let dest_eff = effects
        .iter()
        .find(|e| e.op == EffectOp::Update && e.target == "fs:<dest>")
        .expect("rename emitted");
    assert_eq!(dest_eff.evidence, vec!["src/tool.c:15"]);
    assert_eq!(dest_eff.reversible, Reversibility::No);

    let perm_eff = effects
        .iter()
        .find(|e| e.op == EffectOp::Update && e.target == "fs:<path>")
        .expect("chmod emitted");
    assert_eq!(perm_eff.evidence, vec!["src/tool.c:16"]);
    assert_eq!(perm_eff.reversible, Reversibility::Yes);
}

#[test]
fn extraction_is_byte_identical_deterministic_yaml() {
    let tmp = TempDir::new("determinism");
    tmp.write(
        "fftools/ffmpeg_opt.c",
        "\
const OptionDef options[] = {
    { \"y\", 0, { 0 }, \"overwrite\" },
    { \"n\", 0, { 0 }, \"never overwrite\" },
    { \"nostdin\", 0, { 0 }, \"no stdin\" },
    { NULL, },
};
",
    );
    tmp.write(
        "fftools/ffmpeg_mux_init.c",
        "\
int mux(void) {
    printf(\"Overwrite?\");
    return avio_open2(NULL, \"out\", 0, NULL, NULL);
}
",
    );
    tmp.write(
        "src/rm.c",
        "\
static struct option const longopts[] = {
    {\"recursive\", no_argument, NULL, 'r'},
    {\"interactive\", no_argument, NULL, 'i'},
    {\"force\", no_argument, NULL, 'f'},
    {NULL, 0, NULL, 0}
};
int main(int argc, char **argv) {
    getopt_long(argc, argv, \"rif\", longopts, NULL);
    if (yesno()) return unlinkat(0, \"p\", 0);
    return 0;
}
",
    );

    let yaml1 = to_canonical_yaml(&compile_c_cli(tmp.path(), "combo"));
    let yaml2 = to_canonical_yaml(&compile_c_cli(tmp.path(), "combo"));
    assert_eq!(yaml1, yaml2, "canonical YAML must be byte-identical across runs");
}
