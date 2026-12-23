//! Deterministic CLI invocation parser & parameter binder (`beforeCommand`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::adapters::posix_cmd::tokenize_cmd;
use crate::compose::{BeforeRequest, LinkedEffect, ServiceIndex};
use crate::query::MissingCondition;
use crate::schema::{
    Atomicity, Branch, ConditionGuard, Effect, EffectOp, MappingStatus, Outcome, Reversibility,
    Scope, Surface, Timing, TimingPhase,
};
use crate::vocab::observe_hint;

const STREAM_SCHEMES: &[&str] = &[
    "rtmp://",
    "rtmps://",
    "rtsp://",
    "rtsps://",
    "http://",
    "https://",
    "udp://",
    "srt://",
];

const FFMPEG_VALUE_FLAGS: &[&str] = &[
    "-i",
    "-f",
    "-c",
    "-codec",
    "-b",
    "-s",
    "-r",
    "-vf",
    "-af",
    "-lavfi",
    "-filter_complex",
    "-filter_script",
    "-map",
    "-map_metadata",
    "-map_chapters",
    "-ss",
    "-t",
    "-to",
    "-sseof",
    "-itsoffset",
    "-preset",
    "-tune",
    "-crf",
    "-qp",
    "-pix_fmt",
    "-ar",
    "-ac",
    "-acodec",
    "-vcodec",
    "-scodec",
    "-movflags",
    "-metadata",
    "-loglevel",
    "-v",
    "-threads",
    "-pass",
    "-passlogfile",
    "-profile",
    "-level",
    "-aspect",
    "-frames",
    "-vframes",
    "-aframes",
    "-dframes",
    "-fs",
    "-start_number",
    "-stream_loop",
    "-hwaccel",
    "-hwaccel_device",
    "-format",
    "-g",
    "-bf",
    "-bufsize",
    "-maxrate",
    "-minrate",
    "-q",
    "-qscale",
    "-vsync",
    "-async",
    "-fps_mode",
    "-disposition",
    "-tag",
    "-bsf",
    "-color_primaries",
    "-color_trc",
    "-colorspace",
    "-color_range",
    "-vol",
    "-ab",
    "-vb",
    "-sc_threshold",
    "-keyint_min",
    "-x264-params",
    "-x265-params",
    "-fflags",
    "-flags",
    "-protocol_whitelist",
    "-reconnect",
    "-rw_timeout",
    "-user_agent",
    "-headers",
    "-rtsp_transport",
    "-hls_time",
    "-hls_list_size",
    "-segment_time",
];

const FFMPEG_VALUE_FLAG_PREFIXES: &[&str] = &[
    "-c:",
    "-codec:",
    "-b:",
    "-metadata:",
    "-disposition:",
    "-filter:",
    "-profile:",
    "-frames:",
    "-q:",
    "-qscale:",
    "-tag:",
    "-bsf:",
    "-map_metadata:",
    "-streamid",
];

const WRAPPER_BINS: &[&str] = &["sh", "bash", "env", "python", "python3", "node"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCommand {
    pub binary: String,
    pub raw: String,
    pub flags: Vec<String>,
    pub args: Vec<String>,
    pub derived_given: BTreeMap<String, Value>,
    pub bound_targets: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeforeCommandResult {
    pub command: String,
    pub binary: String,
    pub matched_app: Option<String>,
    pub matched_action: Option<String>,
    pub status: MappingStatus,
    pub bound_given: BTreeMap<String, Value>,
    pub matching_branches: Vec<Branch>,
    pub missing_conditions: Vec<MissingCondition>,
    pub has_irreversible: bool,
    pub has_unknown: bool,
    pub blocks_on_stdin: bool,
    pub linked_effects: Vec<LinkedEffect>,
}

/// Parse a CLI command line into its normalized binary name, flags, positional args,
/// statically derived predicate bindings, and concrete target substitutions.
pub fn parse_cli_command(cmd: &str) -> ParsedCommand {
    let raw = cmd.trim().to_string();
    let tokens = tokenize_cmd(&raw);
    let (raw_bin, rest, is_root) = strip_command_prefixes(&tokens);
    let binary = basename(&raw_bin).to_string();

    let mut parsed = ParsedCommand {
        binary: binary.clone(),
        raw,
        flags: Vec::new(),
        args: Vec::new(),
        derived_given: BTreeMap::new(),
        bound_targets: BTreeMap::new(),
    };

    if is_root {
        parsed.derived_given.insert("os.is_root".into(), Value::Bool(true));
    }

    match binary.as_str() {
        "ffmpeg" => parse_ffmpeg(rest, &mut parsed),
        "rm" => parse_rm(rest, &mut parsed),
        "rsync" => parse_rsync(rest, &mut parsed),
        "systemctl" => parse_systemctl(rest, &mut parsed),
        "dd" => parse_dd(rest, &mut parsed),
        _ => parse_generic(rest, &mut parsed),
    }

    parsed
}

/// Evaluate `before` semantics for a concrete shell command string against `index`,
/// falling back to built-in POSIX models for well-known tools (`ffmpeg`, `rm`, `dd`)
/// or `MappingStatus::NotMapped` + `has_unknown: true` for unknown commands.
pub fn before_command(
    index: &ServiceIndex,
    cmd: &str,
    extra_given: &BTreeMap<String, Value>,
    depth: usize,
) -> BeforeCommandResult {
    let parsed = parse_cli_command(cmd);
    let (raw_bin, _, _) = strip_command_prefixes(&tokenize_cmd(cmd.trim()));

    let mut bound_given = parsed.derived_given.clone();
    for (k, v) in extra_given {
        bound_given.insert(k.clone(), v.clone());
    }

    if let Some((app_key, action)) = resolve_cli_action(index, &parsed, &raw_bin) {
        let mut res = index.before_composed(&BeforeRequest {
            app: app_key,
            action,
            given: bound_given.clone(),
            depth,
            fields: None,
        });
        substitute_bound_targets(&mut res.matching_branches, &parsed.bound_targets);
        let blocks_on_stdin = res
            .matching_branches
            .iter()
            .any(|b| b.blocks_on_stdin == Some(true));
        return BeforeCommandResult {
            command: parsed.raw,
            binary: parsed.binary,
            matched_app: Some(res.app),
            matched_action: Some(res.action),
            status: res.status,
            bound_given,
            matching_branches: res.matching_branches,
            missing_conditions: res.missing_conditions,
            has_irreversible: res.has_irreversible,
            has_unknown: res.has_unknown,
            blocks_on_stdin,
            linked_effects: res.linked_effects,
        };
    }

    if let Some(mut fallback_branches) = builtin_fallback_branches(&parsed, &bound_given) {
        substitute_bound_targets(&mut fallback_branches, &parsed.bound_targets);
        let matched: Vec<Branch> = fallback_branches
            .into_iter()
            .filter(|b| branch_matches(b, &bound_given))
            .collect();
        let missing_conditions = compute_missing_conditions(&matched, &bound_given);
        let has_irreversible = matched
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.reversible == Reversibility::No);
        let has_unknown = matched.iter().flat_map(|b| &b.effects).any(|e| {
            e.op == EffectOp::UnknownEffect || e.reversible == Reversibility::Unknown
        }) || matched
            .iter()
            .flat_map(|b| &b.guards)
            .any(|g| g.predicate == "UNKNOWN_CONDITION");
        let blocks_on_stdin = matched.iter().any(|b| b.blocks_on_stdin == Some(true));

        let matched_action = Some(format!("cli.{}", parsed.binary));
        return BeforeCommandResult {
            command: parsed.raw,
            binary: parsed.binary,
            matched_app: Some("posix-builtin".into()),
            matched_action,
            status: MappingStatus::Partial,
            bound_given,
            matching_branches: matched,
            missing_conditions,
            has_irreversible,
            has_unknown,
            blocks_on_stdin,
            linked_effects: Vec::new(),
        };
    }

    BeforeCommandResult {
        command: parsed.raw,
        binary: parsed.binary,
        matched_app: None,
        matched_action: None,
        status: MappingStatus::NotMapped,
        bound_given,
        matching_branches: Vec::new(),
        missing_conditions: Vec::new(),
        has_irreversible: false,
        has_unknown: true,
        blocks_on_stdin: false,
        linked_effects: Vec::new(),
    }
}

fn strip_command_prefixes(tokens: &[String]) -> (String, &[String], bool) {
    let mut idx = 0usize;
    let mut is_root = false;

    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        if tok == "exec" {
            idx += 1;
        } else if tok == "sudo" || tok == "pkexec" {
            is_root = true;
            idx += 1;
            if tok == "sudo" {
                while idx < tokens.len() {
                    let sflag = tokens[idx].as_str();
                    if matches!(sflag, "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t" | "-T" | "-U")
                        && idx + 1 < tokens.len()
                    {
                        idx += 2;
                    } else if matches!(sflag, "-E" | "-H" | "-n" | "-S" | "-i" | "-s" | "-k" | "-K" | "-b" | "-v")
                    {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
        } else if tok.contains('=')
            && !tok.starts_with('-')
            && !tok.starts_with('/')
            && idx + 1 < tokens.len()
        {
            idx += 1;
        } else {
            break;
        }
    }

    if idx >= tokens.len() {
        return (String::new(), &[], is_root);
    }

    let raw_bin = tokens[idx].trim_start_matches(['-', '@', '+', '!']).to_string();
    (raw_bin, &tokens[idx + 1..], is_root)
}

fn parse_ffmpeg(args: &[String], parsed: &mut ParsedCommand) {
    let mut overwrite_mode: Option<&'static str> = None;
    let mut output_format: Option<String> = None;
    let mut stdin_tty: Option<bool> = None;
    let mut i = 0usize;

    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "-y" {
            parsed.flags.push(tok.to_string());
            overwrite_mode = Some("force");
            i += 1;
        } else if tok == "-n" {
            parsed.flags.push(tok.to_string());
            overwrite_mode = Some("never");
            i += 1;
        } else if tok == "-nostdin" {
            parsed.flags.push(tok.to_string());
            stdin_tty = Some(false);
            i += 1;
        } else if tok == "-stdin" {
            parsed.flags.push(tok.to_string());
            stdin_tty = Some(true);
            i += 1;
        } else if tok == "-f" && i + 1 < args.len() {
            parsed.flags.push(tok.to_string());
            output_format = Some(args[i + 1].to_ascii_lowercase());
            i += 2;
        } else if tok != "-" && tok.starts_with('-') {
            parsed.flags.push(tok.to_string());
            if ffmpeg_option_takes_value(tok) && i + 1 < args.len() {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            parsed.args.push(tok.to_string());
            i += 1;
        }
    }

    parsed
        .derived_given
        .insert("cli.overwrite_mode".into(), json!(overwrite_mode.unwrap_or("prompt")));
    if let Some(tty) = stdin_tty {
        parsed.derived_given.insert("cli.stdin_tty".into(), Value::Bool(tty));
    }

    if output_format.as_deref() == Some("null") {
        parsed.derived_given.insert("cli.output_kind".into(), json!("null"));
    } else if let Some(out) = parsed.args.last() {
        if out == "-" {
            parsed.derived_given.insert("cli.output_kind".into(), json!("stdout"));
        } else if out == "/dev/null" {
            parsed.derived_given.insert("cli.output_kind".into(), json!("null"));
        } else if is_stream_url(out) {
            parsed.derived_given.insert("cli.output_kind".into(), json!("stream"));
            parsed
                .bound_targets
                .insert("<out>".into(), format!("net:stream/{out}"));
        } else {
            parsed.derived_given.insert("cli.output_kind".into(), json!("file"));
            parsed.bound_targets.insert("<out>".into(), format!("fs:{out}"));
        }
    }
}

fn ffmpeg_option_takes_value(flag: &str) -> bool {
    FFMPEG_VALUE_FLAGS.contains(&flag)
        || FFMPEG_VALUE_FLAG_PREFIXES.iter().any(|p| flag.starts_with(p))
}

fn is_stream_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    STREAM_SCHEMES.iter().any(|scheme| lower.starts_with(scheme))
}

fn parse_rm(args: &[String], parsed: &mut ParsedCommand) {
    let mut recursive = false;
    let mut interactive = false;
    let mut overwrite_mode: Option<&'static str> = None;
    let mut end_of_opts = false;

    for tok in args {
        if end_of_opts || tok == "-" || !tok.starts_with('-') {
            parsed.args.push(tok.clone());
            continue;
        }
        if tok == "--" {
            end_of_opts = true;
            continue;
        }
        parsed.flags.push(tok.clone());
        match tok.as_str() {
            "--recursive" => recursive = true,
            "--force" => {
                overwrite_mode = Some("force");
                interactive = false;
            }
            "--interactive" => interactive = true,
            s if s.starts_with("--interactive=") => {
                let mode = &s["--interactive=".len()..];
                interactive = !matches!(mode, "never" | "no" | "none");
            }
            s if !s.starts_with("--") => {
                for ch in s[1..].chars() {
                    match ch {
                        'r' | 'R' => recursive = true,
                        'f' => {
                            overwrite_mode = Some("force");
                            interactive = false;
                        }
                        'i' | 'I' => interactive = true,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if recursive {
        parsed.derived_given.insert("cli.recursive".into(), Value::Bool(true));
    }
    if let Some(mode) = overwrite_mode {
        parsed.derived_given.insert("cli.overwrite_mode".into(), json!(mode));
    }
    parsed
        .derived_given
        .insert("cli.interactive".into(), Value::Bool(interactive));

    if !parsed.args.is_empty() {
        parsed
            .bound_targets
            .insert("<path>".into(), format!("fs:{}", parsed.args.join(",")));
    }
}

fn parse_rsync(args: &[String], parsed: &mut ParsedCommand) {
    let mut end_of_opts = false;
    let mut delete = false;
    let mut recursive = false;

    for tok in args {
        if end_of_opts || !tok.starts_with('-') {
            parsed.args.push(tok.clone());
            continue;
        }
        if tok == "--" {
            end_of_opts = true;
            continue;
        }
        parsed.flags.push(tok.clone());
        if tok == "--delete" || tok.starts_with("--delete-") {
            delete = true;
        } else if tok == "--recursive" || tok == "--archive" {
            recursive = true;
        } else if !tok.starts_with("--")
            && tok[1..].chars().any(|c| matches!(c, 'r' | 'a'))
        {
            recursive = true;
        }
    }

    if delete {
        parsed
            .derived_given
            .insert("cli.overwrite_mode".into(), json!("force"));
    }
    if recursive {
        parsed.derived_given.insert("cli.recursive".into(), Value::Bool(true));
    }
    if let Some(dest) = parsed.args.last() {
        let bound = if dest.contains(':') {
            format!("net:ssh/{dest}")
        } else {
            format!("fs:{dest}")
        };
        parsed.bound_targets.insert("<dest>".into(), bound);
    }
}

fn parse_systemctl(args: &[String], parsed: &mut ParsedCommand) {
    let mut end_of_opts = false;
    for tok in args {
        if end_of_opts || !tok.starts_with('-') {
            parsed.args.push(tok.clone());
        } else if tok == "--" {
            end_of_opts = true;
        } else {
            parsed.flags.push(tok.clone());
        }
    }
    if let Some(unit) = parsed.args.get(1) {
        parsed.bound_targets.insert("<unit>".into(), unit.clone());
    }
}

fn parse_dd(args: &[String], parsed: &mut ParsedCommand) {
    for tok in args {
        if let Some(out) = tok.strip_prefix("of=") {
            parsed.bound_targets.insert("<out>".into(), format!("fs:{out}"));
        }
        parsed.args.push(tok.clone());
    }
}

fn parse_generic(args: &[String], parsed: &mut ParsedCommand) {
    let mut end_of_opts = false;
    let mut i = 0usize;

    while i < args.len() {
        let tok = args[i].as_str();
        if end_of_opts || tok == "-" || !tok.starts_with('-') {
            parsed.args.push(tok.to_string());
            i += 1;
            continue;
        }
        if tok == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if let Some(path) = tok.strip_prefix("--out=") {
            parsed.flags.push("--out".into());
            parsed.bound_targets.insert("<out>".into(), format!("fs:{path}"));
            i += 1;
        } else if (tok == "--out" || tok == "-o") && i + 1 < args.len() {
            parsed.flags.push(tok.to_string());
            parsed
                .bound_targets
                .insert("<out>".into(), format!("fs:{}", args[i + 1]));
            i += 2;
        } else {
            parsed.flags.push(tok.to_string());
            i += 1;
        }
    }
}

fn resolve_cli_action(
    index: &ServiceIndex,
    parsed: &ParsedCommand,
    raw_bin: &str,
) -> Option<(String, String)> {
    if parsed.binary.is_empty() {
        return None;
    }

    let mut candidates = index.resolve(Some(Surface::Cli), &parsed.binary, None);
    if parsed.binary == "systemctl"
        && let Some(unit) = parsed.args.get(1)
    {
        candidates.extend(index.resolve(Some(Surface::Cli), unit, None));
    }
    if raw_bin != parsed.binary && !raw_bin.is_empty() {
        candidates.extend(index.resolve(Some(Surface::Cli), raw_bin, None));
    }

    let raw_bin_norm = strip_dot_slash(raw_bin);
    let mut best: Option<(u8, String, String, String, String)> = None;

    for cand in candidates {
        let sel_toks = tokenize_cmd(&cand.trigger.selector);
        let Some(first_tok) = sel_toks.first() else {
            continue;
        };

        let mut tok_idx = 0usize;
        let first_stripped = first_tok.strip_prefix("cli:").unwrap_or(first_tok.as_str());
        if WRAPPER_BINS.contains(&basename(first_stripped)) && sel_toks.len() >= 2 {
            tok_idx = 1;
        }

        let sel_bin_raw = sel_toks[tok_idx]
            .strip_prefix("cli:")
            .unwrap_or(sel_toks[tok_idx].as_str());
        let sel_bin_base = basename(sel_bin_raw);
        let sel_bin_norm = strip_dot_slash(sel_bin_raw);
        let sel_rest = &sel_toks[tok_idx + 1..];

        let score = if parsed.binary == "systemctl" {
            if sel_bin_base.eq_ignore_ascii_case("systemctl")
                && sel_rest.len() >= 2
                && parsed.args.len() >= 2
                && sel_rest[0].eq_ignore_ascii_case(&parsed.args[0])
                && sel_rest[1].eq_ignore_ascii_case(&parsed.args[1])
            {
                Some(0u8)
            } else {
                None
            }
        } else if sel_bin_base.eq_ignore_ascii_case(&parsed.binary) {
            let path_bonus = u8::from(!sel_bin_norm.eq_ignore_ascii_case(raw_bin_norm));
            if !sel_rest.is_empty() {
                let prefix_matches = parsed.args.len() >= sel_rest.len()
                    && sel_rest
                        .iter()
                        .zip(&parsed.args)
                        .all(|(s, a)| s.eq_ignore_ascii_case(a));
                if prefix_matches {
                    Some(path_bonus)
                } else {
                    None
                }
            } else {
                Some(2 + path_bonus)
            }
        } else {
            None
        };

        if let Some(sc) = score {
            let entry = (
                sc,
                cand.app.clone(),
                cand.commit.clone(),
                cand.action.clone(),
                cand.trigger.selector.clone(),
            );
            if best.as_ref().is_none_or(|cur| entry < *cur) {
                best = Some(entry);
            }
        }
    }

    best.map(|(_, app, commit, action, _)| (format!("{app}@{commit}"), action))
}

fn substitute_bound_targets(branches: &mut [Branch], bound_targets: &BTreeMap<String, String>) {
    if bound_targets.is_empty() {
        return;
    }

    for branch in branches {
        for eff in &mut branch.effects {
            for (placeholder, concrete) in bound_targets {
                let concrete_has_scheme =
                    concrete.starts_with("fs:") || concrete.starts_with("net:");
                if eff.target.contains(placeholder.as_str()) {
                    let is_direct_scheme_slot = eff.target == format!("fs:{placeholder}")
                        || eff.target == format!("net:stream/{placeholder}")
                        || eff.target == format!("net:ssh/{placeholder}");
                    if is_direct_scheme_slot && concrete_has_scheme {
                        eff.target = concrete.clone();
                    } else if eff.target == *placeholder {
                        eff.target = concrete.clone();
                    } else {
                        let bare = strip_target_scheme(concrete);
                        eff.target = eff.target.replace(placeholder.as_str(), bare);
                    }
                } else if placeholder == "<out>"
                    && concrete.starts_with("net:stream/")
                    && eff.target == "net:stream/<url>"
                {
                    eff.target = concrete.clone();
                }
            }
        }
    }
}

fn strip_target_scheme(target: &str) -> &str {
    target
        .strip_prefix("fs:")
        .or_else(|| target.strip_prefix("net:stream/"))
        .or_else(|| target.strip_prefix("net:ssh/"))
        .unwrap_or(target)
}

fn builtin_fallback_branches(
    parsed: &ParsedCommand,
    bound_given: &BTreeMap<String, Value>,
) -> Option<Vec<Branch>> {
    match parsed.binary.as_str() {
        "ffmpeg" => Some(ffmpeg_builtin_branches(bound_given)),
        "rm" => Some(rm_builtin_branches(bound_given)),
        "dd" => Some(dd_builtin_branches()),
        _ => None,
    }
}

fn guard(predicate: &str, value: Value, evidence: &str) -> ConditionGuard {
    ConditionGuard {
        predicate: predicate.into(),
        value,
        evidence: evidence.into(),
        raw_expr: None,
    }
}

fn ffmpeg_builtin_branches(bound_given: &BTreeMap<String, Value>) -> Vec<Branch> {
    let ev = vec!["builtin:ffmpeg".to_string()];
    let stdin_disabled = bound_given.get("cli.stdin_tty") == Some(&Value::Bool(false));

    let mut branches = vec![
        Branch {
            id: "output_null".into(),
            guards: vec![guard("cli.output_kind", json!("null"), "builtin:ffmpeg:-f null")],
            effects: Vec::new(),
            outcome: Outcome::Noop,
            evidence: ev.clone(),
            next_actions: Vec::new(),
            blocks_on_stdin: Some(false),
        },
        Branch {
            id: "output_stream".into(),
            guards: vec![guard("cli.output_kind", json!("stream"), "builtin:ffmpeg:stream")],
            effects: vec![Effect {
                op: EffectOp::Publish,
                target: "net:stream/<url>".into(),
                reversible: Reversibility::No,
                timing: Timing {
                    when: TimingPhase::Immediate,
                    delay: None,
                    cancellable_by: Some("proc:signal/SIGINT".into()),
                    atomicity: Some(Atomicity::NonTransactionalSideEffect),
                    on_cancel: Some("stream_interrupted".into()),
                },
                evidence: ev.clone(),
                scope: Scope::Global,
                detail: Some("publish live media stream".into()),
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: ev.clone(),
            next_actions: Vec::new(),
            blocks_on_stdin: Some(false),
        },
        Branch {
            id: "output_stdout".into(),
            guards: vec![guard("cli.output_kind", json!("stdout"), "builtin:ffmpeg:-")],
            effects: vec![Effect {
                op: EffectOp::Publish,
                target: "proc:fd/stdout".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: ev.clone(),
                scope: Scope::Session,
                detail: Some("write encoded media to stdout".into()),
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: ev.clone(),
            next_actions: Vec::new(),
            blocks_on_stdin: Some(false),
        },
        Branch {
            id: "file_exists_never".into(),
            guards: vec![
                guard("cli.output_kind", json!("file"), "builtin:ffmpeg:file"),
                guard("cli.overwrite_mode", json!("never"), "builtin:ffmpeg:-n"),
                guard("os.path_exists", Value::Bool(true), "builtin:ffmpeg:stat"),
            ],
            effects: vec![Effect {
                op: EffectOp::Rejected,
                target: "fs:<out>".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: ev.clone(),
                scope: Scope::Single,
                detail: Some("refuses to overwrite existing file (-n)".into()),
                expires: None,
            }],
            outcome: Outcome::Rejected,
            evidence: ev.clone(),
            next_actions: Vec::new(),
            blocks_on_stdin: Some(false),
        },
        Branch {
            id: "file_force_overwrite".into(),
            guards: vec![
                guard("cli.output_kind", json!("file"), "builtin:ffmpeg:file"),
                guard("cli.overwrite_mode", json!("force"), "builtin:ffmpeg:-y"),
                guard("os.path_exists", Value::Bool(true), "builtin:ffmpeg:stat"),
            ],
            effects: vec![Effect {
                op: EffectOp::Update,
                target: "fs:<out>".into(),
                reversible: Reversibility::No,
                timing: Timing {
                    when: TimingPhase::Immediate,
                    delay: None,
                    cancellable_by: Some("proc:signal/SIGINT".into()),
                    atomicity: Some(Atomicity::NonTransactionalSideEffect),
                    on_cancel: Some("leaves_partial_output".into()),
                },
                evidence: ev.clone(),
                scope: Scope::Single,
                detail: Some("overwrite existing output file (-y)".into()),
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: ev.clone(),
            next_actions: Vec::new(),
            blocks_on_stdin: Some(false),
        },
        Branch {
            id: "file_create_new".into(),
            guards: vec![
                guard("cli.output_kind", json!("file"), "builtin:ffmpeg:file"),
                guard("os.path_exists", Value::Bool(false), "builtin:ffmpeg:stat"),
            ],
            effects: vec![Effect {
                op: EffectOp::Create,
                target: "fs:<out>".into(),
                reversible: Reversibility::Yes,
                timing: Timing {
                    when: TimingPhase::Immediate,
                    delay: None,
                    cancellable_by: Some("proc:signal/SIGINT".into()),
                    atomicity: Some(Atomicity::NonTransactionalSideEffect),
                    on_cancel: Some("leaves_partial_output".into()),
                },
                evidence: ev.clone(),
                scope: Scope::Single,
                detail: Some("create new output file".into()),
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: ev.clone(),
            next_actions: Vec::new(),
            blocks_on_stdin: Some(false),
        },
    ];

    if stdin_disabled {
        branches.push(Branch {
            id: "file_prompt_nostdin_aborted".into(),
            guards: vec![
                guard("cli.output_kind", json!("file"), "builtin:ffmpeg:file"),
                guard("cli.overwrite_mode", json!("prompt"), "builtin:ffmpeg:default"),
                guard("os.path_exists", Value::Bool(true), "builtin:ffmpeg:stat"),
                guard("cli.stdin_tty", Value::Bool(false), "builtin:ffmpeg:-nostdin"),
            ],
            effects: vec![Effect {
                op: EffectOp::Rejected,
                target: "fs:<out>".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: ev.clone(),
                scope: Scope::Single,
                detail: Some("cannot prompt for overwrite with -nostdin".into()),
                expires: None,
            }],
            outcome: Outcome::Rejected,
            evidence: ev,
            next_actions: Vec::new(),
            blocks_on_stdin: Some(false),
        });
    } else {
        branches.push(Branch {
            id: "file_prompt_overwrite_accepted".into(),
            guards: vec![
                guard("cli.output_kind", json!("file"), "builtin:ffmpeg:file"),
                guard("cli.overwrite_mode", json!("prompt"), "builtin:ffmpeg:default"),
                guard("os.path_exists", Value::Bool(true), "builtin:ffmpeg:stat"),
                guard("user.confirm_dialog", json!("accepted"), "builtin:ffmpeg:stdin"),
            ],
            effects: vec![Effect {
                op: EffectOp::Update,
                target: "fs:<out>".into(),
                reversible: Reversibility::No,
                timing: Timing {
                    when: TimingPhase::Immediate,
                    delay: None,
                    cancellable_by: Some("proc:signal/SIGINT".into()),
                    atomicity: Some(Atomicity::NonTransactionalSideEffect),
                    on_cancel: Some("leaves_partial_output".into()),
                },
                evidence: ev.clone(),
                scope: Scope::Single,
                detail: Some("overwrite existing output file after stdin confirmation".into()),
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: ev.clone(),
            next_actions: Vec::new(),
            blocks_on_stdin: Some(true),
        });
        branches.push(Branch {
            id: "file_prompt_overwrite_cancelled".into(),
            guards: vec![
                guard("cli.output_kind", json!("file"), "builtin:ffmpeg:file"),
                guard("cli.overwrite_mode", json!("prompt"), "builtin:ffmpeg:default"),
                guard("os.path_exists", Value::Bool(true), "builtin:ffmpeg:stat"),
                guard("user.confirm_dialog", json!("cancelled"), "builtin:ffmpeg:stdin"),
            ],
            effects: vec![Effect {
                op: EffectOp::Rejected,
                target: "fs:<out>".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: ev.clone(),
                scope: Scope::Single,
                detail: Some("overwrite cancelled at stdin prompt".into()),
                expires: None,
            }],
            outcome: Outcome::Rejected,
            evidence: ev,
            next_actions: Vec::new(),
            blocks_on_stdin: Some(true),
        });
    }

    branches
}

fn rm_builtin_branches(bound_given: &BTreeMap<String, Value>) -> Vec<Branch> {
    let ev = vec!["builtin:rm".to_string()];
    let scope = if bound_given.get("cli.recursive") == Some(&Value::Bool(true)) {
        Scope::Cascade
    } else {
        Scope::Single
    };
    let force = bound_given.get("cli.overwrite_mode") == Some(&json!("force"));

    vec![
        Branch {
            id: "rm_missing_target".into(),
            guards: vec![guard("os.path_exists", Value::Bool(false), "builtin:rm:stat")],
            effects: if force {
                Vec::new()
            } else {
                vec![Effect {
                    op: EffectOp::Rejected,
                    target: "fs:<path>".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: ev.clone(),
                    scope: Scope::Single,
                    detail: Some("target does not exist".into()),
                    expires: None,
                }]
            },
            outcome: if force { Outcome::Noop } else { Outcome::Rejected },
            evidence: ev.clone(),
            next_actions: Vec::new(),
            blocks_on_stdin: Some(false),
        },
        Branch {
            id: "rm_interactive_accepted".into(),
            guards: vec![
                guard("cli.interactive", Value::Bool(true), "builtin:rm:-i"),
                guard("os.path_exists", Value::Bool(true), "builtin:rm:stat"),
                guard("user.confirm_dialog", json!("accepted"), "builtin:rm:stdin"),
            ],
            effects: vec![Effect {
                op: EffectOp::Delete,
                target: "fs:<path>".into(),
                reversible: Reversibility::No,
                timing: Timing {
                    when: TimingPhase::Immediate,
                    delay: None,
                    cancellable_by: Some("proc:signal/SIGINT".into()),
                    atomicity: Some(Atomicity::NonTransactionalSideEffect),
                    on_cancel: Some("leaves_partial_output".into()),
                },
                evidence: ev.clone(),
                scope,
                detail: Some("delete after interactive confirmation".into()),
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: ev.clone(),
            next_actions: Vec::new(),
            blocks_on_stdin: Some(true),
        },
        Branch {
            id: "rm_interactive_cancelled".into(),
            guards: vec![
                guard("cli.interactive", Value::Bool(true), "builtin:rm:-i"),
                guard("os.path_exists", Value::Bool(true), "builtin:rm:stat"),
                guard("user.confirm_dialog", json!("cancelled"), "builtin:rm:stdin"),
            ],
            effects: vec![Effect {
                op: EffectOp::Rejected,
                target: "fs:<path>".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: ev.clone(),
                scope: Scope::Single,
                detail: Some("delete cancelled at stdin prompt".into()),
                expires: None,
            }],
            outcome: Outcome::Rejected,
            evidence: ev.clone(),
            next_actions: Vec::new(),
            blocks_on_stdin: Some(true),
        },
        Branch {
            id: "rm_delete".into(),
            guards: vec![
                guard("cli.interactive", Value::Bool(false), "builtin:rm"),
                guard("os.path_exists", Value::Bool(true), "builtin:rm:stat"),
            ],
            effects: vec![Effect {
                op: EffectOp::Delete,
                target: "fs:<path>".into(),
                reversible: Reversibility::No,
                timing: Timing {
                    when: TimingPhase::Immediate,
                    delay: None,
                    cancellable_by: Some("proc:signal/SIGINT".into()),
                    atomicity: Some(Atomicity::NonTransactionalSideEffect),
                    on_cancel: Some("leaves_partial_output".into()),
                },
                evidence: ev.clone(),
                scope,
                detail: Some("unlink filesystem target".into()),
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: ev,
            next_actions: Vec::new(),
            blocks_on_stdin: Some(false),
        },
    ]
}

fn dd_builtin_branches() -> Vec<Branch> {
    let ev = vec!["builtin:dd".to_string()];
    vec![Branch {
        id: "dd_write".into(),
        guards: Vec::new(),
        effects: vec![Effect {
            op: EffectOp::Update,
            target: "fs:<out>".into(),
            reversible: Reversibility::No,
            timing: Timing {
                when: TimingPhase::Immediate,
                delay: None,
                cancellable_by: Some("proc:signal/SIGINT".into()),
                atomicity: Some(Atomicity::NonTransactionalSideEffect),
                on_cancel: Some("leaves_partial_output".into()),
            },
            evidence: ev.clone(),
            scope: Scope::Global,
            detail: Some("raw block/file copy (dd)".into()),
            expires: None,
        }],
        outcome: Outcome::Mutated,
        evidence: ev,
        next_actions: Vec::new(),
        blocks_on_stdin: Some(false),
    }]
}

fn branch_matches(branch: &Branch, given: &BTreeMap<String, Value>) -> bool {
    for g in &branch.guards {
        if let Some(val) = given.get(&g.predicate)
            && val != &g.value
        {
            return false;
        }
    }
    true
}

fn compute_missing_conditions(
    matched: &[Branch],
    given: &BTreeMap<String, Value>,
) -> Vec<MissingCondition> {
    let mut missing_map: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    if matched.len() > 1 {
        for br in matched {
            for g in &br.guards {
                if given.contains_key(&g.predicate) {
                    continue;
                }
                let vals = missing_map.entry(g.predicate.clone()).or_default();
                if !vals.contains(&g.value) {
                    vals.push(g.value.clone());
                }
            }
        }
    }

    missing_map
        .into_iter()
        .filter(|(pred, vals)| vals.len() > 1 || pred == "UNKNOWN_CONDITION")
        .map(|(pred, vals)| MissingCondition {
            observe: observe_hint(&pred).to_string(),
            predicate: pred,
            possible_values: vals,
        })
        .collect()
}

fn strip_dot_slash(s: &str) -> &str {
    s.strip_prefix("./").unwrap_or(s)
}

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}
