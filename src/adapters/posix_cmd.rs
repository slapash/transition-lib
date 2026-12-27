//! Shared POSIX / Linux command-line sink classifier.
//!
//! Used by BOTH `shell-posix` (Bash/sh scripts) AND `linux-os` (systemd `ExecStart`,
//! XDG `.desktop` `Exec=`) so OS commands map consistently into universal DSL effects.

use crate::schema::{Atomicity, Effect, EffectOp, Reversibility, Scope, Timing, TimingPhase};

/// Split a single shell command line into simple tokens (preserving quoted strings).
pub fn tokenize_cmd(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == '\\' && q == '"'
                && let Some(next) = chars.next()
            {
                cur.push(next);
                continue;
            }
            if c == q {
                quote = None;
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '\'' | '"' => quote = Some(c),
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            }
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Classify a POSIX command into one or more universal DSL `Effect`s.
/// Returns `None` for known pure/no-op shell builtins (`echo`, `cd`, `set`, `sleep`, ...).
pub fn classify_posix_command(raw_cmd: &str, evidence: &str) -> Vec<Effect> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return vec![];
    }

    let mut effects = Vec::new();

    // Detect shell output redirections (`>` or `>>`)
    if let Some(redir_target) = extract_redirection_target(trimmed)
        && redir_target != "/dev/null"
    {
        effects.push(Effect {
            op: EffectOp::Update,
            target: format!("fs:{redir_target}"),
            reversible: Reversibility::No,
            timing: Timing::immediate(),
            evidence: vec![evidence.to_string()],
            scope: Scope::Single,
            detail: Some("shell output redirection (> / >>)".into()),
            expires: None,
        });
    }

    let tokens = tokenize_cmd(trimmed);
    if tokens.is_empty() {
        return effects;
    }

    // Strip leading systemd prefixes (-, @, +, !, !!) and `exec` / `sudo`
    let mut idx = 0usize;
    let mut is_exec_replace = false;
    let mut is_sudo = false;
    while idx < tokens.len() {
        let t = tokens[idx].as_str();
        if t == "exec" {
            is_exec_replace = true;
            idx += 1;
        } else if t == "sudo" || t == "pkexec" {
            is_sudo = true;
            idx += 1;
        } else if t.contains('=') && !t.starts_with('-') && !t.starts_with('/') && idx + 1 < tokens.len() {
            // Leading env assignment like `HOST=foo cmd ...`
            idx += 1;
        } else {
            break;
        }
    }
    if idx >= tokens.len() {
        return effects;
    }

    let raw_bin = tokens[idx].trim_start_matches(['-', '@', '+', '!']);
    let bin = raw_bin.rsplit('/').next().unwrap_or(raw_bin);
    let args = &tokens[idx + 1..];

    // Pure / harmless shell builtins & read-only tools
    if matches!(
        bin,
        "echo" | "printf" | "cd" | "set" | "export" | "local" | "sleep" | "true" | "false"
            | "test" | "[" | "[[" | "pwd" | "basename" | "dirname" | "grep" | "head" | "tail"
            | "wc" | "sort" | "uniq" | "cat" | "ls" | "stat" | "readlink" | "date" | "git"
            | "mktemp"
    ) {
        return effects;
    }

    let ev = vec![evidence.to_string()];

    match bin {
        "rm" | "unlink" | "shred" => {
            let recursive = args.iter().any(|a| a.starts_with('-') && (a.contains('r') || a.contains('R')));
            let targets: Vec<&str> = args
                .iter()
                .filter(|a| !a.starts_with('-'))
                .map(String::as_str)
                .collect();
            let target = if targets.is_empty() {
                "fs:<unknown>".to_string()
            } else {
                format!("fs:{}", targets.join(","))
            };
            effects.push(Effect {
                op: EffectOp::Delete,
                target,
                reversible: Reversibility::No,
                timing: Timing::immediate(),
                evidence: ev,
                scope: if recursive { Scope::Cascade } else { Scope::Single },
                detail: Some(format!("{bin} {}", args.join(" "))),
                expires: None,
            });
        }
        "mkdir" => {
            let dest = last_non_flag(args).unwrap_or("<dir>");
            effects.push(Effect {
                op: EffectOp::Create,
                target: format!("fs:{dest}"),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: ev,
                scope: Scope::Single,
                detail: Some("create directory".into()),
                expires: None,
            });
        }
        "cp" | "mv" | "install" | "ln" => {
            let dest = last_non_flag(args).unwrap_or("<dest>");
            let recursive = args.iter().any(|a| a.starts_with('-') && (a.contains('r') || a.contains('R') || a.contains('a')));
            effects.push(Effect {
                op: if bin == "mv" { EffectOp::Update } else { EffectOp::Create },
                target: format!("fs:{dest}"),
                reversible: if bin == "mv" { Reversibility::No } else { Reversibility::Yes },
                timing: Timing::immediate(),
                evidence: ev,
                scope: if recursive { Scope::Cascade } else { Scope::Single },
                detail: Some(format!("{bin} -> {dest}")),
                expires: None,
            });
        }
        "chmod" | "chown" | "chgrp" | "setfacl" => {
            let dest = last_non_flag(args).unwrap_or("<path>");
            effects.push(Effect {
                op: EffectOp::Update,
                target: format!("fs:{dest}"),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: ev,
                scope: Scope::Single,
                detail: Some(format!("{bin} {}", args.join(" "))),
                expires: None,
            });
        }
        "sed" => {
            if args.iter().any(|a| a == "-i" || a.starts_with("-i")) {
                let files: Vec<&str> = args
                    .iter()
                    .filter(|a| !a.starts_with('-') && !a.starts_with("s/") && !a.starts_with("s|"))
                    .map(String::as_str)
                    .collect();
                let target = if files.is_empty() {
                    "fs:<in-place>".to_string()
                } else {
                    format!("fs:{}", files.join(","))
                };
                effects.push(Effect {
                    op: EffectOp::Update,
                    target,
                    reversible: Reversibility::No,
                    timing: Timing::immediate(),
                    evidence: ev,
                    scope: Scope::Collection,
                    detail: Some("in-place file rewrite via sed -i".into()),
                    expires: None,
                });
            }
        }
        "rsync" | "scp" => {
            let deletes = args.iter().any(|a| a == "--delete" || a.starts_with("--delete-"));
            let dest = last_non_flag(args).unwrap_or("<remote>");
            let scheme = if dest.contains(':') { "net:ssh/" } else { "fs:" };
            effects.push(Effect {
                op: if deletes { EffectOp::Delete } else { EffectOp::Update },
                target: format!("{scheme}{dest}"),
                reversible: if deletes { Reversibility::No } else { Reversibility::Yes },
                timing: Timing::immediate(),
                evidence: ev,
                scope: Scope::Cascade,
                detail: Some(if deletes {
                    format!("{bin} sync WITH --delete (deletes extraneous target files)")
                } else {
                    format!("{bin} sync to {dest}")
                }),
                expires: None,
            });
        }
        "ssh" => {
            let host = args.iter().find(|a| !a.starts_with('-')).map(String::as_str).unwrap_or("<host>");
            let remote_cmd = args.iter().skip_while(|a| a.starts_with('-')).skip(1).cloned().collect::<Vec<_>>().join(" ");
            let mut detail = format!("remote shell execution on {host}");
            if remote_cmd.contains("docker compose") || remote_cmd.contains("podman") {
                detail = format!("remote container rebuild/restart on {host}");
            }
            effects.push(Effect {
                op: if remote_cmd.is_empty() { EffectOp::UnknownEffect } else { EffectOp::StateChange },
                target: format!("net:ssh/{host}"),
                reversible: Reversibility::Unknown,
                timing: Timing {
                    when: TimingPhase::Immediate,
                    delay: None,
                    cancellable_by: None,
                    atomicity: Some(Atomicity::NonTransactionalSideEffect),
                    on_cancel: None,
                },
                evidence: ev,
                scope: Scope::Global,
                detail: Some(detail),
                expires: None,
            });
        }
        "curl" | "wget" => {
            let is_write = args.iter().any(|a| matches!(a.as_str(), "POST" | "PUT" | "PATCH" | "DELETE" | "--data" | "-d"));
            let url = args
                .iter()
                .find(|a| a.starts_with("http://") || a.starts_with("https://"))
                .map(String::as_str)
                .unwrap_or("<url>");
            let op = if url.contains("purge_cache") {
                EffectOp::Invalidate
            } else if is_write {
                EffectOp::Publish
            } else {
                EffectOp::StateChange
            };
            if is_write || url.contains("purge_cache") {
                effects.push(Effect {
                    op,
                    target: format!("net:http/{url}"),
                    reversible: Reversibility::Unknown,
                    timing: Timing::immediate(),
                    evidence: ev,
                    scope: Scope::Global,
                    detail: Some(format!("{bin} network mutation")),
                    expires: None,
                });
            }
        }
        "systemctl" => {
            let pos: Vec<&str> = args
                .iter()
                .map(String::as_str)
                .filter(|a| !a.starts_with('-'))
                .collect();
            let sub = pos.first().copied().unwrap_or("unknown");
            // Read-only systemd queries emit no side effects.
            if matches!(
                sub,
                "status"
                    | "is-active"
                    | "is-enabled"
                    | "is-failed"
                    | "list-timers"
                    | "list-units"
                    | "list-unit-files"
                    | "show"
                    | "cat"
            ) {
                // pure read-only query
            } else {
                let unit = if matches!(sub, "daemon-reload" | "daemon-reexec") {
                    "systemd-manager"
                } else {
                    pos.get(1).copied().unwrap_or("<unit>")
                };
                let op = match sub {
                    "start"
                    | "restart"
                    | "reload"
                    | "reload-or-restart"
                    | "try-restart"
                    | "enable"
                    | "stop"
                    | "disable"
                    | "mask"
                    | "unmask"
                    | "daemon-reload"
                    | "daemon-reexec"
                    | "reset-failed"
                    | "preset" => EffectOp::StateChange,
                    _ => EffectOp::UnknownEffect,
                };
                effects.push(Effect {
                    op,
                    target: format!("proc:systemd/{unit}"),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: ev,
                    scope: Scope::Global,
                    detail: Some(format!("systemctl {sub} {unit}")),
                    expires: None,
                });
            }
        }
        "docker" | "podman" => {
            let sub = args.join(" ");
            let is_rm = args.iter().any(|a| matches!(a.as_str(), "rm" | "rmi" | "prune" | "down"));
            effects.push(Effect {
                op: if is_rm { EffectOp::Delete } else { EffectOp::StateChange },
                target: format!("proc:{bin}/{}", args.first().map(String::as_str).unwrap_or("container")),
                reversible: if is_rm { Reversibility::No } else { Reversibility::Yes },
                timing: Timing::immediate(),
                evidence: ev,
                scope: Scope::Global,
                detail: Some(format!("{bin} {sub}")),
                expires: None,
            });
        }
        "apt" | "apt-get" | "dnf" | "pacman" | "flatpak" => {
            let sub = args.first().map(String::as_str).unwrap_or("op");
            let op = match sub {
                "install" => EffectOp::Create,
                "remove" | "purge" | "uninstall" | "autoremove" => EffectOp::Delete,
                "upgrade" | "update" => EffectOp::Update,
                _ => EffectOp::StateChange,
            };
            effects.push(Effect {
                op,
                target: format!("pkg:{bin}/{}", args.get(1).map(String::as_str).unwrap_or("*")),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: ev,
                scope: Scope::Global,
                detail: Some(format!("{bin} {}", args.join(" "))),
                expires: None,
            });
        }
        "fstrim" => {
            effects.push(Effect {
                op: EffectOp::Update,
                target: "fs:block_device/discard_unused".into(),
                reversible: Reversibility::No,
                timing: Timing::immediate(),
                evidence: ev,
                scope: Scope::Global,
                detail: Some(format!("fstrim {}", args.join(" "))),
                expires: None,
            });
        }
        "pocketbase" => {
            let sub = args.first().map(String::as_str).unwrap_or("");
            if sub == "superuser" {
                effects.push(Effect {
                    op: EffectOp::Update,
                    target: "db:pocketbase/_superusers/:email".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: ev,
                    scope: Scope::Single,
                    detail: Some("upsert PocketBase superuser account".into()),
                    expires: None,
                });
            } else if sub == "serve" {
                effects.push(Effect {
                    op: EffectOp::StateChange,
                    target: "proc:pocketbase/server".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing {
                        when: TimingPhase::Recurring,
                        delay: Some("long_running_daemon".into()),
                        cancellable_by: Some("proc:signal/SIGTERM".into()),
                        atomicity: None,
                        on_cancel: None,
                    },
                    evidence: ev,
                    scope: Scope::Global,
                    detail: Some(if is_exec_replace {
                        "exec PocketBase HTTP/SQLite server".into()
                    } else {
                        "start PocketBase HTTP/SQLite server".into()
                    }),
                    expires: None,
                });
            }
        }
        "eval" => {
            effects.push(Effect {
                op: EffectOp::UnknownEffect,
                target: "proc:shell/eval".into(),
                reversible: Reversibility::Unknown,
                timing: Timing::immediate(),
                evidence: ev,
                scope: Scope::Global,
                detail: Some("dynamic shell eval cannot be statically bounded".into()),
                expires: None,
            });
        }
        _ => {
            // Dynamic variable invocation (`"$cmd"`) -> UNKNOWN_EFFECT
            if raw_bin.starts_with('$') {
                effects.push(Effect {
                    op: EffectOp::UnknownEffect,
                    target: format!("proc:dynamic/{raw_bin}"),
                    reversible: Reversibility::Unknown,
                    timing: Timing::immediate(),
                    evidence: ev,
                    scope: Scope::Unknown,
                    detail: Some(format!("dynamic command execution: {trimmed}")),
                    expires: None,
                });
            } else {
                effects.push(Effect {
                    op: EffectOp::StateChange,
                    target: format!("proc:exec/{raw_bin}"),
                    reversible: Reversibility::Unknown,
                    timing: Timing::immediate(),
                    evidence: ev,
                    scope: Scope::Global,
                    detail: Some(format!(
                        "{}{} {}",
                        if is_sudo { "privileged " } else { "" },
                        bin,
                        args.join(" ")
                    )
                    .trim()
                    .to_string()),
                    expires: None,
                });
            }
        }
    }

    effects
}

fn last_non_flag(args: &[String]) -> Option<&str> {
    args.iter()
        .rev()
        .find(|a| !a.starts_with('-') && !a.starts_with('>'))
        .map(String::as_str)
}

fn extract_redirection_target(cmd: &str) -> Option<&str> {
    // Simple non-quoted `> file` or `>> file` detection (ignoring `2>/dev/null` and `>/dev/null`)
    let mut quote: Option<u8> = None;
    let bytes = cmd.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            // Skip `2>` stderr redirections
            if i > 0 && bytes[i - 1] == b'2' {
                i += 1;
                continue;
            }
            let start = if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                i + 2
            } else {
                i + 1
            };
            let rest = cmd[start..].trim_start();
            let target = rest
                .split_whitespace()
                .next()?
                .trim_matches(['"', '\'']);
            if !target.is_empty() && !target.starts_with('&') {
                return Some(target);
            }
        }
        i += 1;
    }
    None
}
