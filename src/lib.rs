//! Transition Library — pure static `code -> IR -> DSL` compiler with swappable language frontends.

pub mod adapters;
pub mod audit;
pub mod cli_bind;
pub mod compose;
pub mod diff;
pub mod frontend;
pub mod frontends;
pub mod graph;
pub mod graphql;
pub mod hash;
pub mod ir;
pub mod mcp;
pub mod query;
pub mod schema;
pub mod serve;
pub mod vocab;
pub mod walker;
pub mod yaml;

use std::fs;
use std::path::{Path, PathBuf};

use crate::frontend::FrontendRegistry;
use crate::schema::{ActionTransition, TransitionLibrary};
use crate::walker::{compile_action, compile_library};

/// Pure-Rust `.git/HEAD` reader (spawns ZERO external `git` subprocesses, safe on untrusted repos).
/// Supports standard `.git/`, worktree/submodule `.git` gitdir files, loose refs, and `packed-refs`.
pub fn git_short_sha(repo_root: &Path) -> String {
    let Some(git_dir) = resolve_git_dir(repo_root) else {
        return "unknown".into();
    };
    let Ok(head_raw) = fs::read_to_string(git_dir.join("HEAD")) else {
        return "unknown".into();
    };
    let head = head_raw.trim();
    let full_sha = if let Some(ref_name) = head.strip_prefix("ref:") {
        let ref_rel = ref_name.trim();
        resolve_git_ref(&git_dir, ref_rel)
    } else {
        Some(head.to_string())
    };

    full_sha
        .filter(|s| s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|s| s[..7].to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn resolve_git_dir(repo_root: &Path) -> Option<PathBuf> {
    let dot_git = repo_root.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let target = raw.trim().strip_prefix("gitdir:")?.trim();
        let p = Path::new(target);
        return Some(if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_root.join(p)
        });
    }
    None
}

fn resolve_git_ref(git_dir: &Path, ref_rel: &str) -> Option<String> {
    // Reject path traversal in untrusted .git/HEAD
    if ref_rel.contains("..") || ref_rel.starts_with('/') {
        return None;
    }
    if let Ok(raw) = fs::read_to_string(git_dir.join(ref_rel)) {
        let sha = raw.trim();
        if !sha.is_empty() {
            return Some(sha.to_string());
        }
    }
    // Fallback: `.git/packed-refs`
    if let Ok(packed) = fs::read_to_string(git_dir.join("packed-refs")) {
        for line in packed.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with('^') {
                continue;
            }
            if let Some((sha, name)) = t.split_once(' ')
                && name.trim() == ref_rel
            {
                return Some(sha.trim().to_string());
            }
        }
    }
    None
}

/// Auto-discover and extract ALL actions in `repo_root` across all matching swappable frontends.
pub fn extract_repo_with_registry(
    registry: &FrontendRegistry,
    repo_root: &Path,
    only_frontend: Option<&str>,
    app_name: Option<&str>,
) -> Result<TransitionLibrary, String> {
    let app = app_name
        .map(str::to_string)
        .or_else(|| {
            fs::canonicalize(repo_root)
                .ok()
                .as_deref()
                .unwrap_or(repo_root)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
        })
        .unwrap_or_else(|| "app".into());
    let commit = git_short_sha(repo_root);
    let (ir, used_frontends) = registry.lower_matching(repo_root, only_frontend)?;
    let mut lib = compile_library(&ir, &app, &commit, used_frontends);
    lib.source_hashes = crate::hash::hash_evidence_files(repo_root, &lib.actions, &lib.not_mapped);
    Ok(lib)
}

/// Convenience helper for whole-repo extraction using default frontends.
pub fn extract_repo(repo_root: &Path) -> Result<TransitionLibrary, String> {
    let reg = FrontendRegistry::default();
    extract_repo_with_registry(&reg, repo_root, None, None)
}

/// Extract a single action using a `FrontendRegistry`.
pub fn extract_action_with_registry(
    registry: &FrontendRegistry,
    repo_root: &Path,
    action: &str,
    only_frontend: Option<&str>,
    app_name: Option<&str>,
) -> Result<ActionTransition, String> {
    let app = app_name
        .map(str::to_string)
        .or_else(|| {
            fs::canonicalize(repo_root)
                .ok()
                .as_deref()
                .unwrap_or(repo_root)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
        })
        .unwrap_or_else(|| "app".into());
    let commit = git_short_sha(repo_root);
    let (ir, _) = registry.lower_matching(repo_root, only_frontend)?;
    let full_action = if action.contains('.') {
        action.to_string()
    } else {
        format!("ui.{action}")
    };
    Ok(compile_action(&ir, &app, &commit, &full_action))
}

/// Convenience helper for single UI action extraction.
pub fn extract_ui_action(
    repo_root: &Path,
    handler_name: &str,
    app_name: Option<&str>,
) -> Result<ActionTransition, String> {
    let reg = FrontendRegistry::default();
    extract_action_with_registry(&reg, repo_root, handler_name, Some("js-oxc"), app_name)
}
