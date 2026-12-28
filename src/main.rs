use std::collections::BTreeMap;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::Value;

use trans_state::audit::{AuditSeverity, audit_library, format_audit_sarif, format_audit_text};
use trans_state::cli_bind::before_command;
use trans_state::compose::{BeforeRequest, ServiceIndex, project_fields};
use trans_state::diff::diff_libraries;
use trans_state::frontend::{FileLimit, FrontendRegistry, MAX_FILE_BYTES};
use trans_state::graph::{
    build_transition_graph, format_graph_dot, format_graph_json, format_graph_mermaid,
};
use trans_state::graphql::execute_graphql;
use trans_state::hash::verify_manifest_hashes;
use trans_state::mcp::serve_mcp_stdio;
use trans_state::schema::{Surface, TransitionLibrary};
use trans_state::serve::serve_blocking;
use trans_state::yaml::to_canonical_yaml;
use trans_state::{extract_action_with_registry, extract_repo_with_registry};

#[derive(Parser)]
#[command(name = "trans-state", about = "Pure static software & OS transition compiler and query service")]
struct Cli {
    /// GUI and vanilla JS source size limit in bytes (default 512 KiB; max 16 MiB)
    #[arg(long, global = true, value_name = "N|max")]
    max_file_bytes: Option<FileLimit>,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Yaml,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum AuditFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum GraphFormat {
    Mermaid,
    Dot,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum SeverityArg {
    Critical,
    High,
    Medium,
    Low,
}

impl From<SeverityArg> for AuditSeverity {
    fn from(s: SeverityArg) -> Self {
        match s {
            SeverityArg::Critical => AuditSeverity::Critical,
            SeverityArg::High => AuditSeverity::High,
            SeverityArg::Medium => AuditSeverity::Medium,
            SeverityArg::Low => AuditSeverity::Low,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum SurfaceArg {
    Ui,
    Mcp,
    Http,
    Cli,
    Dbus,
    Hook,
}

impl From<SurfaceArg> for Surface {
    fn from(s: SurfaceArg) -> Self {
        match s {
            SurfaceArg::Ui => Surface::Ui,
            SurfaceArg::Mcp => Surface::Mcp,
            SurfaceArg::Http => Surface::Http,
            SurfaceArg::Cli => Surface::Cli,
            SurfaceArg::Dbus => Surface::Dbus,
            SurfaceArg::Hook => Surface::Hook,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Statically extract ALL actions in a repo/directory (or one action via --handler)
    Extract {
        #[arg(long)]
        repo: PathBuf,
        /// Optional logical app/package name override (defaults to directory name)
        #[arg(long)]
        app: Option<String>,
        /// Optional single action ID (e.g. `ui.deleteEvent`, `mcp.delete_event`)
        #[arg(long)]
        handler: Option<String>,
        /// Optional explicit language frontend ID (defaults to all matching frontends)
        #[arg(long)]
        frontend: Option<String>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Yaml)]
        format: OutputFormat,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Query `before(action, given)` against a repo or a directory of `*.transitions.json` manifests
    Before {
        /// Extract on the fly from a repo path (mutually exclusive with --dir)
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Load pre-extracted `*.transitions.json` manifests from a directory
        #[arg(long)]
        dir: Option<PathBuf>,
        /// App name (optional when --repo is used)
        #[arg(long)]
        app: Option<String>,
        /// Action ID, e.g. `ui.deleteEvent`, `mcp.delete_event`, `os.systemd.timer.fstrim`
        #[arg(long)]
        action: String,
        #[arg(long)]
        frontend: Option<String>,
        /// Conditions as a JSON object, e.g. '{"ui.editing_event": true}'
        #[arg(long, default_value = "{}")]
        given: String,
        /// Cross-action link composition depth (0..=4)
        #[arg(long, default_value_t = 0)]
        depth: usize,
        /// Optional comma-separated top-level fields to return (e.g. status,has_irreversible,missing_conditions)
        #[arg(long)]
        fields: Option<String>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Yaml)]
        format: OutputFormat,
    },
    /// Resolve a UI selector/label, CLI command, MCP tool, or D-Bus name to action IDs
    Resolve {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        query: String,
        #[arg(long, value_enum)]
        surface: Option<SurfaceArg>,
        #[arg(long)]
        app: Option<String>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Yaml)]
        format: OutputFormat,
    },
    /// Parse a concrete CLI command (e.g. `ffmpeg -y -i in.mp4 out.mp4`) and predict its transition
    BeforeCmd {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        cmd: String,
        #[arg(long, default_value = "{}")]
        given: String,
        #[arg(long, default_value_t = 1)]
        depth: usize,
        #[arg(long, value_enum, default_value_t = OutputFormat::Yaml)]
        format: OutputFormat,
    },
    /// Diff two versioned `*.transitions.json` manifests for security/behavior regressions
    Diff {
        #[arg(long)]
        old: PathBuf,
        #[arg(long)]
        new: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Yaml)]
        format: OutputFormat,
    },
    /// Verify SHA-256 source-file provenance hashes recorded in a `*.transitions.json` manifest
    VerifyHashes {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Yaml)]
        format: OutputFormat,
    },
    /// Execute a GraphQL query against a directory of `*.transitions.json` manifests
    Graphql {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        query: String,
        #[arg(long)]
        variables: Option<String>,
    },
    /// Run the HTTP/JSON + GraphQL queryable transition service over `*.transitions.json` manifests
    Serve {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: String,
    },
    /// Run the zero-dependency stdio MCP (Model Context Protocol) JSON-RPC 2.0 server
    Mcp,
    /// Run deterministic static security, atomicity, IPC, and shared-state audit
    Audit {
        /// Extract and audit a repo on the fly (mutually exclusive with --manifest)
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Audit a pre-extracted `*.transitions.json` manifest
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Optional logical app name override (when --repo is used)
        #[arg(long)]
        app: Option<String>,
        /// Optional explicit language frontend ID (when --repo is used)
        #[arg(long)]
        frontend: Option<String>,
        #[arg(long, value_enum, default_value_t = AuditFormat::Text)]
        format: AuditFormat,
        /// Exit with code 2 if any finding meets or exceeds this severity
        #[arg(long, value_enum)]
        fail_on: Option<SeverityArg>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Export the Action <-> State transition graph, Spaghetti Score, and refactor suggestions
    Graph {
        /// Extract and graph a repo on the fly (mutually exclusive with --manifest)
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Graph a pre-extracted `*.transitions.json` manifest
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Optional logical app name override (when --repo is used)
        #[arg(long)]
        app: Option<String>,
        /// Optional explicit language frontend ID (when --repo is used)
        #[arg(long)]
        frontend: Option<String>,
        #[arg(long, value_enum, default_value_t = GraphFormat::Mermaid)]
        format: GraphFormat,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List registered swappable language frontends
    Frontends,
}

fn write_file_atomic(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "out".into());
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{pid}"));
    fs::write(&tmp, content)?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn report_oversized(skipped: &BTreeMap<PathBuf, u64>, limit: u64) -> bool {
    const MAX_MIB: u64 = MAX_FILE_BYTES / (1024 * 1024);
    let files = |n| if n == 1 { "file" } else { "files" };
    let count = skipped.len();
    let mut eligible = 0;
    eprintln!(
        "warning: GUI/JS discovery skipped {count} {} over the {limit}-byte limit:",
        files(count)
    );
    for (path, size) in skipped {
        if *size > MAX_FILE_BYTES {
            eprintln!("  {path:?} ({size} bytes; exceeds the {MAX_MIB} MiB maximum)");
        } else {
            eligible += 1;
            eprintln!("  {path:?} ({size} bytes)");
        }
    }
    if eligible == 0 {
        return false;
    }
    if io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && io::stderr().is_terminal()
        && std::env::var_os("CI").is_none()
    {
        let noun = files(eligible);
        eprint!("Retry {eligible} skipped {noun} at the maximum limit ({MAX_MIB} MiB) now? [y/N] ");
        let mut reply = String::new();
        if io::stderr().flush().is_ok()
            && io::stdin().read_line(&mut reply).is_ok()
            && matches!(reply.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        {
            eprintln!("Including {eligible} additional {noun} in this scan.");
            return true;
        }
    }
    eprintln!("Coverage is incomplete. Rerun with --max-file-bytes max to include eligible files.");
    false
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mut registry = FrontendRegistry::default();
    registry.set_file_limit(cli.max_file_bytes.unwrap_or_default());
    if !matches!(cli.cmd, Command::Mcp) {
        registry.on_skipped(report_oversized);
    }

    match cli.cmd {
        Command::Frontends => {
            for id in registry.list_ids() {
                println!("{id}");
            }
        }
        Command::Extract {
            repo,
            app,
            handler,
            frontend,
            format,
            out,
        } => {
            let rendered = if let Some(h) = handler {
                let tr = extract_action_with_registry(
                    &registry,
                    &repo,
                    &h,
                    frontend.as_deref(),
                    app.as_deref(),
                )?;
                match format {
                    OutputFormat::Yaml => to_canonical_yaml(&tr),
                    OutputFormat::Json => serde_json::to_string_pretty(&tr)? + "\n",
                }
            } else {
                let lib = extract_repo_with_registry(
                    &registry,
                    &repo,
                    frontend.as_deref(),
                    app.as_deref(),
                )?;
                match format {
                    OutputFormat::Yaml => to_canonical_yaml(&lib),
                    OutputFormat::Json => serde_json::to_string_pretty(&lib)? + "\n",
                }
            };
            if let Some(path) = out {
                write_file_atomic(&path, &rendered)?;
            } else {
                print!("{rendered}");
            }
        }
        Command::Before {
            repo,
            dir,
            app,
            action,
            frontend,
            given,
            depth,
            fields,
            format,
        } => {
            let mut index = ServiceIndex::new();
            let resolved_app = if let Some(d) = dir {
                index.load_json_dir(&d)?;
                app.ok_or("`--app` is required when querying with `--dir`")?
            } else if let Some(r) = repo {
                let lib = extract_repo_with_registry(
                    &registry,
                    &r,
                    frontend.as_deref(),
                    app.as_deref(),
                )?;
                let name = lib.app.clone();
                index.add_library(lib);
                name
            } else {
                return Err("provide either `--dir <manifests>` or `--repo <path>`".into());
            };

            let given_map: BTreeMap<String, Value> = serde_json::from_str(&given)?;
            let fields_vec = fields.map(|f| {
                f.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            });
            let req = BeforeRequest {
                app: resolved_app,
                action,
                given: given_map,
                depth,
                fields: fields_vec.clone(),
            };
            let res = index.before_composed(&req);
            let projected = project_fields(&res, fields_vec.as_deref());
            match format {
                OutputFormat::Yaml => print!("{}", to_canonical_yaml(&projected)),
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&projected)?),
            }
        }
        Command::Resolve {
            dir,
            query,
            surface,
            app,
            format,
        } => {
            let mut index = ServiceIndex::new();
            index.load_json_dir(&dir)?;
            let matches = index.resolve(surface.map(Into::into), &query, app.as_deref());
            match format {
                OutputFormat::Yaml => print!("{}", to_canonical_yaml(&matches)),
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&matches)?),
            }
        }
        Command::BeforeCmd {
            dir,
            cmd,
            given,
            depth,
            format,
        } => {
            let mut index = ServiceIndex::new();
            if let Some(d) = dir {
                index.load_json_dir(&d)?;
            }
            let given_map: BTreeMap<String, Value> = serde_json::from_str(&given)?;
            let res = before_command(&index, &cmd, &given_map, depth);
            match format {
                OutputFormat::Yaml => print!("{}", to_canonical_yaml(&res)),
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&res)?),
            }
        }
        Command::Diff { old, new, format } => {
            let old_lib: TransitionLibrary = serde_json::from_str(&fs::read_to_string(&old)?)?;
            let new_lib: TransitionLibrary = serde_json::from_str(&fs::read_to_string(&new)?)?;
            let diff = diff_libraries(&old_lib, &new_lib);
            match format {
                OutputFormat::Yaml => print!("{}", to_canonical_yaml(&diff)),
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&diff)?),
            }
        }
        Command::VerifyHashes {
            repo,
            manifest,
            format,
        } => {
            let lib: TransitionLibrary = serde_json::from_str(&fs::read_to_string(&manifest)?)?;
            let report = verify_manifest_hashes(&repo, &lib);
            match format {
                OutputFormat::Yaml => print!("{}", to_canonical_yaml(&report)),
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
            }
            if !report.ok {
                std::process::exit(1);
            }
        }
        Command::Graphql {
            dir,
            query,
            variables,
        } => {
            let mut index = ServiceIndex::new();
            index.load_json_dir(&dir)?;
            let vars: Option<Value> = match variables {
                Some(raw) => Some(serde_json::from_str(&raw)?),
                None => None,
            };
            let res = execute_graphql(&index, &query, vars.as_ref());
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Command::Audit {
            repo,
            manifest,
            app,
            frontend,
            format,
            fail_on,
            out,
        } => {
            let lib: TransitionLibrary = match (repo, manifest) {
                (Some(r), None) => extract_repo_with_registry(
                    &registry,
                    &r,
                    frontend.as_deref(),
                    app.as_deref(),
                )?,
                (None, Some(m)) => serde_json::from_str(&fs::read_to_string(&m)?)?,
                _ => {
                    return Err("audit requires exactly one of --repo or --manifest".into());
                }
            };
            let report = audit_library(&lib);
            let rendered = match format {
                AuditFormat::Text => format_audit_text(&report),
                AuditFormat::Json => serde_json::to_string_pretty(&report)? + "\n",
                AuditFormat::Sarif => {
                    serde_json::to_string_pretty(&format_audit_sarif(&report))? + "\n"
                }
            };
            if let Some(out_path) = out {
                write_file_atomic(&out_path, &rendered)?;
            } else {
                print!("{rendered}");
            }
            if let Some(threshold) = fail_on {
                let min_sev: AuditSeverity = threshold.into();
                if report.findings.iter().any(|f| f.severity >= min_sev) {
                    std::process::exit(2);
                }
            }
        }
        Command::Graph {
            repo,
            manifest,
            app,
            frontend,
            format,
            out,
        } => {
            let lib: TransitionLibrary = match (repo, manifest) {
                (Some(r), None) => extract_repo_with_registry(
                    &registry,
                    &r,
                    frontend.as_deref(),
                    app.as_deref(),
                )?,
                (None, Some(m)) => serde_json::from_str(&fs::read_to_string(&m)?)?,
                _ => {
                    return Err("graph requires exactly one of --repo or --manifest".into());
                }
            };
            let graph = build_transition_graph(&lib);
            let rendered = match format {
                GraphFormat::Mermaid => format_graph_mermaid(&graph),
                GraphFormat::Dot => format_graph_dot(&graph),
                GraphFormat::Json => {
                    serde_json::to_string_pretty(&format_graph_json(&graph))? + "\n"
                }
            };
            if let Some(out_path) = out {
                write_file_atomic(&out_path, &rendered)?;
            } else {
                print!("{rendered}");
            }
        }
        Command::Serve { dir, bind } => {
            let mut index = ServiceIndex::new();
            let loaded = index.load_json_dir(&dir)?;
            eprintln!(
                "trans-state serve listening on http://{bind} ({loaded} manifests, {} apps)",
                index.list_apps().len()
            );
            serve_blocking(&bind, Arc::new(index))?;
        }
        Command::Mcp => {
            serve_mcp_stdio(&registry)?;
        }
    }
    Ok(())
}
