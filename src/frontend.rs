//! Swappable language frontend trait and registry.
//!
//! Adding a new language (Python, C, Bash, systemd, ...) means implementing
//! `LanguageFrontend` and registering it in `FrontendRegistry`. The IR walker,
//! DSL schema, YAML/JSON emitter, and query engine remain completely unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::frontends::c_cli::CCliFrontend;
use crate::frontends::gui_android::GuiAndroidFrontend;
use crate::frontends::gui_desktop_ipc::{GuiDesktopIpcFrontend, GuiElectronFrontend};
use crate::frontends::gui_gtk::GuiGtkFrontend;
use crate::frontends::gui_qt::GuiQtFrontend;
use crate::frontends::js_oxc::JsOxcFrontend;
use crate::frontends::linux_os::LinuxOsFrontend;
use crate::frontends::python_cli::PythonCliFrontend;
use crate::frontends::python_mcp::PythonMcpFrontend;
use crate::frontends::python_web::PythonWebFrontend;
use crate::frontends::rust_lang::RustFrontend;
use crate::frontends::shell_posix::ShellPosixFrontend;
use crate::frontends::ts_nextjs::TsNextjsFrontend;
use crate::ir::IrProgram;
use crate::schema::{NotMappedSurface, SIZE_LIMIT_KIND, Surface};

pub const DEFAULT_FILE_BYTES: u64 = 512 * 1024;
/// Keep an upper bound even on retries: parsing can use much more RAM than the source.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct FileLimit(u64);

impl Default for FileLimit {
    fn default() -> Self {
        Self(DEFAULT_FILE_BYTES)
    }
}

impl std::str::FromStr for FileLimit {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        if s == "max" {
            return Ok(Self(MAX_FILE_BYTES));
        }
        s.parse::<u64>()
            .ok()
            .filter(|n| (1..=MAX_FILE_BYTES).contains(n))
            .map(Self)
            .ok_or_else(|| format!("expected 1..={MAX_FILE_BYTES} bytes or 'max'"))
    }
}

pub(crate) fn default_sources(mut files: Vec<PathBuf>) -> Vec<PathBuf> {
    files.retain(|p| p.metadata().is_ok_and(|m| m.len() <= DEFAULT_FILE_BYTES));
    files
}

pub trait LanguageFrontend: Send + Sync {
    /// Unique identifier for CLI selection, e.g. `"js-oxc"`, `"python-mcp"`, `"posix-cli"`.
    fn id(&self) -> &'static str;

    /// Human-readable language/stack label.
    fn language(&self) -> &'static str;

    /// Return true if this frontend knows how to lower files in `repo_root`.
    fn supports(&self, repo_root: &Path) -> bool;

    /// Pure static lowering from source code on disk into language-neutral `IrProgram`.
    /// Implementations MUST NOT execute the target program.
    fn lower(&self, repo_root: &Path) -> Result<IrProgram, String>;

    /// Opt in to size-limited discovery. Uncapped plugins keep their original methods.
    fn source_candidates(&self, _root: &Path) -> Vec<PathBuf> {
        Vec::new()
    }

    fn supports_sources(&self, root: &Path, _files: &[PathBuf]) -> bool {
        self.supports(root)
    }

    fn lower_sources(&self, root: &Path, _files: &[PathBuf]) -> Result<IrProgram, String> {
        self.lower(root)
    }
}

/// Called once before detection. Return true to retry only skipped paths at MAX_FILE_BYTES.
pub type OversizeHandler = fn(&BTreeMap<PathBuf, u64>, u64) -> bool;

pub struct FrontendRegistry {
    frontends: Vec<Box<dyn LanguageFrontend>>,
    limit: FileLimit,
    allow_oversized: BTreeSet<PathBuf>,
    on_skipped: Option<OversizeHandler>,
}

impl Default for FrontendRegistry {
    fn default() -> Self {
        let mut reg = Self::empty();
        reg.register(Box::new(JsOxcFrontend));
        reg.register(Box::new(TsNextjsFrontend));
        reg.register(Box::new(PythonMcpFrontend));
        reg.register(Box::new(PythonCliFrontend));
        reg.register(Box::new(PythonWebFrontend));
        reg.register(Box::new(ShellPosixFrontend));
        reg.register(Box::new(LinuxOsFrontend));
        reg.register(Box::new(RustFrontend));
        reg.register(Box::new(CCliFrontend));
        reg.register(Box::new(GuiGtkFrontend));
        reg.register(Box::new(GuiQtFrontend));
        reg.register(Box::new(GuiDesktopIpcFrontend));
        reg.register(Box::new(GuiElectronFrontend));
        reg.register(Box::new(GuiAndroidFrontend));
        reg
    }
}

impl FrontendRegistry {
    pub fn empty() -> Self {
        Self {
            frontends: Vec::new(),
            limit: FileLimit::default(),
            allow_oversized: BTreeSet::new(),
            on_skipped: None,
        }
    }

    pub fn set_file_limit(&mut self, limit: FileLimit) {
        self.limit = limit;
    }

    /// Raise the size limit to `MAX_FILE_BYTES` for only these repo-relative paths.
    pub fn set_allow_oversized<I>(&mut self, paths: I)
    where
        I: IntoIterator<Item = PathBuf>,
    {
        self.allow_oversized = paths.into_iter().collect();
    }

    pub fn on_skipped(&mut self, callback: OversizeHandler) {
        self.on_skipped = Some(callback);
    }

    pub fn register(&mut self, frontend: Box<dyn LanguageFrontend>) {
        self.frontends.push(frontend);
    }

    pub fn list_ids(&self) -> Vec<&'static str> {
        self.frontends.iter().map(|f| f.id()).collect()
    }

    pub fn get(&self, id: &str) -> Option<&dyn LanguageFrontend> {
        self.frontends
            .iter()
            .find(|f| f.id() == id)
            .map(Box::as_ref)
    }

    /// Lower all matching frontends for `repo_root`, returning `(merged_ir, used_frontend_ids)`.
    pub fn lower_matching(
        &self,
        repo_root: &Path,
        only_frontend: Option<&str>,
    ) -> Result<(IrProgram, Vec<String>), String> {
        let frontends: Vec<&dyn LanguageFrontend> = match only_frontend {
            Some(id) => vec![self.get(id).ok_or_else(|| {
                format!("unknown frontend '{id}'; available: {:?}", self.list_ids())
            })?],
            None => self.frontends.iter().map(Box::as_ref).collect(),
        };

        self.lower_frontends(repo_root, frontends, only_frontend.is_none())
    }

    fn lower_frontends(
        &self,
        repo_root: &Path,
        frontends: Vec<&dyn LanguageFrontend>,
        auto_detect: bool,
    ) -> Result<(IrProgram, Vec<String>), String> {
        // Decide coverage before detection: the only framework marker may itself be oversized.
        let mut skipped = BTreeMap::new();
        let mut selected = Vec::new();
        let mut limit = self.limit.0;
        for fe in frontends {
            let mut files = fe.source_candidates(repo_root);
            files.retain(|path| {
                let Ok(meta) = path.metadata() else {
                    return false;
                };
                let rel = path.strip_prefix(repo_root).unwrap_or(path);
                let effective_limit = if self.allow_oversized.contains(rel) {
                    MAX_FILE_BYTES
                } else {
                    limit
                };
                if meta.len() > effective_limit {
                    skipped.insert(rel.to_owned(), meta.len());
                }
                true
            });
            selected.push((fe, files));
        }
        if !skipped.is_empty() {
            if self.on_skipped.is_some_and(|ask| ask(&skipped, limit)) {
                limit = MAX_FILE_BYTES;
                skipped.retain(|_, bytes| *bytes > limit);
            }
            for (_, files) in &mut selected {
                files.retain(|p| !skipped.contains_key(p.strip_prefix(repo_root).unwrap_or(p)));
            }
        }
        if auto_detect {
            selected.retain(|(fe, files)| fe.supports_sources(repo_root, files));
            // The combined desktop frontend already handles Electron.
            if selected.iter().any(|(fe, _)| fe.id() == "gui-desktop-ipc") {
                selected.retain(|(fe, _)| fe.id() != "gui-electron");
            }
        }

        if selected.is_empty() {
            let mut error = format!(
                "no registered language frontend supports {}; available: {:?}",
                repo_root.display(),
                self.list_ids()
            );
            // With no manifest and no reporter, the error is the only coverage signal.
            if self.on_skipped.is_none() {
                for (path, bytes) in skipped {
                    error.push_str(&format!(
                        "\nwarning: skipped {path:?} ({bytes} bytes; limit: {limit} bytes)"
                    ));
                }
            }
            return Err(error);
        }

        let mut merged = IrProgram::default();
        let mut used = Vec::new();
        for (path, bytes) in skipped {
            merged.not_mapped.push(NotMappedSurface {
                surface: Surface::Ui,
                kind: SIZE_LIMIT_KIND.into(),
                selector: path.to_string_lossy().into_owned(),
                // No source was read: never hash the file as evidence of coverage.
                evidence: "<file metadata>".into(),
                reason: format!(
                    "Skipped during GUI/JS discovery: {bytes} bytes (limit: {limit} bytes)"
                ),
            });
        }
        for (fe, files) in selected {
            used.push(fe.id().to_string());
            let part = fe.lower_sources(repo_root, &files)?;
            if merged.primary_source.is_empty() {
                merged.primary_source = part.primary_source;
            }
            for (k, v) in part.entries {
                merged.entries.insert(k, v);
            }
            for (k, v) in part.functions {
                merged.functions.insert(k, v);
            }
            merged.not_mapped.extend(part.not_mapped);
        }
        merged.not_mapped.sort_by(|a, b| {
            a.evidence
                .cmp(&b.evidence)
                .then(a.selector.cmp(&b.selector))
        });
        Ok((merged, used))
    }
}

/// Direct calls to a size-limited frontend must retain the registry's coverage diagnostics.
pub(crate) fn lower_default(
    frontend: &dyn LanguageFrontend,
    root: &Path,
) -> Result<IrProgram, String> {
    FrontendRegistry::empty()
        .lower_frontends(root, vec![frontend], false)
        .map(|(ir, _)| ir)
}
