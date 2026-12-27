//! Swappable language frontend trait and registry.
//!
//! Adding a new language (Python, C, Bash, systemd, ...) means implementing
//! `LanguageFrontend` and registering it in `FrontendRegistry`. The IR walker,
//! DSL schema, YAML/JSON emitter, and query engine remain completely unchanged.

use std::path::Path;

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
}

pub struct FrontendRegistry {
    frontends: Vec<Box<dyn LanguageFrontend>>,
}

impl Default for FrontendRegistry {
    fn default() -> Self {
        let mut reg = Self {
            frontends: Vec::new(),
        };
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
        }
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
        let selected: Vec<&dyn LanguageFrontend> = match only_frontend {
            Some(id) => {
                let f = self.get(id).ok_or_else(|| {
                    format!(
                        "unknown frontend '{id}'; available: {:?}",
                        self.list_ids()
                    )
                })?;
                vec![f]
            }
            None => {
                let mut matched: Vec<&dyn LanguageFrontend> = self
                    .frontends
                    .iter()
                    .filter(|f| f.supports(repo_root))
                    .map(Box::as_ref)
                    .collect();
                // Avoid double-lowering Electron repos when both `gui-desktop-ipc`
                // and the dedicated `gui-electron` frontend match in auto mode.
                if matched.iter().any(|f| f.id() == "gui-desktop-ipc") {
                    matched.retain(|f| f.id() != "gui-electron");
                }
                matched
            }
        };

        if selected.is_empty() {
            return Err(format!(
                "no registered language frontend supports {}; available: {:?}",
                repo_root.display(),
                self.list_ids()
            ));
        }

        let mut merged = IrProgram::default();
        let mut used = Vec::new();
        for fe in selected {
            used.push(fe.id().to_string());
            let part = fe.lower(repo_root)?;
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
        merged
            .not_mapped
            .sort_by(|a, b| a.evidence.cmp(&b.evidence).then(a.selector.cmp(&b.selector)));
        Ok((merged, used))
    }
}
