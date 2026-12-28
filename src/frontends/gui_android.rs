//! Swappable Android native GUI frontend (pure Rust, zero execution).
//!
//! Statically lowers Android app declarations and UI callbacks into `IrProgram`:
//! - `AndroidManifest.xml` (`<uses-permission>`, `<activity>`, `<service>`, `<receiver>`, `<provider>`)
//! - `res/values/strings.xml` resource resolution (`@string/...`, `stringResource(R.string...)`)
//! - Jetpack Compose (`.kt`): `Button`, `FilledTonalButton`, `ElevatedButton`, `OutlinedButton`,
//!   `TextButton`, `IconButton`, `FloatingActionButton`, `ExtendedFloatingActionButton`,
//!   `DropdownMenuItem`, `NavigationBarItem`, `Switch`, `Checkbox`, `RadioButton`,
//!   `AlertDialog`, and `.clickable { ... }`
//! - Classic Android XML Layouts (`res/layout/*.xml`) + Kotlin/Java View bindings
//!   (`findViewById`, `binding.*`, `setOnClickListener`, `setOnCheckedChangeListener`,
//!   `AlertDialog.Builder`, `onOptionsItemSelected`)
//! - Room (`@Delete`/`@Insert`/`@Update`), Retrofit (`@POST`/`@PUT`/`@PATCH`/`@DELETE`),
//!   SharedPreferences / DataStore, SQLite / ContentResolver, Intents/Services/Broadcasts,
//!   Coroutines / WorkManager, Filesystem, Clipboard, Notifications/Toasts, and
//!   bounded 2-hop helper/ViewModel inlining.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::frontend::{LanguageFrontend, default_sources, lower_default};
use crate::frontends::gui_common::{
    bool_guard_exit, gui_candidates, with_extensions, confirm_dialog_guard, effect_clipboard_write,
    effect_deferred_worker, effect_fs_delete, effect_fs_write, effect_settings_write,
    effect_ui_notify, effect_ui_state, extract_brace_body, file_dialog_guard, gui_trigger,
    make_guard, rel_path, sanitize_action_segment, strip_c_style_comments,
};
use crate::ir::{IrEntry, IrProgram, IrStmt};
use crate::schema::{
    Atomicity, ConditionGuard, Effect, EffectOp, NotMappedSurface, Outcome, Reversibility, Scope,
    Surface, Timing, TimingPhase,
};

const MAX_INLINE_DEPTH: usize = 2;

const COMPOSE_COMPONENTS: &[(&str, &str)] = &[
    ("ExtendedFloatingActionButton", "button"),
    ("FloatingActionButton", "button"),
    ("FilledTonalButton", "button"),
    ("ElevatedButton", "button"),
    ("OutlinedButton", "button"),
    ("TextButton", "button"),
    ("IconButton", "button"),
    ("DropdownMenuItem", "menuitem"),
    ("NavigationBarItem", "menuitem"),
    ("RadioButton", "radio"),
    ("Checkbox", "checkbox"),
    ("Switch", "switch"),
    ("AlertDialog", "dialog"),
    ("Button", "button"),
];

const XML_INTERACTIVE_TAGS: &[(&str, &str)] = &[
    ("ExtendedFloatingActionButton", "button"),
    ("FloatingActionButton", "button"),
    ("MaterialButton", "button"),
    ("ImageButton", "button"),
    ("Button", "button"),
    ("SwitchMaterial", "switch"),
    ("SwitchCompat", "switch"),
    ("Switch", "switch"),
    ("ToggleButton", "checkbox"),
    ("CheckBox", "checkbox"),
    ("RadioButton", "radio"),
    ("MenuItem", "menuitem"),
    ("item", "menuitem"),
];

const ANDROID_IMPORT_PREFIXES: &[&str] = &[
    "import android.",
    "import androidx.compose.",
    "import androidx.activity.",
    "import androidx.appcompat.",
    "import androidx.fragment.",
];

pub struct GuiAndroidFrontend;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SrcLang {
    Kotlin,
    Java,
}

#[derive(Debug, Clone)]
struct ManifestComponent {
    kind: &'static str, // "activity" | "service" | "receiver" | "provider"
    raw_name: String,
    short_name: String,
    exported: Option<bool>,
    foreground_service_type: Option<String>,
    label: Option<String>,
    is_launcher: bool,
    actions: Vec<String>,
    schemes: Vec<String>,
    evidence: String,
}

#[derive(Debug, Clone)]
struct XmlWidget {
    id: Option<String>,
    role: &'static str,
    label: Option<String>,
    on_click: Option<String>,
    context: String,
    evidence: String,
}

#[derive(Debug, Clone)]
struct RoomOrRetrofitSpec {
    op: EffectOp,
    target: String,
    scope: Scope,
    reversible: Reversibility,
    detail: String,
}

#[derive(Debug, Clone)]
struct FuncDef {
    full_name: String,
    short_name: String,
    class_name: Option<String>,
    is_composable: bool,
    lang: SrcLang,
    rel: String,
    body_start_line: usize,
    /// Stripped body text (exact line count preserved relative to `body_start_line`).
    body_src: String,
    /// Leading annotation lines (stripped).
    annotation_spec: Option<RoomOrRetrofitSpec>,
}

#[derive(Debug, Clone)]
struct ParsedSource {
    rel: String,
    lang: SrcLang,
    stripped: String,
}

struct CodeIndex {
    funcs_by_full: BTreeMap<String, FuncDef>,
    funcs_by_short: BTreeMap<String, Vec<String>>,
    /// Map lowercase field/variable name -> inferred class name (e.g. `viewModel` -> `NotesViewModel`).
    var_types: BTreeMap<String, String>,
    strings: BTreeMap<String, String>,
    xml_widgets_by_id: BTreeMap<String, XmlWidget>,
}

impl CodeIndex {
    fn resolve_r_string(&self, key: &str) -> Option<String> {
        self.strings.get(key).cloned()
    }

    fn lookup_func(
        &self,
        receiver: Option<&str>,
        method: &str,
        current_class: Option<&str>,
    ) -> Option<&FuncDef> {
        if let Some(recv) = receiver {
            let recv_clean = recv.trim();
            if !recv_clean.is_empty() && recv_clean != "this" {
                // Direct class name match (e.g. NotesViewModel.delete)
                let direct = format!("{recv_clean}.{method}");
                if let Some(f) = self.funcs_by_full.get(&direct) {
                    return Some(f);
                }
                // Variable type lookup (e.g. viewModel -> NotesViewModel)
                if let Some(ty) = self.var_types.get(&recv_clean.to_ascii_lowercase()) {
                    let typed = format!("{ty}.{method}");
                    if let Some(f) = self.funcs_by_full.get(&typed) {
                        return Some(f);
                    }
                }
                // Fuzzy match: receiver lowercase suffix matches class lowercase
                let recv_low = recv_clean.to_ascii_lowercase();
                if let Some(cands) = self.funcs_by_short.get(method) {
                    for full in cands {
                        if let Some(f) = self.funcs_by_full.get(full)
                            && let Some(cls) = &f.class_name
                        {
                            let cls_low = cls.to_ascii_lowercase();
                            if cls_low == recv_low || cls_low.ends_with(&recv_low) {
                                return Some(f);
                            }
                        }
                    }
                }
                // Avoid mis-resolving calls on unknown external receivers like `android.Log.e`
                // unless uniquely matched as a local DAO/ViewModel class.
                return None;
            }
        }

        if let Some(cls) = current_class {
            let key = format!("{cls}.{method}");
            if let Some(f) = self.funcs_by_full.get(&key) {
                return Some(f);
            }
        }

        self.funcs_by_short
            .get(method)
            .and_then(|cands| cands.first())
            .and_then(|full| self.funcs_by_full.get(full))
    }

    fn lookup_xml_widget(&self, id: &str) -> Option<&XmlWidget> {
        if let Some(w) = self.xml_widgets_by_id.get(id) {
            return Some(w);
        }
        let snake = camel_to_snake(id);
        self.xml_widgets_by_id.get(&snake)
    }
}

impl LanguageFrontend for GuiAndroidFrontend {
    fn id(&self) -> &'static str {
        "gui-android"
    }

    fn language(&self) -> &'static str {
        "android-gui"
    }

    fn source_candidates(&self, repo_root: &Path) -> Vec<PathBuf> {
        gui_candidates(repo_root, &["xml", "kt", "java"])
            .into_iter()
            .filter(|p| !is_test_path(repo_root, p))
            .collect()
    }

    fn supports(&self, root: &Path) -> bool {
        self.supports_sources(root, &default_sources(self.source_candidates(root)))
    }

    fn lower(&self, root: &Path) -> Result<IrProgram, String> {
        lower_default(self, root)
    }

    fn supports_sources(&self, _repo_root: &Path, files: &[PathBuf]) -> bool {
        // 1. Check AndroidManifest.xml
        for path in with_extensions(files, &["xml"]) {
            let is_manifest = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("AndroidManifest.xml"));
            if is_manifest
                && let Ok(src) = fs::read_to_string(&path)
                && is_android_manifest(&src)
            {
                return true;
            }
        }

        // 2. Check .kt / .java imports outside comments and strings
        for path in with_extensions(files, &["kt", "java"]) {
            if let Ok(src) = fs::read_to_string(&path)
                && has_android_imports(&src)
            {
                return true;
            }
        }
        false
    }

    fn lower_sources(&self, repo_root: &Path, files: &[PathBuf]) -> Result<IrProgram, String> {
        let mut ir = IrProgram::default();
        let mut seen_not_mapped: BTreeSet<(String, String, String)> = BTreeSet::new();

        let xml_files = with_extensions(files, &["xml"]);
        let code_files = with_extensions(files, &["kt", "java"]);

        // 1. Parse res/values/strings.xml
        let strings = load_strings_xml(repo_root, &xml_files);

        // 2. Parse AndroidManifest.xml files
        let mut manifest_components: Vec<ManifestComponent> = Vec::new();
        let mut declared_permissions: BTreeSet<String> = BTreeSet::new();
        for path in &xml_files {
            let is_manifest = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("AndroidManifest.xml"));
            if !is_manifest {
                continue;
            }
            let Ok(src) = fs::read_to_string(path) else {
                continue;
            };
            if !is_android_manifest(&src) {
                continue;
            }
            let rel = rel_path(repo_root, path);
            if ir.primary_source.is_empty() {
                ir.primary_source = rel.clone();
            }
            let (comps, perms) = parse_android_manifest(&src, &rel, &strings);
            manifest_components.extend(comps);
            declared_permissions.extend(perms);
        }

        // 3. Parse res/layout/*.xml files
        let mut xml_widgets: Vec<XmlWidget> = Vec::new();
        let mut xml_widgets_by_id: BTreeMap<String, XmlWidget> = BTreeMap::new();
        for path in &xml_files {
            let rel = rel_path(repo_root, path);
            if !is_layout_xml(&rel) {
                continue;
            }
            let Ok(src) = fs::read_to_string(path) else {
                continue;
            };
            let parsed = parse_layout_xml(&src, &rel, &strings);
            for w in parsed {
                if let Some(id) = &w.id {
                    xml_widgets_by_id.entry(id.clone()).or_insert_with(|| w.clone());
                }
                xml_widgets.push(w);
            }
        }

        // 4. Parse all Kotlin/Java sources & index classes/functions/var types
        let mut sources: Vec<ParsedSource> = Vec::new();
        let mut funcs_by_full: BTreeMap<String, FuncDef> = BTreeMap::new();
        let mut funcs_by_short: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut var_types: BTreeMap<String, String> = BTreeMap::new();

        for path in &code_files {
            let Ok(raw) = fs::read_to_string(path) else {
                continue;
            };
            let rel = rel_path(repo_root, path);
            if ir.primary_source.is_empty() {
                ir.primary_source = rel.clone();
            }
            let lang = match path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                Some("kt") => SrcLang::Kotlin,
                _ => SrcLang::Java,
            };
            let stripped = strip_kotlin_java_comments(&raw, lang);

            extract_var_types(&stripped, &mut var_types);
            let defs = index_functions(&stripped, &rel, lang);
            for def in defs {
                funcs_by_short
                    .entry(def.short_name.clone())
                    .or_default()
                    .push(def.full_name.clone());
                funcs_by_full.insert(def.full_name.clone(), def);
            }

            sources.push(ParsedSource {
                rel,
                lang,
                stripped,
            });
        }

        for list in funcs_by_short.values_mut() {
            list.sort();
            list.dedup();
        }

        let index = CodeIndex {
            funcs_by_full,
            funcs_by_short,
            var_types,
            strings,
            xml_widgets_by_id,
        };

        // 5. Emit AndroidManifest.xml entry points linked to class lifecycles
        for comp in &manifest_components {
            if !should_emit_manifest_component(comp) {
                continue;
            }
            let seg = sanitize_action_segment(&comp.short_name);
            let action_id = format!("ui.android.{}.{seg}", comp.kind);
            let event = match comp.kind {
                "activity" => "launch",
                "service" => "start",
                "receiver" => "broadcast",
                _ => "query",
            };
            let role = match comp.kind {
                "activity" => "window",
                "service" => "service",
                "receiver" => "receiver",
                _ => "provider",
            };
            let selector = format!("android:{}/{}", comp.kind, comp.short_name);
            let mut ctx_parts = Vec::new();
            if comp.is_launcher {
                ctx_parts.push("launcher".to_string());
            }
            if let Some(fst) = &comp.foreground_service_type {
                ctx_parts.push(format!("fg={fst}"));
            }
            if !comp.actions.is_empty() {
                ctx_parts.push(format!("actions={}", comp.actions.join(",")));
            }
            if !comp.schemes.is_empty() {
                ctx_parts.push(format!("schemes={}", comp.schemes.join(",")));
            }
            if !declared_permissions.is_empty() && comp.is_launcher {
                let perms_preview: Vec<String> = declared_permissions
                    .iter()
                    .take(6)
                    .map(|p| p.rsplit('.').next().unwrap_or(p).to_string())
                    .collect();
                ctx_parts.push(format!("perms={}", perms_preview.join(",")));
            }
            let context = if ctx_parts.is_empty() {
                None
            } else {
                Some(ctx_parts.join("; "))
            };
            let label = comp.label.as_deref().or(Some(comp.short_name.as_str()));

            let mut stmts = Vec::new();
            let lifecycle_methods: &[&str] = match comp.kind {
                "activity" => &["onCreate"],
                "service" => &["onCreate", "onStartCommand"],
                "receiver" => &["onReceive"],
                _ => &["onCreate"],
            };
            let mut found_lifecycle = false;
            for lm in lifecycle_methods {
                let key = format!("{}.{lm}", comp.short_name);
                if let Some(func) = index.funcs_by_full.get(&key) {
                    found_lifecycle = true;
                    let mut visited = BTreeSet::new();
                    visited.insert(func.full_name.clone());
                    let body_stmts = lower_body(
                        &func.body_src,
                        &func.rel,
                        func.body_start_line,
                        func.lang,
                        func.class_name.as_deref(),
                        &index,
                        0,
                        &mut visited,
                    );
                    stmts.extend(body_stmts);
                }
            }
            if !found_lifecycle || stmts.is_empty() {
                let eff = match comp.kind {
                    "service" => Effect {
                        op: EffectOp::Create,
                        target: format!("proc:android/service/{}", comp.short_name),
                        scope: Scope::Session,
                        reversible: Reversibility::Yes,
                        timing: Timing::immediate(),
                        detail: Some(format!("Android service {} declared in manifest", comp.raw_name)),
                        expires: None,
                        evidence: vec![comp.evidence.clone()],
                    },
                    _ => effect_ui_state(
                        format!("android/{}/{}", comp.kind, comp.short_name).as_str(),
                        format!("Android {} {} entry point", comp.kind, comp.raw_name),
                        vec![comp.evidence.clone()],
                    ),
                };
                stmts.push(IrStmt::Emit(eff));
            }

            let handler_name = format!("__android_manifest_{}_{seg}", comp.kind);
            let trig = gui_trigger(
                selector,
                event,
                Some(role),
                label,
                context.as_deref(),
                vec![comp.evidence.clone()],
            );
            register_entry(&mut ir, action_id, handler_name, trig, stmts);
        }

        // 6. Emit XML layout android:onClick handlers (or not_mapped if missing)
        for w in &xml_widgets {
            let Some(handler) = &w.on_click else {
                continue;
            };
            let id_seg = w
                .id
                .as_deref()
                .map(sanitize_action_segment)
                .unwrap_or_else(|| sanitize_action_segment(handler));
            if let Some(func) = index.lookup_func(None, handler, None) {
                let mut visited = BTreeSet::new();
                visited.insert(func.full_name.clone());
                let stmts = lower_body(
                    &func.body_src,
                    &func.rel,
                    func.body_start_line,
                    func.lang,
                    func.class_name.as_deref(),
                    &index,
                    0,
                    &mut visited,
                );
                let action_id = format!("ui.android.xml.{id_seg}");
                let selector = w
                    .id
                    .as_ref()
                    .map(|id| format!("android:id/{id}"))
                    .unwrap_or_else(|| format!("android:onClick/{handler}"));
                let trig = gui_trigger(
                    selector,
                    "click",
                    Some(w.role),
                    w.label.as_deref(),
                    Some(&w.context),
                    vec![w.evidence.clone(), format!("{}:{}", func.rel, func.body_start_line)],
                );
                register_entry(&mut ir, action_id, format!("__android_xml_{id_seg}"), trig, stmts);
            } else {
                push_not_mapped(
                    &mut ir,
                    &mut seen_not_mapped,
                    NotMappedSurface {
                        surface: Surface::Ui,
                        kind: "android_xml_onclick".to_string(),
                        selector: format!("android:onClick/{handler}"),
                        evidence: w.evidence.clone(),
                        reason: format!(
                            "XML android:onClick handler '{handler}' not found in Kotlin/Java sources"
                        ),
                    },
                );
            }
        }

        // 7. Extract Jetpack Compose interactive composables (`.kt`)
        for src in &sources {
            if src.lang == SrcLang::Kotlin {
                extract_compose_triggers(src, &index, &mut ir, &mut seen_not_mapped);
            }
        }

        // 8. Extract classic Android View bindings, AlertDialog.Builder, and onOptionsItemSelected
        for src in &sources {
            extract_view_bindings(src, &index, &mut ir, &mut seen_not_mapped);
            extract_alert_dialog_builders(src, &index, &mut ir);
            extract_options_item_selected(src, &index, &mut ir);
        }

        // Deterministic sort of not_mapped
        ir.not_mapped.sort_by(|a, b| {
            a.evidence
                .cmp(&b.evidence)
                .then(a.selector.cmp(&b.selector))
                .then(a.kind.cmp(&b.kind))
        });

        Ok(ir)
    }
}

fn register_entry(
    ir: &mut IrProgram,
    base_action_id: String,
    base_handler_name: String,
    trigger: crate::schema::Trigger,
    stmts: Vec<IrStmt>,
) {
    let mut action_id = base_action_id.clone();
    let mut handler_name = base_handler_name.clone();
    let mut suffix = 2usize;
    while ir.entries.contains_key(&action_id) {
        action_id = format!("{base_action_id}_{suffix}");
        handler_name = format!("{base_handler_name}_{suffix}");
        suffix += 1;
    }
    ir.functions.insert(handler_name.clone(), stmts);
    ir.entries.insert(
        action_id.clone(),
        IrEntry {
            action: action_id,
            handler_name,
            triggers: vec![trigger],
        },
    );
}

fn push_not_mapped(
    ir: &mut IrProgram,
    seen: &mut BTreeSet<(String, String, String)>,
    nm: NotMappedSurface,
) {
    let key = (nm.kind.clone(), nm.selector.clone(), nm.evidence.clone());
    if seen.insert(key) {
        ir.not_mapped.push(nm);
    }
}

fn is_test_path(root: &Path, path: &Path) -> bool {
    let rel = rel_path(root, path);
    let wrapped = format!("/{rel}");
    wrapped.contains("/src/test/") || wrapped.contains("/src/androidTest/")
}

fn is_layout_xml(rel: &str) -> bool {
    let wrapped = format!("/{rel}");
    wrapped.contains("/res/layout") && rel.to_ascii_lowercase().ends_with(".xml")
}

fn is_android_manifest(src: &str) -> bool {
    let stripped = strip_xml_comments(src);
    stripped.contains("<manifest")
        && (stripped.contains("xmlns:android=") || stripped.contains("android:"))
}

fn has_android_imports(src: &str) -> bool {
    let stripped = strip_comments_and_strings(src);
    for line in stripped.lines() {
        let trimmed = line.trim();
        if ANDROID_IMPORT_PREFIXES
            .iter()
            .any(|prefix| trimmed.starts_with(prefix))
        {
            return true;
        }
    }
    false
}

/// Replace comments AND string literal interiors with spaces (preserving `\n`)
/// so import detection never matches text inside comments or strings (including `"""..."""`).
fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
            out.extend_from_slice(b"   ");
            i += 3;
            while i < bytes.len() {
                if i + 2 < bytes.len()
                    && bytes[i] == b'"'
                    && bytes[i + 1] == b'"'
                    && bytes[i + 2] == b'"'
                {
                    out.extend_from_slice(b"   ");
                    i += 3;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push(b'\n');
                } else {
                    out.push(b' ');
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(b' ');
                    if bytes[i + 1] == b'\n' {
                        out.push(b'\n');
                    } else {
                        out.push(b' ');
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    out.push(b'\n');
                } else {
                    out.push(b' ');
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push(b' ');
            out.push(b' ');
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                } else if bytes[i] == b'\n' {
                    out.push(b'\n');
                    i += 1;
                } else {
                    out.push(b' ');
                    i += 1;
                }
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_default()
}

/// Strip `// ...`, `/* ... */`, string literals' contents (wait: keep string literals for
/// extraction, only blank them for import detection? Here we replace comments with spaces,
/// keeping `\n` and string literals intact, AND handling Kotlin triple-quoted `"""..."""`
/// strings so `import android.` inside raw strings is NOT mistaken for code).
fn strip_kotlin_java_comments(src: &str, lang: SrcLang) -> String {
    if lang == SrcLang::Java {
        return strip_c_style_comments(src);
    }
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        // Triple-quoted Kotlin string literal
        if i + 2 < bytes.len() && bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
            out.extend_from_slice(b"\"\"\"");
            i += 3;
            while i < bytes.len() {
                if i + 2 < bytes.len()
                    && bytes[i] == b'"'
                    && bytes[i + 1] == b'"'
                    && bytes[i + 2] == b'"'
                {
                    out.extend_from_slice(b"\"\"\"");
                    i += 3;
                    break;
                }
                out.push(bytes[i]);
                i += 1;
            }
            continue;
        }
        // Normal string or char literal
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            out.push(q);
            i += 1;
            while i < bytes.len() {
                out.push(bytes[i]);
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i + 1]);
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Line comment
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        // Block comment (supports nesting for Kotlin)
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push(b' ');
            out.push(b' ');
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                } else if bytes[i] == b'\n' {
                    out.push(b'\n');
                    i += 1;
                } else {
                    out.push(b' ');
                    i += 1;
                }
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_else(|_| strip_c_style_comments(src))
}

fn strip_xml_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        if let Some(end) = after.find("-->") {
            for ch in after[..end].chars() {
                if ch == '\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            out.push_str("       ");
            rest = &after[end + 3..];
        } else {
            break;
        }
    }
    out.push_str(rest);
    out
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("\\'", "'")
        .replace("\\\"", "\"")
}

fn load_strings_xml(root: &Path, xml_files: &[PathBuf]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    // Prefer default `values/strings.xml` first, then other locale overrides only for missing keys
    let mut ordered: Vec<&PathBuf> = xml_files
        .iter()
        .filter(|p| {
            let rel = rel_path(root, p);
            rel.to_ascii_lowercase().ends_with("strings.xml")
                && format!("/{rel}").contains("/res/values")
        })
        .collect();
    ordered.sort_by_key(|p| {
        let rel = rel_path(root, p);
        let is_default = format!("/{rel}").contains("/res/values/strings.xml");
        (!is_default, rel)
    });

    for path in ordered {
        let Ok(src) = fs::read_to_string(path) else {
            continue;
        };
        let cleaned = strip_xml_comments(&src);
        let mut rest = cleaned.as_str();
        while let Some(pos) = rest.find("<string ") {
            let after = &rest[pos..];
            let Some(gt) = after.find('>') else {
                break;
            };
            let open_tag = &after[..gt];
            let after_gt = &after[gt + 1..];
            let Some(close) = after_gt.find("</string>") else {
                rest = after_gt;
                continue;
            };
            let val = after_gt[..close].trim();
            if let Some(name) = extract_xml_attr(open_tag, "name") {
                map.entry(name).or_insert_with(|| decode_xml_entities(val));
            }
            rest = &after_gt[close + 9..];
        }
    }
    map
}

fn extract_xml_attr(tag: &str, attr_name: &str) -> Option<String> {
    let patterns = [format!("{attr_name}=\""), format!("{attr_name}='")];
    for pat in &patterns {
        let quote = pat.chars().last().unwrap();
        let mut search = tag;
        while let Some(pos) = search.find(pat.as_str()) {
            let valid_boundary = pos == 0
                || search
                    .as_bytes()
                    .get(pos - 1)
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'<');
            if valid_boundary {
                let val_start = pos + pat.len();
                let val_rest = &search[val_start..];
                if let Some(end) = val_rest.find(quote) {
                    return Some(val_rest[..end].to_string());
                }
                return None;
            }
            search = &search[pos + pat.len()..];
        }
    }
    None
}

fn line_number_at(src: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(src.len());
    src[..clamped].bytes().filter(|b| *b == b'\n').count() + 1
}

fn short_component_name(raw: &str) -> String {
    raw.trim_start_matches('.')
        .rsplit('.')
        .next()
        .unwrap_or(raw)
        .to_string()
}

fn should_emit_manifest_component(comp: &ManifestComponent) -> bool {
    match comp.kind {
        "activity" => {
            comp.is_launcher
                || comp.exported == Some(true)
                || !comp.actions.is_empty()
                || comp.exported.is_none()
        }
        "service" => {
            comp.exported == Some(true)
                || comp.foreground_service_type.is_some()
                || !comp.actions.is_empty()
        }
        "receiver" => comp.exported == Some(true) || !comp.actions.is_empty(),
        "provider" => comp.exported == Some(true),
        _ => false,
    }
}

fn parse_android_manifest(
    src: &str,
    rel: &str,
    strings: &BTreeMap<String, String>,
) -> (Vec<ManifestComponent>, BTreeSet<String>) {
    let cleaned = strip_xml_comments(src);
    let mut permissions = BTreeSet::new();
    let mut components = Vec::new();

    // Parse <uses-permission ...>
    let mut offset = 0usize;
    while let Some(pos) = cleaned[offset..].find("<uses-permission") {
        let abs = offset + pos;
        let Some(gt) = cleaned[abs..].find('>') else {
            break;
        };
        let tag = &cleaned[abs..abs + gt + 1];
        if let Some(name) = extract_xml_attr(tag, "android:name") {
            permissions.insert(name);
        }
        offset = abs + gt + 1;
    }

    // Parse <activity>, <service>, <receiver>, <provider>
    for kind in ["activity", "service", "receiver", "provider"] {
        let needle = format!("<{kind}");
        let close_tag = format!("</{kind}>");
        let mut pos_cursor = 0usize;
        while let Some(rel_pos) = cleaned[pos_cursor..].find(&needle) {
            let abs = pos_cursor + rel_pos;
            let after_name = abs + needle.len();
            let next_ch = cleaned.as_bytes().get(after_name).copied().unwrap_or(b' ');
            if !(next_ch.is_ascii_whitespace() || next_ch == b'>' || next_ch == b'/') {
                pos_cursor = after_name;
                continue;
            }
            let Some(gt_rel) = cleaned[abs..].find('>') else {
                break;
            };
            let open_tag = &cleaned[abs..abs + gt_rel + 1];
            let self_closing = open_tag.trim_end().ends_with("/>");
            let inner = if self_closing {
                pos_cursor = abs + gt_rel + 1;
                ""
            } else if let Some(end_rel) = cleaned[abs + gt_rel + 1..].find(&close_tag) {
                let start_inner = abs + gt_rel + 1;
                let end_inner = start_inner + end_rel;
                pos_cursor = end_inner + close_tag.len();
                &cleaned[start_inner..end_inner]
            } else {
                pos_cursor = abs + gt_rel + 1;
                ""
            };

            let Some(raw_name) = extract_xml_attr(open_tag, "android:name") else {
                continue;
            };
            let short_name = short_component_name(&raw_name);
            let exported = extract_xml_attr(open_tag, "android:exported").and_then(|v| match v
                .to_ascii_lowercase()
                .as_str()
            {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            });
            let foreground_service_type =
                extract_xml_attr(open_tag, "android:foregroundServiceType");
            let label = extract_xml_attr(open_tag, "android:label").map(|l| {
                if let Some(key) = l.strip_prefix("@string/") {
                    strings.get(key).cloned().unwrap_or(l)
                } else {
                    decode_xml_entities(&l)
                }
            });

            let mut actions = Vec::new();
            let mut schemes = Vec::new();
            let mut is_launcher = false;
            for filter_action in find_tag_attrs(inner, "action", "android:name") {
                if filter_action == "android.intent.action.MAIN" {
                    // Mark launcher only when LAUNCHER category is also present (checked below)
                }
                actions.push(filter_action);
            }
            let categories = find_tag_attrs(inner, "category", "android:name");
            if actions.iter().any(|a| a == "android.intent.action.MAIN")
                && categories
                    .iter()
                    .any(|c| c == "android.intent.category.LAUNCHER")
            {
                is_launcher = true;
            }
            for scheme in find_tag_attrs(inner, "data", "android:scheme") {
                if !schemes.contains(&scheme) {
                    schemes.push(scheme);
                }
            }
            for host in find_tag_attrs(inner, "data", "android:host") {
                let entry = format!("host:{host}");
                if !schemes.contains(&entry) {
                    schemes.push(entry);
                }
            }

            let line = line_number_at(&cleaned, abs);
            components.push(ManifestComponent {
                kind,
                raw_name,
                short_name,
                exported,
                foreground_service_type,
                label,
                is_launcher,
                actions,
                schemes,
                evidence: format!("{rel}:{line}"),
            });
        }
    }

    components.sort_by(|a, b| a.evidence.cmp(&b.evidence).then(a.short_name.cmp(&b.short_name)));
    (components, permissions)
}

fn find_tag_attrs(src: &str, tag_name: &str, attr_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let needle = format!("<{tag_name}");
    let mut cursor = 0usize;
    while let Some(pos) = src[cursor..].find(&needle) {
        let abs = cursor + pos;
        let next_ch = src.as_bytes().get(abs + needle.len()).copied().unwrap_or(b' ');
        if !(next_ch.is_ascii_whitespace() || next_ch == b'>' || next_ch == b'/') {
            cursor = abs + needle.len();
            continue;
        }
        let Some(gt) = src[abs..].find('>') else {
            break;
        };
        let tag = &src[abs..abs + gt + 1];
        if let Some(val) = extract_xml_attr(tag, attr_name) {
            out.push(val);
        }
        cursor = abs + gt + 1;
    }
    out
}

fn parse_layout_xml(src: &str, rel: &str, strings: &BTreeMap<String, String>) -> Vec<XmlWidget> {
    let cleaned = strip_xml_comments(src);
    let context = Path::new(rel)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel)
        .to_string();
    let mut out = Vec::new();
    let mut cursor = 0usize;

    while let Some(lt) = cleaned[cursor..].find('<') {
        let abs = cursor + lt;
        let rest = &cleaned[abs + 1..];
        if rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('!') {
            cursor = abs + 1;
            continue;
        }
        let tag_name_end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        let raw_tag = &rest[..tag_name_end];
        let short_tag = raw_tag.rsplit('.').next().unwrap_or(raw_tag);

        let Some(gt) = rest.find('>') else {
            break;
        };
        let open_tag = &cleaned[abs..abs + 1 + gt + 1];
        cursor = abs + 1 + gt + 1;

        let Some((_, role)) = XML_INTERACTIVE_TAGS.iter().find(|(t, _)| *t == short_tag) else {
            continue;
        };
        let id = extract_xml_attr(open_tag, "android:id").map(|raw| {
            raw.strip_prefix("@+id/")
                .or_else(|| raw.strip_prefix("@id/"))
                .unwrap_or(&raw)
                .to_string()
        });
        let raw_label = extract_xml_attr(open_tag, "android:text")
            .or_else(|| extract_xml_attr(open_tag, "android:title"))
            .or_else(|| extract_xml_attr(open_tag, "android:contentDescription"));
        let label = raw_label.map(|l| {
            if let Some(key) = l.strip_prefix("@string/") {
                strings.get(key).cloned().unwrap_or(l)
            } else {
                decode_xml_entities(&l)
            }
        });
        let on_click = extract_xml_attr(open_tag, "android:onClick");

        if id.is_some() || on_click.is_some() {
            let line = line_number_at(&cleaned, abs);
            out.push(XmlWidget {
                id,
                role,
                label,
                on_click,
                context: context.clone(),
                evidence: format!("{rel}:{line}"),
            });
        }
    }
    out
}

fn extract_var_types(stripped: &str, out: &mut BTreeMap<String, String>) {
    // Kotlin: `val/var foo: BarViewModel` or `private val viewModel: NotesViewModel by viewModels()`
    // Parameter: `viewModel: NotesViewModel`
    let bytes = stripped.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(colon_rel) = stripped[i..].find(':') {
            let pos = i + colon_rel;
            // Skip `::` and ternary-ish URLs
            let prev = if pos > 0 { bytes[pos - 1] } else { b' ' };
            let next = bytes.get(pos + 1).copied().unwrap_or(b' ');
            if prev == b':' || next == b':' {
                i = pos + 2;
                continue;
            }
            if let (Some(var_name), Some(ty_name)) = (
                ident_before(stripped, pos),
                ident_after(&stripped[pos + 1..]),
            ) {
                if ty_name.starts_with(|c: char| c.is_ascii_uppercase())
                    && !matches!(
                        ty_name.as_str(),
                        "String" | "Int" | "Long" | "Boolean" | "Float" | "Double" | "Unit"
                            | "Any" | "Modifier" | "List" | "Map" | "Set" | "Bundle" | "Intent"
                            | "Context" | "View" | "IBinder"
                    )
                    && !matches!(var_name.as_str(), "class" | "object" | "interface")
                {
                    out.entry(var_name.to_ascii_lowercase())
                        .or_insert(ty_name);
                }
            }
            i = pos + 1;
        } else {
            break;
        }
    }

    // Java field/local declarations: `private NotesDao noteDao;` or `MyHelper helper = ...`
    for line in stripped.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("return ")
            || trimmed.starts_with("package ")
            || trimmed.starts_with("import ")
            || trimmed.contains("->")
        {
            continue;
        }
        let cleaned = trimmed
            .trim_start_matches("private ")
            .trim_start_matches("public ")
            .trim_start_matches("protected ")
            .trim_start_matches("final ")
            .trim_start_matches("static ");
        let mut parts = cleaned.split_whitespace();
        if let (Some(ty), Some(name_raw)) = (parts.next(), parts.next()) {
            let ty_clean = ty.split('<').next().unwrap_or(ty);
            let name_clean = name_raw
                .trim_end_matches([';', '=', ','])
                .split('=')
                .next()
                .unwrap_or("")
                .trim();
            if is_upper_ident(ty_clean)
                && is_lower_ident(name_clean)
                && !matches!(
                    ty_clean,
                    "String" | "Object" | "Integer" | "Boolean" | "Long" | "Float" | "Double"
                        | "Intent" | "Bundle" | "View" | "TextView" | "Button" | "EditText"
                        | "LinearLayout" | "ScrollView" | "AlertDialog" | "SharedPreferences"
                        | "Notification" | "IntentFilter"
                )
            {
                out.entry(name_clean.to_ascii_lowercase())
                    .or_insert_with(|| ty_clean.to_string());
            }
        }
    }
}

fn is_upper_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase() && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_lower_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_lowercase() && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn ident_before(src: &str, end_byte: usize) -> Option<String> {
    let slice = src[..end_byte].trim_end();
    let bytes = slice.as_bytes();
    let mut start = bytes.len();
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    if start == bytes.len() {
        return None;
    }
    Some(slice[start..].to_string())
}

fn ident_after(src: &str) -> Option<String> {
    let trimmed = src.trim_start();
    let end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(trimmed.len());
    if end == 0 {
        return None;
    }
    Some(trimmed[..end].to_string())
}

fn index_functions(stripped: &str, rel: &str, lang: SrcLang) -> Vec<FuncDef> {
    let mut out = Vec::new();
    let lines: Vec<&str> = stripped.lines().collect();

    // Precompute byte offsets for each line start
    let mut line_starts = Vec::with_capacity(lines.len() + 1);
    let mut acc = 0usize;
    for l in &lines {
        line_starts.push(acc);
        acc += l.len() + 1;
    }

    // Track class stack by brace depth
    let mut class_stack: Vec<(String, i32)> = Vec::new();
    let mut brace_depth: i32 = 0;

    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        // Detect class / interface / object declaration opening at this line
        if let Some(cls_name) = parse_type_decl_name(trimmed) {
            let opens = count_braces_outside_strings(line).0;
            if opens > 0 {
                class_stack.push((cls_name, brace_depth));
            } else if let Some((open_idx, _)) = extract_brace_body(&lines, i)
                && open_idx <= i + 2
            {
                // Push at current depth; will pop when depth returns
                class_stack.push((cls_name, brace_depth));
            }
        }

        let current_class = class_stack.last().map(|(c, _)| c.clone());

        // Check leading annotations (up to 4 lines back)
        let ann_spec_and_composable = scan_leading_annotations(&lines, i, current_class.as_deref());

        let func_name_opt = match lang {
            SrcLang::Kotlin => parse_kotlin_fun_name(trimmed),
            SrcLang::Java => parse_java_method_name(trimmed),
        };

        if let Some(short_name) = func_name_opt
            && !matches!(
                short_name.as_str(),
                "if" | "for" | "while" | "switch" | "when" | "catch" | "synchronized"
            )
            && !current_class.as_deref().is_some_and(|c| c == short_name)
        {
            let full_name = match &current_class {
                Some(cls) => format!("{cls}.{short_name}"),
                None => short_name.clone(),
            };

            // Determine if this function has a braced body (abstract Room/Retrofit methods do not)
            let is_interface_method = ann_spec_and_composable.0.is_some();
            if is_interface_method {
                out.push(FuncDef {
                    full_name,
                    short_name,
                    class_name: current_class.clone(),
                    is_composable: ann_spec_and_composable.1,
                    lang,
                    rel: rel.to_string(),
                    body_start_line: i + 1,
                    body_src: String::new(),
                    annotation_spec: ann_spec_and_composable.0,
                });
            } else if let Some(body) = extract_function_body_slice(stripped, &lines, i) {
                // Skip tiny getters? Keep them — harmless and might forward to helper
                out.push(FuncDef {
                    full_name,
                    short_name,
                    class_name: current_class.clone(),
                    is_composable: ann_spec_and_composable.1,
                    lang,
                    rel: rel.to_string(),
                    body_start_line: body.0 + 1,
                    body_src: body.1,
                    annotation_spec: None,
                });
            }
        }

        // Update brace depth and pop closed classes
        let (opens, closes) = count_braces_outside_strings(line);
        brace_depth += opens - closes;
        while let Some((_, entry_depth)) = class_stack.last() {
            if brace_depth <= *entry_depth {
                class_stack.pop();
            } else {
                break;
            }
        }
        i += 1;
    }
    out
}

fn extract_function_body_slice(
    _full_stripped: &str,
    lines: &[&str],
    sig_line: usize,
) -> Option<(usize, String)> {
    // Handle Kotlin single-expression function `fun foo() = ...`
    let joined_head: String = lines
        .iter()
        .skip(sig_line)
        .take(3)
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    let has_brace_soon = joined_head.contains('{');
    let paren_close = find_matching_paren_in_lines(lines, sig_line);
    if !has_brace_soon {
        if let Some((end_line, col)) = paren_close {
            let tail = &lines[end_line][col + 1..];
            if let Some(eq_pos) = tail.find('=')
                && !tail[eq_pos..].starts_with("==")
            {
                let expr = tail[eq_pos + 1..].trim().to_string();
                return Some((end_line, expr));
            }
        }
        return None;
    }
    // Find `{` starting after signature `)` so default param lambdas don't fool us
    let search_start = paren_close.map(|(l, _)| l).unwrap_or(sig_line);
    let (open_idx, close_idx) = extract_brace_body(lines, search_start)?;
    let mut slice_lines = Vec::new();
    for (idx, line) in lines
        .iter()
        .enumerate()
        .take(close_idx + 1)
        .skip(open_idx)
    {
        let mut s = *line;
        if idx == open_idx
            && let Some(pos) = s.find('{')
        {
            s = &s[pos + 1..];
        }
        if idx == close_idx
            && let Some(pos) = s.rfind('}')
        {
            s = &s[..pos];
        }
        slice_lines.push(s);
    }
    Some((open_idx, slice_lines.join("\n")))
}

fn find_matching_paren_in_lines(lines: &[&str], start_line: usize) -> Option<(usize, usize)> {
    let mut depth = 0i32;
    let mut opened = false;
    for (idx, line) in lines.iter().enumerate().skip(start_line).take(8) {
        let bytes = line.as_bytes();
        let mut i = 0;
        let mut in_str: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_str {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_str = None;
                }
                i += 1;
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_str = Some(b);
            } else if b == b'(' {
                opened = true;
                depth += 1;
            } else if b == b')' && opened {
                depth -= 1;
                if depth == 0 {
                    return Some((idx, i));
                }
            }
            i += 1;
        }
    }
    None
}

fn scan_leading_annotations(
    lines: &[&str],
    line_idx: usize,
    class_name: Option<&str>,
) -> (Option<RoomOrRetrofitSpec>, bool) {
    let mut is_composable = false;
    let mut spec = None;
    let start = line_idx.saturating_sub(4);
    let table = class_name
        .map(|c| {
            c.trim_end_matches("Dao")
                .trim_end_matches("DAO")
                .trim_end_matches("Api")
                .trim_end_matches("Service")
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "table".to_string());

    for l in lines.iter().take(line_idx + 1).skip(start) {
        let t = l.trim();
        if t.contains("@Composable") {
            is_composable = true;
        }
        if t.contains("@Delete") && !t.contains("@DELETE") {
            spec = Some(RoomOrRetrofitSpec {
                op: EffectOp::Delete,
                target: format!("db:android/{table}"),
                scope: Scope::Single,
                reversible: Reversibility::No,
                detail: format!("Room @Delete on {table}"),
            });
        } else if t.contains("@Insert") {
            spec = Some(RoomOrRetrofitSpec {
                op: EffectOp::Create,
                target: format!("db:android/{table}"),
                scope: Scope::Single,
                reversible: Reversibility::Yes,
                detail: format!("Room @Insert on {table}"),
            });
        } else if t.contains("@Update") {
            spec = Some(RoomOrRetrofitSpec {
                op: EffectOp::Update,
                target: format!("db:android/{table}"),
                scope: Scope::Single,
                reversible: Reversibility::Yes,
                detail: format!("Room @Update on {table}"),
            });
        } else if let Some(path) = extract_annotation_arg(t, "@POST") {
            spec = Some(RoomOrRetrofitSpec {
                op: EffectOp::Create,
                target: format!("net:http/{}", path.trim_start_matches('/')),
                scope: Scope::Global,
                reversible: Reversibility::Unknown,
                detail: format!("Retrofit POST {path}"),
            });
        } else if let Some(path) =
            extract_annotation_arg(t, "@PUT").or_else(|| extract_annotation_arg(t, "@PATCH"))
        {
            spec = Some(RoomOrRetrofitSpec {
                op: EffectOp::Update,
                target: format!("net:http/{}", path.trim_start_matches('/')),
                scope: Scope::Global,
                reversible: Reversibility::Unknown,
                detail: format!("Retrofit PUT/PATCH {path}"),
            });
        } else if let Some(path) = extract_annotation_arg(t, "@DELETE") {
            spec = Some(RoomOrRetrofitSpec {
                op: EffectOp::Delete,
                target: format!("net:http/{}", path.trim_start_matches('/')),
                scope: Scope::Global,
                reversible: Reversibility::No,
                detail: format!("Retrofit DELETE {path}"),
            });
        }
    }
    (spec, is_composable)
}

fn extract_annotation_arg(line: &str, ann: &str) -> Option<String> {
    let pos = line.find(ann)?;
    let rest = &line[pos + ann.len()..];
    let open = rest.find('(')?;
    extract_first_quoted(&rest[open + 1..])
}

fn parse_type_decl_name(trimmed: &str) -> Option<String> {
    for kw in ["class ", "interface ", "object "] {
        if let Some(pos) = trimmed.find(kw) {
            let before = trimmed[..pos].trim();
            if before
                .split_whitespace()
                .all(|tok| matches!(
                    tok,
                    "public" | "private" | "protected" | "internal" | "final" | "abstract"
                        | "sealed" | "data" | "open" | "static" | "companion"
                ) || tok.starts_with('@'))
            {
                let after = trimmed[pos + kw.len()..].trim();
                let end = after
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(after.len());
                if end > 0 {
                    return Some(after[..end].to_string());
                }
            }
        }
    }
    None
}

fn parse_kotlin_fun_name(trimmed: &str) -> Option<String> {
    // Handles `fun foo(`, `private suspend fun foo(`, `@Composable fun Foo(`, `override fun onCreate(`
    let pos = trimmed.find("fun ")?;
    let before = trimmed[..pos].trim();
    let valid_before = before.is_empty()
        || before.split_whitespace().all(|tok| {
            matches!(
                tok,
                "private" | "public" | "protected" | "internal" | "override" | "suspend"
                    | "inline" | "open" | "final" | "abstract" | "operator" | "infix"
            ) || tok.starts_with('@')
        });
    if !valid_before {
        return None;
    }
    let after = trimmed[pos + 4..].trim_start();
    // Skip generic params `<T> `
    let after = if after.starts_with('<') {
        let close = after.find('>')?;
        after[close + 1..].trim_start()
    } else {
        after
    };
    // Skip receiver type `Foo.bar(`
    let name_part = after.split('(').next()?.trim();
    let short = name_part.rsplit('.').next()?.trim();
    if !short.is_empty() && short.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some(short.to_string())
    } else {
        None
    }
}

fn parse_java_method_name(trimmed: &str) -> Option<String> {
    if trimmed.starts_with("if")
        || trimmed.starts_with("for")
        || trimmed.starts_with("while")
        || trimmed.starts_with("switch")
        || trimmed.starts_with("catch")
        || trimmed.starts_with("return")
        || trimmed.starts_with("new ")
        || trimmed.contains('=')
        || trimmed.contains("->")
    {
        return None;
    }
    // Strip leading annotations like `@Override public void onCreate(`
    let mut s = trimmed;
    while s.starts_with('@') {
        let next_ws = s.find(|c: char| c.is_ascii_whitespace())?;
        let after_ws = s[next_ws..].trim_start();
        // Skip annotation arg list if attached
        if after_ws.starts_with('(')
            && let Some(end) = find_matching_delim(after_ws, 0, b'(', b')')
        {
            s = after_ws[end + 1..].trim_start();
        } else {
            s = after_ws;
        }
    }
    let paren = s.find('(')?;
    let head = s[..paren].trim();
    let tokens: Vec<&str> = head.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let name = *tokens.last()?;
    if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
    {
        // Verify return-type/modifier prefix contains no dots ending with call syntax
        let prev = tokens[tokens.len() - 2];
        if prev.ends_with('.') || prev == "new" || prev == "else" {
            return None;
        }
        Some(name.to_string())
    } else {
        None
    }
}

fn count_braces_outside_strings(line: &str) -> (i32, i32) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_str: Option<u8> = None;
    let mut opens = 0i32;
    let mut closes = 0i32;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if b == b'{' {
            opens += 1;
        } else if b == b'}' {
            closes += 1;
        }
        i += 1;
    }
    (opens, closes)
}

fn find_matching_delim(src: &str, open_idx: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = src.as_bytes();
    if bytes.get(open_idx) != Some(&open) {
        return None;
    }
    let mut depth = 0i32;
    let mut i = open_idx;
    let mut in_str: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn extract_first_quoted(src: &str) -> Option<String> {
    let bytes = src.as_bytes();
    let start = bytes.iter().position(|b| *b == b'"')?;
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            out.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(out);
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    None
}

fn extract_named_arg_value<'a>(args: &'a str, name: &str) -> Option<&'a str> {
    let mut cursor = 0usize;
    let mut paren_d = 0i32;
    let mut brace_d = 0i32;
    let mut in_str: Option<u8> = None;
    let bytes = args.as_bytes();

    while cursor < bytes.len() {
        let b = bytes[cursor];
        if let Some(q) = in_str {
            if b == b'\\' && cursor + 1 < bytes.len() {
                cursor += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            cursor += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
            cursor += 1;
            continue;
        }
        if b == b'(' {
            paren_d += 1;
        } else if b == b')' {
            paren_d -= 1;
        } else if b == b'{' {
            brace_d += 1;
        } else if b == b'}' {
            brace_d -= 1;
        } else if paren_d == 0
            && brace_d == 0
            && args[cursor..].starts_with(name)
        {
            let prev_ok = cursor == 0
                || !(bytes[cursor - 1].is_ascii_alphanumeric() || bytes[cursor - 1] == b'_');
            if prev_ok {
                let after_name = &args[cursor + name.len()..];
                let trimmed = after_name.trim_start();
                if let Some(eq_rest) = trimmed.strip_prefix('=')
                    && !eq_rest.starts_with('=')
                {
                    let val_start_offset = args.len() - eq_rest.trim_start().len();
                    let val_end = find_arg_end(args, val_start_offset);
                    return Some(args[val_start_offset..val_end].trim());
                }
            }
        }
        cursor += 1;
    }
    None
}

fn find_arg_end(args: &str, start: usize) -> usize {
    let bytes = args.as_bytes();
    let mut i = start;
    let mut paren_d = 0i32;
    let mut brace_d = 0i32;
    let mut in_str: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if b == b'(' {
            paren_d += 1;
        } else if b == b')' {
            if paren_d == 0 && brace_d == 0 {
                return i;
            }
            paren_d -= 1;
        } else if b == b'{' {
            brace_d += 1;
        } else if b == b'}' {
            brace_d -= 1;
        } else if b == b',' && paren_d == 0 && brace_d == 0 {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn extract_compose_label(text: &str, index: &CodeIndex) -> Option<String> {
    if let Some(pos) = text.find("stringResource(") {
        let rest = &text[pos + 15..];
        if let Some(r_pos) = rest.find("R.string.") {
            let key_start = &rest[r_pos + 9..];
            if let Some(key) = ident_after(key_start) {
                return index.resolve_r_string(&key).or(Some(key));
            }
        }
    }
    if let Some(pos) = text.find("Text(") {
        let rest = &text[pos + 5..];
        let close = find_matching_delim(&text[pos..], 4, b'(', b')').map(|c| c + pos);
        let slice = close.map(|c| &text[pos + 5..c]).unwrap_or(rest);
        if let Some(r_pos) = slice.find("R.string.") {
            if let Some(key) = ident_after(&slice[r_pos + 9..]) {
                return index.resolve_r_string(&key).or(Some(key));
            }
        }
        if let Some(q) = extract_first_quoted(slice) {
            return Some(q);
        }
    }
    if let Some(pos) = text.find("contentDescription") {
        let rest = &text[pos + 18..];
        if let Some(eq) = rest.trim_start().strip_prefix('=') {
            let val = eq.trim_start();
            if let Some(r_pos) = val.find("R.string.")
                && let Some(key) = ident_after(&val[r_pos + 9..])
            {
                return index.resolve_r_string(&key).or(Some(key));
            }
            if let Some(q) = extract_first_quoted(val) {
                return Some(q);
            }
        }
    }
    None
}

fn extract_compose_triggers(
    src: &ParsedSource,
    index: &CodeIndex,
    ir: &mut IrProgram,
    seen_not_mapped: &mut BTreeSet<(String, String, String)>,
) {
    // Collect enclosing @Composable functions for context & dialog-flag linking
    let composables: Vec<&FuncDef> = index
        .funcs_by_full
        .values()
        .filter(|f| f.rel == src.rel && f.is_composable)
        .collect();

    if composables.is_empty() && !src.stripped.contains("@Composable") {
        return;
    }

    for comp_fn in composables {
        let body = &comp_fn.body_src;
        let ctx = comp_fn.short_name.as_str();

        // First scan AlertDialogs inside this @Composable so state flags like
        // `var showDeleteDialog by remember { ... }` can link a Button -> AlertDialog!
        let mut dialog_by_flag: BTreeMap<String, (String, usize, String)> = BTreeMap::new();
        let mut ad_cursor = 0usize;
        while let Some(pos) = find_word_outside_strings(&body[ad_cursor..], "AlertDialog") {
            let abs = ad_cursor + pos;
            let after_name = abs + "AlertDialog".len();
            let ws_len = body[after_name..].len() - body[after_name..].trim_start().len();
            if body.as_bytes().get(after_name + ws_len) != Some(&b'(') {
                ad_cursor = after_name;
                continue;
            }
            let open_paren = after_name + ws_len;
            let Some(close_paren) = find_matching_delim(body, open_paren, b'(', b')') else {
                ad_cursor = open_paren + 1;
                continue;
            };
            let args = &body[open_paren + 1..close_paren];
            let ad_line = comp_fn.body_start_line + line_number_at(body, abs) - 1;
            let ev = format!("{}:{ad_line}", src.rel);

            // Detect guarding flag `if (showDeleteDialog) { AlertDialog(...) }`
            let prefix = body[..abs].trim_end();
            if let Some(if_pos) = prefix.rfind("if")
                && let Some(op) = prefix[if_pos..].find('(')
                && let Some(cp) = find_matching_delim(&prefix[if_pos..], op, b'(', b')')
            {
                let cond = prefix[if_pos + op + 1..if_pos + cp].trim();
                let flag = cond.trim_start_matches('!').trim();
                if is_lower_ident(flag) {
                    dialog_by_flag.insert(flag.to_string(), (args.to_string(), ad_line, ev.clone()));
                }
            }

            // Emit confirmButton trigger if present
            if let Some(confirm_val) = extract_named_arg_value(args, "confirmButton") {
                let label = extract_compose_label(confirm_val, index)
                    .or_else(|| extract_named_arg_value(args, "title").and_then(|t| extract_compose_label(t, index)))
                    .or_else(|| Some("Confirm".to_string()));
                let handler_expr = extract_named_arg_value_deep(confirm_val, "onClick")
                    .or_else(|| extract_trailing_lambda(confirm_val));
                if let Some(h_expr) = handler_expr {
                    let mut stmts = vec![confirm_dialog_guard(&ev, "AlertDialog.confirmButton")];
                    let mut visited = BTreeSet::new();
                    let inner = lower_handler_expr(
                        h_expr,
                        &src.rel,
                        ad_line,
                        SrcLang::Kotlin,
                        comp_fn.class_name.as_deref(),
                        index,
                        &mut visited,
                    );
                    stmts.extend(inner);
                    let seg = sanitize_action_segment(label.as_deref().unwrap_or("confirm"));
                    let action_id = format!("ui.android.compose.{ctx}.dialog_{seg}");
                    let trig = gui_trigger(
                        format!("compose:{ctx}/AlertDialog/{seg}"),
                        "click",
                        Some("dialog"),
                        label.as_deref(),
                        Some(ctx),
                        vec![ev],
                    );
                    register_entry(
                        ir,
                        action_id,
                        format!("__compose_{ctx}_dialog_{seg}"),
                        trig,
                        stmts,
                    );
                }
            }
            ad_cursor = close_paren + 1;
        }

        // Now scan interactive composables
        for (comp_name, role) in COMPOSE_COMPONENTS {
            if *comp_name == "AlertDialog" {
                continue;
            }
            let mut cursor = 0usize;
            while let Some(pos) = find_word_outside_strings(&body[cursor..], comp_name) {
                let abs = cursor + pos;
                let after_name = abs + comp_name.len();
                let tail = &body[after_name..];
                let ws_len = tail.len() - tail.trim_start().len();
                let next_byte = tail.as_bytes().get(ws_len).copied();
                if next_byte != Some(b'(') && next_byte != Some(b'{') {
                    cursor = after_name;
                    continue;
                }

                // Skip matches nested inside AlertDialog confirmButton if already represented?
                // Keep them if not duplicate; simple check: avoid matching Button substring in TextButton
                if abs > 0 {
                    let prev_b = body.as_bytes()[abs - 1];
                    if prev_b.is_ascii_alphanumeric() || prev_b == b'_' {
                        cursor = after_name;
                        continue;
                    }
                }

                let mut args_slice = "";
                let mut trailing_lambda = "";
                let mut advance_to = after_name + ws_len;

                if next_byte == Some(b'(') {
                    let op = after_name + ws_len;
                    let Some(cp) = find_matching_delim(body, op, b'(', b')') else {
                        cursor = op + 1;
                        continue;
                    };
                    args_slice = &body[op + 1..cp];
                    advance_to = cp + 1;
                    let after_p = &body[cp + 1..];
                    let ws2 = after_p.len() - after_p.trim_start().len();
                    if after_p.as_bytes().get(ws2) == Some(&b'{') {
                        let ob = cp + 1 + ws2;
                        if let Some(cb) = find_matching_delim(body, ob, b'{', b'}') {
                            trailing_lambda = &body[ob + 1..cb];
                            advance_to = cb + 1;
                        }
                    }
                } else if next_byte == Some(b'{') {
                    let ob = after_name + ws_len;
                    if let Some(cb) = find_matching_delim(body, ob, b'{', b'}') {
                        trailing_lambda = &body[ob + 1..cb];
                        advance_to = cb + 1;
                    }
                }

                let line_num = comp_fn.body_start_line + line_number_at(body, abs) - 1;
                let ev = format!("{}:{line_num}", src.rel);

                let handler_arg = extract_named_arg_value(args_slice, "onClick")
                    .or_else(|| extract_named_arg_value(args_slice, "onCheckedChange"));

                let label = extract_compose_label(trailing_lambda, index)
                    .or_else(|| extract_compose_label(args_slice, index))
                    .or_else(|| {
                        if let Some(t) = extract_named_arg_value(args_slice, "text") {
                            extract_compose_label(t, index)
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        if let Some(l) = extract_named_arg_value(args_slice, "label") {
                            extract_compose_label(l, index)
                        } else {
                            None
                        }
                    });

                if let Some(h_expr) = handler_arg {
                    let h_trim = h_expr.trim();
                    let label_seg = label
                        .as_deref()
                        .map(sanitize_action_segment)
                        .unwrap_or_else(|| sanitize_action_segment(comp_name));

                    // Unresolved method reference: `viewModel::missingAction` or `::missingAction`
                    if !h_trim.starts_with('{') && is_method_reference(h_trim) {
                        let (recv, method) = split_method_ref(h_trim);
                        if let Some(func) =
                            index.lookup_func(recv, method, comp_fn.class_name.as_deref())
                        {
                            let mut visited = BTreeSet::new();
                            visited.insert(func.full_name.clone());
                            let stmts = lower_body(
                                &func.body_src,
                                &func.rel,
                                func.body_start_line,
                                func.lang,
                                func.class_name.as_deref(),
                                index,
                                0,
                                &mut visited,
                            );
                            let action_id = format!("ui.android.compose.{ctx}.{label_seg}");
                            let trig = gui_trigger(
                                format!("compose:{ctx}/{comp_name}/{label_seg}"),
                                if *role == "switch" || *role == "checkbox" {
                                    "toggle"
                                } else {
                                    "click"
                                },
                                Some(role),
                                label.as_deref(),
                                Some(ctx),
                                vec![ev],
                            );
                            register_entry(
                                ir,
                                action_id,
                                format!("__compose_{ctx}_{label_seg}"),
                                trig,
                                stmts,
                            );
                        } else {
                            push_not_mapped(
                                ir,
                                seen_not_mapped,
                                NotMappedSurface {
                                    surface: Surface::Ui,
                                    kind: "compose_onclick".to_string(),
                                    selector: format!("compose:{ctx}/{comp_name}/{h_trim}"),
                                    evidence: ev,
                                    reason: format!(
                                        "Compose handler reference '{h_trim}' could not be resolved statically"
                                    ),
                                },
                            );
                        }
                    } else {
                        let mut visited = BTreeSet::new();
                        let mut stmts = lower_handler_expr(
                            h_trim,
                            &src.rel,
                            line_num,
                            SrcLang::Kotlin,
                            comp_fn.class_name.as_deref(),
                            index,
                            &mut visited,
                        );
                        // Link `showX = true` -> gated AlertDialog in same @Composable!
                        for (flag, (ad_args, ad_line, ad_ev)) in &dialog_by_flag {
                            if h_trim.contains(&format!("{flag} = true"))
                                || h_trim.contains(&format!("{flag}=true"))
                            {
                                if let Some(confirm_val) =
                                    extract_named_arg_value(ad_args, "confirmButton")
                                    && let Some(c_expr) =
                                        extract_named_arg_value_deep(confirm_val, "onClick")
                                            .or_else(|| extract_trailing_lambda(confirm_val))
                                {
                                    let mut linked = vec![confirm_dialog_guard(
                                        ad_ev,
                                        format!("AlertDialog({flag})"),
                                    )];
                                    let mut v2 = BTreeSet::new();
                                    linked.extend(lower_handler_expr(
                                        c_expr,
                                        &src.rel,
                                        *ad_line,
                                        SrcLang::Kotlin,
                                        comp_fn.class_name.as_deref(),
                                        index,
                                        &mut v2,
                                    ));
                                    stmts = linked;
                                    break;
                                }
                            }
                        }

                        if stmts.is_empty() {
                            stmts.push(IrStmt::Emit(effect_ui_state(
                                format!("compose/{ctx}/{label_seg}").as_str(),
                                format!("{comp_name} handler"),
                                vec![ev.clone()],
                            )));
                        }

                        let action_id = format!("ui.android.compose.{ctx}.{label_seg}");
                        let trig = gui_trigger(
                            format!("compose:{ctx}/{comp_name}/{label_seg}"),
                            if *role == "switch" || *role == "checkbox" {
                                "toggle"
                            } else {
                                "click"
                            },
                            Some(role),
                            label.as_deref(),
                            Some(ctx),
                            vec![ev],
                        );
                        register_entry(
                            ir,
                            action_id,
                            format!("__compose_{ctx}_{label_seg}"),
                            trig,
                            stmts,
                        );
                    }
                }

                cursor = advance_to.max(abs + comp_name.len());
            }
        }

        // Also scan `.clickable { ... }` modifiers inside this @Composable
        let mut clk_cursor = 0usize;
        while let Some(pos) = body[clk_cursor..].find(".clickable") {
            let abs = clk_cursor + pos;
            let after = abs + ".clickable".len();
            let rest = &body[after..];
            let ws = rest.len() - rest.trim_start().len();
            let mut body_opt = None;
            let mut next_cur = after;
            if rest.as_bytes().get(ws) == Some(&b'{') {
                let ob = after + ws;
                if let Some(cb) = find_matching_delim(body, ob, b'{', b'}') {
                    body_opt = Some(&body[ob + 1..cb]);
                    next_cur = cb + 1;
                }
            } else if rest.as_bytes().get(ws) == Some(&b'(') {
                let op = after + ws;
                if let Some(cp) = find_matching_delim(body, op, b'(', b')') {
                    let after_p = &body[cp + 1..];
                    let ws2 = after_p.len() - after_p.trim_start().len();
                    if after_p.as_bytes().get(ws2) == Some(&b'{') {
                        let ob = cp + 1 + ws2;
                        if let Some(cb) = find_matching_delim(body, ob, b'{', b'}') {
                            body_opt = Some(&body[ob + 1..cb]);
                            next_cur = cb + 1;
                        }
                    } else if let Some(on_click) =
                        extract_named_arg_value(&body[op + 1..cp], "onClick")
                    {
                        body_opt = Some(on_click);
                        next_cur = cp + 1;
                    }
                }
            }
            if let Some(inner_body) = body_opt {
                let line_num = comp_fn.body_start_line + line_number_at(body, abs) - 1;
                let ev = format!("{}:{line_num}", src.rel);
                let mut visited = BTreeSet::new();
                let stmts = lower_handler_expr(
                    inner_body,
                    &src.rel,
                    line_num,
                    SrcLang::Kotlin,
                    comp_fn.class_name.as_deref(),
                    index,
                    &mut visited,
                );
                let action_id = format!("ui.android.compose.{ctx}.clickable_{line_num}");
                let trig = gui_trigger(
                    format!("compose:{ctx}/clickable:{line_num}"),
                    "click",
                    Some("button"),
                    None,
                    Some(ctx),
                    vec![ev],
                );
                register_entry(
                    ir,
                    action_id,
                    format!("__compose_{ctx}_clickable_{line_num}"),
                    trig,
                    stmts,
                );
            }
            clk_cursor = next_cur.max(after);
        }
    }
}

fn extract_named_arg_value_deep<'a>(src: &'a str, name: &str) -> Option<&'a str> {
    if let Some(pos) = src.find(name) {
        let rest = &src[pos + name.len()..];
        if let Some(eq) = rest.trim_start().strip_prefix('=')
            && !eq.starts_with('=')
        {
            let trimmed = eq.trim_start();
            if trimmed.starts_with('{')
                && let Some(end) = find_matching_delim(trimmed, 0, b'{', b'}')
            {
                return Some(&trimmed[..=end]);
            }
            let end = find_arg_end(trimmed, 0);
            return Some(trimmed[..end].trim());
        }
    }
    None
}

fn extract_trailing_lambda(src: &str) -> Option<&str> {
    let trimmed = src.trim();
    if let Some(first_brace) = trimmed.find('{')
        && let Some(end) = find_matching_delim(trimmed, first_brace, b'{', b'}')
    {
        return Some(&trimmed[first_brace..=end]);
    }
    None
}

fn find_word_outside_strings(src: &str, word: &str) -> Option<usize> {
    let bytes = src.as_bytes();
    let wbytes = word.as_bytes();
    let mut i = 0;
    let mut in_str: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(wbytes) {
            let prev_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let after_i = i + wbytes.len();
            let next_ok = after_i >= bytes.len()
                || !(bytes[after_i].is_ascii_alphanumeric() || bytes[after_i] == b'_');
            if prev_ok && next_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn is_method_reference(expr: &str) -> bool {
    let t = expr.trim();
    if t.contains("::") {
        return true;
    }
    !t.contains('(')
        && !t.contains('{')
        && !t.contains('=')
        && !t.contains(' ')
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        && !t.is_empty()
}

fn split_method_ref(expr: &str) -> (Option<&str>, &str) {
    let t = expr.trim();
    if let Some((recv, m)) = t.split_once("::") {
        let r = if recv.is_empty() { None } else { Some(recv) };
        return (r, m.trim());
    }
    if let Some((recv, m)) = t.rsplit_once('.') {
        return (Some(recv.trim()), m.trim());
    }
    (None, t)
}

fn extract_view_bindings(
    src: &ParsedSource,
    index: &CodeIndex,
    ir: &mut IrProgram,
    seen_not_mapped: &mut BTreeSet<(String, String, String)>,
) {
    let s = &src.stripped;
    let listeners = ["setOnClickListener", "setOnCheckedChangeListener"];

    for listener_name in listeners {
        let mut cursor = 0usize;
        while let Some(pos) = s[cursor..].find(listener_name) {
            let abs = cursor + pos;
            let after = abs + listener_name.len();
            let line_num = line_number_at(s, abs);
            let ev = format!("{}:{line_num}", src.rel);

            // Extract target widget id from receiver before `.setOnClickListener`
            let prefix = s[..abs].trim_end();
            let widget_id = extract_view_id_from_prefix(prefix);
            let xml_meta = widget_id
                .as_deref()
                .and_then(|id| index.lookup_xml_widget(id));

            let rest = &s[after..];
            let ws = rest.len() - rest.trim_start().len();
            let next_b = rest.as_bytes().get(ws).copied();

            let mut handler_slice: Option<String> = None;
            let mut advance = after;
            if next_b == Some(b'{') {
                let ob = after + ws;
                if let Some(cb) = find_matching_delim(s, ob, b'{', b'}') {
                    handler_slice = Some(s[ob..=cb].to_string());
                    advance = cb + 1;
                }
            } else if next_b == Some(b'(') {
                let op = after + ws;
                if let Some(cp) = find_matching_delim(s, op, b'(', b')') {
                    handler_slice = Some(s[op + 1..cp].trim().to_string());
                    advance = cp + 1;
                }
            }

            let Some(raw_handler) = handler_slice else {
                cursor = after;
                continue;
            };

            let enclosing_class = enclosing_class_at_offset(s, abs);
            let wid_label = widget_id
                .clone()
                .unwrap_or_else(|| format!("view_{line_num}"));
            let seg = sanitize_action_segment(&wid_label);
            let role = xml_meta
                .map(|w| w.role)
                .unwrap_or(if listener_name.contains("Checked") {
                    "checkbox"
                } else {
                    "button"
                });
            let event = if listener_name.contains("Checked") {
                "toggle"
            } else {
                "click"
            };
            let label = xml_meta.and_then(|w| w.label.as_deref());

            // Check unresolved listener variable or method reference
            let trimmed_h = raw_handler.trim();
            if trimmed_h == "null" {
                cursor = advance;
                continue;
            }
            if !trimmed_h.starts_with('{')
                && !trimmed_h.contains("->")
                && !trimmed_h.contains("new ")
                && is_method_reference(trimmed_h)
            {
                let (recv, m) = split_method_ref(trimmed_h);
                if let Some(func) = index.lookup_func(recv, m, enclosing_class.as_deref()) {
                    let mut visited = BTreeSet::new();
                    visited.insert(func.full_name.clone());
                    let stmts = lower_body(
                        &func.body_src,
                        &func.rel,
                        func.body_start_line,
                        func.lang,
                        func.class_name.as_deref(),
                        index,
                        0,
                        &mut visited,
                    );
                    let action_id = format!("ui.android.view.{seg}");
                    let trig = gui_trigger(
                        format!("android:id/{wid_label}"),
                        event,
                        Some(role),
                        label,
                        enclosing_class.as_deref(),
                        vec![ev],
                    );
                    register_entry(ir, action_id, format!("__view_{seg}"), trig, stmts);
                } else {
                    push_not_mapped(
                        ir,
                        seen_not_mapped,
                        NotMappedSurface {
                            surface: Surface::Ui,
                            kind: "android_view_listener".to_string(),
                            selector: format!("android:id/{wid_label}->{trimmed_h}"),
                            evidence: ev,
                            reason: format!(
                                "Listener reference '{trimmed_h}' could not be resolved statically"
                            ),
                        },
                    );
                }
                cursor = advance;
                continue;
            }

            // Lambda / anonymous inner class listener
            let mut body_to_lower = trimmed_h.to_string();
            if let Some(arrow) = find_top_level_arrow(trimmed_h) {
                body_to_lower = trimmed_h[arrow + 2..].trim().to_string();
            } else if trimmed_h.contains("onClick(")
                && let Some(b_start) = trimmed_h.find('{')
                && let Some(b_end) = find_matching_delim(trimmed_h, b_start, b'{', b'}')
            {
                let inner = &trimmed_h[b_start + 1..b_end];
                if let Some(inner_b) = inner.find('{')
                    && let Some(inner_e) = find_matching_delim(inner, inner_b, b'{', b'}')
                {
                    body_to_lower = inner[inner_b..=inner_e].to_string();
                }
            }

            let mut visited = BTreeSet::new();
            let mut stmts = lower_handler_expr(
                &body_to_lower,
                &src.rel,
                line_num,
                src.lang,
                enclosing_class.as_deref(),
                index,
                &mut visited,
            );
            if stmts.is_empty() {
                stmts.push(IrStmt::Emit(effect_ui_state(
                    format!("view/{seg}").as_str(),
                    format!("{listener_name} handler"),
                    vec![ev.clone()],
                )));
            }
            let action_id = format!("ui.android.view.{seg}");
            let trig = gui_trigger(
                format!("android:id/{wid_label}"),
                event,
                Some(role),
                label,
                enclosing_class.as_deref(),
                vec![ev],
            );
            register_entry(ir, action_id, format!("__view_{seg}"), trig, stmts);

            cursor = advance;
        }
    }
}

fn extract_view_id_from_prefix(prefix: &str) -> Option<String> {
    let p = prefix.trim_end().trim_end_matches('.');
    // `findViewById<Button>(R.id.btn_export)` or `findViewById(R.id.btn_export)`
    if let Some(r_pos) = p.rfind("R.id.") {
        // Ensure it's on the same statement (no `;` between R.id and end)
        let between = &p[r_pos..];
        if !between.contains(';') && !between.contains('\n') {
            return ident_after(&between[5..]);
        }
    }
    // `binding.btnExport` or `btn`
    let after_dot = p.rsplit('.').next().unwrap_or(p).trim();
    if !after_dot.is_empty()
        && after_dot
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        && after_dot != "binding"
    {
        return Some(after_dot.to_string());
    }
    None
}

fn extract_alert_dialog_builders(src: &ParsedSource, index: &CodeIndex, ir: &mut IrProgram) {
    let s = &src.stripped;
    let button_methods = [
        ("setPositiveButton", "positive"),
        ("setNeutralButton", "neutral"),
        ("setNegativeButton", "negative"),
    ];

    // Track nearest `.setTitle("...")` context before each button call
    let mut cursor = 0usize;
    while let Some(pos) = s[cursor..].find("AlertDialog.Builder") {
        let abs = cursor + pos;
        let line_num = line_number_at(s, abs);
        let enclosing_class = enclosing_class_at_offset(s, abs);

        // Scan forward until end of enclosing block/function window (bounded)
        let stmt_end = find_builder_scope_end(s, abs);
        let window = &s[abs..stmt_end];
        let dialog_title = window
            .find(".setTitle(")
            .and_then(|tp| extract_first_quoted(&window[tp + 10..]))
            .unwrap_or_else(|| format!("Dialog_{line_num}"));

        for (method_name, btn_kind) in button_methods {
            let needle = format!(".{method_name}(");
            let mut wcur = 0usize;
            while let Some(mpos) = window[wcur..].find(&needle) {
                let open_paren = wcur + mpos + needle.len() - 1;
                let Some(close_paren) = find_matching_delim(window, open_paren, b'(', b')') else {
                    wcur += mpos + needle.len();
                    continue;
                };
                let args = &window[open_paren + 1..close_paren];
                let btn_line = line_number_at(s, abs + wcur + mpos);
                let ev = format!("{}:{btn_line}", src.rel);

                // Split label arg and listener arg at top-level comma
                let comma_pos = find_top_level_comma(args);
                let (label_raw, listener_raw) = match comma_pos {
                    Some(c) => (args[..c].trim(), args[c + 1..].trim()),
                    None => (args.trim(), ""),
                };
                if listener_raw.is_empty() || listener_raw == "null" {
                    wcur = close_paren + 1;
                    continue;
                }

                let btn_label = if let Some(r_pos) = label_raw.find("R.string.") {
                    ident_after(&label_raw[r_pos + 9..])
                        .and_then(|k| index.resolve_r_string(&k))
                        .unwrap_or_else(|| btn_kind.to_string())
                } else {
                    extract_first_quoted(label_raw).unwrap_or_else(|| btn_kind.to_string())
                };

                let mut body_to_lower = listener_raw.to_string();
                if let Some(arrow) = find_top_level_arrow(listener_raw) {
                    body_to_lower = listener_raw[arrow + 2..].trim().to_string();
                } else if listener_raw.contains("onClick(")
                    && let Some(b1) = listener_raw.find('{')
                    && let Some(b2) = find_matching_delim(listener_raw, b1, b'{', b'}')
                {
                    let inner = &listener_raw[b1 + 1..b2];
                    if let Some(ib1) = inner.find('{')
                        && let Some(ib2) = find_matching_delim(inner, ib1, b'{', b'}')
                    {
                        body_to_lower = inner[ib1..=ib2].to_string();
                    }
                }

                let mut stmts = vec![confirm_dialog_guard(
                    &ev,
                    format!("AlertDialog.Builder.{method_name}({btn_label})"),
                )];
                let mut visited = BTreeSet::new();
                stmts.extend(lower_handler_expr(
                    &body_to_lower,
                    &src.rel,
                    btn_line,
                    src.lang,
                    enclosing_class.as_deref(),
                    index,
                    &mut visited,
                ));

                let d_seg = sanitize_action_segment(&dialog_title);
                let b_seg = sanitize_action_segment(&btn_label);
                let action_id = format!("ui.android.dialog.{d_seg}.{b_seg}");
                let trig = gui_trigger(
                    format!("android:dialog/{d_seg}/{btn_kind}:{b_seg}"),
                    "click",
                    Some("button"),
                    Some(&btn_label),
                    Some(&dialog_title),
                    vec![ev],
                );
                register_entry(
                    ir,
                    action_id,
                    format!("__dialog_{d_seg}_{b_seg}"),
                    trig,
                    stmts,
                );

                wcur = close_paren + 1;
            }
        }

        cursor = stmt_end.max(abs + "AlertDialog.Builder".len());
    }
}

fn find_builder_scope_end(src: &str, start: usize) -> usize {
    // Capture chained calls plus any `if (...) builder.setNeutralButton(...)` lines in the same method
    let bytes = src.as_bytes();
    let mut i = start;
    let mut depth = 0i32;
    let mut in_str: Option<u8> = None;
    let max_end = (start + 2000).min(bytes.len());
    while i < max_end {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if b == b'{' || b == b'(' {
            depth += 1;
        } else if b == b'}' || b == b')' {
            if depth == 0 && b == b'}' {
                return i;
            }
            depth = (depth - 1).max(0);
        } else if depth == 0 && src[i..].starts_with("AlertDialog.Builder") && i > start + 20 {
            return i;
        }
        i += 1;
    }
    max_end
}

fn find_top_level_comma(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut p = 0i32;
    let mut b = 0i32;
    let mut in_str: Option<u8> = None;
    while i < bytes.len() {
        let ch = bytes[i];
        if let Some(q) = in_str {
            if ch == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if ch == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            in_str = Some(ch);
        } else if ch == b'(' {
            p += 1;
        } else if ch == b')' {
            p -= 1;
        } else if ch == b'{' {
            b += 1;
        } else if ch == b'}' {
            b -= 1;
        } else if ch == b',' && p == 0 && b == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_top_level_arrow(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut p = 0i32;
    let mut b = 0i32;
    let mut in_str: Option<u8> = None;
    while i + 1 < bytes.len() {
        let ch = bytes[i];
        if let Some(q) = in_str {
            if ch == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if ch == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            in_str = Some(ch);
        } else if ch == b'(' {
            p += 1;
        } else if ch == b')' {
            p -= 1;
        } else if ch == b'{' {
            b += 1;
        } else if ch == b'}' {
            b -= 1;
        } else if ch == b'-' && bytes[i + 1] == b'>' && p == 0 && b == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn extract_options_item_selected(src: &ParsedSource, index: &CodeIndex, ir: &mut IrProgram) {
    for func in index.funcs_by_full.values() {
        if func.rel != src.rel || func.short_name != "onOptionsItemSelected" {
            continue;
        }
        let body = &func.body_src;
        let mut cursor = 0usize;
        while let Some(pos) = body[cursor..].find("R.id.") {
            let abs = cursor + pos;
            let Some(item_id) = ident_after(&body[abs + 5..]) else {
                cursor = abs + 5;
                continue;
            };
            let rest = &body[abs + 5 + item_id.len()..];
            let branch_body = if let Some(arrow) = rest.find("->") {
                let after_arrow = rest[arrow + 2..].trim_start();
                if after_arrow.starts_with('{')
                    && let Some(end) = find_matching_delim(after_arrow, 0, b'{', b'}')
                {
                    after_arrow[1..end].to_string()
                } else {
                    after_arrow.lines().next().unwrap_or("").to_string()
                }
            } else if let Some(colon) = rest.find(':') {
                let after_col = rest[colon + 1..].trim_start();
                after_col
                    .split("case ")
                    .next()
                    .unwrap_or(after_col)
                    .split("break;")
                    .next()
                    .unwrap_or(after_col)
                    .to_string()
            } else {
                cursor = abs + 5 + item_id.len();
                continue;
            };

            let line_num = func.body_start_line + line_number_at(body, abs) - 1;
            let ev = format!("{}:{line_num}", src.rel);
            let xml_meta = index.lookup_xml_widget(&item_id);
            let mut visited = BTreeSet::new();
            let stmts = lower_body(
                &branch_body,
                &src.rel,
                line_num,
                func.lang,
                func.class_name.as_deref(),
                index,
                0,
                &mut visited,
            );
            let seg = sanitize_action_segment(&item_id);
            let action_id = format!("ui.android.menu.{seg}");
            let trig = gui_trigger(
                format!("android:id/{item_id}"),
                "click",
                Some("menuitem"),
                xml_meta.and_then(|w| w.label.as_deref()),
                Some("onOptionsItemSelected"),
                vec![ev],
            );
            register_entry(ir, action_id, format!("__menu_{seg}"), trig, stmts);
            cursor = abs + 5 + item_id.len();
        }
    }
}

fn enclosing_class_at_offset(src: &str, offset: usize) -> Option<String> {
    let before = &src[..offset.min(src.len())];
    let mut stack: Vec<(String, i32)> = Vec::new();
    let mut depth = 0i32;
    for line in before.lines() {
        let trimmed = line.trim();
        if let Some(cls) = parse_type_decl_name(trimmed) {
            stack.push((cls, depth));
        }
        let (o, c) = count_braces_outside_strings(line);
        depth += o - c;
        while let Some((_, d)) = stack.last() {
            if depth <= *d {
                stack.pop();
            } else {
                break;
            }
        }
    }
    stack.last().map(|(c, _)| c.clone())
}

fn lower_handler_expr(
    expr: &str,
    rel: &str,
    base_line: usize,
    lang: SrcLang,
    current_class: Option<&str>,
    index: &CodeIndex,
    visited: &mut BTreeSet<String>,
) -> Vec<IrStmt> {
    let trimmed = expr.trim();
    if trimmed.starts_with('{')
        && let Some(end) = find_matching_delim(trimmed, 0, b'{', b'}')
    {
        let inner = &trimmed[1..end];
        // Strip Kotlin lambda params `d, i ->` if present
        let body = if let Some(arrow) = find_top_level_arrow(inner) {
            &inner[arrow + 2..]
        } else {
            inner
        };
        return lower_body(body, rel, base_line, lang, current_class, index, 0, visited);
    }
    lower_body(trimmed, rel, base_line, lang, current_class, index, 0, visited)
}

#[allow(clippy::too_many_arguments)]
fn lower_body(
    body: &str,
    rel: &str,
    base_line: usize,
    lang: SrcLang,
    current_class: Option<&str>,
    index: &CodeIndex,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> Vec<IrStmt> {
    let mut stmts: Vec<IrStmt> = Vec::new();
    let segments = split_top_level_statements(body);

    for (seg_offset, seg_raw) in segments {
        let seg = seg_raw.trim();
        if seg.is_empty() {
            continue;
        }
        let line_num = base_line + line_number_at(body, seg_offset) - 1;
        let ev = format!("{rel}:{line_num}");

        // 1. Handle `if (...) { ... } [else { ... }]` control flow
        if seg.starts_with("if")
            && seg
                .as_bytes()
                .get(2)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
            && let Some(op) = seg.find('(')
            && let Some(cp) = find_matching_delim(seg, op, b'(', b')')
        {
            let cond = seg[op + 1..cp].trim();
            let after_cond = seg[cp + 1..].trim_start();
            let (then_raw, rest_after_then) = split_branch_arm(after_cond);
            let else_raw = if let Some(after_else) = rest_after_then
                .trim_start()
                .strip_prefix("else")
                .filter(|r| {
                    r.is_empty()
                        || r.as_bytes()[0].is_ascii_whitespace()
                        || r.as_bytes()[0] == b'{'
                }) {
                let (e, _) = split_branch_arm(after_else.trim_start());
                Some(e)
            } else {
                None
            };

            let then_stmts = lower_body(
                then_raw,
                rel,
                line_num,
                lang,
                current_class,
                index,
                depth,
                visited,
            );
            let else_stmts = else_raw.map(|e| {
                lower_body(e, rel, line_num, lang, current_class, index, depth, visited)
            });

            if let Some((pred, then_val)) = classify_guard_predicate(cond) {
                let then_returns = then_raw.contains("return") && else_stmts.is_none();
                if then_returns {
                    let mut before_return = then_stmts;
                    // Avoid emitting unreachable guards inside early return
                    before_return.retain(|s| matches!(s, IrStmt::Emit(_)));
                    stmts.push(IrStmt::GuardReturn {
                        true_guard: make_guard(pred, json!(then_val), &ev, Some(cond.to_string())),
                        false_guard: make_guard(
                            pred,
                            json!(!then_val),
                            &ev,
                            Some(cond.to_string()),
                        ),
                        before_return,
                        exit_outcome: Outcome::Noop,
                        branch_id: Some(format!("{}_early_exit", pred.replace('.', "_"))),
                    });
                } else if let Some(es) = else_stmts {
                    if !then_stmts.is_empty() || !es.is_empty() {
                        stmts.push(IrStmt::BranchSplit {
                            then_guard: make_guard(
                                pred,
                                json!(then_val),
                                &ev,
                                Some(cond.to_string()),
                            ),
                            else_guard: make_guard(
                                pred,
                                json!(!then_val),
                                &ev,
                                Some(cond.to_string()),
                            ),
                            then_body: then_stmts,
                            else_body: es,
                        });
                    }
                } else if !then_stmts.is_empty() {
                    stmts.push(bool_guard_exit(
                        pred,
                        !then_val,
                        &ev,
                        cond.to_string(),
                        None,
                    ));
                    stmts.extend(then_stmts);
                }
            } else {
                let has_sensitive = contains_persistent_or_destructive(&then_stmts)
                    || else_stmts
                        .as_ref()
                        .is_some_and(|es| contains_persistent_or_destructive(es));
                if has_sensitive {
                    let cond_guard = |v: &str| ConditionGuard {
                        predicate: "UNKNOWN_CONDITION".to_string(),
                        value: json!(v),
                        evidence: ev.clone(),
                        raw_expr: Some(cond.to_string()),
                    };
                    if let Some(es) = else_stmts {
                        stmts.push(IrStmt::BranchSplit {
                            then_guard: cond_guard("true"),
                            else_guard: cond_guard("false"),
                            then_body: then_stmts,
                            else_body: es,
                        });
                    } else {
                        stmts.push(IrStmt::GuardReturn {
                            true_guard: cond_guard("false"),
                            false_guard: cond_guard("true"),
                            before_return: Vec::new(),
                            exit_outcome: Outcome::Noop,
                            branch_id: Some("unknown_condition_skipped".to_string()),
                        });
                        stmts.extend(then_stmts);
                    }
                } else {
                    stmts.extend(then_stmts);
                    if let Some(es) = else_stmts {
                        stmts.extend(es);
                    }
                }
            }
            continue;
        }

        // 2. Try/catch block: lower try body (and note catch body if it notifies/toasts)
        if seg.starts_with("try")
            && seg
                .as_bytes()
                .get(3)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'{')
            && let Some(ob) = seg.find('{')
            && let Some(cb) = find_matching_delim(seg, ob, b'{', b'}')
        {
            let try_body = &seg[ob + 1..cb];
            stmts.extend(lower_body(
                try_body,
                rel,
                line_num,
                lang,
                current_class,
                index,
                depth,
                visited,
            ));
            continue;
        }

        // 3. Coroutine launch blocks (`viewModelScope.launch { ... }`, `lifecycleScope.launch { ... }`)
        if (seg.contains("viewModelScope.launch") || seg.contains("lifecycleScope.launch"))
            && let Some(ob) = seg.find('{')
            && let Some(cb) = find_matching_delim(seg, ob, b'{', b'}')
        {
            let worker = if seg.contains("viewModelScope") {
                "viewModelScope"
            } else {
                "lifecycleScope"
            };
            stmts.push(IrStmt::Emit(effect_deferred_worker(
                worker,
                format!("coroutine launch via {worker}"),
                vec![ev.clone()],
            )));
            stmts.extend(lower_body(
                &seg[ob + 1..cb],
                rel,
                line_num,
                lang,
                current_class,
                index,
                depth,
                visited,
            ));
            continue;
        }

        // 4. DataStore `.edit { ... }`
        if seg.contains(".edit")
            && let Some(ob) = seg.find('{')
            && let Some(cb) = find_matching_delim(seg, ob, b'{', b'}')
            && !seg.contains(".edit()")
        {
            let inner = &seg[ob + 1..cb];
            if inner.contains(".remove(") {
                stmts.push(IrStmt::Emit(Effect {
                    op: EffectOp::Delete,
                    target: "config:datastore/key".to_string(),
                    scope: Scope::Single,
                    reversible: Reversibility::No,
                    timing: Timing::immediate(),
                    detail: Some("DataStore remove".to_string()),
                    expires: None,
                    evidence: vec![ev.clone()],
                }));
            } else if inner.contains(".clear(") {
                stmts.push(IrStmt::Emit(Effect {
                    op: EffectOp::Delete,
                    target: "config:datastore/*".to_string(),
                    scope: Scope::Collection,
                    reversible: Reversibility::No,
                    timing: Timing::immediate(),
                    detail: Some("DataStore clear".to_string()),
                    expires: None,
                    evidence: vec![ev.clone()],
                }));
            } else {
                let key = extract_datastore_key(inner).unwrap_or_else(|| "preferences".to_string());
                stmts.push(IrStmt::Emit(effect_settings_write(
                    "datastore",
                    &key,
                    "DataStore edit",
                    vec![ev.clone()],
                )));
            }
            continue;
        }

        // 5. Inline AlertDialog / file chooser / permission dialog APIs
        if seg.contains("AlertDialog.Builder") || seg.contains("AlertDialog(") {
            stmts.push(confirm_dialog_guard(&ev, "AlertDialog"));
        }
        if seg.contains("OpenDocument")
            || seg.contains("CreateDocument")
            || seg.contains("GetContent")
            || seg.contains("ACTION_OPEN_DOCUMENT")
            || seg.contains("ACTION_CREATE_DOCUMENT")
        {
            stmts.push(file_dialog_guard(&ev, "document_picker"));
        }

        // 6. Direct effects on this statement
        lower_statement_effects(seg, &ev, &mut stmts);

        // 7. Bounded 2-hop helper / ViewModel / Room DAO / Retrofit inlining
        if depth < MAX_INLINE_DEPTH {
            for (recv, method) in extract_call_targets(seg) {
                if let Some(callee) = index.lookup_func(recv.as_deref(), &method, current_class) {
                    if let Some(spec) = &callee.annotation_spec {
                        stmts.push(IrStmt::Emit(Effect {
                            op: spec.op,
                            target: spec.target.clone(),
                            scope: spec.scope,
                            reversible: spec.reversible,
                            timing: Timing::immediate(),
                            detail: Some(spec.detail.clone()),
                            expires: None,
                            evidence: vec![ev.clone(), format!("{}:{}", callee.rel, callee.body_start_line)],
                        }));
                    } else if visited.insert(callee.full_name.clone()) {
                        let inlined = lower_body(
                            &callee.body_src,
                            &callee.rel,
                            callee.body_start_line,
                            callee.lang,
                            callee.class_name.as_deref(),
                            index,
                            depth + 1,
                            visited,
                        );
                        stmts.extend(inlined);
                        visited.remove(&callee.full_name);
                    }
                }
            }
        }
    }

    stmts
}

fn split_top_level_statements(body: &str) -> Vec<(usize, &str)> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut paren = 0i32;
    let mut brace = 0i32;
    let mut in_str: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
            i += 1;
            continue;
        }
        if b == b'(' {
            paren += 1;
        } else if b == b')' {
            paren = (paren - 1).max(0);
        } else if b == b'{' {
            brace += 1;
        } else if b == b'}' {
            brace = (brace - 1).max(0);
            if paren == 0 && brace == 0 {
                // Keep trailing `else { ... }` attached to preceding `if (...) { ... }`
                let after = body[i + 1..].trim_start();
                if !(after.starts_with("else")
                    || after.starts_with("catch")
                    || after.starts_with("finally")
                    || after.starts_with('.'))
                {
                    out.push((start, &body[start..=i]));
                    start = i + 1;
                }
            }
        } else if b == b';' && paren == 0 && brace == 0 {
            out.push((start, &body[start..i]));
            start = i + 1;
        } else if b == b'\n' && paren == 0 && brace == 0 {
            let chunk = body[start..i].trim();
            let after = body[i + 1..].trim_start();
            // Do not split chained `.method()` calls or `if (...)` before `{` or `else`
            let keep_open = chunk.is_empty()
                || chunk.ends_with('.')
                || chunk.ends_with(',')
                || chunk.ends_with('(')
                || chunk.ends_with("&&")
                || chunk.ends_with("||")
                || chunk.ends_with('=')
                || after.starts_with('.')
                || after.starts_with("else")
                || after.starts_with("catch")
                || after.starts_with("finally")
                || (chunk.starts_with("if") && !chunk.contains('{') && after.starts_with('{'))
                || (chunk.starts_with("if") && !chunk.contains(';') && chunk.ends_with(')'));
            if !keep_open {
                out.push((start, &body[start..i]));
                start = i + 1;
            }
        }
        i += 1;
    }

    if start < bytes.len() {
        let tail = body[start..].trim();
        if !tail.is_empty() {
            out.push((start, &body[start..]));
        }
    }
    out
}

fn split_branch_arm(src: &str) -> (&str, &str) {
    let trimmed = src.trim_start();
    if trimmed.starts_with('{')
        && let Some(end) = find_matching_delim(trimmed, 0, b'{', b'}')
    {
        return (&trimmed[1..end], &trimmed[end + 1..]);
    }
    if let Some(semi) = trimmed.find(';') {
        return (&trimmed[..semi], &trimmed[semi + 1..]);
    }
    if let Some(else_pos) = find_word_outside_strings(trimmed, "else") {
        return (&trimmed[..else_pos], &trimmed[else_pos..]);
    }
    if let Some(nl) = trimmed.find('\n') {
        return (&trimmed[..nl], &trimmed[nl + 1..]);
    }
    (trimmed, "")
}

fn classify_guard_predicate(cond: &str) -> Option<(&'static str, bool)> {
    let c = cond.trim();
    if c.contains("checkSelfPermission")
        || c.contains("shouldShowRequestPermissionRationale")
        || c.contains("permitted()")
    {
        let negated = c.contains('!') || c.contains("PERMISSION_DENIED");
        let granted = if negated { false } else { true };
        return Some(("android.permission_granted", granted));
    }
    if c.contains(".exists()") {
        let negated = c.trim_start().starts_with('!');
        return Some(("os.path_exists", !negated));
    }
    if c.contains("isModified") || c.contains("hasUnsavedChanges") {
        let negated = c.trim_start().starts_with('!');
        return Some(("ui.document_modified", !negated));
    }
    if c.contains("isSelectionEmpty") {
        let negated = c.trim_start().starts_with('!');
        // `isSelectionEmpty` true means `selection_non_empty == false`
        return Some(("ui.selection_non_empty", negated));
    }
    if c.contains("selectedItems") || c.contains("selectedIds") {
        let is_empty_check = c.contains(".isEmpty()") || c.contains("== 0");
        return Some(("ui.selection_non_empty", !is_empty_check));
    }
    None
}

fn contains_persistent_or_destructive(stmts: &[IrStmt]) -> bool {
    for s in stmts {
        match s {
            IrStmt::Emit(e) => {
                if matches!(
                    e.op,
                    EffectOp::Delete | EffectOp::Create | EffectOp::Update | EffectOp::Publish
                ) && (e.target.starts_with("fs:")
                    || e.target.starts_with("db:")
                    || e.target.starts_with("config:")
                    || e.target.starts_with("net:")
                    || e.target.starts_with("proc:android/")
                    || e.target.starts_with("ipc:android/"))
                {
                    return true;
                }
            }
            IrStmt::BranchSplit {
                then_body,
                else_body,
                ..
            } => {
                if contains_persistent_or_destructive(then_body)
                    || contains_persistent_or_destructive(else_body)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn lower_statement_effects(seg: &str, ev: &str, out: &mut Vec<IrStmt>) {
    // SharedPreferences `.edit()` chains
    if seg.contains(".edit()")
        || seg.contains("putString(")
        || seg.contains("putBoolean(")
        || seg.contains("putInt(")
        || seg.contains("putLong(")
        || seg.contains("putFloat(")
        || seg.contains("putStringSet(")
    {
        for put_fn in [
            "putString(",
            "putBoolean(",
            "putInt(",
            "putLong(",
            "putFloat(",
            "putStringSet(",
        ] {
            let mut cur = 0usize;
            while let Some(pos) = seg[cur..].find(put_fn) {
                let args = &seg[cur + pos + put_fn.len()..];
                let key = extract_shared_prefs_key(args);
                out.push(IrStmt::Emit(effect_settings_write(
                    "shared_prefs",
                    &key,
                    format!("SharedPreferences {}{}", put_fn.trim_end_matches('('), ")"),
                    vec![ev.to_string()],
                )));
                cur += pos + put_fn.len();
            }
        }
        if seg.contains(".edit()") && seg.contains(".remove(") {
            let mut cur = 0usize;
            while let Some(pos) = seg[cur..].find(".remove(") {
                let args = &seg[cur + pos + 8..];
                let key = extract_shared_prefs_key(args);
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Delete,
                    target: format!("config:shared_prefs/{key}"),
                    scope: Scope::Single,
                    reversible: Reversibility::No,
                    timing: Timing::immediate(),
                    detail: Some("SharedPreferences remove".to_string()),
                    expires: None,
                    evidence: vec![ev.to_string()],
                }));
                cur += pos + 8;
            }
        }
        if seg.contains(".edit()") && seg.contains(".clear()") {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Delete,
                target: "config:shared_prefs/*".to_string(),
                scope: Scope::Collection,
                reversible: Reversibility::No,
                timing: Timing::immediate(),
                detail: Some("SharedPreferences clear".to_string()),
                expires: None,
                evidence: vec![ev.to_string()],
            }));
        }
    }

    // Filesystem deletes
    if seg.contains(".deleteRecursively(") {
        let target = extract_path_hint(seg, ".deleteRecursively(");
        out.push(IrStmt::Emit(effect_fs_delete(
            &target,
            Scope::Cascade,
            "recursive directory delete",
            vec![ev.to_string()],
        )));
    } else if seg.contains("deleteFile(") {
        let target = extract_first_quoted(&seg[seg.find("deleteFile(").unwrap() + 11..])
            .unwrap_or_else(|| "app_file".to_string());
        out.push(IrStmt::Emit(effect_fs_delete(
            &target,
            Scope::Single,
            "Context.deleteFile",
            vec![ev.to_string()],
        )));
    } else if seg.contains("Files.delete") {
        out.push(IrStmt::Emit(effect_fs_delete(
            "path",
            Scope::Single,
            "Files.delete",
            vec![ev.to_string()],
        )));
    } else if seg.contains(".delete(") {
        let dpos = seg.find(".delete(").unwrap();
        let recv = seg[..dpos].trim_end();
        let recv_low = recv.to_ascii_lowercase();
        let is_db = recv_low.ends_with("db")
            || recv_low.ends_with("database")
            || recv_low.ends_with("sqlite")
            || recv_low.ends_with("contentresolver")
            || recv_low.ends_with("dao")
            || recv_low.contains("contentresolver");
        let is_http = recv_low.contains("okhttp")
            || recv_low.contains("request.builder")
            || recv_low.contains("client");
        if is_db {
            let table = extract_first_quoted(&seg[dpos + 8..]).unwrap_or_else(|| "row".to_string());
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Delete,
                target: format!("db:android/{table}"),
                scope: Scope::Single,
                reversible: Reversibility::No,
                timing: Timing::immediate(),
                detail: Some("SQLite/ContentResolver delete".to_string()),
                expires: None,
                evidence: vec![ev.to_string()],
            }));
        } else if is_http {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Delete,
                target: "net:http/request".to_string(),
                scope: Scope::Global,
                reversible: Reversibility::No,
                timing: Timing::immediate(),
                detail: Some("HTTP DELETE request".to_string()),
                expires: None,
                evidence: vec![ev.to_string()],
            }));
        } else {
            let target = extract_path_hint(seg, ".delete(");
            out.push(IrStmt::Emit(effect_fs_delete(
                &target,
                Scope::Single,
                "File.delete",
                vec![ev.to_string()],
            )));
        }
    }

    // Filesystem writes
    if seg.contains("openFileOutput(")
        || seg.contains(".writeText(")
        || seg.contains(".writeBytes(")
        || seg.contains("FileOutputStream(")
        || seg.contains("Files.write(")
    {
        let hint = extract_first_quoted(seg).unwrap_or_else(|| "file".to_string());
        out.push(IrStmt::Emit(effect_fs_write(
            &hint,
            EffectOp::Update,
            Reversibility::Yes,
            "Android file write",
            vec![ev.to_string()],
        )));
    }

    // SQLite / ContentResolver insert & update
    if let Some(pos) = seg.find(".insert(") {
        let recv_low = seg[..pos].trim_end().to_ascii_lowercase();
        if recv_low.ends_with("db")
            || recv_low.ends_with("database")
            || recv_low.ends_with("sqlite")
            || recv_low.contains("contentresolver")
        {
            let table = extract_first_quoted(&seg[pos + 8..]).unwrap_or_else(|| "row".to_string());
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Create,
                target: format!("db:android/{table}"),
                scope: Scope::Single,
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                detail: Some("SQLite/ContentResolver insert".to_string()),
                expires: None,
                evidence: vec![ev.to_string()],
            }));
        }
    }
    if let Some(pos) = seg.find(".update(") {
        let recv_low = seg[..pos].trim_end().to_ascii_lowercase();
        if recv_low.ends_with("db")
            || recv_low.ends_with("database")
            || recv_low.ends_with("sqlite")
            || recv_low.contains("contentresolver")
        {
            let table = extract_first_quoted(&seg[pos + 8..]).unwrap_or_else(|| "row".to_string());
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Update,
                target: format!("db:android/{table}"),
                scope: Scope::Single,
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                detail: Some("SQLite/ContentResolver update".to_string()),
                expires: None,
                evidence: vec![ev.to_string()],
            }));
        }
    }

    // Intents / Activities / Services / Broadcasts
    if seg.contains("startActivity(") || seg.contains("startActivityForResult(") {
        let target = extract_intent_target(seg).unwrap_or_else(|| "intent".to_string());
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Create,
            target: format!("proc:android/activity/{target}"),
            scope: Scope::Global,
            reversible: Reversibility::Unknown,
            timing: Timing {
                when: TimingPhase::Deferred,
                delay: Some("activity_launch".to_string()),
                cancellable_by: None,
                atomicity: Some(Atomicity::NonTransactionalSideEffect),
                on_cancel: None,
            },
            detail: Some("startActivity".to_string()),
            expires: None,
            evidence: vec![ev.to_string()],
        }));
    }
    if seg.contains("startForegroundService(") || seg.contains("startService(") {
        let target = extract_intent_target(seg).unwrap_or_else(|| "service".to_string());
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Create,
            target: format!("proc:android/service/{target}"),
            scope: Scope::Global,
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            detail: Some("startService/startForegroundService".to_string()),
            expires: None,
            evidence: vec![ev.to_string()],
        }));
    }
    if seg.contains("stopService(") || seg.contains("stopSelf(") {
        let target = extract_intent_target(seg).unwrap_or_else(|| "self".to_string());
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::StateChange,
            target: format!("proc:android/service/{target}"),
            scope: Scope::Session,
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            detail: Some("stopService/stopSelf".to_string()),
            expires: None,
            evidence: vec![ev.to_string()],
        }));
    }
    if seg.contains("sendBroadcast(") || seg.contains("sendOrderedBroadcast(") {
        let target = extract_intent_target(seg).unwrap_or_else(|| "broadcast".to_string());
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Publish,
            target: format!("ipc:android/broadcast/{target}"),
            scope: Scope::Global,
            reversible: Reversibility::Unknown,
            timing: Timing::immediate(),
            detail: Some("sendBroadcast".to_string()),
            expires: None,
            evidence: vec![ev.to_string()],
        }));
    }

    // WorkManager background enqueue
    if seg.contains("WorkManager") && seg.contains(".enqueue(")
        || seg.contains("workManager.enqueue(")
    {
        out.push(IrStmt::Emit(effect_deferred_worker(
            "WorkManager",
            "WorkManager.enqueue",
            vec![ev.to_string()],
        )));
    }

    // Runtime permission prompt
    if seg.contains("requestPermissions(") {
        out.push(IrStmt::Emit(effect_ui_notify(
            "android/permission_prompt",
            "requestPermissions",
            vec![ev.to_string()],
        )));
    }

    // Clipboard
    if seg.contains("setPrimaryClip(") || seg.contains("ClipboardManager") {
        out.push(IrStmt::Emit(effect_clipboard_write(
            "Android clipboard write",
            vec![ev.to_string()],
        )));
    }

    // Notifications / Toasts / Snackbars
    if seg.contains("Toast.makeText(") {
        out.push(IrStmt::Emit(effect_ui_notify(
            "android/toast",
            "Toast.makeText",
            vec![ev.to_string()],
        )));
    } else if seg.contains("Snackbar.make(") {
        out.push(IrStmt::Emit(effect_ui_notify(
            "android/snackbar",
            "Snackbar.make",
            vec![ev.to_string()],
        )));
    } else if seg.contains(".notify(") || seg.contains("startForeground(") {
        out.push(IrStmt::Emit(effect_ui_notify(
            "android/notification",
            "NotificationManager.notify / startForeground",
            vec![ev.to_string()],
        )));
    }

    // UI navigation / lifecycle state
    if seg.contains("navController.navigate(") {
        let dest = extract_first_quoted(seg).unwrap_or_else(|| "route".to_string());
        out.push(IrStmt::Emit(effect_ui_state(
            format!("nav/{dest}").as_str(),
            "navController.navigate",
            vec![ev.to_string()],
        )));
    } else if seg.contains("navController.popBackStack(") {
        out.push(IrStmt::Emit(effect_ui_state(
            "nav/back",
            "navController.popBackStack",
            vec![ev.to_string()],
        )));
    } else if seg.contains("finish()") || seg.contains(".dismiss()") {
        out.push(IrStmt::Emit(effect_ui_state(
            "window/close",
            "finish() / dismiss()",
            vec![ev.to_string()],
        )));
    }

    // OkHttp / HttpURLConnection mutating calls
    if seg.contains(".post(") || seg.contains("POST") && seg.contains("HttpURLConnection") {
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Create,
            target: "net:http/request".to_string(),
            scope: Scope::Global,
            reversible: Reversibility::Unknown,
            timing: Timing::immediate(),
            detail: Some("HTTP POST".to_string()),
            expires: None,
            evidence: vec![ev.to_string()],
        }));
    } else if seg.contains(".put(") && (seg.contains("Request") || seg.contains("OkHttp")) {
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Update,
            target: "net:http/request".to_string(),
            scope: Scope::Global,
            reversible: Reversibility::Unknown,
            timing: Timing::immediate(),
            detail: Some("HTTP PUT".to_string()),
            expires: None,
            evidence: vec![ev.to_string()],
        }));
    }
}

fn extract_shared_prefs_key(args: &str) -> String {
    let first_arg = args.split(',').next().unwrap_or(args).trim();
    if let Some(q) = extract_first_quoted(first_arg)
        && !first_arg.contains('+')
    {
        return q;
    }
    if let Some(q) = extract_first_quoted(first_arg) {
        let trimmed = q.trim_start_matches('.').trim();
        if !trimmed.is_empty() {
            return format!("dynamic_{trimmed}");
        }
    }
    "dynamic".to_string()
}

fn extract_datastore_key(inner: &str) -> Option<String> {
    if let Some(pos) = inner.find('[')
        && let Some(end) = inner[pos..].find(']')
    {
        let key = inner[pos + 1..pos + end].trim();
        if !key.is_empty() {
            return Some(key.to_string());
        }
    }
    None
}

fn extract_path_hint(seg: &str, needle: &str) -> String {
    let pos = seg.find(needle).unwrap_or(0);
    let prefix = seg[..pos].trim_end();
    if let Some(q) = extract_first_quoted(prefix) {
        return q;
    }
    prefix
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .find(|s| !s.is_empty())
        .unwrap_or("file")
        .to_string()
}

fn extract_intent_target(seg: &str) -> Option<String> {
    // `Intent(this, TargetActivity::class.java)` or `new Intent(this, TargetActivity.class)`
    if let Some(pos) = seg.find("::class") {
        let before = &seg[..pos];
        return ident_before(before, before.len());
    }
    if let Some(pos) = seg.find(".class") {
        let before = &seg[..pos];
        return ident_before(before, before.len());
    }
    // `ACTION_*` constant like `ACTION_REQUEST_DISCOVERABLE` or `ACTION_APPLICATION_DETAILS_SETTINGS`
    if let Some(pos) = seg.find("ACTION_") {
        return ident_after(&seg[pos..]);
    }
    extract_first_quoted(seg)
}

fn extract_call_targets(seg: &str) -> Vec<(Option<String>, String)> {
    let bytes = seg.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut in_str: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
            i += 1;
            continue;
        }
        if b == b'(' {
            if let Some(method) = ident_before(seg, i)
                && !matches!(
                    method.as_str(),
                    "if" | "for" | "while" | "switch" | "when" | "catch" | "return"
                        | "Toast" | "Snackbar" | "Intent" | "File" | "EditText" | "Text"
                        | "Button" | "Switch" | "AlertDialog"
                )
            {
                let before_m = seg[..i].trim_end();
                let m_start = before_m.len().saturating_sub(method.len());
                let recv = if before_m[..m_start].trim_end().ends_with('.') {
                    let dot_pos = before_m[..m_start].trim_end().len() - 1;
                    ident_before(before_m, dot_pos)
                } else {
                    None
                };
                out.push((recv, method));
            }
        }
        i += 1;
    }
    out
}

fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}
