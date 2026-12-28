//! Pure-Rust internal cross-file Python callee resolver (`PyModuleIndex`).
//!
//! Zero `LanguageFrontend` registration and zero `IrEntry` creation: only real
//! external entry-point frontends (`python-cli`, `python-web`, `python-mcp`)
//! emit actions, calling into `PyModuleIndex` to inline or register lowered
//! Python helper bodies across files with:
//! - Multi-line logical-line parsing (top-level + class methods)
//! - Atomic temp+replace writes vs. non-transactional direct writes (`TLIB003`)
//! - Destructive deletes vs. reversible temp/error cleanup (`TLIB001`, `TLIB002`)
//! - Honest early-exit and wrapping guards validated against `vocab::VOCABULARY`
//! - Module-level mutable state tracking (`TS101`–`TS103`, `TLIB007`) and
//!   mutate-before-guard / mutate-before-fallible-IO detection (`TS104`)
//! - SQLite/DB mutations, subprocess calls, and mutating HTTP client calls

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use serde_json::json;

use crate::frontend::DEFAULT_FILE_BYTES;
use crate::frontends::gui_common::{effect_subprocess, rel_path, sanitize_action_segment};
use crate::ir::IrStmt;
use crate::schema::{
    Atomicity, ConditionGuard, Effect, EffectOp, Outcome, Reversibility, Scope, Timing,
    TimingPhase,
};

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    "out",
    "__pycache__",
    ".venv",
    "venv",
    "repos",
    "tests",
    "test",
    "migrations",
    "docs",
    "examples",
];

const MAX_BRANCH_SPLITS_PER_FN: usize = 3;
const MAX_CROSS_FILE_DEPTH: usize = 2;

const MUTATING_METHODS: &[&str] = &[
    "append",
    "add",
    "update",
    "extend",
    "insert",
    "remove",
    "discard",
    "setdefault",
    "clear",
    "pop",
    "popitem",
    "reverse",
    "sort",
];

const CLEAR_METHODS: &[&str] = &["clear", "pop", "popitem"];

const FS_STATEFUL_MARKERS: &[&str] = &[
    ".write_text(",
    ".write_bytes(",
    "shutil.copy(",
    "shutil.copy2(",
    "shutil.copyfile(",
    "shutil.copytree(",
    "shutil.move(",
    "shutil.rmtree(",
    "os.unlink(",
    "os.remove(",
    ".unlink(",
    "os.replace(",
    "os.rename(",
    "NamedTemporaryFile(",
    "mkstemp(",
    "json.dump(",
    "yaml.safe_dump(",
    "yaml.dump(",
    "atomic_write",
];

const SUBPROCESS_MARKERS: &[&str] = &[
    "subprocess.run(",
    "subprocess.Popen(",
    "subprocess.call(",
    "subprocess.check_call(",
    "subprocess.check_output(",
    "os.system(",
];

const HTTP_WRITE_MARKERS: &[&str] = &[
    "requests.post(",
    "requests.put(",
    "requests.patch(",
    "requests.delete(",
    "httpx.post(",
    "httpx.put(",
    "httpx.patch(",
    "httpx.delete(",
];

const SQL_WRITE_VERBS: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "REPLACE",
    "TRUNCATE",
    "CREATE TABLE",
    "CREATE INDEX",
];

// ---------------------------------------------------------------------------
// Public Cross-File Python Resolver API (`PyImportMap` + `PyModuleIndex`)
// ---------------------------------------------------------------------------

/// Parsed Python import bindings for a single file (top-level, multi-line, and lazy).
#[derive(Debug, Clone, Default)]
pub struct PyImportMap {
    /// Local symbol alias/name -> (normalized_module_path, original_symbol_name).
    pub symbols: BTreeMap<String, (String, String)>,
    /// Local module alias or dotted name -> normalized_module_path.
    pub modules: BTreeMap<String, String>,
}

impl PyImportMap {
    /// Parse all Python `import` and `from ... import ...` statements anywhere in `src`
    /// (both top-level and indented lazy imports inside function bodies, including
    /// multi-line parenthesized imports and relative `.` / `..` imports).
    pub fn parse(src: &str, caller_rel: &str) -> Self {
        let mut map = Self::default();
        let norm_caller = caller_rel.replace('\\', "/");
        let caller_dir_parts: Vec<&str> = match norm_caller.rsplit_once('/') {
            Some((dir, _)) if !dir.is_empty() => {
                dir.split('/').filter(|s| !s.is_empty()).collect()
            }
            _ => Vec::new(),
        };

        let lines = build_logical_lines(src);
        for ll in &lines {
            let text = ll.text.trim();
            if let Some(rest) = text.strip_prefix("from ") {
                parse_from_import(rest, &caller_dir_parts, &mut map);
            } else if let Some(rest) = text.strip_prefix("import ") {
                parse_plain_import(rest, &mut map);
            }
        }
        map
    }
}

fn parse_from_import(rest: &str, caller_dir_parts: &[&str], map: &mut PyImportMap) {
    let Some((mod_spec_raw, names_raw)) = rest.split_once(" import ") else {
        return;
    };
    let mod_spec = mod_spec_raw.trim();
    if mod_spec.is_empty() {
        return;
    }

    let dots = mod_spec.bytes().take_while(|b| *b == b'.').count();
    let tail = &mod_spec[dots..];
    let base_mod = if dots > 0 {
        let ascend = dots - 1;
        if ascend > caller_dir_parts.len() {
            return;
        }
        let mut parts: Vec<&str> = caller_dir_parts[..caller_dir_parts.len() - ascend].to_vec();
        for seg in tail.split('.') {
            let seg = seg.trim();
            if !seg.is_empty() {
                if !is_ident(seg) {
                    return;
                }
                parts.push(seg);
            }
        }
        parts.join("/")
    } else {
        let mut parts = Vec::new();
        for seg in tail.split('.') {
            let seg = seg.trim();
            if seg.is_empty() || !is_ident(seg) {
                return;
            }
            parts.push(seg);
        }
        parts.join("/")
    };

    let mut names_str = names_raw.trim();
    if let Some(inner) = names_str.strip_prefix('(') {
        names_str = inner.strip_suffix(')').unwrap_or(inner);
    }

    for raw_item in names_str.split(',') {
        let item = raw_item.trim();
        if item.is_empty() || item == "*" {
            continue;
        }
        let (orig, alias) = if let Some((o, a)) = item.split_once(" as ") {
            (o.trim(), a.trim())
        } else {
            (item, item)
        };
        if !is_ident(orig) || !is_ident(alias) {
            continue;
        }
        map.symbols
            .insert(alias.to_string(), (base_mod.clone(), orig.to_string()));
        let sub_mod = if base_mod.is_empty() {
            orig.to_string()
        } else {
            format!("{base_mod}/{orig}")
        };
        map.modules.entry(alias.to_string()).or_insert(sub_mod);
    }
}

fn parse_plain_import(rest: &str, map: &mut PyImportMap) {
    for raw_item in rest.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let (dotted, alias) = if let Some((o, a)) = item.split_once(" as ") {
            (o.trim(), a.trim())
        } else {
            (item, item)
        };
        if dotted.is_empty() || alias.is_empty() {
            continue;
        }
        if !dotted.split('.').all(is_ident) || !alias.split('.').all(is_ident) {
            continue;
        }
        let mod_path = dotted.replace('.', "/");
        map.modules.insert(alias.to_string(), mod_path);
    }
}

struct IndexedPyModule {
    rel: String,
    mod_seg: String,
    imports: PyImportMap,
    module_vars: BTreeSet<String>,
    functions: BTreeMap<String, Vec<PyFunc>>,
}

/// Lazy, deterministic index of non-test Python modules under a repository root.
/// Parses ONLY the modules actually imported by discovered entry points.
pub struct PyModuleIndex {
    repo_root: PathBuf,
    cache: RefCell<BTreeMap<String, Option<Rc<IndexedPyModule>>>>,
    lowered_cache: RefCell<BTreeMap<(String, usize), Vec<IrStmt>>>,
}

impl PyModuleIndex {
    /// Create a lazy module index rooted at `repo_root` (O(1) startup).
    pub fn build(repo_root: &Path) -> Self {
        Self {
            repo_root: repo_root.to_path_buf(),
            cache: RefCell::new(BTreeMap::new()),
            lowered_cache: RefCell::new(BTreeMap::new()),
        }
    }

    fn load_candidate(&self, rel_no_ext: &str) -> Option<Rc<IndexedPyModule>> {
        if rel_no_ext.contains("..") {
            return None;
        }
        let path = self.repo_root.join(format!("{rel_no_ext}.py"));
        let meta = fs::symlink_metadata(&path).ok()?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.len() > DEFAULT_FILE_BYTES
            || !is_eligible_py_file(&self.repo_root, &path)
        {
            return None;
        }
        let src = fs::read_to_string(&path).ok()?;
        let rel = rel_path(&self.repo_root, &path).replace('\\', "/");
        let mod_path = rel.strip_suffix(".py").unwrap_or(&rel).to_string();
        let mod_seg = sanitize_action_segment(&mod_path);
        let imports = PyImportMap::parse(&src, &rel);
        let parsed = parse_module(&src);

        let mut functions: BTreeMap<String, Vec<PyFunc>> = BTreeMap::new();
        for func in parsed.functions {
            let key = match &func.class_name {
                Some(cls) => format!("{cls}.{}", func.name),
                None => func.name.clone(),
            };
            functions.entry(key).or_default().push(func);
        }

        Some(Rc::new(IndexedPyModule {
            rel,
            mod_seg,
            imports,
            module_vars: parsed.module_vars,
            functions,
        }))
    }

    fn lookup_module(&self, mod_path: &str) -> Option<Rc<IndexedPyModule>> {
        let clean = mod_path.trim_matches('/');
        if clean.is_empty() {
            return None;
        }
        if let Some(cached) = self.cache.borrow().get(clean) {
            return cached.clone();
        }
        let loaded = self
            .load_candidate(clean)
            .or_else(|| self.load_candidate(&format!("{clean}/__init__")))
            .or_else(|| self.load_candidate(&format!("src/{clean}")))
            .or_else(|| self.load_candidate(&format!("src/{clean}/__init__")));
        self.cache
            .borrow_mut()
            .insert(clean.to_string(), loaded.clone());
        loaded
    }

    fn resolve_target(
        &self,
        call_chain: &str,
        imports: &PyImportMap,
    ) -> Option<(Rc<IndexedPyModule>, PyFunc)> {
        if let Some((prefix, attr)) = call_chain.rsplit_once('.') {
            // 1. Module alias/path: `backup.restore(...)`, `pkg.backup.restore(...)`,
            //    or `from pkg import backup; backup.restore(...)`
            if let Some(mod_path) = imports.modules.get(prefix)
                && let Some(module) = self.lookup_module(mod_path)
                && let Some(func) = module.functions.get(attr).and_then(|v| v.first()).cloned()
            {
                return Some((module, func));
            }
            // 2. Imported class method: `from pkg.store import Store; Store.save(...)`
            if let Some((mod_path, orig_name)) = imports.symbols.get(prefix)
                && let Some(module) = self.lookup_module(mod_path)
            {
                let method_key = format!("{orig_name}.{attr}");
                if let Some(func) = module
                    .functions
                    .get(&method_key)
                    .and_then(|v| v.first())
                    .cloned()
                {
                    return Some((module, func));
                }
            }
            // 3. Submodule traversal on imported package: `import pkg; pkg.sub.fn(...)`
            let mut cur_prefix = prefix;
            let mut tail_parts: Vec<&str> = Vec::new();
            while let Some((parent, seg)) = cur_prefix.rsplit_once('.') {
                tail_parts.push(seg);
                if let Some(base_mod) = imports.modules.get(parent) {
                    tail_parts.reverse();
                    let full_mod = format!("{base_mod}/{}", tail_parts.join("/"));
                    if let Some(module) = self.lookup_module(&full_mod)
                        && let Some(func) =
                            module.functions.get(attr).and_then(|v| v.first()).cloned()
                    {
                        return Some((module, func));
                    }
                    break;
                }
                cur_prefix = parent;
            }
            return None;
        }

        // Bare call: `from pkg.mod import fn_a, fn_b as alias_b`
        let (mod_path, orig_name) = imports.symbols.get(call_chain)?;
        let module = self.lookup_module(mod_path)?;
        let func = module.functions.get(orig_name)?.first().cloned()?;
        Some((module, func))
    }

    /// Resolve a Python call expression via `imports`, register the lowered target
    /// (with bounded 2-hop cycle-safe recursive cross-file resolution) into `ir_functions`,
    /// and return its canonical function key for `IrStmt::Call`.
    pub fn resolve_and_register_call(
        &self,
        expr_text: &str,
        imports: &PyImportMap,
        ir_functions: &mut BTreeMap<String, Vec<IrStmt>>,
    ) -> Option<String> {
        for call_chain in extract_call_sites(expr_text) {
            if let Some((module, func)) = self.resolve_target(&call_chain, imports) {
                let key = canonical_pymod_key(&module, &func);
                if !ir_functions.contains_key(&key) {
                    let mut visited = BTreeSet::new();
                    visited.insert(key.clone());
                    let mut ctx = LowerCtx::new_with_index(
                        &module.rel,
                        &module.mod_seg,
                        &module.module_vars,
                        &func,
                        self,
                        &module,
                        0,
                        &mut visited,
                    );
                    let stmts = flatten_inlined_stmts(ctx.lower_function_register(&func, ir_functions));
                    ir_functions.insert(key.clone(), stmts);
                }
                return Some(key);
            }
        }
        None
    }

    /// Fast O(1)-cached check whether `expr_text` calls any resolvable imported function
    /// (avoids re-lowering during observability pre-checks).
    pub fn has_resolvable_call(&self, expr_text: &str, imports: &PyImportMap) -> bool {
        if imports.symbols.is_empty() && imports.modules.is_empty() {
            return false;
        }
        extract_call_sites(expr_text)
            .into_iter()
            .any(|chain| self.resolve_target(&chain, imports).is_some())
    }

    /// Resolve Python call target(s) in `expr_text` via `imports` and return their
    /// lowered `Vec<IrStmt>` directly (inlined, bounded to 2 cross-file hops, cycle-safe,
    /// memoized, and with `BranchSplit`s flattened to prevent exponential walker blowup) so
    /// `GuardReturn`, `TLIB002`, `TS104`, and shared state survive `walker.rs` intact.
    pub fn resolve_call_stmts(
        &self,
        expr_text: &str,
        imports: &PyImportMap,
        depth: usize,
        visited: &mut BTreeSet<String>,
    ) -> Option<Vec<IrStmt>> {
        if depth > MAX_CROSS_FILE_DEPTH {
            return None;
        }
        if imports.symbols.is_empty() && imports.modules.is_empty() {
            return None;
        }
        let mut combined = Vec::new();
        for call_chain in extract_call_sites(expr_text) {
            let Some((module, func)) = self.resolve_target(&call_chain, imports) else {
                continue;
            };
            let visit_key = canonical_pymod_key(&module, &func);
            if let Some(cached) = self.lowered_cache.borrow().get(&(visit_key.clone(), depth)) {
                combined.extend(cached.iter().cloned());
                continue;
            }
            if !visited.insert(visit_key.clone()) {
                continue;
            }
            let mut ctx = LowerCtx::new_with_index(
                &module.rel,
                &module.mod_seg,
                &module.module_vars,
                &func,
                self,
                &module,
                depth,
                visited,
            );
            let stmts = flatten_inlined_stmts(ctx.lower_function(&func));
            visited.remove(&visit_key);
            self.lowered_cache
                .borrow_mut()
                .insert((visit_key, depth), stmts.clone());
            combined.extend(stmts);
        }
        if combined.is_empty() {
            None
        } else {
            Some(combined)
        }
    }
}

/// Flatten exponential `BranchSplit`s from inlined cross-file callees into linear statements
/// while preserving linear `GuardReturn`s (capped) and all `Emit`/`Call` effects so `walker.rs`
/// stays strictly O(N) even on large multi-command CLI/web apps.
fn flatten_inlined_stmts(stmts: Vec<IrStmt>) -> Vec<IrStmt> {
    let mut out = Vec::new();
    let mut guard_count = 0usize;
    flatten_into(stmts, &mut guard_count, &mut out);
    out
}

fn flatten_into(stmts: Vec<IrStmt>, guard_count: &mut usize, out: &mut Vec<IrStmt>) {
    const MAX_INLINED_GUARDS: usize = 3;
    for stmt in stmts {
        match stmt {
            IrStmt::BranchSplit {
                then_body,
                else_body,
                ..
            } => {
                flatten_into(then_body, guard_count, out);
                flatten_into(else_body, guard_count, out);
            }
            IrStmt::GuardReturn {
                true_guard,
                false_guard,
                before_return,
                exit_outcome,
                branch_id,
            } => {
                if *guard_count < MAX_INLINED_GUARDS {
                    *guard_count += 1;
                    out.push(IrStmt::GuardReturn {
                        true_guard,
                        false_guard,
                        before_return: flatten_inlined_stmts(before_return),
                        exit_outcome,
                        branch_id,
                    });
                } else {
                    flatten_into(before_return, guard_count, out);
                }
            }
            other => out.push(other),
        }
    }
}

fn canonical_pymod_key(module: &IndexedPyModule, func: &PyFunc) -> String {
    let fn_ident = match &func.class_name {
        Some(cls) => format!(
            "{}_{}",
            sanitize_action_segment(cls),
            sanitize_action_segment(&func.name)
        ),
        None => sanitize_action_segment(&func.name),
    };
    format!("__pymod_{}_{}", module.mod_seg, fn_ident)
}

fn extract_call_sites(expr_text: &str) -> Vec<String> {
    let trimmed = expr_text.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("import ")
        || trimmed.starts_with("from ")
        || trimmed.starts_with("def ")
        || trimmed.starts_with("async def ")
        || trimmed.starts_with("class ")
    {
        return Vec::new();
    }
    let scrubbed = scrub_quoted_literals(trimmed);
    let bytes = scrubbed.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let is_start = b.is_ascii_alphabetic() || b == b'_';
        let prev_ok = i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'_'
                && bytes[i - 1] != b'.');
        if is_start && prev_ok {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            let chain = &scrubbed[start..i];
            if i < bytes.len() && bytes[i] == b'(' {
                let clean = chain.trim_end_matches('.');
                if !clean.is_empty() {
                    out.push(clean.to_string());
                }
            }
            continue;
        }
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// File Eligibility Check
// ---------------------------------------------------------------------------

fn is_eligible_py_file(root: &Path, path: &Path) -> bool {
    if !path.extension().and_then(|e| e.to_str()).is_some_and(|e| e == "py") {
        return false;
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if is_ignored_test_filename(file_name) {
        return false;
    }
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    if rel_str.contains("/tests/") || rel_str.contains("/test/") {
        return false;
    }
    for comp in rel.components() {
        if let Component::Normal(s) = comp
            && let Some(name) = s.to_str()
            && IGNORED_DIRS.contains(&name)
        {
            return false;
        }
    }
    true
}

fn is_ignored_test_filename(name: &str) -> bool {
    name.starts_with("test_") || name.ends_with("_test.py") || name == "conftest.py"
}

// ---------------------------------------------------------------------------
// Python Logical-Line & Block Parser (Top-Level Functions + Class Methods)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LogicalLine {
    indent: usize,
    line_no: usize,
    text: String,
}

#[derive(Debug, Clone)]
struct PyFunc {
    class_name: Option<String>,
    name: String,
    params: BTreeSet<String>,
    global_decls: BTreeSet<String>,
    body: Vec<PyStmt>,
}

#[derive(Debug, Clone)]
enum PyStmt {
    If {
        test: String,
        line: usize,
        body: Vec<PyStmt>,
        else_body: Vec<PyStmt>,
    },
    Loop {
        header: String,
        line: usize,
        body: Vec<PyStmt>,
    },
    With {
        header: String,
        line: usize,
        body: Vec<PyStmt>,
    },
    Try {
        body: Vec<PyStmt>,
        except_body: Vec<PyStmt>,
        else_body: Vec<PyStmt>,
        finally_body: Vec<PyStmt>,
    },
    Return {
        expr: String,
        line: usize,
    },
    Raise {
        expr: String,
        line: usize,
    },
    Expr {
        text: String,
        line: usize,
    },
}

struct ParsedModule {
    module_vars: BTreeSet<String>,
    functions: Vec<PyFunc>,
}

fn parse_module(source: &str) -> ParsedModule {
    let lines = build_logical_lines(source);
    let mut functions = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let ll = &lines[i];
        if ll.indent == 0 && ll.text.starts_with("class ") {
            let class_name = ll
                .text
                .strip_prefix("class ")
                .unwrap_or("")
                .split(['(', ':'])
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            i += 1;
            let class_indent = lines
                .get(i)
                .filter(|n| n.indent > 0)
                .map(|n| n.indent)
                .unwrap_or(4);
            let next_i = parse_class_methods(&lines, i, class_indent, &class_name, &mut functions);
            i = next_i;
            continue;
        }
        if ll.indent == 0 && is_def_header(&ll.text) {
            let (func, next_i) = parse_function(&lines, i, None);
            if !func.name.is_empty() {
                functions.push(func);
            }
            i = next_i;
            continue;
        }
        i += 1;
    }

    let module_vars = collect_module_vars(&lines, &functions);
    ParsedModule {
        module_vars,
        functions,
    }
}

fn parse_class_methods(
    lines: &[LogicalLine],
    mut i: usize,
    class_indent: usize,
    class_name: &str,
    out: &mut Vec<PyFunc>,
) -> usize {
    while i < lines.len() {
        let ll = &lines[i];
        if ll.indent < class_indent {
            break;
        }
        if ll.indent == class_indent && is_def_header(&ll.text) {
            let (func, next_i) = parse_function(lines, i, Some(class_name.to_string()));
            if !func.name.is_empty() {
                out.push(func);
            }
            i = next_i;
            continue;
        }
        i += 1;
    }
    i
}

fn is_def_header(text: &str) -> bool {
    text.starts_with("def ") || text.starts_with("async def ")
}

fn parse_function(lines: &[LogicalLine], def_idx: usize, class_name: Option<String>) -> (PyFunc, usize) {
    let ll = &lines[def_idx];
    let rest = ll
        .text
        .strip_prefix("async def ")
        .or_else(|| ll.text.strip_prefix("def "))
        .unwrap_or("");
    let name = rest.split('(').next().unwrap_or("").trim().to_string();
    let params = parse_param_names(rest);
    let mut i = def_idx + 1;
    let body_indent = lines
        .get(i)
        .filter(|n| n.indent > ll.indent)
        .map(|n| n.indent)
        .unwrap_or(ll.indent + 4);
    let (mut body, next_i) = parse_block(lines, i, body_indent);
    i = next_i;

    if let Some(PyStmt::Expr { text, .. }) = body.first()
        && (text.starts_with("\"\"\"") || text.starts_with("'''"))
    {
        body.remove(0);
    }

    let mut global_decls = BTreeSet::new();
    collect_global_decls(&body, &mut global_decls);

    (
        PyFunc {
            class_name,
            name,
            params,
            global_decls,
            body,
        },
        i,
    )
}

fn parse_param_names(def_rest: &str) -> BTreeSet<String> {
    let mut params = BTreeSet::new();
    let Some(open) = def_rest.find('(') else {
        return params;
    };
    let after = &def_rest[open + 1..];
    let mut depth = 0i32;
    let mut close = after.len();
    for (idx, ch) in after.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' if depth == 0 => {
                close = idx;
                break;
            }
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    for part in split_top_level_commas(&after[..close]) {
        let p = part.trim().trim_start_matches('*').trim();
        let name = p
            .split([':', '='])
            .next()
            .unwrap_or("")
            .trim();
        if !name.is_empty() && name != "/" && name != "self" && name != "cls" && is_ident(name) {
            params.insert(name.to_string());
        }
    }
    params
}

fn collect_global_decls(stmts: &[PyStmt], out: &mut BTreeSet<String>) {
    for stmt in stmts {
        match stmt {
            PyStmt::Expr { text, .. } => {
                if let Some(rest) = text.strip_prefix("global ") {
                    for part in rest.split(',') {
                        let name = part.trim();
                        if is_ident(name) {
                            out.insert(name.to_string());
                        }
                    }
                }
            }
            PyStmt::If { body, else_body, .. } => {
                collect_global_decls(body, out);
                collect_global_decls(else_body, out);
            }
            PyStmt::Loop { body, .. } | PyStmt::With { body, .. } => {
                collect_global_decls(body, out);
            }
            PyStmt::Try {
                body,
                except_body,
                else_body,
                finally_body,
                ..
            } => {
                collect_global_decls(body, out);
                collect_global_decls(except_body, out);
                collect_global_decls(else_body, out);
                collect_global_decls(finally_body, out);
            }
            PyStmt::Return { .. } | PyStmt::Raise { .. } => {}
        }
    }
}

fn parse_block(lines: &[LogicalLine], mut i: usize, min_indent: usize) -> (Vec<PyStmt>, usize) {
    let mut out = Vec::new();
    while i < lines.len() {
        let ll = &lines[i];
        if ll.indent < min_indent {
            break;
        }
        if ll.indent > min_indent {
            i += 1;
            continue;
        }

        if let Some(rest) = ll.text.strip_prefix("if ") {
            let line = ll.line_no;
            let (test, inline_body) = split_header_and_inline(rest);
            i += 1;
            let (body, next_i) = if let Some(inline) = inline_body {
                (vec![parse_inline_stmt(inline, line)], i)
            } else {
                let child_indent = next_child_indent(lines, i, ll.indent);
                parse_block(lines, i, child_indent)
            };
            i = next_i;

            let (else_body, after_else) = parse_elif_else_chain(lines, i, ll.indent);
            i = after_else;

            out.push(PyStmt::If {
                test,
                line,
                body,
                else_body,
            });
            continue;
        }

        if ll.text.starts_with("for ")
            || ll.text.starts_with("async for ")
            || ll.text.starts_with("while ")
        {
            let line = ll.line_no;
            let header = ll.text.trim_end_matches(':').trim().to_string();
            i += 1;
            let child_indent = next_child_indent(lines, i, ll.indent);
            let (body, next_i) = parse_block(lines, i, child_indent);
            i = next_i;
            out.push(PyStmt::Loop { header, line, body });
            continue;
        }

        if ll.text.starts_with("with ") || ll.text.starts_with("async with ") {
            let line = ll.line_no;
            let header = ll.text.trim_end_matches(':').trim().to_string();
            i += 1;
            let child_indent = next_child_indent(lines, i, ll.indent);
            let (body, next_i) = parse_block(lines, i, child_indent);
            i = next_i;
            out.push(PyStmt::With { header, line, body });
            continue;
        }

        if ll.text == "try:" || ll.text.starts_with("try:") {
            i += 1;
            let child_indent = next_child_indent(lines, i, ll.indent);
            let (body, mut next_i) = parse_block(lines, i, child_indent);
            let mut except_body = Vec::new();
            let mut else_body = Vec::new();
            let mut finally_body = Vec::new();

            while next_i < lines.len() && lines[next_i].indent == ll.indent {
                let txt = &lines[next_i].text;
                if txt.starts_with("except") && txt.contains(':') {
                    let ex_line = lines[next_i].line_no;
                    let (_, inline) = split_header_and_inline(txt);
                    next_i += 1;
                    if let Some(inl) = inline {
                        except_body.push(parse_inline_stmt(inl, ex_line));
                    } else {
                        let ex_indent = next_child_indent(lines, next_i, ll.indent);
                        let (eb, after) = parse_block(lines, next_i, ex_indent);
                        except_body.extend(eb);
                        next_i = after;
                    }
                } else if txt.starts_with("else:") {
                    next_i += 1;
                    let el_indent = next_child_indent(lines, next_i, ll.indent);
                    let (eb, after) = parse_block(lines, next_i, el_indent);
                    else_body.extend(eb);
                    next_i = after;
                } else if txt.starts_with("finally:") {
                    let fin_line = lines[next_i].line_no;
                    let (_, inline) = split_header_and_inline(txt);
                    next_i += 1;
                    if let Some(inl) = inline {
                        finally_body.push(parse_inline_stmt(inl, fin_line));
                    } else {
                        let fin_indent = next_child_indent(lines, next_i, ll.indent);
                        let (fb, after) = parse_block(lines, next_i, fin_indent);
                        finally_body.extend(fb);
                        next_i = after;
                    }
                } else {
                    break;
                }
            }
            i = next_i;
            out.push(PyStmt::Try {
                body,
                except_body,
                else_body,
                finally_body,
            });
            continue;
        }

        // Skip nested `def` / `class` inside a function body so inner helpers don't confuse outer control flow
        if is_def_header(&ll.text) || ll.text.starts_with("class ") {
            let base = ll.indent;
            i += 1;
            while i < lines.len() && lines[i].indent > base {
                i += 1;
            }
            continue;
        }

        if let Some(expr) = ll.text.strip_prefix("return ") {
            out.push(PyStmt::Return {
                expr: expr.trim().to_string(),
                line: ll.line_no,
            });
            i += 1;
            continue;
        }
        if ll.text == "return" {
            out.push(PyStmt::Return {
                expr: String::new(),
                line: ll.line_no,
            });
            i += 1;
            continue;
        }
        if let Some(expr) = ll.text.strip_prefix("raise ") {
            out.push(PyStmt::Raise {
                expr: expr.trim().to_string(),
                line: ll.line_no,
            });
            i += 1;
            continue;
        }
        if ll.text == "raise" {
            out.push(PyStmt::Raise {
                expr: String::new(),
                line: ll.line_no,
            });
            i += 1;
            continue;
        }

        out.push(PyStmt::Expr {
            text: ll.text.clone(),
            line: ll.line_no,
        });
        i += 1;
    }
    (out, i)
}

fn parse_elif_else_chain(lines: &[LogicalLine], i: usize, indent: usize) -> (Vec<PyStmt>, usize) {
    if i >= lines.len() || lines[i].indent != indent {
        return (Vec::new(), i);
    }
    let ll = &lines[i];
    if let Some(rest) = ll.text.strip_prefix("elif ") {
        let line = ll.line_no;
        let (test, inline_body) = split_header_and_inline(rest);
        let mut next_i = i + 1;
        let (body, after_body) = if let Some(inline) = inline_body {
            (vec![parse_inline_stmt(inline, line)], next_i)
        } else {
            let child_indent = next_child_indent(lines, next_i, indent);
            parse_block(lines, next_i, child_indent)
        };
        next_i = after_body;
        let (nested_else, after_else) = parse_elif_else_chain(lines, next_i, indent);
        return (
            vec![PyStmt::If {
                test,
                line,
                body,
                else_body: nested_else,
            }],
            after_else,
        );
    }
    if ll.text == "else:" || ll.text.starts_with("else:") {
        let line = ll.line_no;
        let (_, inline_body) = split_header_and_inline(&ll.text);
        let next_i = i + 1;
        if let Some(inline) = inline_body {
            return (vec![parse_inline_stmt(inline, line)], next_i);
        }
        let child_indent = next_child_indent(lines, next_i, indent);
        return parse_block(lines, next_i, child_indent);
    }
    (Vec::new(), i)
}

fn next_child_indent(lines: &[LogicalLine], i: usize, parent_indent: usize) -> usize {
    lines
        .get(i)
        .filter(|n| n.indent > parent_indent)
        .map(|n| n.indent)
        .unwrap_or(parent_indent + 4)
}

fn split_header_and_inline(rest: &str) -> (String, Option<&str>) {
    let bytes = rest.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
        } else {
            match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b':' if depth == 0 => {
                    let test = rest[..i].trim().to_string();
                    let after = rest[i + 1..].trim();
                    return if after.is_empty() {
                        (test, None)
                    } else {
                        (test, Some(after))
                    };
                }
                _ => {}
            }
        }
        i += 1;
    }
    (rest.trim_end_matches(':').trim().to_string(), None)
}

fn parse_inline_stmt(text: &str, line: usize) -> PyStmt {
    let t = text.trim();
    if let Some(expr) = t.strip_prefix("return ") {
        PyStmt::Return {
            expr: expr.trim().to_string(),
            line,
        }
    } else if t == "return" {
        PyStmt::Return {
            expr: String::new(),
            line,
        }
    } else if let Some(expr) = t.strip_prefix("raise ") {
        PyStmt::Raise {
            expr: expr.trim().to_string(),
            line,
        }
    } else if t == "raise" {
        PyStmt::Raise {
            expr: String::new(),
            line,
        }
    } else {
        PyStmt::Expr {
            text: t.to_string(),
            line,
        }
    }
}

fn build_logical_lines(source: &str) -> Vec<LogicalLine> {
    let mut out = Vec::new();
    let mut cur_text = String::new();
    let mut cur_indent = 0usize;
    let mut cur_line = 0usize;
    let mut depth: i32 = 0;
    let mut in_triple: Option<&'static [u8]> = None;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = strip_py_comment(raw_line, in_triple);
        let trimmed = stripped.trim();

        if cur_text.is_empty() {
            if trimmed.is_empty() {
                continue;
            }
            cur_indent = measure_indent(raw_line);
            cur_line = line_no;
            cur_text.push_str(trimmed);
        } else {
            cur_text.push(' ');
            cur_text.push_str(trimmed);
        }

        update_delimiters(trimmed, &mut depth, &mut in_triple);

        let line_cont = trimmed.ends_with('\\');
        if line_cont && cur_text.ends_with('\\') {
            cur_text.pop();
        }

        if depth <= 0 && in_triple.is_none() && !line_cont {
            depth = 0;
            out.push(LogicalLine {
                indent: cur_indent,
                line_no: cur_line,
                text: std::mem::take(&mut cur_text),
            });
        }
    }

    if !cur_text.is_empty() {
        out.push(LogicalLine {
            indent: cur_indent,
            line_no: cur_line,
            text: cur_text,
        });
    }
    out
}

fn measure_indent(line: &str) -> usize {
    let mut n = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => n += 1,
            b'\t' => n += 4,
            _ => break,
        }
    }
    n
}

fn strip_py_comment<'a>(line: &'a str, in_triple: Option<&[u8]>) -> &'a str {
    if in_triple.is_some() {
        return line;
    }
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            if bytes[i..].starts_with(b"\"\"\"") || bytes[i..].starts_with(b"'''") {
                return line;
            }
            quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn update_delimiters(line: &str, depth: &mut i32, in_triple: &mut Option<&'static [u8]>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        if let Some(tq) = *in_triple {
            if bytes[i..].starts_with(tq) {
                *in_triple = None;
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"\"\"\"") {
            *in_triple = Some(b"\"\"\"");
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"'''") {
            *in_triple = Some(b"'''");
            i += 3;
            continue;
        }
        match bytes[i] {
            b'"' | b'\'' => quote = Some(bytes[i]),
            b'(' | b'[' | b'{' => *depth += 1,
            b')' | b']' | b'}' => *depth -= 1,
            _ => {}
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Module-Level Mutable Global Collection
// ---------------------------------------------------------------------------

fn collect_module_vars(lines: &[LogicalLine], functions: &[PyFunc]) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    let mut all_caps_candidates = BTreeSet::new();
    let mut forced_globals = BTreeSet::new();

    for f in functions {
        for g in &f.global_decls {
            if is_valid_state_var_name(g) {
                forced_globals.insert(g.clone());
            }
        }
    }

    for ll in lines {
        if ll.indent != 0 {
            continue;
        }
        let t = &ll.text;
        if t.starts_with("def ")
            || t.starts_with("async def ")
            || t.starts_with("class ")
            || t.starts_with("import ")
            || t.starts_with("from ")
            || t.starts_with("if ")
            || t.starts_with("for ")
            || t.starts_with("while ")
            || t.starts_with("try:")
            || t.starts_with("with ")
            || t.starts_with('@')
            || t.starts_with("\"\"\"")
            || t.starts_with("'''")
        {
            continue;
        }
        if let Some((lhs, rhs)) = split_single_assign(t) {
            let name = lhs.split(':').next().unwrap_or(lhs).trim();
            if !is_valid_state_var_name(name) || is_wiring_rhs(rhs) {
                continue;
            }
            if is_all_caps(name) {
                all_caps_candidates.insert(name.to_string());
            } else {
                candidates.insert(name.to_string());
            }
        }
    }

    // Keep ALL_CAPS globals only if explicitly declared `global` or mutated via subscript/method
    let mut mutated_all_caps = BTreeSet::new();
    for f in functions {
        scan_var_mutations(&f.body, &all_caps_candidates, &mut mutated_all_caps);
    }

    candidates.extend(forced_globals);
    candidates.extend(mutated_all_caps);
    candidates
}

fn scan_var_mutations(stmts: &[PyStmt], universe: &BTreeSet<String>, out: &mut BTreeSet<String>) {
    if universe.is_empty() {
        return;
    }
    for s in stmts {
        match s {
            PyStmt::Expr { text, .. } => {
                for var in universe {
                    if expr_mutates_var(text, var, true, false).is_some() {
                        out.insert(var.clone());
                    }
                }
            }
            PyStmt::If { body, else_body, .. } => {
                scan_var_mutations(body, universe, out);
                scan_var_mutations(else_body, universe, out);
            }
            PyStmt::Loop { body, .. } | PyStmt::With { body, .. } => {
                scan_var_mutations(body, universe, out);
            }
            PyStmt::Try {
                body,
                except_body,
                else_body,
                finally_body,
                ..
            } => {
                scan_var_mutations(body, universe, out);
                scan_var_mutations(except_body, universe, out);
                scan_var_mutations(else_body, universe, out);
                scan_var_mutations(finally_body, universe, out);
            }
            PyStmt::Return { .. } | PyStmt::Raise { .. } => {}
        }
    }
}

fn is_all_caps(name: &str) -> bool {
    let mut has_upper = false;
    for c in name.chars() {
        if c.is_ascii_lowercase() {
            return false;
        }
        if c.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    has_upper
}

fn is_valid_state_var_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with("__") {
        return false;
    }
    if matches!(
        name,
        "app"
            | "bp"
            | "routes"
            | "router"
            | "blueprint"
            | "api"
            | "web_app"
            | "server"
            | "logger"
            | "log"
            | "console"
    ) {
        return false;
    }
    is_ident(name)
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_wiring_rhs(rhs: &str) -> bool {
    let r = rhs.trim();
    r.starts_with("Flask(")
        || r.starts_with("Blueprint(")
        || r.starts_with("FastAPI(")
        || r.starts_with("APIRouter(")
        || r.starts_with("logging.getLogger(")
        || r.starts_with("getLogger(")
        || r.starts_with("web.Application(")
        || r.starts_with("web.RouteTableDef(")
        || r.starts_with("argparse.ArgumentParser(")
        || r.starts_with("threading.Lock(")
        || r.starts_with("threading.RLock(")
        || r.starts_with("threading.Event(")
        || r.starts_with("asyncio.Lock(")
        || r.starts_with("re.compile(")
        || r.starts_with("Path(")
        || r.starts_with("os.environ")
        || r.starts_with("TypeVar(")
        || r.starts_with("NamedTuple(")
        || r.starts_with("dataclass")
}

// ---------------------------------------------------------------------------
// Function Pre-Scan & Lowering Context
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct OpenHandle {
    target_expr: String,
    is_write: bool,
    is_temp: bool,
}

struct LowerCtx<'a> {
    rel: &'a str,
    mod_stem: &'a str,
    module_vars: &'a BTreeSet<String>,
    class_name: Option<&'a str>,
    params: &'a BTreeSet<String>,
    global_decls: &'a BTreeSet<String>,
    temp_vars: BTreeSet<String>,
    open_handles: BTreeMap<String, OpenHandle>,
    has_stateful_effect: bool,
    seen_reads: BTreeSet<String>,
    mutated_state_vars: Vec<(String, String)>,
    emitted_mutate_before_guard: BTreeSet<String>,
    branch_splits_used: usize,
    in_cleanup: bool,
    protected_rollback_vars: BTreeSet<String>,
    index: &'a PyModuleIndex,
    current_module: &'a IndexedPyModule,
    depth: usize,
    visited: &'a mut BTreeSet<String>,
}

impl<'a> LowerCtx<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new_with_index(
        rel: &'a str,
        mod_stem: &'a str,
        module_vars: &'a BTreeSet<String>,
        func: &'a PyFunc,
        index: &'a PyModuleIndex,
        current_module: &'a IndexedPyModule,
        depth: usize,
        visited: &'a mut BTreeSet<String>,
    ) -> Self {
        let mut temp_vars = BTreeSet::new();
        let mut open_handles = BTreeMap::new();
        prescan_temp_and_handles(&func.body, &mut temp_vars, &mut open_handles);
        Self {
            rel,
            mod_stem,
            module_vars,
            class_name: func.class_name.as_deref(),
            params: &func.params,
            global_decls: &func.global_decls,
            temp_vars,
            open_handles,
            has_stateful_effect: false,
            seen_reads: BTreeSet::new(),
            mutated_state_vars: Vec::new(),
            emitted_mutate_before_guard: BTreeSet::new(),
            branch_splits_used: 0,
            in_cleanup: false,
            protected_rollback_vars: BTreeSet::new(),
            index,
            current_module,
            depth,
            visited,
        }
    }

    fn lower_function(&mut self, func: &PyFunc) -> Vec<IrStmt> {
        let mut out = Vec::new();
        self.lower_stmts(&func.body, &mut out, None);
        out
    }

    fn lower_function_register(
        &mut self,
        func: &PyFunc,
        ir_functions: &mut BTreeMap<String, Vec<IrStmt>>,
    ) -> Vec<IrStmt> {
        let mut out = Vec::new();
        self.lower_stmts(&func.body, &mut out, Some(ir_functions));
        out
    }

    fn ev(&self, line: usize) -> String {
        format!("{}:{line}", self.rel)
    }

    fn lower_stmts(
        &mut self,
        stmts: &[PyStmt],
        out: &mut Vec<IrStmt>,
        mut ir_functions: Option<&mut BTreeMap<String, Vec<IrStmt>>>,
    ) {
        for stmt in stmts {
            self.lower_stmt(stmt, out, ir_functions.as_deref_mut());
        }
    }

    fn lower_stmt(
        &mut self,
        stmt: &PyStmt,
        out: &mut Vec<IrStmt>,
        mut ir_functions: Option<&mut BTreeMap<String, Vec<IrStmt>>>,
    ) {
        match stmt {
            PyStmt::If {
                test,
                line,
                body,
                else_body,
            } => {
                let ev = self.ev(*line);
                self.emit_state_reads(test, *line, out);

                // Early-return / raise guard: `if cond: return ...` / `if cond: raise ...`
                if else_body.is_empty() && block_always_exits(body) {
                    self.emit_mutate_before_guard_markers("early-return guard", &ev, out);
                    let mut before_return = Vec::new();
                    self.lower_stmts(body, &mut before_return, ir_functions.as_deref_mut());
                    let (true_guard, false_guard, outcome) = classify_guard(test, &ev, body);
                    out.push(IrStmt::GuardReturn {
                        true_guard,
                        false_guard,
                        before_return,
                        exit_outcome: outcome,
                        branch_id: None,
                    });
                    return;
                }

                // Positive wrapping guard or two-way branch
                let then_has_effects = block_has_potential_effects(body);
                let else_has_effects = block_has_potential_effects(else_body);
                if (then_has_effects || else_has_effects)
                    && self.branch_splits_used < MAX_BRANCH_SPLITS_PER_FN
                    && is_guardable_condition(test)
                {
                    self.branch_splits_used += 1;
                    let (then_guard, else_guard) = classify_branch_guards(test, &ev);
                    let mut then_stmts = Vec::new();
                    let saved_mutated = self.mutated_state_vars.clone();
                    let saved_reads = self.seen_reads.clone();
                    self.lower_stmts(body, &mut then_stmts, ir_functions.as_deref_mut());

                    let mut else_stmts = Vec::new();
                    if !else_body.is_empty() {
                        let then_mutated = std::mem::replace(&mut self.mutated_state_vars, saved_mutated);
                        self.seen_reads = saved_reads;
                        self.lower_stmts(else_body, &mut else_stmts, ir_functions.as_deref_mut());
                        for item in then_mutated {
                            if !self.mutated_state_vars.contains(&item) {
                                self.mutated_state_vars.push(item);
                            }
                        }
                    }

                    out.push(IrStmt::BranchSplit {
                        then_guard,
                        else_guard,
                        then_body: then_stmts,
                        else_body: else_stmts,
                    });
                    return;
                }

                // Fallback (cap reached or condition is trivial): walk inline
                self.lower_stmts(body, out, ir_functions.as_deref_mut());
                self.lower_stmts(else_body, out, ir_functions);
            }
            PyStmt::Loop { header, line, body } => {
                self.emit_state_reads(header, *line, out);
                self.lower_stmts(body, out, ir_functions);
            }
            PyStmt::With { header, line, body } => {
                let ev = self.ev(*line);
                self.emit_state_reads(header, *line, out);
                self.lower_with_header(header, *line, &ev, out);
                self.lower_stmts(body, out, ir_functions);
            }
            PyStmt::Try {
                body,
                except_body,
                else_body,
                finally_body,
                ..
            } => {
                // Identify module vars rolled back in `except:` so we don't flag them as TS104 inside this `try`
                let mut rolled_back = BTreeSet::new();
                scan_var_mutations(except_body, self.module_vars, &mut rolled_back);
                let next_protected: BTreeSet<String> = self
                    .protected_rollback_vars
                    .union(&rolled_back)
                    .cloned()
                    .collect();
                let prev_protected =
                    std::mem::replace(&mut self.protected_rollback_vars, next_protected);

                self.lower_stmts(body, out, ir_functions.as_deref_mut());
                self.lower_stmts(else_body, out, ir_functions.as_deref_mut());
                self.protected_rollback_vars = prev_protected;

                // Lower `except:` and `finally:` with cleanup mode active so temp/error unlinks are reversible
                let prev_cleanup = self.in_cleanup;
                self.in_cleanup = true;
                self.lower_stmts(except_body, out, ir_functions.as_deref_mut());
                self.lower_stmts(finally_body, out, ir_functions);
                self.in_cleanup = prev_cleanup;
            }
            PyStmt::Return { expr, line } | PyStmt::Raise { expr, line } => {
                if !expr.is_empty() {
                    self.emit_state_reads(expr, *line, out);
                    let ev = self.ev(*line);
                    self.resolve_nested_calls(expr, &ev, out, ir_functions);
                }
            }
            PyStmt::Expr { text, line } => {
                self.lower_expr(text, *line, out, ir_functions);
            }
        }
    }

    fn lower_with_header(&mut self, header: &str, line: usize, ev: &str, out: &mut Vec<IrStmt>) {
        // Track temp context managers & open(..., "w") handles
        for item in split_with_items(header) {
            if let Some(open_info) = extract_open_call(item.expr) {
                let is_temp = self.is_temp_expr(&open_info.target_expr);
                if let Some(alias) = item.alias {
                    self.open_handles.insert(
                        alias.to_string(),
                        OpenHandle {
                            target_expr: open_info.target_expr.clone(),
                            is_write: open_info.is_write,
                            is_temp,
                        },
                    );
                }
                if open_info.is_write && !is_temp {
                    self.emit_direct_write(
                        &open_info.target_expr,
                        "non-transactional open() write",
                        ev,
                        out,
                    );
                }
            } else if is_temp_factory(item.expr) {
                if let Some(alias) = item.alias {
                    self.temp_vars.insert(alias.to_string());
                }
            } else {
                // e.g. `with sqlite3.connect(...) as conn:` or `with path.open("w") as f:`
                if let Some(open_info) = extract_path_method_open(item.expr) {
                    let is_temp = self.is_temp_expr(&open_info.target_expr);
                    if let Some(alias) = item.alias {
                        self.open_handles.insert(
                            alias.to_string(),
                            OpenHandle {
                                target_expr: open_info.target_expr.clone(),
                                is_write: open_info.is_write,
                                is_temp,
                            },
                        );
                    }
                    if open_info.is_write && !is_temp {
                        self.emit_direct_write(
                            &open_info.target_expr,
                            "non-transactional Path.open() write",
                            ev,
                            out,
                        );
                    }
                } else {
                    self.lower_expr(item.expr, line, out, None);
                }
            }
        }
    }

    fn lower_expr(
        &mut self,
        text: &str,
        line: usize,
        out: &mut Vec<IrStmt>,
        ir_functions: Option<&mut BTreeMap<String, Vec<IrStmt>>>,
    ) {
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with("global ") || trimmed.starts_with("nonlocal ") {
            return;
        }
        let ev = self.ev(line);

        // 1. Update local temp var tracking
        if let Some((lhs, rhs)) = split_single_assign(trimmed) {
            let lhs_clean = lhs.split(':').next().unwrap_or(lhs).trim();
            if is_ident(lhs_clean) {
                if is_temp_factory(rhs)
                    || is_temp_name(lhs_clean)
                    || self.rhs_derives_from_temp(rhs)
                {
                    self.temp_vars.insert(lhs_clean.to_string());
                }
                if let Some(open_info) = extract_open_call(rhs).or_else(|| extract_path_method_open(rhs)) {
                    let is_temp = self.is_temp_expr(&open_info.target_expr);
                    self.open_handles.insert(
                        lhs_clean.to_string(),
                        OpenHandle {
                            target_expr: open_info.target_expr.clone(),
                            is_write: open_info.is_write,
                            is_temp,
                        },
                    );
                    if open_info.is_write && !is_temp {
                        self.emit_direct_write(
                            &open_info.target_expr,
                            "non-transactional open() write",
                            &ev,
                            out,
                        );
                    }
                }
            }
            // Handle tuple unpack `fd, tmp_path = tempfile.mkstemp(...)`
            if rhs.contains("mkstemp(") {
                for part in lhs.split(',') {
                    let name = part.trim();
                    if is_ident(name) {
                        self.temp_vars.insert(name.to_string());
                    }
                }
            }
        }

        // 2. Module-level shared-state mutations & reads
        self.emit_state_effects(trimmed, line, &ev, out);

        // 3. Atomic write helpers & os.replace / os.rename / path.replace
        if let Some(target_expr) = extract_atomic_helper_target(trimmed) {
            self.has_stateful_effect = true;
            let norm = norm_fs_target(&target_expr);
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Update,
                target: format!("fs:{norm}"),
                reversible: Reversibility::Yes,
                timing: Timing {
                    when: TimingPhase::Immediate,
                    delay: None,
                    cancellable_by: None,
                    atomicity: Some(Atomicity::Atomic),
                    on_cancel: None,
                },
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some("atomic write helper".into()),
                expires: None,
            }));
            return;
        }

        if let Some((src_expr, dst_expr)) = extract_replace_or_rename(trimmed) {
            // Only treat as atomic FS write if target looks like a path (avoid `str.replace("a", "b")`)
            if !is_string_replace_call(trimmed, &src_expr, &dst_expr) {
                self.has_stateful_effect = true;
                let norm = norm_fs_target(&dst_expr);
                let detail = if self.is_temp_expr(&src_expr) {
                    "atomic temp+replace write"
                } else {
                    "atomic rename/replace"
                };
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Update,
                    target: format!("fs:{norm}"),
                    reversible: Reversibility::Yes,
                    timing: Timing {
                        when: TimingPhase::Immediate,
                        delay: None,
                        cancellable_by: None,
                        atomicity: Some(Atomicity::Atomic),
                        on_cancel: None,
                    },
                    evidence: vec![ev],
                    scope: Scope::Single,
                    detail: Some(detail.into()),
                    expires: None,
                }));
                return;
            }
        }

        // 4. Destructive deletes: shutil.rmtree, os.unlink, os.remove, path.unlink
        if let Some((target_expr, is_cascade)) = extract_delete_call(trimmed) {
            let is_temp = self.is_temp_expr(&target_expr);
            let norm = norm_fs_target(&target_expr);
            self.has_stateful_effect = true;
            if is_temp || self.in_cleanup {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Delete,
                    target: format!("fs:{norm}"),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev],
                    scope: if is_cascade {
                        Scope::Cascade
                    } else {
                        Scope::Single
                    },
                    detail: Some(if is_temp {
                        "temporary file/directory cleanup".into()
                    } else {
                        "error/finally cleanup".into()
                    }),
                    expires: None,
                }));
            } else {
                self.emit_mutate_before_guard_markers(
                    "fallible destructive delete",
                    &ev,
                    out,
                );
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Delete,
                    target: format!("fs:{norm}"),
                    reversible: Reversibility::No,
                    timing: Timing {
                        when: TimingPhase::Immediate,
                        delay: None,
                        cancellable_by: None,
                        atomicity: Some(Atomicity::NonTransactionalSideEffect),
                        on_cancel: None,
                    },
                    evidence: vec![ev],
                    scope: if is_cascade {
                        Scope::Cascade
                    } else {
                        Scope::Single
                    },
                    detail: Some(if is_cascade {
                        "recursive directory delete (shutil.rmtree)".into()
                    } else {
                        "destructive file delete".into()
                    }),
                    expires: None,
                }));
            }
            return;
        }

        // 5. Direct writes: write_text / write_bytes / shutil.copy* / json.dump / yaml.*dump / open(w)
        if let Some(target_expr) = extract_write_text_or_bytes(trimmed) {
            if !self.is_temp_expr(&target_expr) {
                self.emit_direct_write(&target_expr, "direct write_text/write_bytes", &ev, out);
            }
            return;
        }

        if let Some(dst_expr) = extract_shutil_copy_target(trimmed) {
            if !self.is_temp_expr(&dst_expr) {
                self.emit_direct_write(&dst_expr, "direct shutil.copy write", &ev, out);
            }
            return;
        }

        if let Some(handle_expr) = extract_serializer_dump_target(trimmed) {
            if let Some(handle) = self.open_handles.get(handle_expr.trim()).cloned() {
                if handle.is_write && !handle.is_temp {
                    self.emit_direct_write(
                        &handle.target_expr,
                        "direct serialized file write (json/yaml dump)",
                        &ev,
                        out,
                    );
                }
            } else if !is_in_memory_stream(&handle_expr) && !self.is_temp_expr(&handle_expr) {
                self.emit_direct_write(
                    &handle_expr,
                    "direct serialized stream write (json/yaml dump)",
                    &ev,
                    out,
                );
            }
            return;
        }

        if let Some(open_info) = extract_open_call(trimmed).or_else(|| extract_path_method_open(trimmed))
            && open_info.is_write
            && !self.is_temp_expr(&open_info.target_expr)
        {
            self.emit_direct_write(&open_info.target_expr, "non-transactional open() write", &ev, out);
            return;
        }

        // 6. SQLite / DB write queries
        if (trimmed.contains(".execute(")
            || trimmed.contains(".executemany(")
            || trimmed.contains(".executescript("))
            && let Some(sql_eff) = detect_sql_write(trimmed)
        {
            self.has_stateful_effect = true;
            out.push(IrStmt::Emit(Effect {
                op: sql_eff.op,
                target: format!("db:sqlite/{}", sql_eff.table),
                reversible: sql_eff.reversible,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: sql_eff.scope,
                detail: Some(sql_eff.detail),
                expires: None,
            }));
            return;
        }

        // 7. Subprocess calls
        if let Some(cmd_hint) = extract_subprocess_call(trimmed) {
            self.has_stateful_effect = true;
            out.push(IrStmt::Emit(effect_subprocess(
                cmd_hint.as_deref(),
                "subprocess execution",
                vec![ev],
            )));
            return;
        }

        // 8. HTTP mutating client calls (requests / httpx)
        if let Some((op, rev, url_hint, method)) = extract_http_mutation(trimmed) {
            self.has_stateful_effect = true;
            out.push(IrStmt::Emit(Effect {
                op,
                target: format!("net:http/{url_hint}"),
                reversible: rev,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Global,
                detail: Some(format!("HTTP {method} mutation")),
                expires: None,
            }));
            return;
        }

        // 9. Bounded recursive same-module & cross-file helper resolution
        self.resolve_nested_calls(trimmed, &ev, out, ir_functions);
    }

    fn resolve_nested_calls(
        &mut self,
        expr_text: &str,
        ev: &str,
        out: &mut Vec<IrStmt>,
        mut ir_functions: Option<&mut BTreeMap<String, Vec<IrStmt>>>,
    ) {
        if self.depth >= MAX_CROSS_FILE_DEPTH {
            return;
        }
        for call_chain in extract_call_sites(expr_text) {
            // Try same-module helper / `self.method` first, then imported cross-file callee
            let owned_cross;
            let (module, func): (&IndexedPyModule, &PyFunc) =
                if let Some(same) = self.resolve_same_module_call(&call_chain) {
                    same
                } else if let Some((rc_mod, f)) =
                    self.index.resolve_target(&call_chain, &self.current_module.imports)
                {
                    owned_cross = (rc_mod, f);
                    (owned_cross.0.as_ref(), &owned_cross.1)
                } else {
                    continue;
                };
            let key = canonical_pymod_key(module, func);
            if !self.visited.insert(key.clone()) {
                continue;
            }
            if let Some(ref mut funcs_map) = ir_functions {
                if !funcs_map.contains_key(&key) {
                    let mut nested_ctx = LowerCtx::new_with_index(
                        &module.rel,
                        &module.mod_seg,
                        &module.module_vars,
                        func,
                        self.index,
                        module,
                        self.depth + 1,
                        self.visited,
                    );
                    let stmts = nested_ctx.lower_function_register(func, *funcs_map);
                    funcs_map.insert(key.clone(), stmts);
                }
                self.visited.remove(&key);
                self.has_stateful_effect = true;
                out.push(IrStmt::Call {
                    callee: key,
                    evidence: ev.to_string(),
                });
            } else {
                let mut nested_ctx = LowerCtx::new_with_index(
                    &module.rel,
                    &module.mod_seg,
                    &module.module_vars,
                    func,
                    self.index,
                    module,
                    self.depth + 1,
                    self.visited,
                );
                let stmts = nested_ctx.lower_function(func);
                let nested_has_effect = nested_ctx.has_stateful_effect;
                drop(nested_ctx);
                self.visited.remove(&key);
                if nested_has_effect {
                    self.has_stateful_effect = true;
                }
                out.extend(stmts);
            }
        }
    }

    fn resolve_same_module_call(&self, call_chain: &str) -> Option<(&'a IndexedPyModule, &'a PyFunc)> {
        if let Some((prefix, attr)) = call_chain.rsplit_once('.') {
            if prefix == "self"
                && let Some(cls) = self.class_name
            {
                let method_key = format!("{cls}.{attr}");
                return self
                    .current_module
                    .functions
                    .get(&method_key)
                    .and_then(|v| v.first())
                    .map(|f| (self.current_module, f));
            }
            return None;
        }
        if self.params.contains(call_chain) {
            return None;
        }
        self.current_module
            .functions
            .get(call_chain)
            .and_then(|v| v.first())
            .map(|f| (self.current_module, f))
    }

    fn emit_direct_write(&mut self, target_expr: &str, detail: &str, ev: &str, out: &mut Vec<IrStmt>) {
        self.has_stateful_effect = true;
        self.emit_mutate_before_guard_markers("fallible non-atomic write", ev, out);
        let norm = norm_fs_target(target_expr);
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Update,
            target: format!("fs:{norm}"),
            reversible: Reversibility::No,
            timing: Timing {
                when: TimingPhase::Immediate,
                delay: None,
                cancellable_by: None,
                atomicity: Some(Atomicity::NonTransactionalSideEffect),
                on_cancel: None,
            },
            evidence: vec![ev.to_string()],
            scope: Scope::Single,
            detail: Some(detail.to_string()),
            expires: None,
        }));
    }

    fn emit_state_effects(&mut self, trimmed: &str, line: usize, ev: &str, out: &mut Vec<IrStmt>) {
        if self.module_vars.is_empty() {
            return;
        }
        let mut mutated = BTreeSet::new();

        for var in self.module_vars {
            let is_global_declared = self.global_decls.contains(var);
            let is_param_shadowed = self.params.contains(var) && !is_global_declared;
            if is_param_shadowed {
                continue;
            }
            if let Some(kind) = expr_mutates_var(trimmed, var, true, is_global_declared) {
                self.has_stateful_effect = true;
                mutated.insert(var.clone());
                let detail = if kind == StateMutKind::Clear {
                    format!("clear {var}")
                } else {
                    format!("write {var}")
                };
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target: format!("state:{}:{var}", self.mod_stem),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev.to_string()],
                    scope: Scope::Global,
                    detail: Some(detail),
                    expires: None,
                }));
                if !self.mutated_state_vars.iter().any(|(v, _)| v == var) {
                    self.mutated_state_vars.push((var.clone(), ev.to_string()));
                }
            }
        }

        // Check reads in RHS (for assignments) or entire expr (for non-assignments)
        if let Some((_, rhs)) = split_single_assign(trimmed) {
            self.emit_state_reads(rhs, line, out);
        } else {
            for var in self.module_vars {
                if mutated.contains(var) {
                    continue;
                }
                let is_global_declared = self.global_decls.contains(var);
                if self.params.contains(var) && !is_global_declared {
                    continue;
                }
                let target = format!("state:{}:{var}", self.mod_stem);
                if self.seen_reads.contains(&target) {
                    continue;
                }
                if contains_state_read_token(trimmed, var) {
                    self.seen_reads.insert(target.clone());
                    out.push(IrStmt::Emit(Effect {
                        op: EffectOp::StateChange,
                        target,
                        reversible: Reversibility::Yes,
                        timing: Timing::immediate(),
                        evidence: vec![ev.to_string()],
                        scope: Scope::Global,
                        detail: Some(format!("read {var}")),
                        expires: None,
                    }));
                }
            }
        }
    }

    fn emit_state_reads(&mut self, expr: &str, line: usize, out: &mut Vec<IrStmt>) {
        if self.module_vars.is_empty() {
            return;
        }
        let ev = self.ev(line);
        for var in self.module_vars {
            let is_global_declared = self.global_decls.contains(var);
            if self.params.contains(var) && !is_global_declared {
                continue;
            }
            let target = format!("state:{}:{var}", self.mod_stem);
            if self.seen_reads.contains(&target) {
                continue;
            }
            if contains_state_read_token(expr, var) {
                self.seen_reads.insert(target.clone());
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target,
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev.clone()],
                    scope: Scope::Global,
                    detail: Some(format!("read {var}")),
                    expires: None,
                }));
            }
        }
    }

    fn emit_mutate_before_guard_markers(
        &mut self,
        reason: &str,
        trigger_ev: &str,
        out: &mut Vec<IrStmt>,
    ) {
        for (var, mut_ev) in &self.mutated_state_vars {
            // Skip fallible I/O warnings when an enclosing `except:` rolls back this var
            if reason.starts_with("fallible ") && self.protected_rollback_vars.contains(var) {
                continue;
            }
            if !self.emitted_mutate_before_guard.insert(var.clone()) {
                continue;
            }
            self.has_stateful_effect = true;
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: format!("pattern:mutate_before_guard:{}:{var}", self.mod_stem),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![mut_ev.clone(), trigger_ev.to_string()],
                scope: Scope::Global,
                detail: Some(format!("mutated {var} before {reason}")),
                expires: None,
            }));
        }
    }

    fn is_temp_expr(&self, expr: &str) -> bool {
        let norm = norm_fs_target(expr);
        let lower = norm.to_ascii_lowercase();
        if lower.contains(".tmp")
            || lower.contains(".temp")
            || lower.contains(".part")
            || lower.contains("/tmp/")
            || lower.starts_with("tmp/")
        {
            return true;
        }
        let base = expr
            .trim()
            .trim_start_matches("str(")
            .trim_start_matches("os.fspath(")
            .split(['.', '[', '(', ','])
            .next()
            .unwrap_or("")
            .trim();
        if self.temp_vars.contains(base) || is_temp_name(base) {
            return true;
        }
        // Check `Path(tmp_name)`
        if let Some(inner) = unwrap_single_arg_call(expr.trim(), "Path")
            && self.is_temp_expr(inner)
        {
            return true;
        }
        false
    }

    fn rhs_derives_from_temp(&self, rhs: &str) -> bool {
        let r = rhs.trim();
        if r.contains(".tmp") || r.contains(".temp") || r.contains(".part") {
            return true;
        }
        if r.contains("with_suffix(\".tmp")
            || r.contains("with_suffix('.tmp")
            || r.contains("with_suffix(\".part")
            || r.contains("with_suffix('.part")
            || r.contains("with_name(") && (r.contains("tmp") || r.contains("temp"))
        {
            return true;
        }
        let base = r.split(['.', '[']).next().unwrap_or("").trim();
        if self.temp_vars.contains(base) {
            return true;
        }
        if let Some(inner) = unwrap_single_arg_call(r, "Path")
            .or_else(|| unwrap_single_arg_call(r, "str"))
        {
            return self.is_temp_expr(inner);
        }
        false
    }
}

fn prescan_temp_and_handles(
    stmts: &[PyStmt],
    temp_vars: &mut BTreeSet<String>,
    open_handles: &mut BTreeMap<String, OpenHandle>,
) {
    for stmt in stmts {
        match stmt {
            PyStmt::With { header, body, .. } => {
                for item in split_with_items(header) {
                    if is_temp_factory(item.expr)
                        && let Some(alias) = item.alias
                    {
                        temp_vars.insert(alias.to_string());
                    }
                    if let Some(open_info) =
                        extract_open_call(item.expr).or_else(|| extract_path_method_open(item.expr))
                        && let Some(alias) = item.alias
                    {
                        let is_temp = temp_vars.contains(open_info.target_expr.trim())
                            || is_temp_name(&open_info.target_expr);
                        open_handles.insert(
                            alias.to_string(),
                            OpenHandle {
                                target_expr: open_info.target_expr,
                                is_write: open_info.is_write,
                                is_temp,
                            },
                        );
                    }
                }
                prescan_temp_and_handles(body, temp_vars, open_handles);
            }
            PyStmt::Expr { text, .. } => {
                if let Some((lhs, rhs)) = split_single_assign(text) {
                    if rhs.contains("mkstemp(") {
                        for part in lhs.split(',') {
                            let name = part.trim();
                            if is_ident(name) {
                                temp_vars.insert(name.to_string());
                            }
                        }
                    } else {
                        let lhs_clean = lhs.split(':').next().unwrap_or(lhs).trim();
                        if is_ident(lhs_clean)
                            && (is_temp_factory(rhs)
                                || rhs.contains(".tmp")
                                || rhs.contains(".temp")
                                || rhs.contains(".part"))
                        {
                            temp_vars.insert(lhs_clean.to_string());
                        }
                    }
                }
            }
            PyStmt::If { body, else_body, .. } => {
                prescan_temp_and_handles(body, temp_vars, open_handles);
                prescan_temp_and_handles(else_body, temp_vars, open_handles);
            }
            PyStmt::Loop { body, .. } => {
                prescan_temp_and_handles(body, temp_vars, open_handles);
            }
            PyStmt::Try {
                body,
                except_body,
                else_body,
                finally_body,
                ..
            } => {
                prescan_temp_and_handles(body, temp_vars, open_handles);
                prescan_temp_and_handles(except_body, temp_vars, open_handles);
                prescan_temp_and_handles(else_body, temp_vars, open_handles);
                prescan_temp_and_handles(finally_body, temp_vars, open_handles);
            }
            PyStmt::Return { .. } | PyStmt::Raise { .. } => {}
        }
    }
}

// ---------------------------------------------------------------------------
// State Mutation Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateMutKind {
    Write,
    Clear,
}

fn expr_mutates_var(
    text: &str,
    var: &str,
    allow_subscript_and_method: bool,
    allow_bare_assign: bool,
) -> Option<StateMutKind> {
    let trimmed = text.trim();

    // `del VAR[...]`
    if let Some(rest) = trimmed.strip_prefix("del ") {
        let rest = rest.trim();
        if rest.starts_with(&format!("{var}[")) && allow_subscript_and_method {
            return Some(StateMutKind::Clear);
        }
    }

    // `VAR[...] = ...`, `VAR += ...`, `VAR = ...`
    if let Some((lhs, rhs)) = split_single_assign(trimmed) {
        let lhs_clean = lhs
            .trim_end_matches(['+', '-', '*', '/', '%', '|', '&', '^'])
            .trim();
        let is_aug = lhs_clean.len() < lhs.len();
        if lhs_clean.starts_with(&format!("{var}[")) && allow_subscript_and_method {
            return Some(StateMutKind::Write);
        }
        if lhs_clean == var && (allow_bare_assign || is_aug) {
            return if !is_aug && is_clear_rhs(rhs) {
                Some(StateMutKind::Clear)
            } else {
                Some(StateMutKind::Write)
            };
        }
    }

    // Mutating method calls: `VAR.clear()`, `VAR.pop(...)`, `VAR.append(...)`, etc.
    if allow_subscript_and_method {
        for m in CLEAR_METHODS {
            let needle = format!("{var}.{m}(");
            if contains_dotted_call(trimmed, &needle) {
                return Some(StateMutKind::Clear);
            }
        }
        for m in MUTATING_METHODS {
            if CLEAR_METHODS.contains(m) {
                continue;
            }
            let needle = format!("{var}.{m}(");
            if contains_dotted_call(trimmed, &needle) {
                return Some(StateMutKind::Write);
            }
        }
    }

    None
}

fn is_clear_rhs(rhs: &str) -> bool {
    matches!(
        rhs.trim(),
        "False" | "None" | "0" | "\"\"" | "''" | "{}" | "[]" | "set()" | "dict()" | "list()"
    )
}

fn contains_dotted_call(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let left_ok = pos == 0
            || (!bytes[pos - 1].is_ascii_alphanumeric()
                && bytes[pos - 1] != b'_'
                && bytes[pos - 1] != b'.');
        if left_ok {
            return true;
        }
        start = pos + needle.len();
    }
    false
}

fn contains_state_read_token(expr: &str, var: &str) -> bool {
    let scrubbed = scrub_quoted_literals(expr);
    let bytes = scrubbed.as_bytes();
    let vlen = var.len();
    let mut start = 0;
    while let Some(rel) = scrubbed[start..].find(var) {
        let pos = start + rel;
        let left_ok = pos == 0
            || (!bytes[pos - 1].is_ascii_alphanumeric()
                && bytes[pos - 1] != b'_'
                && bytes[pos - 1] != b'.');
        let right_idx = pos + vlen;
        let right_ok = right_idx == bytes.len()
            || (!bytes[right_idx].is_ascii_alphanumeric() && bytes[right_idx] != b'_');
        if left_ok && right_ok {
            return true;
        }
        start = right_idx;
    }
    false
}

// ---------------------------------------------------------------------------
// Guard Extraction (Every Emitted Predicate Passes `vocab::validate_predicate`)
// ---------------------------------------------------------------------------

fn block_always_exits(stmts: &[PyStmt]) -> bool {
    stmts.last().is_some_and(|s| match s {
        PyStmt::Return { .. } | PyStmt::Raise { .. } => true,
        PyStmt::Expr { text, .. } => {
            text.contains("sys.exit(") || text.starts_with("exit(") || text.contains("os._exit(")
        }
        _ => false,
    })
}

fn block_has_potential_effects(stmts: &[PyStmt]) -> bool {
    for s in stmts {
        match s {
            PyStmt::Expr { text, .. } => {
                if FS_STATEFUL_MARKERS.iter().any(|m| text.contains(m))
                    || SUBPROCESS_MARKERS.iter().any(|m| text.contains(m))
                    || HTTP_WRITE_MARKERS.iter().any(|m| text.contains(m))
                    || text.contains("open(")
                    || text.contains(".execute(")
                    || text.contains("del ")
                    || split_single_assign(text).is_some()
                    || MUTATING_METHODS
                        .iter()
                        .any(|m| text.contains(&format!(".{m}(")))
                {
                    return true;
                }
            }
            PyStmt::If { body, else_body, .. } => {
                if block_has_potential_effects(body) || block_has_potential_effects(else_body) {
                    return true;
                }
            }
            PyStmt::Loop { body, .. } | PyStmt::With { body, .. } => {
                if block_has_potential_effects(body) {
                    return true;
                }
            }
            PyStmt::Try {
                body,
                except_body,
                else_body,
                finally_body,
                ..
            } => {
                if block_has_potential_effects(body)
                    || block_has_potential_effects(except_body)
                    || block_has_potential_effects(else_body)
                    || block_has_potential_effects(finally_body)
                {
                    return true;
                }
            }
            PyStmt::Return { .. } | PyStmt::Raise { .. } => {}
        }
    }
    false
}

fn is_guardable_condition(test: &str) -> bool {
    let t = test.trim();
    !t.is_empty() && t != "True" && t != "False" && !t.contains("__name__")
}

fn classify_guard(
    test: &str,
    ev: &str,
    body: &[PyStmt],
) -> (ConditionGuard, ConditionGuard, Outcome) {
    let outcome = if body.iter().any(|s| matches!(s, PyStmt::Raise { .. })) {
        Outcome::Rejected
    } else if body.iter().any(|s| {
        matches!(s, PyStmt::Return { expr, .. } if expr == "False" || expr == "None")
            || matches!(s, PyStmt::Expr { text, .. } if text.contains("sys.exit("))
    }) {
        Outcome::Rejected
    } else {
        Outcome::Noop
    };

    let (tg, fg) = build_guard_pair(test, ev);
    (tg, fg, outcome)
}

fn classify_branch_guards(test: &str, ev: &str) -> (ConditionGuard, ConditionGuard) {
    build_guard_pair(test, ev)
}

fn build_guard_pair(test: &str, ev: &str) -> (ConditionGuard, ConditionGuard) {
    let raw = Some(test.trim().to_string());
    let lower = test.trim().to_ascii_lowercase();
    let negated = is_negated_condition(test);

    let mk = |pred: &str, tv: serde_json::Value, fv: serde_json::Value| {
        (
            ConditionGuard {
                predicate: pred.to_string(),
                value: tv,
                evidence: ev.to_string(),
                raw_expr: raw.clone(),
            },
            ConditionGuard {
                predicate: pred.to_string(),
                value: fv,
                evidence: ev.to_string(),
                raw_expr: raw.clone(),
            },
        )
    };

    // 1. Confirmation / force
    if has_word_any(&lower, &["confirm", "confirmed", "force", "prompt"]) {
        return if negated {
            mk("user.confirm_dialog", json!("cancelled"), json!("accepted"))
        } else {
            mk("user.confirm_dialog", json!("accepted"), json!("cancelled"))
        };
    }

    // 2. Role / owner / admin
    if has_word_any(&lower, &["admin", "superuser", "owner", "role"]) {
        let granted = if lower.contains("superuser") || lower.contains("admin") {
            "superuser"
        } else {
            "owner"
        };
        return if negated {
            mk("auth.role", json!("none"), json!(granted))
        } else {
            mk("auth.role", json!(granted), json!("none"))
        };
    }

    // 3. Auth / permission / session
    if has_word_any(
        &lower,
        &[
            "auth",
            "token",
            "session",
            "permitted",
            "permission",
            "allowed",
            "authorized",
        ],
    ) {
        return if negated {
            mk("auth.session_valid", json!(false), json!(true))
        } else {
            mk("auth.session_valid", json!(true), json!(false))
        };
    }

    // 4. Path existence
    if lower.contains(".exists(")
        || lower.contains(".is_file(")
        || lower.contains(".is_dir(")
        || lower.contains("os.path.exists(")
        || lower.contains("os.path.isfile(")
        || lower.contains("os.path.isdir(")
    {
        return if negated {
            mk("os.path_exists", json!(false), json!(true))
        } else {
            mk("os.path_exists", json!(true), json!(false))
        };
    }

    // 5. General integrity / validation / safety / lock checks
    if negated {
        mk("UNKNOWN_CONDITION", json!(false), json!(true))
    } else {
        mk("UNKNOWN_CONDITION", json!(true), json!(false))
    }
}

fn is_negated_condition(test: &str) -> bool {
    let t = test.trim();
    t.starts_with("not ")
        || t.starts_with("not(")
        || t.contains(" is None")
        || t.contains(" != ")
        || t.contains(" not in ")
}

fn has_word_any(haystack: &str, words: &[&str]) -> bool {
    words.iter().any(|w| has_word_substring(haystack, w))
}

fn has_word_substring(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(word) {
        let pos = start + rel;
        let end = pos + word.len();
        let left_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = end;
    }
    false
}

// ---------------------------------------------------------------------------
// Filesystem, Temp, SQL, Subprocess & HTTP Extractors
// ---------------------------------------------------------------------------

struct OpenCall {
    target_expr: String,
    is_write: bool,
}

struct WithItem<'a> {
    expr: &'a str,
    alias: Option<&'a str>,
}

fn split_with_items(header: &str) -> Vec<WithItem<'_>> {
    let rest = header
        .strip_prefix("async with ")
        .or_else(|| header.strip_prefix("with "))
        .unwrap_or(header)
        .trim_end_matches(':')
        .trim();
    split_top_level_commas(rest)
        .into_iter()
        .map(|part| {
            let p = part.trim();
            if let Some((expr, alias)) = rsplit_as_clause(p) {
                WithItem {
                    expr: expr.trim(),
                    alias: Some(alias.trim()),
                }
            } else {
                WithItem { expr: p, alias: None }
            }
        })
        .collect()
}

fn rsplit_as_clause(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
        } else {
            match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b' ' if depth == 0 && s[i..].starts_with(" as ") => {
                    let alias = s[i + 4..].trim();
                    if is_ident(alias) {
                        return Some((&s[..i], alias));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn is_temp_factory(expr: &str) -> bool {
    expr.contains("NamedTemporaryFile(")
        || expr.contains("TemporaryFile(")
        || expr.contains("TemporaryDirectory(")
        || expr.contains("mkstemp(")
        || expr.contains("mkdtemp(")
        || expr.contains("tempfile.")
}

fn is_temp_name(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if lower.contains(".tmp") || lower.contains(".temp") || lower.contains(".part") {
        return true;
    }
    let clean = lower
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .trim();
    for seg in clean.split(|c: char| !c.is_ascii_alphanumeric()) {
        if matches!(seg, "tmp" | "temp" | "tempfile" | "tmpfile" | "tmpdir" | "tempdir") {
            return true;
        }
    }
    false
}

fn is_in_memory_stream(expr: &str) -> bool {
    let t = expr.trim();
    matches!(t, "sys.stdout" | "sys.stderr" | "stdout" | "stderr" | "buf" | "buffer" | "stream" | "sio" | "bio")
        || t.contains("StringIO")
        || t.contains("BytesIO")
}

fn extract_open_call(text: &str) -> Option<OpenCall> {
    let pos = find_call_outside_strings(text, "open(")?;
    // Ignore `.open(` (handled by `extract_path_method_open`) and `os.fdopen(`
    if pos > 0 && (text.as_bytes()[pos - 1] == b'.' || text.as_bytes()[pos - 1].is_ascii_alphanumeric() || text.as_bytes()[pos - 1] == b'_') {
        return None;
    }
    let args = extract_call_args(&text[pos + 5..])?;
    let target = args.first()?.trim();
    let mode = args
        .get(1)
        .map(|s| s.trim())
        .or_else(|| {
            args.iter()
                .find_map(|a| a.trim().strip_prefix("mode=").map(str::trim))
        })
        .unwrap_or("\"r\"");
    Some(OpenCall {
        target_expr: target.to_string(),
        is_write: is_write_mode(mode),
    })
}

fn extract_path_method_open(text: &str) -> Option<OpenCall> {
    let pos = find_call_outside_strings(text, ".open(")?;
    let recv = extract_receiver_before(&text[..pos]);
    if recv.is_empty() {
        return None;
    }
    let args = extract_call_args(&text[pos + 6..])?;
    let mode = args
        .first()
        .map(|s| s.trim())
        .or_else(|| {
            args.iter()
                .find_map(|a| a.trim().strip_prefix("mode=").map(str::trim))
        })
        .unwrap_or("\"r\"");
    Some(OpenCall {
        target_expr: recv.to_string(),
        is_write: is_write_mode(mode),
    })
}

fn is_write_mode(mode_expr: &str) -> bool {
    let Some(lit) = extract_quoted(mode_expr) else {
        return false;
    };
    lit.contains('w') || lit.contains('a') || lit.contains('x') || lit.contains('+')
}

fn extract_write_text_or_bytes(text: &str) -> Option<String> {
    for needle in [".write_text(", ".write_bytes("] {
        if let Some(pos) = find_call_outside_strings(text, needle) {
            let recv = extract_receiver_before(&text[..pos]);
            if !recv.is_empty() {
                return Some(recv.to_string());
            }
        }
    }
    None
}

fn extract_shutil_copy_target(text: &str) -> Option<String> {
    for needle in [
        "shutil.copy2(",
        "shutil.copyfile(",
        "shutil.copytree(",
        "shutil.copy(",
    ] {
        if let Some(pos) = find_call_outside_strings(text, needle) {
            let args = extract_call_args(&text[pos + needle.len()..])?;
            if let Some(dst) = args.get(1) {
                return Some(dst.trim().to_string());
            }
        }
    }
    None
}

fn extract_serializer_dump_target(text: &str) -> Option<String> {
    for needle in ["json.dump(", "yaml.safe_dump(", "yaml.dump("] {
        if let Some(pos) = find_call_outside_strings(text, needle) {
            let args = extract_call_args(&text[pos + needle.len()..])?;
            if let Some(fp) = args.get(1) {
                return Some(fp.trim().to_string());
            }
        }
    }
    None
}

fn extract_atomic_helper_target(text: &str) -> Option<String> {
    let scrubbed = scrub_quoted_literals(text);
    let mut start = 0usize;
    while let Some(rel) = scrubbed[start..].find("atomic_write") {
        let pos = start + rel;
        let rest = &text[pos..];
        if let Some(paren) = rest.find('(') {
            let name_part = &rest[..paren];
            if name_part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                && let Some(args) = extract_call_args(&rest[paren + 1..])
                && let Some(first) = args.first()
            {
                return Some(first.trim().to_string());
            }
        }
        start = pos + 12;
    }
    None
}

fn extract_replace_or_rename(text: &str) -> Option<(String, String)> {
    for needle in ["os.replace(", "os.rename(", "shutil.move("] {
        if let Some(pos) = find_call_outside_strings(text, needle) {
            let args = extract_call_args(&text[pos + needle.len()..])?;
            if args.len() >= 2 {
                return Some((args[0].trim().to_string(), args[1].trim().to_string()));
            }
        }
    }
    for needle in [".replace(", ".rename("] {
        if let Some(pos) = find_call_outside_strings(text, needle) {
            let recv = extract_receiver_before(&text[..pos]);
            let args = extract_call_args(&text[pos + needle.len()..])?;
            if !recv.is_empty() && args.len() == 1 {
                return Some((recv.to_string(), args[0].trim().to_string()));
            }
        }
    }
    None
}

fn is_string_replace_call(text: &str, _src: &str, _dst: &str) -> bool {
    if text.contains("os.replace(") || text.contains("os.rename(") || text.contains("shutil.move(") {
        return false;
    }
    if let Some(pos) = find_call_outside_strings(text, ".replace(")
        && let Some(args) = extract_call_args(&text[pos + 9..])
    {
        return args.len() >= 2;
    }
    false
}

fn extract_delete_call(text: &str) -> Option<(String, bool)> {
    if let Some(pos) = find_call_outside_strings(text, "shutil.rmtree(") {
        let args = extract_call_args(&text[pos + 14..])?;
        if let Some(target) = args.first() {
            return Some((target.trim().to_string(), true));
        }
    }
    for needle in ["os.unlink(", "os.remove("] {
        if let Some(pos) = find_call_outside_strings(text, needle) {
            let args = extract_call_args(&text[pos + needle.len()..])?;
            if let Some(target) = args.first() {
                return Some((target.trim().to_string(), false));
            }
        }
    }
    if let Some(pos) = find_call_outside_strings(text, ".unlink(") {
        let recv = extract_receiver_before(&text[..pos]);
        if !recv.is_empty() {
            return Some((recv.to_string(), false));
        }
    }
    None
}

struct SqlWrite {
    op: EffectOp,
    table: String,
    reversible: Reversibility,
    scope: Scope,
    detail: String,
}

fn detect_sql_write(text: &str) -> Option<SqlWrite> {
    let sql_lit = extract_first_sql_literal(text)?;
    let upper = sql_lit.to_ascii_uppercase();
    let verb = SQL_WRITE_VERBS
        .iter()
        .find(|v| has_word_substring(&upper, v))?;
    let table = extract_sql_table(&upper, verb).unwrap_or_else(|| "query".to_string());
    let (op, rev, scope) = match *verb {
        "INSERT" | "CREATE TABLE" | "CREATE INDEX" => {
            (EffectOp::Create, Reversibility::Yes, Scope::Single)
        }
        "UPDATE" | "REPLACE" => (EffectOp::Update, Reversibility::Yes, Scope::Single),
        "DELETE" => (EffectOp::Delete, Reversibility::No, Scope::Single),
        "DROP" | "TRUNCATE" => (EffectOp::Delete, Reversibility::No, Scope::Cascade),
        "ALTER" => (EffectOp::Update, Reversibility::No, Scope::Global),
        _ => (EffectOp::Update, Reversibility::Unknown, Scope::Single),
    };
    Some(SqlWrite {
        op,
        table: table.to_ascii_lowercase(),
        reversible: rev,
        scope,
        detail: format!("SQL {verb} on {table}"),
    })
}

fn extract_first_sql_literal(text: &str) -> Option<String> {
    for needle in [".execute(", ".executemany(", ".executescript("] {
        if let Some(pos) = find_call_outside_strings(text, needle)
            && let Some(args) = extract_call_args(&text[pos + needle.len()..])
            && let Some(first) = args.first()
            && let Some(lit) = extract_quoted(first)
        {
            return Some(lit);
        }
    }
    None
}

fn extract_sql_table(upper: &str, verb: &str) -> Option<String> {
    let tokens: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
        .filter(|t| !t.is_empty())
        .collect();
    let kw_after = match verb {
        "INSERT" | "REPLACE" => "INTO",
        "DELETE" => "FROM",
        "UPDATE" => "UPDATE",
        "DROP" | "ALTER" | "CREATE TABLE" => "TABLE",
        "TRUNCATE" => "TABLE",
        "CREATE INDEX" => "INDEX",
        _ => return None,
    };
    let idx = tokens.iter().position(|t| *t == kw_after)?;
    let mut next = idx + 1;
    while next < tokens.len() && matches!(tokens[next], "IF" | "NOT" | "EXISTS") {
        next += 1;
    }
    tokens.get(next).map(|s| (*s).to_string())
}

fn extract_subprocess_call(text: &str) -> Option<Option<String>> {
    for needle in SUBPROCESS_MARKERS {
        if let Some(pos) = find_call_outside_strings(text, needle) {
            let args = extract_call_args(&text[pos + needle.len()..])?;
            let first = args.first()?.trim();
            // List form: `["git", "status"]`
            if let Some(inner) = first.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let mut parts = Vec::new();
                for elem in split_top_level_commas(inner) {
                    if let Some(lit) = extract_quoted(elem) {
                        parts.push(lit);
                    } else {
                        break;
                    }
                }
                if !parts.is_empty() && !parts[0].contains('{') {
                    return Some(Some(parts.join(" ")));
                }
                return Some(None);
            }
            // String form: `"git status"` (reject f-strings with interpolation)
            if !first.starts_with("f\"") && !first.starts_with("f'")
                && let Some(lit) = extract_quoted(first)
                && !lit.contains('{')
                && !lit.trim().is_empty()
            {
                return Some(Some(lit.trim().to_string()));
            }
            return Some(None);
        }
    }
    None
}

fn extract_http_mutation(text: &str) -> Option<(EffectOp, Reversibility, String, &'static str)> {
    let candidates = [
        ("requests.post(", EffectOp::Create, Reversibility::Yes, "POST"),
        ("requests.put(", EffectOp::Update, Reversibility::Yes, "PUT"),
        ("requests.patch(", EffectOp::Update, Reversibility::Yes, "PATCH"),
        ("requests.delete(", EffectOp::Delete, Reversibility::No, "DELETE"),
        ("httpx.post(", EffectOp::Create, Reversibility::Yes, "POST"),
        ("httpx.put(", EffectOp::Update, Reversibility::Yes, "PUT"),
        ("httpx.patch(", EffectOp::Update, Reversibility::Yes, "PATCH"),
        ("httpx.delete(", EffectOp::Delete, Reversibility::No, "DELETE"),
    ];
    for (needle, op, rev, method) in candidates {
        if let Some(pos) = find_call_outside_strings(text, needle) {
            let url_hint = extract_call_args(&text[pos + needle.len()..])
                .and_then(|args| args.first().cloned())
                .and_then(|first| extract_quoted(&first))
                .map(|u| {
                    u.trim()
                        .trim_start_matches("https://")
                        .trim_start_matches("http://")
                        .to_string()
                })
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "dynamic".to_string());
            return Some((op, rev, url_hint, method));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Low-Level String / Expression Utilities
// ---------------------------------------------------------------------------

fn norm_fs_target(raw: &str) -> String {
    let mut s = raw.trim();
    // Strip keyword prefix like `path=foo` or `dst=foo`
    if let Some((k, v)) = s.split_once('=')
        && is_ident(k.trim())
        && !s.contains("==")
    {
        s = v.trim();
    }
    // Unwrap outer Path(...) / str(...) / os.fspath(...)
    loop {
        if let Some(inner) = unwrap_single_arg_call(s, "Path")
            .or_else(|| unwrap_single_arg_call(s, "str"))
            .or_else(|| unwrap_single_arg_call(s, "os.fspath"))
        {
            s = inner.trim();
            continue;
        }
        break;
    }
    // Strip trailing `.as_posix()` / `.resolve()` / `.expanduser()`
    for suffix in [".as_posix()", ".resolve()", ".expanduser()", ".absolute()"] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped.trim();
        }
    }
    let cleaned = s.trim_matches(|c| c == '"' || c == '\'' || c == ' ');
    let collapsed = cleaned.replace(" / ", "/").replace(" ", "");
    if collapsed.is_empty() {
        "unknown".to_string()
    } else {
        collapsed
    }
}

fn unwrap_single_arg_call<'a>(s: &'a str, fn_name: &str) -> Option<&'a str> {
    let prefix = format!("{fn_name}(");
    let inner = s.strip_prefix(&prefix)?.strip_suffix(')')?;
    let args = split_top_level_commas(inner);
    if args.len() == 1 {
        Some(args[0].trim())
    } else {
        None
    }
}

fn extract_receiver_before(before: &str) -> &str {
    let trimmed = before.trim_end();
    let bytes = trimmed.as_bytes();
    let mut depth = 0i32;
    let mut i = bytes.len();
    while i > 0 {
        let b = bytes[i - 1];
        match b {
            b')' | b']' => depth += 1,
            b'(' | b'[' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            b' ' | b'\t' | b'=' | b',' | b':' | b';' | b'+' if depth == 0 => break,
            _ => {}
        }
        i -= 1;
    }
    trimmed[i..].trim()
}

fn find_call_outside_strings(text: &str, needle: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let nbytes = needle.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            quote = Some(bytes[i]);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(nbytes) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn extract_call_args(after_open_paren: &str) -> Option<Vec<String>> {
    let bytes = after_open_paren.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    let mut end = None;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
        } else {
            match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'(' | b'[' | b'{' => depth += 1,
                b')' if depth == 0 => {
                    end = Some(i);
                    break;
                }
                b')' | b']' | b'}' => depth -= 1,
                _ => {}
            }
        }
        i += 1;
    }
    let inner = &after_open_paren[..end?];
    if inner.trim().is_empty() {
        return Some(Vec::new());
    }
    Some(
        split_top_level_commas(inner)
            .into_iter()
            .map(|s| s.trim().to_string())
            .collect(),
    )
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
        } else {
            match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    out.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    out.push(&s[start..]);
    out
}

fn split_single_assign(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
        } else {
            match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b'=' if depth == 0 => {
                    let prev = if i > 0 { bytes[i - 1] } else { b' ' };
                    let next = if i + 1 < bytes.len() {
                        bytes[i + 1]
                    } else {
                        b' '
                    };
                    if next == b'='
                        || prev == b'!'
                        || prev == b'<'
                        || prev == b'>'
                        || prev == b'='
                    {
                        i += 2;
                        continue;
                    }
                    return Some((line[..i].trim(), line[i + 1..].trim()));
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn extract_quoted(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == q {
                    return Some(s[start..j].to_string());
                }
                j += 1;
            }
            return None;
        }
        i += 1;
    }
    None
}

fn scrub_quoted_literals(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
            out.push(' ');
        } else if bytes[i] == b'"' || bytes[i] == b'\'' {
            quote = Some(bytes[i]);
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    out
}
