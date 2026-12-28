//! Swappable Python web/async server frontend (pure Rust, zero Python runtime).
//!
//! Statically extracts HTTP routes, guards, async job queue transitions,
//! filesystem mutations, and subprocess sinks from Flask and aiohttp servers
//! (including routes declared inside factory functions or class methods such as
//! `create_app`, `PromptServer.__init__`, and `InternalRoutes.setup_routes`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::adapters::posix_cmd::classify_posix_command;
use crate::frontend::{DEFAULT_FILE_BYTES, LanguageFrontend};
use crate::frontends::python_state::{PyImportMap, PyModuleIndex};
use crate::ir::{IrEntry, IrProgram, IrStmt};
use crate::schema::{
    ConditionGuard, Effect, EffectOp, NotMappedSurface, Outcome, Reversibility, Scope, Surface,
    Timing, TimingPhase, Trigger,
};

pub struct PythonWebFrontend;

impl LanguageFrontend for PythonWebFrontend {
    fn id(&self) -> &'static str {
        "python-web"
    }

    fn language(&self) -> &'static str {
        "Python Web / Async Server (Flask / aiohttp)"
    }

    fn supports(&self, repo_root: &Path) -> bool {
        let mut files = Vec::new();
        collect_repo_py_files(repo_root, repo_root, &mut files);
        files.sort();
        files.dedup();
        files.into_iter().any(|p| {
            fs::read_to_string(&p)
                .map(|src| looks_like_python_web_server(&src))
                .unwrap_or(false)
        })
    }

    fn lower(&self, repo_root: &Path) -> Result<IrProgram, String> {
        let files = collect_scan_files(repo_root);
        let py_index = PyModuleIndex::build(repo_root);
        let app_slug = repo_root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "pyweb".into());

        let mut parsed_files: Vec<(String, String, BTreeSet<String>, Vec<WebPyFunc>, Vec<DynamicReg>)> = Vec::new();
        let mut file_imports: BTreeMap<String, PyImportMap> = BTreeMap::new();
        for path in &files {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            let src = fs::read_to_string(path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().replace('-', "_"))
                .unwrap_or_else(|| "module".into());
            let module_vars = collect_module_state_vars(&src);
            let funcs = parse_nested_python_functions(&src);
            let dyn_regs = find_dynamic_route_registrations(&src, &rel);
            file_imports.insert(rel.clone(), PyImportMap::parse(&src, &rel));
            parsed_files.push((rel, stem, module_vars, funcs, dyn_regs));
        }

        let primary_source = parsed_files
            .iter()
            .find(|(_, _, _, funcs, _)| funcs.iter().any(has_route_decorator))
            .map(|(rel, _, _, _, _)| rel.clone())
            .or_else(|| parsed_files.first().map(|(rel, _, _, _, _)| rel.clone()))
            .unwrap_or_else(|| "app.py".into());

        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: Vec::new(),
            primary_source,
        };

        // First pass: register every function key by bare name (per-file first, then global fallback)
        // so interprocedural helper calls like `store_image_upload`, `image_upload`, `_cancel_job_by_id`,
        // `atomic_write`, `render_bundle`, `generate_all` resolve cleanly.
        let mut global_helpers: BTreeMap<String, String> = BTreeMap::new();
        let mut file_helpers: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut file_state_meta: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
        let mut all_func_defs: Vec<(String, String, WebPyFunc)> = Vec::new();

        for (rel, stem, module_vars, funcs, _) in &parsed_files {
            let file_slug = slugify_ident(rel);
            let f_map = file_helpers.entry(rel.clone()).or_default();
            file_state_meta.insert(rel.clone(), (stem.clone(), module_vars.clone()));
            for func in funcs {
                let fn_key = make_fn_key(&file_slug, func);
                f_map.insert(func.name.clone(), fn_key.clone());
                // Only insert into global helpers if not already set (first sorted file wins deterministically)
                // and skip route handler names colliding with common helper names.
                if !is_route_func(func) && !global_helpers.contains_key(&func.name) {
                    global_helpers.insert(func.name.clone(), fn_key.clone());
                }
                all_func_defs.push((rel.clone(), fn_key, func.clone()));
            }
        }

        // Second pass: lower all function bodies (both helpers and route handlers).
        let mut func_by_key: BTreeMap<String, (&str, &WebPyFunc)> = BTreeMap::new();
        for (rel, fn_key, func) in &all_func_defs {
            func_by_key.insert(fn_key.clone(), (rel.as_str(), func));
        }

        let empty_map = BTreeMap::new();
        let empty_set = BTreeSet::new();
        let empty_imports = PyImportMap::default();
        for (rel, fn_key, func) in &all_func_defs {
            let local_map = file_helpers.get(rel).unwrap_or(&empty_map);
            let (stem, module_vars) = file_state_meta
                .get(rel)
                .map(|(s, v)| (s.as_str(), v))
                .unwrap_or(("module", &empty_set));
            let py_imports = file_imports.get(rel).unwrap_or(&empty_imports);
            let ctx = LowerCtx {
                rel,
                stem,
                module_vars,
                file_state_meta: &file_state_meta,
                local_helpers: local_map,
                global_helpers: &global_helpers,
                func_by_key: &func_by_key,
                in_queue_domain: is_comfy_like(rel, &app_slug),
                current_params: &func.params,
                py_index: &py_index,
                py_imports,
                file_imports: &file_imports,
            };
            let mut inline_stack = BTreeSet::new();
            inline_stack.insert(fn_key.clone());
            let mut seen_reads = BTreeSet::new();
            let mut splits_used = 0usize;
            let stmts = lower_func_body(
                &func.body,
                &ctx,
                &mut splits_used,
                &mut inline_stack,
                &mut seen_reads,
            );
            ir.functions.insert(fn_key.clone(), stmts);
        }

        // Third pass: register route entries, lifecycle hooks, and unmapped decorators / dynamic registrations.
        for (rel, _, _, funcs, dyn_regs) in &parsed_files {
            let framework_ctx = detect_framework_context(funcs, &app_slug);
            let local_map = file_helpers.get(rel).unwrap_or(&empty_map);

            for dyn_reg in dyn_regs {
                ir.not_mapped.push(NotMappedSurface {
                    surface: Surface::Http,
                    kind: dyn_reg.kind.clone(),
                    selector: dyn_reg.selector.clone(),
                    evidence: dyn_reg.evidence.clone(),
                    reason: dyn_reg.reason.clone(),
                });
            }

            for func in funcs {
                let mut matched_any_route = false;
                for dec in &func.decorators {
                    if let Some(specs) = parse_route_decorator(dec) {
                        matched_any_route = true;
                        let fn_key = local_map
                            .get(&func.name)
                            .cloned()
                            .unwrap_or_else(|| make_fn_key(&slugify_ident(rel), func));
                        for (method, path) in specs {
                            let base_action =
                                format!("http.{}_{}", method.to_ascii_lowercase(), slugify_path(&path));
                            let action = unique_action_key(&ir.entries, &base_action);
                            ir.entries.insert(
                                action.clone(),
                                IrEntry {
                                    action,
                                    handler_name: fn_key.clone(),
                                    triggers: vec![Trigger {
                                        surface: Surface::Http,
                                        selector: format!("{method} {path}"),
                                        event: "http_request".into(),
                                        evidence: vec![format!("{rel}:{}", func.line)],
                                        role: Some("route".into()),
                                        label: func.docstring.clone(),
                                        context: Some(framework_ctx.clone()),
                                    }],
                                },
                            );
                        }
                    } else if let Some(hook_kind) = parse_flask_lifecycle_hook(dec) {
                        let fn_key = local_map
                            .get(&func.name)
                            .cloned()
                            .unwrap_or_else(|| make_fn_key(&slugify_ident(rel), func));
                        let base_action = format!("hook.{hook_kind}.{}", func.name);
                        let action = unique_action_key(&ir.entries, &base_action);
                        ir.entries.insert(
                            action.clone(),
                            IrEntry {
                                action,
                                handler_name: fn_key,
                                triggers: vec![Trigger {
                                    surface: Surface::Hook,
                                    selector: dec.trim().to_string(),
                                    event: hook_kind.into(),
                                    evidence: vec![format!("{rel}:{}", func.line)],
                                    role: Some("lifecycle_hook".into()),
                                    label: func.docstring.clone(),
                                    context: Some(framework_ctx.clone()),
                                }],
                            },
                        );
                    } else if is_unrecognized_web_decorator(dec) {
                        ir.not_mapped.push(NotMappedSurface {
                            surface: Surface::Http,
                            kind: dec_head(dec),
                            selector: format!("fn:{}", func.name),
                            evidence: format!("{rel}:{}", func.line),
                            reason: "unrecognized web route or middleware decorator".into(),
                        });
                    }
                }
                let _ = matched_any_route;
            }
        }

        ir.not_mapped
            .sort_by(|a, b| a.evidence.cmp(&b.evidence).then(a.selector.cmp(&b.selector)));

        Ok(ir)
    }
}

// ---------------------------------------------------------------------------
// File discovery & framework detection
// ---------------------------------------------------------------------------

const PYWEB_IGNORED_DIRS: &[&str] = &[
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

fn collect_repo_py_files(repo_root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if PYWEB_IGNORED_DIRS.contains(&name) {
                continue;
            }
            collect_repo_py_files(repo_root, &p, out);
        } else if meta.is_file()
            && meta.len() <= DEFAULT_FILE_BYTES
            && p.extension().and_then(|e| e.to_str()).is_some_and(|e| e == "py")
        {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with("test_") || name.ends_with("_test.py") || name == "conftest.py" {
                continue;
            }
            out.push(p);
        }
    }
}

fn collect_scan_files(repo_root: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    collect_repo_py_files(repo_root, repo_root, &mut candidates);
    let mut files = Vec::new();
    for p in candidates {
        let rel = p
            .strip_prefix(repo_root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        let is_legacy_scan = !rel.contains('/')
            || rel.starts_with("api_server/routes/")
            || rel.starts_with("pxe_control/");
        let is_router_dir = rel.contains("/web_routers/")
            || rel.starts_with("web_routers/")
            || rel.contains("/routes/")
            || rel.starts_with("routes/")
            || rel.contains("/routers/")
            || rel.starts_with("routers/");
        if is_legacy_scan
            || is_router_dir
            || fs::read_to_string(&p)
                .map(|src| looks_like_python_web_server(&src))
                .unwrap_or(false)
        {
            files.push(p);
        }
    }
    files.sort();
    files.dedup();
    files
}

fn looks_like_python_web_server(src: &str) -> bool {
    for raw in src.lines() {
        let t = raw.trim();
        if !t.starts_with('@') {
            continue;
        }
        if t.starts_with("@app.route(")
            || t.starts_with("@bp.route(")
            || t.starts_with("@app.get(")
            || t.starts_with("@app.post(")
            || t.starts_with("@app.put(")
            || t.starts_with("@app.delete(")
            || t.starts_with("@app.patch(")
            || t.starts_with("@bp.get(")
            || t.starts_with("@bp.post(")
            || t.starts_with("@bp.put(")
            || t.starts_with("@bp.delete(")
            || t.starts_with("@bp.patch(")
            || t.starts_with("@routes.get(")
            || t.starts_with("@routes.post(")
            || t.starts_with("@routes.put(")
            || t.starts_with("@routes.delete(")
            || t.starts_with("@routes.patch(")
            || t.starts_with("@router.get(\"/")
            || t.starts_with("@router.get('/")
            || t.starts_with("@router.post(\"/")
            || t.starts_with("@router.post('/")
            || t.starts_with("@router.put(\"/")
            || t.starts_with("@router.put('/")
            || t.starts_with("@router.delete(\"/")
            || t.starts_with("@router.delete('/")
            || t.starts_with("@router.patch(\"/")
            || t.starts_with("@router.patch('/")
            || t.starts_with("@self.routes.")
        {
            return true;
        }
        // Generic Flask blueprint/router `@*.post("/...")` or `@*.delete("/...")`
        if let Some(after_at) = t.strip_prefix('@')
            && let Some((obj, rest)) = after_at.split_once('.')
            && !obj.is_empty()
            && (rest.starts_with("post(\"/")
                || rest.starts_with("post('/")
                || rest.starts_with("delete(\"/")
                || rest.starts_with("delete('/")
                || rest.starts_with("put(\"/")
                || rest.starts_with("put('/")
                || rest.starts_with("patch(\"/")
                || rest.starts_with("patch('/"))
        {
            return true;
        }
    }
    false
}

fn detect_framework_context(funcs: &[WebPyFunc], app_slug: &str) -> String {
    let mut is_aiohttp = false;
    let mut is_flask = false;
    let mut is_fastapi = false;
    for f in funcs {
        for d in &f.decorators {
            if d.starts_with("@routes.") || d.starts_with("@self.routes.") {
                is_aiohttp = true;
            } else if d.starts_with("@router.") {
                is_fastapi = true;
            } else if d.starts_with("@app.") || d.starts_with("@bp.") {
                is_flask = true;
            }
        }
    }
    if is_aiohttp {
        format!("aiohttp:{app_slug}")
    } else if is_fastapi {
        format!("fastapi:{app_slug}")
    } else if is_flask {
        format!("flask:{app_slug}")
    } else {
        format!("pyweb:{app_slug}")
    }
}

fn is_comfy_like(rel: &str, app_slug: &str) -> bool {
    let lower_app = app_slug.to_ascii_lowercase();
    lower_app.contains("comfy") || rel.starts_with("api_server/")
}

// ---------------------------------------------------------------------------
// Indentation-aware nested Python parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct WebPyFunc {
    name: String,
    scope_path: String,
    params: BTreeSet<String>,
    decorators: Vec<String>,
    line: usize,
    docstring: Option<String>,
    body: Vec<WebPyStmt>,
}

#[derive(Debug, Clone)]
enum WebPyStmt {
    If {
        test: String,
        line: usize,
        body: Vec<WebPyStmt>,
        elifs: Vec<(String, usize, Vec<WebPyStmt>)>,
        else_body: Vec<WebPyStmt>,
    },
    For {
        body: Vec<WebPyStmt>,
    },
    While {
        body: Vec<WebPyStmt>,
    },
    With {
        header: String,
        line: usize,
        body: Vec<WebPyStmt>,
    },
    Try {
        body: Vec<WebPyStmt>,
        excepts: Vec<(String, usize, Vec<WebPyStmt>)>,
        finally_body: Vec<WebPyStmt>,
    },
    Return {
        expr: String,
        line: usize,
    },
    Expr {
        text: String,
        line: usize,
    },
}

#[derive(Debug, Clone)]
struct LogicalLine {
    indent: usize,
    line_no: usize,
    text: String,
}

fn parse_nested_python_functions(source: &str) -> Vec<WebPyFunc> {
    let lines = build_logical_lines(source);
    let mut funcs = Vec::new();
    let _ = parse_block(&lines, 0, 0, &mut Vec::new(), &mut funcs);
    funcs
}

fn parse_block(
    lines: &[LogicalLine],
    mut i: usize,
    min_indent: usize,
    scope_stack: &mut Vec<String>,
    collected_funcs: &mut Vec<WebPyFunc>,
) -> (Vec<WebPyStmt>, usize) {
    let mut out = Vec::new();
    let mut pending_decorators: Vec<String> = Vec::new();

    // Determine effective block indent from the first line that meets `min_indent`
    let block_indent = if let Some(first) = lines.get(i) {
        if first.indent < min_indent {
            return (out, i);
        }
        first.indent
    } else {
        return (out, i);
    };

    while i < lines.len() {
        let ll = &lines[i];
        if ll.indent < block_indent {
            break;
        }
        if ll.indent > block_indent {
            i += 1;
            continue;
        }

        if ll.text.starts_with('@') {
            pending_decorators.push(ll.text.clone());
            i += 1;
            continue;
        }

        if let Some(rest) = ll.text.strip_prefix("class ") {
            pending_decorators.clear();
            let cname = rest
                .split(['(', ':'])
                .next()
                .unwrap_or("Cls")
                .trim()
                .to_string();
            i += 1;
            if let Some(next) = lines.get(i)
                && next.indent > ll.indent
            {
                scope_stack.push(cname);
                let (_, next_i) = parse_block(lines, i, next.indent, scope_stack, collected_funcs);
                scope_stack.pop();
                i = next_i;
            }
            continue;
        }

        if ll.text.starts_with("async def ") || ll.text.starts_with("def ") {
            let def_line = ll.line_no;
            let rest = ll
                .text
                .strip_prefix("async def ")
                .or_else(|| ll.text.strip_prefix("def "))
                .unwrap_or("");
            let name = rest.split('(').next().unwrap_or("").trim().to_string();
            let params = parse_func_params(rest);
            let decorators = std::mem::take(&mut pending_decorators);
            let scope_path = scope_stack.join(".");
            i += 1;

            let mut body = Vec::new();
            if let Some(next) = lines.get(i)
                && next.indent > ll.indent
            {
                scope_stack.push(name.clone());
                let (b, next_i) = parse_block(lines, i, next.indent, scope_stack, collected_funcs);
                scope_stack.pop();
                body = b;
                i = next_i;
            }

            let mut docstring = None;
            if let Some(WebPyStmt::Expr { text, .. }) = body.first()
                && (text.starts_with("\"\"\"") || text.starts_with("'''"))
            {
                let trimmed = text
                    .trim_matches('"')
                    .trim_matches('\'')
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !trimmed.is_empty() {
                    docstring = Some(trimmed);
                }
                body.remove(0);
            }

            collected_funcs.push(WebPyFunc {
                name,
                scope_path,
                params,
                decorators,
                line: def_line,
                docstring,
                body,
            });
            continue;
        }

        pending_decorators.clear();

        if let Some(rest) = ll.text.strip_prefix("if ") {
            let test = rest.trim_end_matches(':').trim().to_string();
            let line = ll.line_no;
            i += 1;
            let (body, mut next_i) =
                parse_child_block(lines, i, ll.indent, scope_stack, collected_funcs);

            let mut elifs = Vec::new();
            while next_i < lines.len()
                && lines[next_i].indent == ll.indent
                && let Some(elif_rest) = lines[next_i].text.strip_prefix("elif ")
            {
                let elif_test = elif_rest.trim_end_matches(':').trim().to_string();
                let elif_line = lines[next_i].line_no;
                next_i += 1;
                let (eb, after_elif) =
                    parse_child_block(lines, next_i, ll.indent, scope_stack, collected_funcs);
                elifs.push((elif_test, elif_line, eb));
                next_i = after_elif;
            }

            let mut else_body = Vec::new();
            if next_i < lines.len()
                && lines[next_i].indent == ll.indent
                && lines[next_i].text.starts_with("else:")
            {
                next_i += 1;
                let (eb, after_else) =
                    parse_child_block(lines, next_i, ll.indent, scope_stack, collected_funcs);
                else_body = eb;
                next_i = after_else;
            }

            i = next_i;
            out.push(WebPyStmt::If {
                test,
                line,
                body,
                elifs,
                else_body,
            });
            continue;
        }

        // Unattached elif/else (e.g. defensive guard)
        if ll.text.starts_with("elif ") || ll.text.starts_with("else:") {
            i += 1;
            let (eb, next_i) =
                parse_child_block(lines, i, ll.indent, scope_stack, collected_funcs);
            out.extend(eb);
            i = next_i;
            continue;
        }

        if ll.text.starts_with("for ") || ll.text.starts_with("async for ") {
            i += 1;
            let (body, next_i) =
                parse_child_block(lines, i, ll.indent, scope_stack, collected_funcs);
            i = next_i;
            out.push(WebPyStmt::For { body });
            continue;
        }

        if ll.text.starts_with("while ") {
            i += 1;
            let (body, next_i) =
                parse_child_block(lines, i, ll.indent, scope_stack, collected_funcs);
            i = next_i;
            out.push(WebPyStmt::While { body });
            continue;
        }

        if ll.text.starts_with("with ") || ll.text.starts_with("async with ") {
            let header = ll.text.clone();
            let line = ll.line_no;
            i += 1;
            let (body, next_i) =
                parse_child_block(lines, i, ll.indent, scope_stack, collected_funcs);
            i = next_i;
            out.push(WebPyStmt::With { header, line, body });
            continue;
        }

        if ll.text.starts_with("try:") {
            i += 1;
            let (body, mut next_i) =
                parse_child_block(lines, i, ll.indent, scope_stack, collected_funcs);
            let mut excepts = Vec::new();
            while next_i < lines.len()
                && lines[next_i].indent == ll.indent
                && lines[next_i].text.starts_with("except")
            {
                let ex_header = lines[next_i].text.trim_end_matches(':').trim().to_string();
                let ex_line = lines[next_i].line_no;
                next_i += 1;
                let (eb, after_ex) =
                    parse_child_block(lines, next_i, ll.indent, scope_stack, collected_funcs);
                excepts.push((ex_header, ex_line, eb));
                next_i = after_ex;
            }
            if next_i < lines.len()
                && lines[next_i].indent == ll.indent
                && lines[next_i].text.starts_with("else:")
            {
                next_i += 1;
                let (eb, after_else) =
                    parse_child_block(lines, next_i, ll.indent, scope_stack, collected_funcs);
                // Success-only branch extends try body
                let mut combined = body;
                combined.extend(eb);
                let mut finally_body = Vec::new();
                next_i = after_else;
                if next_i < lines.len()
                    && lines[next_i].indent == ll.indent
                    && lines[next_i].text.starts_with("finally:")
                {
                    next_i += 1;
                    let (fb, after_fin) =
                        parse_child_block(lines, next_i, ll.indent, scope_stack, collected_funcs);
                    finally_body = fb;
                    next_i = after_fin;
                }
                i = next_i;
                out.push(WebPyStmt::Try {
                    body: combined,
                    excepts,
                    finally_body,
                });
                continue;
            }
            let mut finally_body = Vec::new();
            if next_i < lines.len()
                && lines[next_i].indent == ll.indent
                && lines[next_i].text.starts_with("finally:")
            {
                next_i += 1;
                let (fb, after_fin) =
                    parse_child_block(lines, next_i, ll.indent, scope_stack, collected_funcs);
                finally_body = fb;
                next_i = after_fin;
            }
            i = next_i;
            out.push(WebPyStmt::Try {
                body,
                excepts,
                finally_body,
            });
            continue;
        }

        if let Some(expr) = ll.text.strip_prefix("return ") {
            out.push(WebPyStmt::Return {
                expr: expr.trim().to_string(),
                line: ll.line_no,
            });
            i += 1;
            continue;
        }
        if ll.text == "return" {
            out.push(WebPyStmt::Return {
                expr: String::new(),
                line: ll.line_no,
            });
            i += 1;
            continue;
        }

        out.push(WebPyStmt::Expr {
            text: ll.text.clone(),
            line: ll.line_no,
        });
        i += 1;
    }

    (out, i)
}

fn parse_child_block(
    lines: &[LogicalLine],
    i: usize,
    parent_indent: usize,
    scope_stack: &mut Vec<String>,
    collected_funcs: &mut Vec<WebPyFunc>,
) -> (Vec<WebPyStmt>, usize) {
    if let Some(next) = lines.get(i)
        && next.indent > parent_indent
    {
        parse_block(lines, i, next.indent, scope_stack, collected_funcs)
    } else {
        (Vec::new(), i)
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
            cur_indent = raw_line
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .map(|b| if b == b'\t' { 4 } else { 1 })
                .sum();
            cur_line = line_no;
            cur_text.push_str(trimmed);
        } else {
            cur_text.push(' ');
            cur_text.push_str(trimmed);
        }

        update_delimiters(trimmed, &mut depth, &mut in_triple);

        if depth <= 0 && in_triple.is_none() && !trimmed.ends_with('\\') {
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
// Route decorator & dynamic registration discovery
// ---------------------------------------------------------------------------

struct DynamicReg {
    kind: String,
    selector: String,
    evidence: String,
    reason: String,
}

fn has_route_decorator(func: &WebPyFunc) -> bool {
    func.decorators
        .iter()
        .any(|d| parse_route_decorator(d).is_some())
}

fn is_route_func(func: &WebPyFunc) -> bool {
    has_route_decorator(func)
}

fn parse_route_decorator(dec: &str) -> Option<Vec<(String, String)>> {
    let after_at = dec.trim().strip_prefix('@')?;
    let (callee, args_rest) = after_at.split_once('(')?;
    let args = args_rest.rsplit_once(')').map(|(a, _)| a).unwrap_or(args_rest);
    let (obj, method_raw) = callee.rsplit_once('.')?;

    // Accept standard Flask/aiohttp router receivers
    let obj_last = obj.rsplit('.').next().unwrap_or(obj);
    let is_web_obj = matches!(
        obj_last,
        "app" | "bp" | "routes" | "router" | "blueprint" | "api" | "web_app" | "server"
    ) || obj.ends_with("_bp")
        || obj.ends_with("_routes");

    let path = extract_first_quoted_str(args)?;
    if !is_web_obj && !path.starts_with('/') {
        return None;
    }

    let method_lower = method_raw.trim().to_ascii_lowercase();
    match method_lower.as_str() {
        "route" => {
            if !is_web_obj {
                return None;
            }
            let methods = extract_methods_kwarg(args).unwrap_or_else(|| vec!["GET".into()]);
            Some(methods.into_iter().map(|m| (m, path.to_string())).collect())
        }
        "get" | "post" | "put" | "delete" | "patch" | "head" | "options" => {
            if !is_web_obj && !path.starts_with('/') {
                return None;
            }
            Some(vec![(method_lower.to_ascii_uppercase(), path.to_string())])
        }
        _ => None,
    }
}

fn parse_flask_lifecycle_hook(dec: &str) -> Option<&'static str> {
    let after_at = dec.trim().strip_prefix('@')?;
    let head = after_at.split('(').next()?.trim();
    let (obj, method) = head.rsplit_once('.')?;
    let obj_last = obj.rsplit('.').next().unwrap_or(obj);
    let is_web_obj = matches!(
        obj_last,
        "app" | "bp" | "blueprint" | "api" | "web_app" | "server"
    ) || obj.ends_with("_bp");
    if !is_web_obj {
        return None;
    }
    match method.trim() {
        "before_request" => Some("before_request"),
        "after_request" => Some("after_request"),
        "errorhandler" => Some("errorhandler"),
        _ => None,
    }
}

fn is_unrecognized_web_decorator(dec: &str) -> bool {
    let after_at = match dec.trim().strip_prefix('@') {
        Some(s) => s,
        None => return false,
    };
    after_at.starts_with("app.")
        || after_at.starts_with("bp.")
        || after_at.starts_with("routes.")
        || after_at.starts_with("self.routes.")
}

fn dec_head(dec: &str) -> String {
    dec.split('(').next().unwrap_or(dec).trim().to_string()
}

fn extract_methods_kwarg(args: &str) -> Option<Vec<String>> {
    let idx = args.find("methods")?;
    let rest = &args[idx + "methods".len()..].trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let open = rest.bytes().next()?;
    let close = match open {
        b'[' => b']',
        b'(' => b')',
        _ => return None,
    };
    let end = rest[1..].find(close as char)?;
    let list_body = &rest[1..1 + end];
    let mut methods = Vec::new();
    for item in list_body.split(',') {
        if let Some(m) = extract_first_quoted_str(item) {
            let up = m.trim().to_ascii_uppercase();
            if !up.is_empty() && !methods.contains(&up) {
                methods.push(up);
            }
        }
    }
    if methods.is_empty() {
        None
    } else {
        Some(methods)
    }
}

fn find_dynamic_route_registrations(src: &str, rel: &str) -> Vec<DynamicReg> {
    let mut out = Vec::new();
    for (idx, raw) in src.lines().enumerate() {
        let stripped = strip_py_comment(raw, None).trim();
        if stripped.is_empty() || stripped.starts_with("def ") || stripped.starts_with("async def ")
        {
            continue;
        }
        let line_no = idx + 1;
        if stripped.contains(".add_routes(") {
            out.push(DynamicReg {
                kind: "add_routes".into(),
                selector: compact_snippet(stripped, 80),
                evidence: format!("{rel}:{line_no}"),
                reason: "dynamic aiohttp route registration (add_routes)".into(),
            });
        } else if stripped.contains(".add_url_rule(") {
            out.push(DynamicReg {
                kind: "add_url_rule".into(),
                selector: compact_snippet(stripped, 80),
                evidence: format!("{rel}:{line_no}"),
                reason: "dynamic Flask route registration (add_url_rule)".into(),
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Lowering statements -> IrStmt
// ---------------------------------------------------------------------------

struct LowerCtx<'a> {
    rel: &'a str,
    stem: &'a str,
    module_vars: &'a BTreeSet<String>,
    file_state_meta: &'a BTreeMap<String, (String, BTreeSet<String>)>,
    local_helpers: &'a BTreeMap<String, String>,
    global_helpers: &'a BTreeMap<String, String>,
    func_by_key: &'a BTreeMap<String, (&'a str, &'a WebPyFunc)>,
    in_queue_domain: bool,
    current_params: &'a BTreeSet<String>,
    py_index: &'a PyModuleIndex,
    py_imports: &'a PyImportMap,
    file_imports: &'a BTreeMap<String, PyImportMap>,
}

const MAX_OPTIONAL_SPLITS: usize = 3;
const MAX_INLINE_DEPTH: usize = 4;

fn lower_func_body(
    stmts: &[WebPyStmt],
    ctx: &LowerCtx<'_>,
    splits_used: &mut usize,
    inline_stack: &mut BTreeSet<String>,
    seen_reads: &mut BTreeSet<String>,
) -> Vec<IrStmt> {
    let mut out = Vec::new();
    for stmt in stmts {
        lower_stmt(stmt, ctx, &mut out, splits_used, inline_stack, seen_reads);
    }
    out
}

fn lower_stmt(
    stmt: &WebPyStmt,
    ctx: &LowerCtx<'_>,
    out: &mut Vec<IrStmt>,
    splits_used: &mut usize,
    inline_stack: &mut BTreeSet<String>,
    seen_reads: &mut BTreeSet<String>,
) {
    match stmt {
        WebPyStmt::If {
            test,
            line,
            body,
            elifs,
            else_body,
        } => {
            emit_module_state_reads(test, *line, ctx, seen_reads, out);
            lower_if(
                test,
                *line,
                body,
                elifs,
                else_body,
                ctx,
                out,
                splits_used,
                inline_stack,
                seen_reads,
            );
        }
        WebPyStmt::For { body } | WebPyStmt::While { body } => {
            for child in body {
                lower_stmt(child, ctx, out, splits_used, inline_stack, seen_reads);
            }
        }
        WebPyStmt::With { header, line, body } => {
            lower_expr(header, *line, ctx, out, splits_used, inline_stack, seen_reads);
            for child in body {
                lower_stmt(child, ctx, out, splits_used, inline_stack, seen_reads);
            }
        }
        WebPyStmt::Try {
            body,
            excepts,
            finally_body,
        } => {
            // Check for `try: json_data = await request.json() except json.JSONDecodeError: return 400`
            let mut handled_json_guard = false;
            for (ex_header, ex_line, ex_body) in excepts {
                if ex_header.contains("JSONDecodeError")
                    && let Some((err_line, status)) = find_error_return(ex_body)
                {
                    let ev = format!("{}:{ex_line}", ctx.rel);
                    let ret_ev = format!("{}:{err_line}", ctx.rel);
                    out.push(IrStmt::GuardReturn {
                        true_guard: ConditionGuard {
                            predicate: "input.json_valid".into(),
                            value: json!(false),
                            evidence: ev.clone(),
                            raw_expr: Some(ex_header.clone()),
                        },
                        false_guard: ConditionGuard {
                            predicate: "input.json_valid".into(),
                            value: json!(true),
                            evidence: ev,
                            raw_expr: Some("request body parsed as valid JSON".into()),
                        },
                        before_return: vec![IrStmt::Emit(Effect {
                            op: EffectOp::Rejected,
                            target: "http:response".into(),
                            reversible: Reversibility::Yes,
                            timing: Timing::immediate(),
                            evidence: vec![ret_ev],
                            scope: Scope::Single,
                            detail: Some(format!("HTTP {status} invalid JSON body")),
                            expires: None,
                        })],
                        exit_outcome: Outcome::Rejected,
                        branch_id: Some("rejected_invalid_json".into()),
                    });
                    handled_json_guard = true;
                }
            }
            for child in body {
                lower_stmt(child, ctx, out, splits_used, inline_stack, seen_reads);
            }
            if !handled_json_guard {
                for (_, _, ex_body) in excepts {
                    if has_observable_behavior(ex_body, ctx) {
                        for child in ex_body {
                            lower_stmt(child, ctx, out, splits_used, inline_stack, seen_reads);
                        }
                    }
                }
            }
            for child in finally_body {
                lower_stmt(child, ctx, out, splits_used, inline_stack, seen_reads);
            }
        }
        WebPyStmt::Return { expr, line } => {
            emit_module_state_reads(expr, *line, ctx, seen_reads, out);
            if let Some(status) = extract_error_status(expr) {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Rejected,
                    target: "http:response".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![format!("{}:{line}", ctx.rel)],
                    scope: Scope::Single,
                    detail: Some(format!("HTTP {status} rejection")),
                    expires: None,
                }));
            } else {
                // Handle `return helper(...)` (e.g. `return image_upload(post, image_save_function)`)
                lower_expr(expr, *line, ctx, out, splits_used, inline_stack, seen_reads);
            }
        }
        WebPyStmt::Expr { text, line } => {
            lower_expr(text, *line, ctx, out, splits_used, inline_stack, seen_reads);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_if(
    test: &str,
    line: usize,
    body: &[WebPyStmt],
    elifs: &[(String, usize, Vec<WebPyStmt>)],
    else_body: &[WebPyStmt],
    ctx: &LowerCtx<'_>,
    out: &mut Vec<IrStmt>,
    splits_used: &mut usize,
    inline_stack: &mut BTreeSet<String>,
    seen_reads: &mut BTreeSet<String>,
) {
    // 0. If the `if` condition itself invokes an observable helper (e.g. `if _cancel_job_by_id(jid):`),
    //    make sure its side effects are lowered before inspecting the body!
    if find_all_helper_calls(test, ctx).is_some_and(|cs| {
        cs.iter().any(|c| {
            ctx.func_by_key
                .get(c)
                .is_some_and(|(_, f)| has_observable_behavior(&f.body, ctx))
        })
    }) {
        lower_expr(test, line, ctx, out, splits_used, inline_stack, seen_reads);
    }

    // 1. Direct early-exit guard: `if <cond>: return <4xx/5xx>` or `abort(4xx)`
    if elifs.is_empty() && else_body.is_empty() {
        if let Some((err_line, status)) = find_error_return(body) {
            let (true_g, false_g) = normalize_web_guard(test, ctx.rel, line, ctx.in_queue_domain);
            let mut before = Vec::new();
            // Emit any pre-return side effects (rare)
            for s in body {
                if !matches!(s, WebPyStmt::Return { .. }) {
                    lower_stmt(s, ctx, &mut before, splits_used, inline_stack, seen_reads);
                }
            }
            before.push(IrStmt::Emit(Effect {
                op: EffectOp::Rejected,
                target: "http:response".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![format!("{}:{err_line}", ctx.rel)],
                scope: Scope::Single,
                detail: Some(format!("HTTP {status} rejected ({test})")),
                expires: None,
            }));
            out.push(IrStmt::GuardReturn {
                true_guard: true_g,
                false_guard: false_g,
                before_return: before,
                exit_outcome: Outcome::Rejected,
                branch_id: None,
            });
            return;
        }

        // Direct early-exit mutation: e.g. `if not payload['enabled']: atomic_write(...); return ...`
        if has_direct_return(body) && has_observable_behavior(body, ctx) {
            let (true_g, false_g) = normalize_web_guard(test, ctx.rel, line, ctx.in_queue_domain);
            let mut inner = Vec::new();
            let mut inner_splits = *splits_used;
            for child in body {
                lower_stmt(child, ctx, &mut inner, &mut inner_splits, inline_stack, seen_reads);
            }
            out.push(IrStmt::GuardReturn {
                true_guard: true_g,
                false_guard: false_g,
                before_return: inner,
                exit_outcome: Outcome::Mutated,
                branch_id: None,
            });
            return;
        }
    }

    // 2. Inverted guard: `if <cond>: <body with effects> else: return <4xx/5xx>`
    if elifs.is_empty()
        && !else_body.is_empty()
        && let Some((err_line, status)) = find_error_return(else_body)
    {
        let (pos_g, neg_g) = normalize_web_guard(test, ctx.rel, line, ctx.in_queue_domain);
        out.push(IrStmt::GuardReturn {
            true_guard: neg_g,
            false_guard: pos_g,
            before_return: vec![IrStmt::Emit(Effect {
                op: EffectOp::Rejected,
                target: "http:response".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![format!("{}:{err_line}", ctx.rel)],
                scope: Scope::Single,
                detail: Some(format!("HTTP {status} rejected (not ({test}))")),
                expires: None,
            })],
            exit_outcome: Outcome::Rejected,
            branch_id: None,
        });
        for child in body {
            lower_stmt(child, ctx, out, splits_used, inline_stack, seen_reads);
        }
        return;
    }

    // 3. Check whether any branch actually produces observable effects/guards.
    let then_obs = has_observable_behavior(body, ctx);
    let else_obs = has_observable_behavior(else_body, ctx);
    let elif_obs = elifs.iter().any(|(_, _, b)| has_observable_behavior(b, ctx));

    if !then_obs && !else_obs && !elif_obs {
        return;
    }

    // 4. Two-way / optional BranchSplit (bounded to avoid path explosion on trivial flags).
    if *splits_used < MAX_OPTIONAL_SPLITS {
        let (then_g, else_g) = normalize_web_guard(test, ctx.rel, line, ctx.in_queue_domain);
        if then_obs && (else_obs || elif_obs) {
            *splits_used += 1;
            let then_stmts = lower_func_body(body, ctx, splits_used, inline_stack, seen_reads);
            let else_stmts =
                lower_elif_chain(elifs, else_body, ctx, splits_used, inline_stack, seen_reads);
            out.push(IrStmt::BranchSplit {
                then_guard: then_g,
                else_guard: else_g,
                then_body: then_stmts,
                else_body: else_stmts,
            });
            return;
        }
        if then_obs && !else_obs && !elif_obs {
            *splits_used += 1;
            let then_stmts = lower_func_body(body, ctx, splits_used, inline_stack, seen_reads);
            out.push(IrStmt::BranchSplit {
                then_guard: then_g,
                else_guard: else_g,
                then_body: then_stmts,
                else_body: vec![],
            });
            return;
        }
    }

    // Fallback when split budget is reached: linearize observable branches without blowing up paths.
    if then_obs {
        for child in body {
            lower_stmt(child, ctx, out, splits_used, inline_stack, seen_reads);
        }
    }
    for (_, _, eb) in elifs {
        if has_observable_behavior(eb, ctx) {
            for child in eb {
                lower_stmt(child, ctx, out, splits_used, inline_stack, seen_reads);
            }
        }
    }
    if else_obs {
        for child in else_body {
            lower_stmt(child, ctx, out, splits_used, inline_stack, seen_reads);
        }
    }
}

fn lower_elif_chain(
    elifs: &[(String, usize, Vec<WebPyStmt>)],
    else_body: &[WebPyStmt],
    ctx: &LowerCtx<'_>,
    splits_used: &mut usize,
    inline_stack: &mut BTreeSet<String>,
    seen_reads: &mut BTreeSet<String>,
) -> Vec<IrStmt> {
    if let Some(((test, line, body), rest)) = elifs.split_first() {
        let mut out = Vec::new();
        lower_if(
            test,
            *line,
            body,
            rest,
            else_body,
            ctx,
            &mut out,
            splits_used,
            inline_stack,
            seen_reads,
        );
        out
    } else {
        lower_func_body(else_body, ctx, splits_used, inline_stack, seen_reads)
    }
}

fn has_direct_return(stmts: &[WebPyStmt]) -> bool {
    stmts.iter().any(|s| matches!(s, WebPyStmt::Return { .. }))
}

fn has_observable_behavior(stmts: &[WebPyStmt], ctx: &LowerCtx<'_>) -> bool {
    for s in stmts {
        match s {
            WebPyStmt::Expr { text, .. } => {
                if expr_is_observable(text, ctx) {
                    return true;
                }
            }
            WebPyStmt::With { header, body, .. } => {
                if expr_is_observable(header, ctx) || has_observable_behavior(body, ctx) {
                    return true;
                }
            }
            WebPyStmt::Return { expr, .. } => {
                if extract_error_status(expr).is_some() {
                    return true;
                }
            }
            WebPyStmt::If {
                body,
                elifs,
                else_body,
                ..
            } => {
                if has_observable_behavior(body, ctx)
                    || elifs.iter().any(|(_, _, b)| has_observable_behavior(b, ctx))
                    || has_observable_behavior(else_body, ctx)
                {
                    return true;
                }
            }
            WebPyStmt::For { body } | WebPyStmt::While { body } => {
                if has_observable_behavior(body, ctx) {
                    return true;
                }
            }
            WebPyStmt::Try {
                body,
                excepts,
                finally_body,
            } => {
                if has_observable_behavior(body, ctx)
                    || excepts
                        .iter()
                        .any(|(h, _, b)| h.contains("JSONDecodeError") && find_error_return(b).is_some() || has_observable_behavior(b, ctx))
                    || has_observable_behavior(finally_body, ctx)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn expr_is_observable(text: &str, ctx: &LowerCtx<'_>) -> bool {
    if is_queue_or_exec_sink(text) || is_fs_sink(text) || is_subprocess_sink(text) || is_abort_call(text) {
        return true;
    }
    if text.contains("terminal_service.subscribe(") || text.contains("terminal_service.unsubscribe(") {
        return true;
    }
    if text.contains("atomic_write(") || text.contains("generate_all(") {
        return true;
    }
    if expr_mutates_module_state(text, ctx) {
        return true;
    }
    if find_local_helper_call(text, ctx).is_some() {
        return true;
    }
    if text.contains('(') && ctx.py_index.has_resolvable_call(text, ctx.py_imports) {
        return true;
    }
    false
}

fn is_abort_call(text: &str) -> bool {
    text.starts_with("abort(") || text.contains(" abort(")
}

fn is_queue_or_exec_sink(text: &str) -> bool {
    text.contains("prompt_queue.put(")
        || text.contains("prompt_queue.wipe_queue(")
        || text.contains("prompt_queue.delete_queue_item(")
        || text.contains("prompt_queue.wipe_history(")
        || text.contains("prompt_queue.delete_history_item(")
        || text.contains("prompt_queue.interrupt_if_running(")
        || text.contains("interrupt_current_processing(")
        || text.contains("nodes.interrupt_processing(")
        || text.contains("set_flag(\"unload_models\"")
        || text.contains("set_flag('unload_models'")
        || text.contains("set_flag(\"free_memory\"")
        || text.contains("set_flag('free_memory'")
        || (text.contains("free_memory(") && !text.contains("get_free_memory("))
        || text.contains("unload_models(")
        || text.contains("soft_empty_cache(")
}

fn is_fs_sink(text: &str) -> bool {
    text.contains(".write_text(")
        || text.contains(".write_bytes(")
        || is_write_open_call(text)
        || is_save_call(text)
        || text.contains(".unlink(")
        || text.contains("os.unlink(")
        || text.contains("os.remove(")
        || text.contains("shutil.rmtree(")
        || text.contains(".mkdir(")
        || text.contains("os.makedirs(")
        || text.contains("tempfile.mkdtemp(")
        || text.contains("os.rename(")
        || text.contains("os.replace(")
}

fn is_subprocess_sink(text: &str) -> bool {
    text.contains("subprocess.run(")
        || text.contains("subprocess.Popen(")
        || text.contains("subprocess.check_call(")
        || text.contains("subprocess.check_output(")
        || text.contains("os.system(")
}

fn lower_expr(
    text: &str,
    line: usize,
    ctx: &LowerCtx<'_>,
    out: &mut Vec<IrStmt>,
    splits_used: &mut usize,
    inline_stack: &mut BTreeSet<String>,
    seen_reads: &mut BTreeSet<String>,
) {
    let ev = format!("{}:{line}", ctx.rel);

    emit_module_state_effects(text, line, ctx, seen_reads, out);

    // 0. Flask abort(status)
    if let Some(pos) = text.find("abort(")
        && (pos == 0 || text.as_bytes()[pos - 1].is_ascii_whitespace())
    {
        let status = parse_leading_int(&text[pos + 6..]).unwrap_or(400);
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Rejected,
            target: "http:response".into(),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Single,
            detail: Some(format!("HTTP {status} abort")),
            expires: None,
        }));
        return;
    }

    // 1. Async job queue & execution lifecycle (ComfyUI / aiohttp servers)
    if text.contains("prompt_queue.put(") {
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Create,
            target: "proc:comfyui/prompt_queue".into(),
            reversible: Reversibility::Yes,
            timing: Timing {
                when: TimingPhase::Deferred,
                delay: Some("async_worker_queue".into()),
                cancellable_by: Some("POST /api/jobs/cancel".into()),
                atomicity: None,
                on_cancel: Some("aborts_queued_execution".into()),
            },
            evidence: vec![ev],
            scope: Scope::Single,
            detail: Some("enqueue workflow prompt for asynchronous execution".into()),
            expires: None,
        }));
        return;
    }

    if text.contains("prompt_queue.wipe_queue(") || text.contains("prompt_queue.delete_queue_item(") {
        let is_wipe = text.contains("wipe_queue");
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Delete,
            target: "proc:comfyui/prompt_queue".into(),
            reversible: Reversibility::No,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: if is_wipe {
                Scope::Collection
            } else {
                Scope::Single
            },
            detail: Some(if is_wipe {
                "wipe all pending items from prompt queue".into()
            } else {
                "delete queued prompt item".into()
            }),
            expires: None,
        }));
        return;
    }

    if text.contains("prompt_queue.wipe_history(")
        || text.contains("prompt_queue.delete_history_item(")
    {
        let is_wipe = text.contains("wipe_history");
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Delete,
            target: "db:comfyui/history".into(),
            reversible: Reversibility::No,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: if is_wipe {
                Scope::Collection
            } else {
                Scope::Single
            },
            detail: Some(if is_wipe {
                "wipe entire execution history".into()
            } else {
                "delete execution history item".into()
            }),
            expires: None,
        }));
        return;
    }

    if text.contains("interrupt_current_processing(")
        || text.contains("nodes.interrupt_processing(")
        || text.contains("prompt_queue.interrupt_if_running(")
    {
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::StateChange,
            target: "proc:comfyui/execution".into(),
            reversible: Reversibility::No,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Single,
            detail: Some("interrupt active workflow execution".into()),
            expires: None,
        }));
        return;
    }

    if text.contains("set_flag(\"unload_models\"")
        || text.contains("set_flag('unload_models'")
        || text.contains("set_flag(\"free_memory\"")
        || text.contains("set_flag('free_memory'")
        || (text.contains("free_memory(") && !text.contains("get_free_memory("))
        || text.contains("unload_models(")
        || text.contains("soft_empty_cache(")
    {
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Invalidate,
            target: "proc:comfyui/vram_cache".into(),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Global,
            detail: Some("unload models / free VRAM cache".into()),
            expires: None,
        }));
        return;
    }

    if text.contains("terminal_service.subscribe(") || text.contains("terminal_service.unsubscribe(")
    {
        let sub = text.contains(".subscribe(");
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::StateChange,
            target: "proc:comfyui/log_subscription".into(),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Session,
            detail: Some(if sub {
                "subscribe client to terminal log stream".into()
            } else {
                "unsubscribe client from terminal log stream".into()
            }),
            expires: None,
        }));
        return;
    }

    // 2. Concrete atomic_write(path, ...) helper (pxe-control pattern)
    if let Some(pos) = text.find("atomic_write(") {
        let arg = first_call_arg(&text[pos + "atomic_write(".len()..]);
        let target = format_fs_target(&arg);
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Update,
            target,
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Single,
            detail: Some("atomic file write (mkstemp + fsync + os.replace)".into()),
            expires: None,
        }));
        return;
    }

    // 3. Filesystem writes / deletes / mkdir / rename
    if text.contains(".write_text(") || text.contains(".write_bytes(") {
        let receiver = text
            .split(".write_text(")
            .next()
            .and_then(|s| text.contains(".write_text(").then_some(s))
            .or_else(|| text.split(".write_bytes(").next())
            .unwrap_or("file");
        let target = format_fs_target(receiver);
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Update,
            target,
            reversible: Reversibility::No,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Single,
            detail: Some("write file to disk".into()),
            expires: None,
        }));
        return;
    }

    if let Some(arg) = extract_write_open_target(text) {
        let target = format_fs_target(&arg);
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Create,
            target,
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Single,
            detail: Some("open file for writing".into()),
            expires: None,
        }));
        return;
    }

    if let Some(arg) = extract_save_target(text) {
        let target = format_fs_target(&arg);
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Create,
            target,
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Single,
            detail: Some("save file to disk".into()),
            expires: None,
        }));
        return;
    }

    if text.contains(".unlink(")
        || text.contains("os.unlink(")
        || text.contains("os.remove(")
        || text.contains("shutil.rmtree(")
    {
        let cascade = text.contains("rmtree");
        let raw_target = if let Some(pos) = text.find("shutil.rmtree(") {
            first_call_arg(&text[pos + "shutil.rmtree(".len()..])
        } else if let Some(pos) = text.find("os.remove(") {
            first_call_arg(&text[pos + "os.remove(".len()..])
        } else if let Some(pos) = text.find("os.unlink(") {
            first_call_arg(&text[pos + "os.unlink(".len()..])
        } else {
            text.split(".unlink(").next().unwrap_or("path").to_string()
        };
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Delete,
            target: format_fs_target(&raw_target),
            reversible: Reversibility::No,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: if cascade {
                Scope::Cascade
            } else {
                Scope::Single
            },
            detail: Some(if cascade {
                "recursively delete directory tree".into()
            } else {
                "delete file on disk".into()
            }),
            expires: None,
        }));
        return;
    }

    if text.contains(".mkdir(") || text.contains("os.makedirs(") || text.contains("tempfile.mkdtemp(")
    {
        let raw_target = if let Some(pos) = text.find("os.makedirs(") {
            first_call_arg(&text[pos + "os.makedirs(".len()..])
        } else if let Some(pos) = text.find("tempfile.mkdtemp(") {
            let arg = &text[pos + "tempfile.mkdtemp(".len()..];
            if let Some(dpos) = arg.find("dir=") {
                first_call_arg(&arg[dpos + 4..])
            } else {
                "tmpdir".into()
            }
        } else {
            text.split(".mkdir(").next().unwrap_or("dir").to_string()
        };
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Create,
            target: format_fs_target(&raw_target),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Single,
            detail: Some("create directory".into()),
            expires: None,
        }));
        return;
    }

    if let Some(pos) = text.find("os.rename(").or_else(|| text.find("os.replace(")) {
        let paren = text[pos..].find('(').map(|p| pos + p + 1).unwrap_or(pos);
        let args = &text[paren..];
        let dst = nth_call_arg(args, 1).unwrap_or_else(|| first_call_arg(args));
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::Update,
            target: format_fs_target(&dst),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Single,
            detail: Some("rename/replace file on disk".into()),
            expires: None,
        }));
        return;
    }

    // 4. Subprocess / OS calls
    if is_subprocess_sink(text) {
        if let Some(cmd) = extract_subprocess_cmd(text) {
            let effects = classify_posix_command(&cmd, &ev);
            if !effects.is_empty() {
                for eff in effects {
                    out.push(IrStmt::Emit(eff));
                }
                return;
            }
        }
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::UnknownEffect,
            target: "proc:subprocess/dynamic".into(),
            reversible: Reversibility::Unknown,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Unknown,
            detail: Some(compact_snippet(text, 120)),
            expires: None,
        }));
        return;
    }

    // 5. Interprocedural helper calls (inline full guarded IR so `walker.rs` preserves
    //    conditional/guarded sinks inside helpers like `store_image_upload`, `image_upload`,
    //    `_cancel_job_by_id`, `image_save_function`, and `generate_all`).
    if inline_stack.len() < MAX_INLINE_DEPTH
        && let Some(callees) = find_all_helper_calls(text, ctx)
    {
        for callee in callees {
            if inline_stack.contains(&callee) {
                continue;
            }
            if let Some((target_rel, target_fn)) = ctx.func_by_key.get(&callee) {
                inline_stack.insert(callee.clone());
                let target_local = if *target_rel == ctx.rel {
                    ctx.local_helpers
                } else {
                    ctx.global_helpers
                };
                let (target_stem, target_vars) = ctx
                    .file_state_meta
                    .get(*target_rel)
                    .map(|(s, v)| (s.as_str(), v))
                    .unwrap_or((ctx.stem, ctx.module_vars));
                let callee_imports = ctx.file_imports.get(*target_rel).unwrap_or(ctx.py_imports);
                let callee_ctx = LowerCtx {
                    rel: target_rel,
                    stem: target_stem,
                    module_vars: target_vars,
                    file_state_meta: ctx.file_state_meta,
                    local_helpers: target_local,
                    global_helpers: ctx.global_helpers,
                    func_by_key: ctx.func_by_key,
                    in_queue_domain: ctx.in_queue_domain,
                    current_params: &target_fn.params,
                    py_index: ctx.py_index,
                    py_imports: callee_imports,
                    file_imports: ctx.file_imports,
                };
                let inlined = lower_func_body(
                    &target_fn.body,
                    &callee_ctx,
                    splits_used,
                    inline_stack,
                    seen_reads,
                );
                inline_stack.remove(&callee);
                out.extend(inlined);
            } else {
                out.push(IrStmt::Call {
                    callee,
                    evidence: ev.clone(),
                });
            }
        }
        return;
    }

    // 6. Cross-file imported Python package callees (via `PyModuleIndex`).
    let mut visited = BTreeSet::new();
    if let Some(cross_stmts) = ctx
        .py_index
        .resolve_call_stmts(text, ctx.py_imports, 0, &mut visited)
    {
        out.extend(cross_stmts);
    }
}

fn find_local_helper_call(text: &str, ctx: &LowerCtx<'_>) -> Option<String> {
    find_all_helper_calls(text, ctx).and_then(|v| v.into_iter().next())
}

fn extract_bare_call_names(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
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
        if b == b'#' {
            break;
        }
        if b == b'(' && i > 0 && is_ident_char(bytes[i - 1]) {
            let end = i;
            let mut start = end;
            while start > 0 && is_ident_char(bytes[start - 1]) {
                start -= 1;
            }
            if start == 0 || bytes[start - 1] != b'.' {
                let name = &text[start..end];
                if name.len() >= 3 && !out.contains(&name) {
                    out.push(name);
                }
            }
        }
        i += 1;
    }
    out
}

fn find_all_helper_calls(text: &str, ctx: &LowerCtx<'_>) -> Option<Vec<String>> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();

    // O(k log H): inspect only bare `ident(` call tokens actually present in `text`
    for name in extract_bare_call_names(text) {
        if matches!(
            name,
            "atomic_write"
                | "main"
                | "create_app"
                | "__init__"
                | "setup"
                | "setup_routes"
                | "add_routes"
        ) {
            continue;
        }
        if ctx.current_params.iter().any(|p| p == name) {
            continue;
        }
        let fn_key = ctx
            .local_helpers
            .get(name)
            .or_else(|| ctx.global_helpers.get(name));
        if let Some(fk) = fn_key
            && seen.insert(fk.clone())
        {
            found.push(fk.clone());
        }
    }

    // Also follow nested local helper callbacks passed inside a call's argument list
    // (e.g. `image_upload(post, image_save_function)`, `cancel_job(..., interrupt, dequeue)`).
    if !text.starts_with("def ") && text.contains('(') {
        for (name, local_key) in ctx.local_helpers {
            if name.len() < 3 || ctx.current_params.contains(name) {
                continue;
            }
            if let Some((_, target_fn)) = ctx.func_by_key.get(local_key)
                && !target_fn.scope_path.is_empty()
                && target_fn.scope_path.contains('.')
                && is_callback_arg_token(text, name)
                && seen.insert(local_key.clone())
            {
                found.push(local_key.clone());
            }
        }
    }

    if found.is_empty() { None } else { Some(found) }
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_callback_arg_token(text: &str, name: &str) -> bool {
    let Some(open) = text.find('(') else {
        return false;
    };
    let Some(close) = text.rfind(')') else {
        return false;
    };
    if close <= open {
        return false;
    }
    let args = &text[open + 1..close];
    contains_ident_token(args, name)
}

fn contains_ident_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let left_ok = pos == 0 || !is_ident_char(bytes[pos - 1]);
        let right_ok = pos + nlen == bytes.len() || !is_ident_char(bytes[pos + nlen]);
        if left_ok && right_ok {
            return true;
        }
        start = pos + nlen;
    }
    false
}

// ---------------------------------------------------------------------------
// Guards & status extraction
// ---------------------------------------------------------------------------

fn find_error_return(stmts: &[WebPyStmt]) -> Option<(usize, u16)> {
    for s in stmts {
        match s {
            WebPyStmt::Return { expr, line } => {
                if let Some(status) = extract_error_status(expr) {
                    return Some((*line, status));
                }
            }
            WebPyStmt::Expr { text, line } => {
                if let Some(pos) = text.find("abort(")
                    && (pos == 0 || text.as_bytes()[pos - 1].is_ascii_whitespace())
                {
                    let status = parse_leading_int(&text[pos + 6..]).unwrap_or(400);
                    return Some((*line, status));
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_error_status(expr: &str) -> Option<u16> {
    if let Some(pos) = expr.find("status=") {
        if let Some(code) = parse_leading_int(&expr[pos + 7..])
            && code >= 400
        {
            return Some(code);
        }
    }
    // Flask tuple return: `return jsonify(...), 400` or `return 'DENY:' + r, 403, {...}`
    if let Some(code) = extract_tuple_status_code(expr)
        && code >= 400
    {
        return Some(code);
    }
    None
}

fn extract_tuple_status_code(expr: &str) -> Option<u16> {
    let bytes = expr.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0;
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
                    let after = expr[i + 1..].trim_start();
                    if let Some(code) = parse_leading_int(after)
                        && (100..=599).contains(&code)
                    {
                        return Some(code);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn parse_leading_int(s: &str) -> Option<u16> {
    let digits: String = s
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.len() == 3 {
        digits.parse::<u16>().ok()
    } else {
        None
    }
}

fn normalize_web_guard(
    test: &str,
    rel: &str,
    line: usize,
    in_queue_domain: bool,
) -> (ConditionGuard, ConditionGuard) {
    let ev = format!("{rel}:{line}");
    let raw = Some(test.to_string());
    let mk = |pred: &str, true_val: serde_json::Value, false_val: serde_json::Value| {
        (
            ConditionGuard {
                predicate: pred.into(),
                value: true_val,
                evidence: ev.clone(),
                raw_expr: raw.clone(),
            },
            ConditionGuard {
                predicate: pred.into(),
                value: false_val,
                evidence: ev.clone(),
                raw_expr: raw.clone(),
            },
        )
    };

    // JSON / payload structure checks
    if test.contains("isinstance(payload, dict)")
        || test.contains("isinstance(json_data, dict)")
        || test.contains("isinstance(job_ids, list)")
        || test.contains("JSONDecodeError")
        || test == "\"prompt\" in json_data"
        || test == "'prompt' in json_data"
    {
        if test.trim_start().starts_with("not ") {
            return mk("input.json_valid", json!(false), json!(true));
        }
        return mk("input.json_valid", json!(true), json!(false));
    }

    // Filesystem existence checks
    if test.contains("os.path.exists(")
        || test.contains("os.path.isfile(")
        || test.contains("os.path.isdir(")
        || test.contains(".exists(")
        || test.contains(".is_file(")
        || test.contains(".is_dir(")
        || test == "trace is None"
        || test == "not trace"
    {
        let negated = test.trim_start().starts_with("not ") || test.contains("is None");
        return if negated {
            mk("os.path_exists", json!(false), json!(true))
        } else {
            mk("os.path_exists", json!(true), json!(false))
        };
    }

    // Queue / job existence checks
    if in_queue_domain
        && (test == "job is None"
            || test == "not job"
            || test == "should_interrupt"
            || test == "not currently_running")
    {
        let negated = test.contains("is None") || test.trim_start().starts_with("not ");
        return if negated {
            mk("queue.job_exists", json!(false), json!(true))
        } else {
            mk("queue.job_exists", json!(true), json!(false))
        };
    }

    // Required argument / parameter presence
    if test == "not job_id"
        || test == "not prompt_id"
        || test == "not filename"
        || test == "not image"
        || test == "image and image.file"
        || test == "not output_dir"
        || test == "output_dir is None"
        || test == "not run"
        || test == "not isinstance(run, str)"
    {
        let negated = test.trim_start().starts_with("not ") || test.contains("is None");
        return if negated {
            mk("cli.arg_provided", json!(false), json!(true))
        } else {
            mk("cli.arg_provided", json!(true), json!(false))
        };
    }

    // Never guess!
    (
        ConditionGuard {
            predicate: "UNKNOWN_CONDITION".into(),
            value: json!(format!("({test})")),
            evidence: ev.clone(),
            raw_expr: raw.clone(),
        },
        ConditionGuard {
            predicate: "UNKNOWN_CONDITION".into(),
            value: json!(format!("NOT ({test})")),
            evidence: ev,
            raw_expr: raw,
        },
    )
}

// ---------------------------------------------------------------------------
// Argument & target extraction helpers
// ---------------------------------------------------------------------------

fn is_write_open_call(text: &str) -> bool {
    extract_write_open_target(text).is_some()
}

fn extract_write_open_target(text: &str) -> Option<String> {
    let mut start = 0;
    while let Some(rel) = text[start..].find("open(") {
        let pos = start + rel;
        let is_image_open = pos >= 6 && &text[pos - 6..pos] == "Image.";
        let is_os_open = pos >= 3 && &text[pos - 3..pos] == "os.";
        let is_method_open = pos > 0 && text.as_bytes()[pos - 1] == b'.' && !is_image_open && !is_os_open;
        if is_image_open || is_os_open || is_method_open {
            start = pos + 5;
            continue;
        }
        let args = &text[pos + 5..];
        let mode_raw = nth_call_arg(args, 1).unwrap_or_default();
        let mode = extract_first_quoted_str(&mode_raw).unwrap_or("");
        if matches!(mode, "w" | "wb" | "w+" | "wb+" | "a" | "ab" | "a+" | "ab+" | "x" | "xb") {
            return Some(first_call_arg(args));
        }
        start = pos + 5;
    }
    None
}

fn is_save_call(text: &str) -> bool {
    extract_save_target(text).is_some()
}

fn extract_save_target(text: &str) -> Option<String> {
    let pos = text.find(".save(")?;
    let arg = first_call_arg(&text[pos + ".save(".len()..]);
    if arg.is_empty() {
        return None;
    }
    Some(arg)
}

fn extract_subprocess_cmd(text: &str) -> Option<String> {
    for needle in [
        "subprocess.run(",
        "subprocess.Popen(",
        "subprocess.check_call(",
        "subprocess.check_output(",
        "os.system(",
    ] {
        if let Some(pos) = text.find(needle) {
            let after = &text[pos + needle.len()..];
            if let Some(s) = extract_first_quoted_str(after) {
                return Some(s.to_string());
            }
            // List form: `subprocess.run(["cmd", "arg1", ...])`
            if let Some(open) = after.trim_start().strip_prefix('[')
                && let Some(end) = open.find(']')
            {
                let parts: Vec<&str> = open[..end]
                    .split(',')
                    .filter_map(extract_first_quoted_str)
                    .collect();
                if !parts.is_empty() {
                    return Some(parts.join(" "));
                }
            }
        }
    }
    None
}

fn first_call_arg(args: &str) -> String {
    nth_call_arg(args, 0).unwrap_or_default()
}

fn nth_call_arg(args: &str, target_idx: usize) -> Option<String> {
    let bytes = args.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut cur_idx = 0usize;
    let mut seg_start = 0usize;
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
                b')' | b']' | b'}' => {
                    if depth == 0 {
                        if cur_idx == target_idx {
                            return Some(args[seg_start..i].trim().to_string());
                        }
                        return None;
                    }
                    depth -= 1;
                }
                b',' if depth == 0 => {
                    if cur_idx == target_idx {
                        return Some(args[seg_start..i].trim().to_string());
                    }
                    cur_idx += 1;
                    seg_start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }

    if cur_idx == target_idx {
        let s = args[seg_start..].trim();
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    None
}

fn format_fs_target(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_end_matches(')')
        .trim_start_matches("Path(")
        .trim_start_matches("str(")
        .trim();
    // Handle `root/'boot'/'selected.cmd'` -> `fs:boot/selected.cmd`
    if trimmed.contains('/') && (trimmed.contains('\'') || trimmed.contains('"')) {
        let parts: Vec<String> = trimmed
            .split('/')
            .map(|seg| {
                let s = seg.trim().trim_matches(|c| c == '\'' || c == '"' || c == ')');
                s.to_string()
            })
            .filter(|s| !s.is_empty() && s != "root" && s != "self.root")
            .collect();
        if !parts.is_empty() {
            return format!("fs:{}", parts.join("/"));
        }
    }
    let clean = trimmed
        .trim_matches(|c| c == '\'' || c == '"' || c == '(' || c == ')')
        .replace(' ', "");
    if clean.is_empty() {
        "fs:unknown".into()
    } else {
        format!("fs:{clean}")
    }
}

fn extract_first_quoted_str(s: &str) -> Option<&str> {
    let trimmed = s.trim_start();
    // Allow optional raw/f-string prefix (`r"..."`, `f"..."`)
    let trimmed = trimmed
        .strip_prefix("r\"")
        .map(|_| &trimmed[1..])
        .or_else(|| trimmed.strip_prefix("r'").map(|_| &trimmed[1..]))
        .or_else(|| trimmed.strip_prefix("f\"").map(|_| &trimmed[1..]))
        .or_else(|| trimmed.strip_prefix("f'").map(|_| &trimmed[1..]))
        .unwrap_or(trimmed);
    let quote = trimmed.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &trimmed[1..];
    let end = rest.find(quote as char)?;
    Some(&rest[..end])
}

fn parse_func_params(def_rest: &str) -> BTreeSet<String> {
    let mut params = BTreeSet::new();
    let Some((_, after_open)) = def_rest.split_once('(') else {
        return params;
    };
    let sig = after_open.split(')').next().unwrap_or(after_open);
    for raw in sig.split(',') {
        let name = raw
            .split([':', '='])
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches('*');
        if !name.is_empty() && name != "self" && name != "cls" {
            params.insert(name.to_string());
        }
    }
    params
}

fn make_fn_key(file_slug: &str, func: &WebPyFunc) -> String {
    if func.scope_path.is_empty() {
        format!("__pyweb_{file_slug}_{}", func.name)
    } else {
        format!(
            "__pyweb_{file_slug}_{}_{}",
            slugify_ident(&func.scope_path),
            func.name
        )
    }
}

fn slugify_ident(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .collect::<String>()
        .trim_matches('_')
        .to_string()
}

fn slugify_path(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return "root".into();
    }
    let mut out = String::new();
    let mut prev_underscore = false;
    for c in trimmed.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    let clean = out.trim_matches('_').to_string();
    if clean.is_empty() { "root".into() } else { clean }
}

fn unique_action_key(entries: &BTreeMap<String, IrEntry>, base: &str) -> String {
    if !entries.contains_key(base) {
        return base.to_string();
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}_{n}");
        if !entries.contains_key(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

fn compact_snippet(s: &str, max_len: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_len {
        trimmed.to_string()
    } else {
        let mut end = max_len;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}

// ---------------------------------------------------------------------------
// Module-level shared-state tracking (`state:<stem>:<var>`)
// ---------------------------------------------------------------------------

fn collect_module_state_vars(src: &str) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    for raw in src.lines() {
        let trimmed_start = raw.trim_start();
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed_start.strip_prefix("global ") {
            let rest = rest.split('#').next().unwrap_or(rest);
            for part in rest.split(',') {
                let name = part.trim();
                if is_valid_state_var_name(name) {
                    vars.insert(name.to_string());
                }
            }
            continue;
        }
        if raw.starts_with(' ') || raw.starts_with('\t') {
            continue;
        }
        let line = raw.split('#').next().unwrap_or(raw).trim();
        if line.starts_with("def ")
            || line.starts_with("async def ")
            || line.starts_with("class ")
            || line.starts_with("import ")
            || line.starts_with("from ")
            || line.starts_with("if ")
            || line.starts_with("for ")
            || line.starts_with("while ")
            || line.starts_with("try:")
            || line.starts_with("with ")
            || line.starts_with('@')
            || line.starts_with("\"\"\"")
            || line.starts_with("'''")
        {
            continue;
        }
        if let Some((lhs, rhs)) = split_single_assign(line) {
            let name = lhs.split(':').next().unwrap_or(lhs).trim();
            if is_valid_state_var_name(name) && !is_wiring_rhs(rhs.trim()) {
                vars.insert(name.to_string());
            }
        }
    }
    vars
}

fn is_valid_state_var_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with("__") {
        return false;
    }
    if matches!(
        name,
        "app" | "bp" | "routes" | "router" | "blueprint" | "api" | "web_app" | "server" | "logger" | "log"
    ) {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_wiring_rhs(rhs: &str) -> bool {
    rhs.starts_with("Flask(")
        || rhs.starts_with("Blueprint(")
        || rhs.starts_with("logging.getLogger(")
        || rhs.starts_with("web.Application(")
        || rhs.starts_with("web.RouteTableDef(")
        || rhs.starts_with("argparse.ArgumentParser(")
        || rhs.starts_with("threading.Lock(")
        || rhs.starts_with("threading.RLock(")
        || rhs.starts_with("asyncio.Lock(")
        || rhs.starts_with("re.compile(")
        || rhs.starts_with("Path(")
        || rhs.starts_with("os.environ")
}

fn split_single_assign(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0;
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
                    let next = if i + 1 < bytes.len() { bytes[i + 1] } else { b' ' };
                    if next == b'=' || prev == b'!' || prev == b'<' || prev == b'>' || prev == b'=' {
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

fn is_clear_rhs(rhs: &str) -> bool {
    matches!(rhs.trim(), "False" | "None" | "0" | "\"\"" | "''")
}

fn expr_mutates_module_state(text: &str, ctx: &LowerCtx<'_>) -> bool {
    if ctx.module_vars.is_empty() {
        return false;
    }
    let trimmed = text.trim();
    if trimmed.starts_with("global ") {
        return false;
    }
    if let Some((lhs, _)) = split_single_assign(trimmed) {
        let lhs_clean = lhs
            .trim_end_matches(['+', '-', '*', '/', '%', '|', '&', '^'])
            .trim();
        let base_var = lhs_clean.split('[').next().unwrap_or(lhs_clean).trim();
        if ctx.module_vars.contains(base_var) && !ctx.current_params.contains(base_var) {
            return true;
        }
    }
    for var in ctx.module_vars {
        if ctx.current_params.contains(var) {
            continue;
        }
        for method in [
            "clear(",
            "pop(",
            "append(",
            "add(",
            "update(",
            "extend(",
            "insert(",
            "remove(",
            "discard(",
            "setdefault(",
        ] {
            let needle = format!("{var}.{method}");
            if contains_dotted_call(trimmed, &needle) {
                return true;
            }
        }
    }
    false
}

fn emit_module_state_effects(
    text: &str,
    line: usize,
    ctx: &LowerCtx<'_>,
    seen_reads: &mut BTreeSet<String>,
    out: &mut Vec<IrStmt>,
) {
    if ctx.module_vars.is_empty() {
        return;
    }
    let trimmed = text.trim();
    if trimmed.starts_with("global ") {
        return;
    }
    let ev = format!("{}:{line}", ctx.rel);
    let mut mutated_vars = BTreeSet::new();

    if let Some((lhs, rhs)) = split_single_assign(trimmed) {
        let lhs_clean = lhs
            .trim_end_matches(['+', '-', '*', '/', '%', '|', '&', '^'])
            .trim();
        let is_aug = lhs_clean.len() < lhs.len();
        let base_var = lhs_clean.split('[').next().unwrap_or(lhs_clean).trim();
        if ctx.module_vars.contains(base_var) && !ctx.current_params.contains(base_var) {
            let is_subscript = lhs_clean.contains('[');
            let op_detail = if !is_subscript && !is_aug && is_clear_rhs(rhs) {
                "clear"
            } else {
                "write"
            };
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: format!("state:{}:{base_var}", ctx.stem),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev.clone()],
                scope: Scope::Global,
                detail: Some(format!("{op_detail} {base_var}")),
                expires: None,
            }));
            mutated_vars.insert(base_var.to_string());
        }
        emit_module_state_reads(rhs, line, ctx, seen_reads, out);
    }

    for var in ctx.module_vars {
        if ctx.current_params.contains(var) {
            continue;
        }
        for method in ["clear(", "pop("] {
            let needle = format!("{var}.{method}");
            if contains_dotted_call(trimmed, &needle) {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target: format!("state:{}:{var}", ctx.stem),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev.clone()],
                    scope: Scope::Global,
                    detail: Some(format!("clear {var}")),
                    expires: None,
                }));
                mutated_vars.insert(var.clone());
            }
        }
        for method in [
            "append(",
            "add(",
            "update(",
            "extend(",
            "insert(",
            "remove(",
            "discard(",
            "setdefault(",
        ] {
            let needle = format!("{var}.{method}");
            if contains_dotted_call(trimmed, &needle) {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target: format!("state:{}:{var}", ctx.stem),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev.clone()],
                    scope: Scope::Global,
                    detail: Some(format!("write {var}")),
                    expires: None,
                }));
                mutated_vars.insert(var.clone());
            }
        }
    }

    if split_single_assign(trimmed).is_none() {
        for var in ctx.module_vars {
            if ctx.current_params.contains(var) || mutated_vars.contains(var) {
                continue;
            }
            let target = format!("state:{}:{var}", ctx.stem);
            if seen_reads.contains(&target) {
                continue;
            }
            if contains_state_read_token(trimmed, var) {
                seen_reads.insert(target.clone());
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
}

fn emit_module_state_reads(
    expr: &str,
    line: usize,
    ctx: &LowerCtx<'_>,
    seen_reads: &mut BTreeSet<String>,
    out: &mut Vec<IrStmt>,
) {
    if ctx.module_vars.is_empty() {
        return;
    }
    let ev = format!("{}:{line}", ctx.rel);
    for var in ctx.module_vars {
        if ctx.current_params.contains(var) {
            continue;
        }
        let target = format!("state:{}:{var}", ctx.stem);
        if seen_reads.contains(&target) {
            continue;
        }
        if contains_state_read_token(expr, var) {
            seen_reads.insert(target.clone());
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

fn scrub_quoted_literals(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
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
