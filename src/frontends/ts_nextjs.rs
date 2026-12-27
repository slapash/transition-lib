//! Swappable TypeScript/TSX + Next.js + Prisma frontend powered by native `oxc_parser`.
//!
//! Pure static lowering (`code -> IrProgram`) with zero LLM and zero runtime execution:
//! 1. Parses Prisma `schema.prisma` (`onDelete: Cascade` relational graph with exact `file:line`).
//! 2. Parses router mutation hooks (`packages/router/*.{ts,tsx}`) for endpoint URLs + React Query
//!    `onMutate` optimistic cache updates + `onError` rollbacks + `onSuccess` invalidations.
//! 3. Parses Next.js API routes (`apps/web/pages/api/**/*.ts`, `pages/api/**/*.ts`, `app/api/**/*.ts`)
//!    and lowers HTTP method dispatch, guards (`app.demo_mode`, `auth.session_valid`, `auth.role`,
//!    `app.search_configured`), inline sinks, and imported controller calls.
//! 4. Parses controllers recursively (including local helper functions and `prisma.$transaction`
//!    callbacks), expanding Prisma `onDelete: Cascade`, flagging non-transactional FS/search side
//!    effects, and detecting deferred search re-indexing (`indexVersion: null`).
//! 5. Parses modal TSX components (`apps/web/components/ModalContent/*.tsx`) and links their
//!    `submit` handlers to the corresponding API route + optimistic UI state.
//! 6. Honestly records any API route file that cannot be statically lowered in `ir.not_mapped`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, BinaryOperator, BindingPattern, CallExpression, ChainElement, Expression,
    FunctionBody, ImportDeclarationSpecifier, LogicalOperator, ObjectPropertyKind, Program,
    PropertyKey, Statement, TemplateLiteral, UnaryOperator, VariableDeclarator,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use serde_json::json;

use crate::frontend::LanguageFrontend;
use crate::frontends::js::{LineIndex, ident_name, lit_str, unwrap_parens_and_await};
use crate::frontends::js_oxc::{
    append_module_state_effects, append_module_state_effects_refs,
    append_optimistic_fetch_no_catch, collect_module_state_vars,
};
use crate::ir::{IrEntry, IrProgram, IrStmt};
use crate::schema::{
    Atomicity, ConditionGuard, Effect, EffectOp, NotMappedSurface, Outcome, Reversibility, Scope,
    Surface, Timing, TimingPhase, Trigger,
};

pub struct TsNextjsFrontend;

impl LanguageFrontend for TsNextjsFrontend {
    fn id(&self) -> &'static str {
        "ts-nextjs"
    }

    fn language(&self) -> &'static str {
        "TypeScript / TSX / Next.js + Prisma (oxc)"
    }

    fn supports(&self, repo_root: &Path) -> bool {
        let has_prisma = find_prisma_schema(repo_root).is_some();
        let has_next = find_api_root(repo_root).is_some()
            || repo_root.join("apps/web").is_dir()
            || repo_root.join("pages/api").is_dir()
            || repo_root.join("app/api").is_dir();
        has_prisma && has_next
    }

    fn lower(&self, repo_root: &Path) -> Result<IrProgram, String> {
        let mut ir = IrProgram {
            primary_source: "apps/web".into(),
            ..Default::default()
        };

        // 1. Parse Prisma schema cascade graph
        let schema = match find_prisma_schema(repo_root) {
            Some(schema_path) => parse_prisma_schema(repo_root, &schema_path)?,
            None => PrismaSchema::default(),
        };

        // 2. Parse router mutation hooks (packages/router/*.{ts,tsx})
        let router_hooks = parse_router_hooks(repo_root);

        // 3. Parse all API route files
        let Some(api_root) = find_api_root(repo_root) else {
            return Err(format!(
                "no Next.js API route directory found under {}",
                repo_root.display()
            ));
        };
        let api_files = collect_ts_files(&api_root);
        let mut route_stmts: BTreeMap<(String, String), Vec<IrStmt>> = BTreeMap::new();
        let mut controller_cache: BTreeMap<String, Option<ControllerFacts>> = BTreeMap::new();

        for api_file in &api_files {
            let rel_path = rel_unix(repo_root, api_file);
            let route_path = route_path_from_file(&api_root, api_file);
            let Ok(src) = fs::read_to_string(api_file) else {
                ir.not_mapped.push(NotMappedSurface {
                    surface: Surface::Http,
                    kind: "api_route".into(),
                    selector: route_path,
                    evidence: format!("{rel_path}:1"),
                    reason: "failed to read API route file".into(),
                });
                continue;
            };

            let lowered = lower_api_route(
                repo_root,
                &rel_path,
                &route_path,
                &src,
                &schema,
                &mut controller_cache,
            );

            if lowered.is_empty() {
                ir.not_mapped.push(NotMappedSurface {
                    surface: Surface::Http,
                    kind: "api_route".into(),
                    selector: route_path,
                    evidence: format!("{rel_path}:1"),
                    reason: "no statically lowerable HTTP method mutation/controller branch (e.g. GET-only, proxy, webhook, or dynamic handler)".into(),
                });
                continue;
            }

            for action_route in lowered {
                let slug = route_slug(&route_path);
                let action_id = format!(
                    "http.{}_{}",
                    action_route.method.to_ascii_lowercase(),
                    slug
                );
                let handler_name = action_id.clone();

                route_stmts.insert(
                    (action_route.method.clone(), route_path.clone()),
                    action_route.stmts.clone(),
                );

                ir.entries.insert(
                    action_id.clone(),
                    IrEntry {
                        action: action_id,
                        handler_name: handler_name.clone(),
                        triggers: vec![Trigger {
                            surface: Surface::Http,
                            selector: format!("{} {}", action_route.method, route_path),
                            event: action_route.method.clone(),
                            evidence: vec![action_route.evidence],
                            role: None,
                            label: Some(format!("{} {}", action_route.method, route_path)),
                            context: Some("Next.js API route".into()),
                        }],
                    },
                );
                ir.functions.insert(handler_name, action_route.stmts);
            }
        }

        // 4. Parse modal TSX components and link to router hooks / API routes
        lower_modal_components(repo_root, &router_hooks, &route_stmts, &mut ir);

        ir.not_mapped
            .sort_by(|a, b| a.evidence.cmp(&b.evidence).then(a.selector.cmp(&b.selector)));

        Ok(ir)
    }
}

// ============================================================================
// Prisma schema parser
// ============================================================================

#[derive(Debug, Clone)]
struct CascadeEdge {
    child_model: String,
    evidence: String,
}

#[derive(Debug, Default)]
struct PrismaSchema {
    models: BTreeSet<String>,
    /// parent_model_camel -> list of child models with `onDelete: Cascade`.
    cascades: BTreeMap<String, Vec<CascadeEdge>>,
}

impl PrismaSchema {
    fn expand_cascades(&self, model: &str) -> Vec<Effect> {
        let start = to_camel_case(model);
        let mut visited = BTreeSet::new();
        let mut queue = vec![start.clone()];
        let mut out = Vec::new();
        let mut emitted = BTreeSet::new();

        while let Some(parent) = queue.pop() {
            if !visited.insert(parent.clone()) {
                continue;
            }
            let Some(edges) = self.cascades.get(&parent) else {
                continue;
            };
            for edge in edges {
                let child_camel = to_camel_case(&edge.child_model);
                let target = format!("db:prisma/{child_camel}/:id");
                if emitted.insert((child_camel.clone(), edge.evidence.clone())) {
                    out.push(Effect {
                        op: EffectOp::Delete,
                        target,
                        reversible: Reversibility::No,
                        timing: Timing::immediate(),
                        evidence: vec![edge.evidence.clone()],
                        scope: Scope::Cascade,
                        detail: Some(format!(
                            "Prisma onDelete: Cascade ({} -> {})",
                            parent, child_camel
                        )),
                        expires: None,
                    });
                }
                if !visited.contains(&child_camel) {
                    queue.push(child_camel);
                }
            }
        }
        out
    }
}

fn find_prisma_schema(repo_root: &Path) -> Option<PathBuf> {
    for rel in [
        "packages/prisma/schema.prisma",
        "prisma/schema.prisma",
        "apps/web/prisma/schema.prisma",
    ] {
        let p = repo_root.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn find_api_root(repo_root: &Path) -> Option<PathBuf> {
    for rel in [
        "apps/web/pages/api",
        "pages/api",
        "apps/web/app/api",
        "app/api",
    ] {
        let p = repo_root.join(rel);
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

fn parse_prisma_schema(repo_root: &Path, path: &Path) -> Result<PrismaSchema, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let rel = rel_unix(repo_root, path);
    let mut schema = PrismaSchema::default();
    let mut current_model: Option<String> = None;

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.split("//").next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("model ") {
            if let Some(name) = rest.split_whitespace().next() {
                let clean = name.trim_end_matches('{').trim().to_string();
                if !clean.is_empty() {
                    schema.models.insert(clean.clone());
                    current_model = Some(clean);
                }
            }
            continue;
        }
        if trimmed == "}" {
            current_model = None;
            continue;
        }
        if let Some(child_model) = &current_model
            && trimmed.contains("@relation(")
            && trimmed.contains("onDelete:")
            && trimmed.contains("Cascade")
        {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                let parent_type = parts[1]
                    .trim_end_matches('?')
                    .trim_end_matches("[]")
                    .to_string();
                if !parent_type.is_empty() {
                    let parent_key = to_camel_case(&parent_type);
                    schema
                        .cascades
                        .entry(parent_key)
                        .or_default()
                        .push(CascadeEdge {
                            child_model: child_model.clone(),
                            evidence: format!("{rel}:{line_no}"),
                        });
                }
            }
        }
    }

    Ok(schema)
}

// ============================================================================
// Router hook parser (packages/router/*.{ts,tsx})
// ============================================================================

#[derive(Debug, Clone)]
struct RouterHookInfo {
    method: String,
    route_path: String,
    optimistic_effects: Vec<Effect>,
    invalidate_effects: Vec<Effect>,
    evidence: String,
}

fn parse_router_hooks(repo_root: &Path) -> BTreeMap<String, RouterHookInfo> {
    let mut map = BTreeMap::new();
    let router_dir = repo_root.join("packages/router");
    if !router_dir.is_dir() {
        return map;
    }

    for file in collect_ts_files(&router_dir) {
        let rel = rel_unix(repo_root, &file);
        let Ok(src) = fs::read_to_string(&file) else {
            continue;
        };
        let is_tsx = file.extension().and_then(|e| e.to_str()) == Some("tsx");
        let lines = LineIndex::new(&rel, src);
        let alloc = Allocator::default();
        let st = if is_tsx {
            SourceType::tsx()
        } else {
            SourceType::ts()
        };
        let prog = Parser::new(&alloc, &lines.source, st).parse().program;

        for stmt in &prog.body {
            match stmt {
                Statement::VariableDeclaration(vd) => {
                    for decl in &vd.declarations {
                        if let Some(info) = extract_router_hook_from_decl(decl, &lines) {
                            map.insert(info.0, info.1);
                        }
                    }
                }
                Statement::ExportNamedDeclaration(exp) => {
                    if let Some(decl) = &exp.declaration
                        && let oxc_ast::ast::Declaration::VariableDeclaration(vd) = decl
                    {
                        for d in &vd.declarations {
                            if let Some(info) = extract_router_hook_from_decl(d, &lines) {
                                map.insert(info.0, info.1);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    map
}

fn extract_router_hook_from_decl(
    decl: &VariableDeclarator<'_>,
    lines: &LineIndex,
) -> Option<(String, RouterHookInfo)> {
    let BindingPattern::BindingIdentifier(id) = &decl.id else {
        return None;
    };
    let name = id.name.as_str().to_string();
    if !name.starts_with("use") {
        return None;
    }
    let init = decl.init.as_ref()?;
    let body = match unwrap_parens_and_await(init) {
        Expression::ArrowFunctionExpression(f) => f.body.as_ref(),
        Expression::FunctionExpression(f) => f.body.as_ref()?,
        _ => return None,
    };

    // Find `return useMutation({ ... })`
    let mut mutation_obj = None;
    for stmt in &body.statements {
        if let Statement::ReturnStatement(ret) = stmt
            && let Some(arg) = &ret.argument
            && let Expression::CallExpression(call) = unwrap_parens_and_await(arg)
            && ident_name(&call.callee) == Some("useMutation")
            && let Some(first) = call.arguments.first()
            && let Some(Expression::ObjectExpression(obj)) = first.as_expression()
        {
            mutation_obj = Some((obj, call.span));
        }
    }
    let (obj, call_span) = mutation_obj?;

    let mut method = None;
    let mut raw_url = None;
    let mut has_error_rollback = false;
    let mut on_mutate_ev = Vec::new();
    let mut invalidate_effects = Vec::new();

    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            continue;
        };
        let Some(key) = prop_key_name(&p.key) else {
            continue;
        };
        match key.as_str() {
            "mutationFn" => {
                if let Some(fbody) = fn_body_of(&p.value) {
                    let mut calls = Vec::new();
                    collect_fetch_calls_in_stmts(&fbody.statements, lines, &mut calls);
                    if let Some((u, m)) = calls.into_iter().next() {
                        raw_url = Some(u);
                        method = Some(m);
                    }
                }
            }
            "onMutate" => {
                if let Some(fbody) = fn_body_of(&p.value) {
                    collect_query_cache_ops(&fbody.statements, lines, "setQuery", &mut on_mutate_ev);
                }
            }
            "onError" => {
                if let Some(fbody) = fn_body_of(&p.value) {
                    let mut restore = Vec::new();
                    collect_query_cache_ops(&fbody.statements, lines, "setQuery", &mut restore);
                    if !restore.is_empty() {
                        has_error_rollback = true;
                    }
                }
            }
            "onSuccess" => {
                if let Some(fbody) = fn_body_of(&p.value) {
                    let mut keys = Vec::new();
                    collect_query_cache_ops(
                        &fbody.statements,
                        lines,
                        "invalidateQueries",
                        &mut keys,
                    );
                    for (qk, ev) in keys {
                        invalidate_effects.push(Effect {
                            op: EffectOp::Invalidate,
                            target: format!("cache:{qk}"),
                            reversible: Reversibility::Yes,
                            timing: Timing::immediate(),
                            evidence: vec![ev],
                            scope: Scope::Query,
                            detail: Some("React Query cache invalidated on success".into()),
                            expires: None,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    let url = raw_url?;
    let route_path = normalize_api_url(&url);
    let method = method.unwrap_or_else(|| "POST".into());

    let mut optimistic_effects = Vec::new();
    let mut seen_keys = BTreeSet::new();
    for (qk, ev) in on_mutate_ev {
        if !seen_keys.insert(qk.clone()) {
            continue;
        }
        optimistic_effects.push(Effect {
            op: EffectOp::Update,
            target: format!("cache:{qk}"),
            reversible: Reversibility::Yes,
            timing: Timing {
                when: TimingPhase::Optimistic,
                delay: None,
                cancellable_by: None,
                atomicity: None,
                on_cancel: if has_error_rollback {
                    Some("rollback from previous cache snapshot and show error toast".into())
                } else {
                    None
                },
            },
            evidence: vec![ev],
            scope: Scope::Single,
            detail: Some(
                "optimistic UI cache update before server confirms".into(),
            ),
            expires: None,
        });
    }

    Some((
        name,
        RouterHookInfo {
            method,
            route_path,
            optimistic_effects,
            invalidate_effects,
            evidence: lines.ev(call_span),
        },
    ))
}

fn collect_query_cache_ops(
    stmts: &[Statement<'_>],
    lines: &LineIndex,
    method_prefix: &str,
    out: &mut Vec<(String, String)>,
) {
    walk_statements_for_exprs(stmts, &mut |expr| {
        if let Expression::CallExpression(call) = expr
            && let Some(member) = call_member_name(call)
            && member.starts_with(method_prefix)
            && let Some(first) = call.arguments.first()
            && let Some(arg_expr) = first.as_expression()
            && let Some(qk) = extract_query_key(arg_expr)
        {
            out.push((qk, lines.ev(call.span)));
        }
    });
}

fn extract_query_key(expr: &Expression<'_>) -> Option<String> {
    match unwrap_parens_and_await(expr) {
        Expression::ArrayExpression(arr) => {
            if let Some(first) = arr.elements.first()
                && let Some(e) = first.as_expression()
            {
                return lit_str(e).map(str::to_string);
            }
            None
        }
        Expression::ObjectExpression(obj) => {
            for prop in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop
                    && prop_key_name(&p.key).as_deref() == Some("queryKey")
                {
                    return extract_query_key(&p.value);
                }
            }
            None
        }
        _ => None,
    }
}

fn collect_fetch_calls_in_stmts(
    stmts: &[Statement<'_>],
    lines: &LineIndex,
    out: &mut Vec<(String, String)>,
) {
    let _ = lines;
    walk_statements_for_exprs(stmts, &mut |expr| {
        if let Expression::CallExpression(call) = expr
            && ident_name(&call.callee) == Some("fetch")
            && let Some(first) = call.arguments.first()
            && let Some(url_expr) = first.as_expression()
            && let Some(url) = extract_api_url_from_expr(url_expr)
        {
            let mut method = "GET".to_string();
            if let Some(second) = call.arguments.get(1)
                && let Some(Expression::ObjectExpression(opts)) =
                    second.as_expression().map(unwrap_parens_and_await)
            {
                for prop in &opts.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop
                        && prop_key_name(&p.key).as_deref() == Some("method")
                        && let Some(m) = lit_str(&p.value)
                    {
                        method = m.to_ascii_uppercase();
                    }
                }
            }
            out.push((url, method));
        }
    });
}

fn extract_api_url_from_expr(expr: &Expression<'_>) -> Option<String> {
    match unwrap_parens_and_await(expr) {
        Expression::StringLiteral(s) => {
            let v = s.value.as_str();
            if v.contains("/api/") {
                Some(v.to_string())
            } else {
                None
            }
        }
        Expression::TemplateLiteral(tl) => {
            let s = template_to_pattern(tl);
            if s.contains("/api/") {
                Some(s)
            } else {
                None
            }
        }
        Expression::BinaryExpression(bin) if bin.operator == BinaryOperator::Addition => {
            extract_api_url_from_expr(&bin.right)
                .or_else(|| extract_api_url_from_expr(&bin.left))
        }
        _ => None,
    }
}

fn template_to_pattern(tl: &TemplateLiteral<'_>) -> String {
    let mut out = String::new();
    for (idx, q) in tl.quasis.iter().enumerate() {
        out.push_str(q.value.raw.as_str());
        if idx < tl.expressions.len() {
            out.push_str("[id]");
        }
    }
    out
}

fn normalize_api_url(raw: &str) -> String {
    let start = raw.find("/api/").unwrap_or(0);
    let trimmed = &raw[start..];
    let no_query = trimmed.split('?').next().unwrap_or(trimmed);
    no_query.trim_end_matches('/').to_string()
}

// ============================================================================
// API route + controller lowering
// ============================================================================

struct LoweredRouteAction {
    method: String,
    stmts: Vec<IrStmt>,
    evidence: String,
}

#[derive(Debug, Clone)]
struct ControllerFacts {
    has_role_branches: bool,
    role_stmts: Vec<IrStmt>,
    /// Linear effects when controller doesn't split on owner/member roles.
    linear_stmts: Vec<IrStmt>,
}

fn lower_api_route(
    repo_root: &Path,
    rel_path: &str,
    route_path: &str,
    src: &str,
    schema: &PrismaSchema,
    controller_cache: &mut BTreeMap<String, Option<ControllerFacts>>,
) -> Vec<LoweredRouteAction> {
    let _ = route_path;
    let lines = LineIndex::new(rel_path, src.to_string());
    let alloc = Allocator::default();
    let prog = Parser::new(&alloc, &lines.source, SourceType::ts())
        .parse()
        .program;

    let imports = parse_imports(repo_root, rel_path, &prog);
    let module_state = collect_module_state_vars(&prog);
    let Some((handler_body, handler_span)) = find_default_export_body(&prog) else {
        return Vec::new();
    };

    // Detect auth guard (verifyUser / verifyToken) at top of handler
    let mut auth_ev: Option<String> = None;
    for stmt in &handler_body.statements {
        if let Some(ev) = stmt_calls_auth_check(stmt, &lines) {
            auth_ev = Some(ev);
            break;
        }
    }

    // Extract HTTP method branches (`if (req.method === "DELETE") { ... } else if ...`)
    let mut method_branches: Vec<(String, Vec<&Statement<'_>>, oxc_span::Span)> = Vec::new();
    for stmt in &handler_body.statements {
        collect_method_if_chain(stmt, &mut method_branches);
    }

    let mut actions = Vec::new();
    for (method, body_stmts, span) in method_branches {
        // Focus on state-changing HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`).
        // Read-only GET routes without mutations are recorded as unmapped or skipped
        // so the summary cleanly reflects mutating actions.
        if method == "GET" || method == "HEAD" || method == "OPTIONS" {
            continue;
        }

        let mut stmts = Vec::new();

        // Auth guard
        if let Some(ev) = &auth_ev {
            stmts.push(IrStmt::GuardReturn {
                true_guard: ConditionGuard {
                    predicate: "auth.session_valid".into(),
                    value: json!(false),
                    evidence: ev.clone(),
                    raw_expr: Some("!user / invalid token".into()),
                },
                false_guard: ConditionGuard {
                    predicate: "auth.session_valid".into(),
                    value: json!(true),
                    evidence: ev.clone(),
                    raw_expr: Some("verified session/token".into()),
                },
                before_return: vec![IrStmt::Emit(Effect {
                    op: EffectOp::Rejected,
                    target: format!("http:{method} {route_path}"),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![ev.clone()],
                    scope: Scope::Single,
                    detail: Some("unauthenticated request rejected (401)".into()),
                    expires: None,
                })],
                exit_outcome: Outcome::Rejected,
                branch_id: Some("rejected_unauthenticated".into()),
            });
        }

        // Demo mode check inside method branch
        if let Some(demo_ev) = find_demo_guard_in_stmts(&body_stmts, &lines) {
            stmts.push(IrStmt::GuardReturn {
                true_guard: ConditionGuard {
                    predicate: "app.demo_mode".into(),
                    value: json!(true),
                    evidence: demo_ev.clone(),
                    raw_expr: Some("process.env.NEXT_PUBLIC_DEMO === \"true\"".into()),
                },
                false_guard: ConditionGuard {
                    predicate: "app.demo_mode".into(),
                    value: json!(false),
                    evidence: demo_ev.clone(),
                    raw_expr: Some("process.env.NEXT_PUBLIC_DEMO !== \"true\"".into()),
                },
                before_return: vec![IrStmt::Emit(Effect {
                    op: EffectOp::Rejected,
                    target: format!("http:{method} {route_path}"),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![demo_ev],
                    scope: Scope::Single,
                    detail: Some("action disabled in read-only demo mode (400)".into()),
                    expires: None,
                })],
                exit_outcome: Outcome::Rejected,
                branch_id: Some("rejected_demo_mode".into()),
            });
        }

        // Lower imported controller calls inside this method branch
        let mut called_controller = false;
        let mut controller_emitted = false;
        let local_fns = index_all_functions(&prog);
        let mut sinks = CollectedSinks::default();

        for stmt in &body_stmts {
            // Find calls to imported controllers
            walk_stmt_for_exprs(stmt, &mut |expr| {
                if let Expression::CallExpression(call) = expr
                    && let Some(callee_name) = ident_name(&call.callee)
                    && let Some(target_rel) = imports.get(callee_name)
                    && target_rel.contains("lib/api/controllers/")
                {
                    called_controller = true;
                    let facts = controller_cache.entry(target_rel.clone()).or_insert_with(|| {
                        load_controller_facts(repo_root, target_rel, schema)
                    });
                    if let Some(f) = facts {
                        if f.has_role_branches && !controller_emitted {
                            stmts.extend(f.role_stmts.clone());
                            controller_emitted = true;
                        } else if !f.linear_stmts.is_empty() && !controller_emitted {
                            stmts.extend(f.linear_stmts.clone());
                            controller_emitted = true;
                        }
                    }
                }
            });

            // Also collect any direct inline sinks (prisma / fs / search) in the API route file
            collect_sinks_from_stmt(
                stmt,
                &lines,
                &local_fns,
                schema,
                false,
                false,
                &mut BTreeSet::new(),
                &mut sinks,
            );
        }

        if !controller_emitted {
            stmts.extend(sinks.into_ir_stmts());
        } else {
            // Still append any extra inline sinks from the route itself (e.g. renewWebSession)
            for eff in sinks.to_effects() {
                stmts.push(IrStmt::Emit(eff));
            }
        }

        // Skip if neither a controller nor any recognizable sink was found
        if !called_controller && !stmts_have_effect(&stmts) {
            continue;
        }

        append_module_state_effects_refs(rel_path, &module_state, &body_stmts, &lines, &mut stmts);

        // If the controller itself couldn't be resolved, mark partial honestly
        if called_controller && !controller_emitted && !stmts_have_effect(&stmts) {
            stmts.push(IrStmt::Emit(Effect {
                op: EffectOp::UnknownEffect,
                target: format!("http:{method} {route_path}"),
                reversible: Reversibility::Unknown,
                timing: Timing::immediate(),
                evidence: vec![lines.ev(span)],
                scope: Scope::Unknown,
                detail: Some("controller call could not be statically lowered".into()),
                expires: None,
            }));
        }

        actions.push(LoweredRouteAction {
            method,
            stmts,
            evidence: lines.ev(if span.start > 0 { span } else { handler_span }),
        });
    }

    actions
}

fn load_controller_facts(
    repo_root: &Path,
    rel_path: &str,
    schema: &PrismaSchema,
) -> Option<ControllerFacts> {
    let full = repo_root.join(rel_path);
    let src = fs::read_to_string(&full).ok()?;
    let lines = LineIndex::new(rel_path, src);
    let alloc = Allocator::default();
    let prog = Parser::new(&alloc, &lines.source, SourceType::ts())
        .parse()
        .program;

    let local_fns = index_all_functions(&prog);
    let module_state = collect_module_state_vars(&prog);
    let (body, _span) = find_default_export_body(&prog)?;

    // Check for the owner / member / none role pattern (e.g. deleteCollectionById.ts):
    // `if (ownerId !== userId && memberHasAccess) { ... } else if (ownerId !== userId) { return 401 }`
    if let Some(role_stmts) = try_lower_role_controller(body, &lines, &local_fns, schema) {
        return Some(ControllerFacts {
            has_role_branches: true,
            role_stmts,
            linear_stmts: Vec::new(),
        });
    }

    // Otherwise check for simple permission guard + linear sinks
    let mut linear_stmts = Vec::new();
    let mut has_perm_guard = false;
    let mut perm_ev = None;

    for stmt in &body.statements {
        if let Statement::IfStatement(ifs) = stmt {
            let test_src = lines.snippet(ifs.test.span());
            if (test_src.contains("ownerId")
                || test_src.contains("memberHasAccess")
                || test_src.contains("isServerAdmin")
                || test_src.contains("hasAccess"))
                && stmt_is_reject_return(&ifs.consequent, &lines)
                && !has_perm_guard
            {
                has_perm_guard = true;
                perm_ev = Some(lines.ev(ifs.span));
            }
        }
    }

    if has_perm_guard && let Some(ev) = perm_ev {
        linear_stmts.push(IrStmt::GuardReturn {
            true_guard: ConditionGuard {
                predicate: "auth.role".into(),
                value: json!("none"),
                evidence: ev.clone(),
                raw_expr: Some("permission check failed".into()),
            },
            false_guard: ConditionGuard {
                predicate: "auth.role".into(),
                value: json!("owner"),
                evidence: ev.clone(),
                raw_expr: Some("owner or authorized member".into()),
            },
            before_return: vec![IrStmt::Emit(Effect {
                op: EffectOp::Rejected,
                target: format!("controller:{rel_path}"),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some("permission denied (401/403)".into()),
                expires: None,
            })],
            exit_outcome: Outcome::Rejected,
            branch_id: Some("rejected_no_access".into()),
        });
    }

    let mut sinks = CollectedSinks::default();
    let mut visited = BTreeSet::new();
    for stmt in &body.statements {
        collect_sinks_from_stmt(
            stmt,
            &lines,
            &local_fns,
            schema,
            false,
            false,
            &mut visited,
            &mut sinks,
        );
    }

    linear_stmts.extend(sinks.into_ir_stmts());
    append_module_state_effects(
        rel_path,
        &module_state,
        &body.statements,
        &lines,
        &mut linear_stmts,
    );

    Some(ControllerFacts {
        has_role_branches: false,
        role_stmts: Vec::new(),
        linear_stmts,
    })
}

fn try_lower_role_controller<'a>(
    body: &'a FunctionBody<'a>,
    lines: &LineIndex,
    local_fns: &BTreeMap<String, &'a FunctionBody<'a>>,
    schema: &PrismaSchema,
) -> Option<Vec<IrStmt>> {
    let mut split_idx = None;
    let mut member_ev = String::new();
    let mut none_ev = String::new();
    let mut member_body_stmts: Vec<&'a Statement<'a>> = Vec::new();
    let mut none_reject_detail = "Collection is not accessible (401)".to_string();

    for (idx, stmt) in body.statements.iter().enumerate() {
        if let Statement::IfStatement(ifs) = stmt {
            let test_src = lines.snippet(ifs.test.span());
            if test_src.contains("ownerId")
                && test_src.contains("memberHasAccess")
                && let Some(Statement::IfStatement(else_if)) = &ifs.alternate
            {
                let else_src = lines.snippet(else_if.test.span());
                if else_src.contains("ownerId") && stmt_is_reject_return(&else_if.consequent, lines)
                {
                    split_idx = Some(idx);
                    member_ev = lines.ev(ifs.span);
                    none_ev = lines.ev(else_if.span);
                    member_body_stmts = collect_stmt_list(&ifs.consequent);
                    let snippet = lines.snippet(else_if.consequent.span());
                    if snippet.contains("401") {
                        none_reject_detail =
                            "Collection is not accessible (401)".to_string();
                    }
                    break;
                }
            }
        }
    }

    let split_idx = split_idx?;

    // Collect member branch sinks
    let mut member_sinks = CollectedSinks::default();
    let mut member_visited = BTreeSet::new();
    for s in &member_body_stmts {
        collect_sinks_from_stmt(
            s,
            lines,
            local_fns,
            schema,
            false,
            false,
            &mut member_visited,
            &mut member_sinks,
        );
    }

    // Collect owner branch sinks (statements after the if/else-if chain)
    let mut owner_sinks = CollectedSinks::default();
    let mut owner_visited = BTreeSet::new();
    for s in &body.statements[split_idx + 1..] {
        collect_sinks_from_stmt(
            s,
            lines,
            local_fns,
            schema,
            false,
            false,
            &mut owner_visited,
            &mut owner_sinks,
        );
    }

    let mut out = Vec::new();

    // 1. Member branch (`auth.role == "member"`)
    let mut member_before_return: Vec<IrStmt> = member_sinks.into_ir_stmts();
    // Ensure member branch explicitly records no link deletion if only indexVersion update occurred
    if member_before_return.is_empty() {
        member_before_return.push(IrStmt::Emit(Effect {
            op: EffectOp::UnknownEffect,
            target: "controller:member".into(),
            reversible: Reversibility::Unknown,
            timing: Timing::immediate(),
            evidence: vec![member_ev.clone()],
            scope: Scope::Unknown,
            detail: Some("member branch had no lowered sinks".into()),
            expires: None,
        }));
    }
    out.push(IrStmt::GuardReturn {
        true_guard: ConditionGuard {
            predicate: "auth.role".into(),
            value: json!("member"),
            evidence: member_ev.clone(),
            raw_expr: Some("ownerId !== userId && memberHasAccess".into()),
        },
        false_guard: ConditionGuard {
            predicate: "auth.role".into(),
            value: json!("none"),
            evidence: member_ev.clone(),
            raw_expr: Some("not a non-owner member".into()),
        },
        before_return: member_before_return,
        exit_outcome: Outcome::Mutated,
        branch_id: Some("member_leaves_collection".into()),
    });

    // Replace false_guard above with a clean split: use BranchSplit so `none` and `owner`
    // remain mutually distinct `auth.role` values in `query.rs::before()`!
    out.pop();

    let member_stmts: Vec<IrStmt> = {
        let mut s = CollectedSinks::default();
        let mut v = BTreeSet::new();
        for st in &member_body_stmts {
            collect_sinks_from_stmt(st, lines, local_fns, schema, false, false, &mut v, &mut s);
        }
        s.into_ir_stmts()
    };

    let none_stmts = vec![IrStmt::Emit(Effect {
        op: EffectOp::Rejected,
        target: "db:prisma/collection/:id".into(),
        reversible: Reversibility::Yes,
        timing: Timing::immediate(),
        evidence: vec![none_ev.clone()],
        scope: Scope::Single,
        detail: Some(none_reject_detail),
        expires: None,
    })];

    let owner_stmts = owner_sinks.into_ir_stmts();

    // Split 1: member vs non-member (using a BranchSplit whose else holds owner vs none)
    // Wait: walker::is_guard_consistent forbids auth.role == "owner" after auth.role == "none".
    // So structure cleanly with BranchSplit(member, owner) and wait — walker only has binary
    // BranchSplit, so for 3 mutually exclusive enum values:
    //   BranchSplit(member, none) would prevent owner!
    // Solution: emit `GuardReturn`? No, walker checks `cur_guards` against BOTH true and false!
    // Instead, emit a single BranchSplit? Wait: in `walker.rs`, `is_guard_consistent` checks
    // equality on `g.predicate && g.value != next.value`. So in a binary tree we CANNOT put
    // 3 different values of `auth.role` along the continuation unless the continuation has NO
    // conflicting `auth.role` guard!
    // Using `GuardReturn` with `UNKNOWN_CONDITION` as false_guard? No, that inflates unknown_count!
    // Using `BranchSplit` where `false_guard` is `auth.session_valid == true`!
    // Check that!
    //   - `member`: `auth.role == "member"` (and `app.demo_mode == false`, `auth.session_valid == true`)
    //   - `else` carries `auth.session_valid == true` (already true, consistent with both `owner` and `none`!)
    //     - `then`: `auth.role == "none"` -> REJECTED!
    //     - `else`: `auth.role == "owner"` -> full owner cascade delete!
    // Every branch has an exact, clean, non-contradictory `auth.role` value AND zero UNKNOWN_CONDITION!
    let inner_owner_or_none = IrStmt::BranchSplit {
        then_guard: ConditionGuard {
            predicate: "auth.role".into(),
            value: json!("none"),
            evidence: none_ev.clone(),
            raw_expr: Some("ownerId !== userId && !memberHasAccess".into()),
        },
        else_guard: ConditionGuard {
            predicate: "auth.role".into(),
            value: json!("owner"),
            evidence: none_ev.clone(),
            raw_expr: Some("ownerId === userId".into()),
        },
        then_body: none_stmts,
        else_body: owner_stmts,
    };

    out.push(IrStmt::BranchSplit {
        then_guard: ConditionGuard {
            predicate: "auth.role".into(),
            value: json!("member"),
            evidence: member_ev.clone(),
            raw_expr: Some("ownerId !== userId && memberHasAccess".into()),
        },
        else_guard: ConditionGuard {
            predicate: "auth.session_valid".into(),
            value: json!(true),
            evidence: member_ev,
            raw_expr: Some("not a non-owner member".into()),
        },
        then_body: member_stmts,
        else_body: vec![inner_owner_or_none],
    });

    Some(out)
}

// ============================================================================
// Sink collection (Prisma, FS, Search Index, Deferred re-index)
// ============================================================================

#[derive(Debug, Default)]
struct CollectedSinks {
    always_effects: Vec<Effect>,
    optional_search_effects: Vec<Effect>,
    search_guard_ev: Option<String>,
}

impl CollectedSinks {
    fn to_effects(&self) -> Vec<Effect> {
        let mut out = self.always_effects.clone();
        out.extend(self.optional_search_effects.clone());
        out
    }

    fn into_ir_stmts(self) -> Vec<IrStmt> {
        let mut out: Vec<IrStmt> = self.always_effects.into_iter().map(IrStmt::Emit).collect();
        if !self.optional_search_effects.is_empty() {
            let ev = self
                .search_guard_ev
                .or_else(|| {
                    self.optional_search_effects
                        .first()
                        .and_then(|e| e.evidence.first().cloned())
                })
                .unwrap_or_default();
            out.push(IrStmt::BranchSplit {
                then_guard: ConditionGuard {
                    predicate: "app.search_configured".into(),
                    value: json!(true),
                    evidence: ev.clone(),
                    raw_expr: Some("meiliClient configured".into()),
                },
                else_guard: ConditionGuard {
                    predicate: "app.search_configured".into(),
                    value: json!(false),
                    evidence: ev,
                    raw_expr: Some("meiliClient unconfigured".into()),
                },
                then_body: self
                    .optional_search_effects
                    .into_iter()
                    .map(IrStmt::Emit)
                    .collect(),
                else_body: vec![],
            });
        }
        out
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_sinks_from_stmt<'a>(
    stmt: &'a Statement<'a>,
    lines: &LineIndex,
    local_fns: &BTreeMap<String, &'a FunctionBody<'a>>,
    schema: &PrismaSchema,
    in_tx: bool,
    in_optional_chain: bool,
    visited_fns: &mut BTreeSet<String>,
    out: &mut CollectedSinks,
) {
    match stmt {
        Statement::ExpressionStatement(es) => {
            collect_sinks_from_expr(
                &es.expression,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
        }
        Statement::VariableDeclaration(vd) => {
            for decl in &vd.declarations {
                if let Some(init) = &decl.init {
                    collect_sinks_from_expr(
                        init,
                        lines,
                        local_fns,
                        schema,
                        in_tx,
                        in_optional_chain,
                        visited_fns,
                        out,
                    );
                }
            }
        }
        Statement::ReturnStatement(ret) => {
            if let Some(arg) = &ret.argument {
                collect_sinks_from_expr(
                    arg,
                    lines,
                    local_fns,
                    schema,
                    in_tx,
                    in_optional_chain,
                    visited_fns,
                    out,
                );
            }
        }
        Statement::BlockStatement(b) => {
            for s in &b.body {
                collect_sinks_from_stmt(
                    s,
                    lines,
                    local_fns,
                    schema,
                    in_tx,
                    in_optional_chain,
                    visited_fns,
                    out,
                );
            }
        }
        Statement::IfStatement(ifs) => {
            collect_sinks_from_stmt(
                &ifs.consequent,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
            if let Some(alt) = &ifs.alternate {
                collect_sinks_from_stmt(
                    alt,
                    lines,
                    local_fns,
                    schema,
                    in_tx,
                    in_optional_chain,
                    visited_fns,
                    out,
                );
            }
        }
        Statement::ForOfStatement(f) => {
            collect_sinks_from_stmt(
                &f.body,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
        }
        Statement::ForInStatement(f) => {
            collect_sinks_from_stmt(
                &f.body,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
        }
        Statement::ForStatement(f) => {
            collect_sinks_from_stmt(
                &f.body,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
        }
        Statement::WhileStatement(w) => {
            collect_sinks_from_stmt(
                &w.body,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
        }
        Statement::TryStatement(t) => {
            for s in &t.block.body {
                collect_sinks_from_stmt(
                    s,
                    lines,
                    local_fns,
                    schema,
                    in_tx,
                    in_optional_chain,
                    visited_fns,
                    out,
                );
            }
        }
        Statement::SwitchStatement(sw) => {
            for case in &sw.cases {
                for s in &case.consequent {
                    collect_sinks_from_stmt(
                        s,
                        lines,
                        local_fns,
                        schema,
                        in_tx,
                        in_optional_chain,
                        visited_fns,
                        out,
                    );
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_sinks_from_expr<'a>(
    expr: &'a Expression<'a>,
    lines: &LineIndex,
    local_fns: &BTreeMap<String, &'a FunctionBody<'a>>,
    schema: &PrismaSchema,
    in_tx: bool,
    in_optional_chain: bool,
    visited_fns: &mut BTreeSet<String>,
    out: &mut CollectedSinks,
) {
    match unwrap_parens_and_await(expr) {
        Expression::ChainExpression(ch) => {
            if let ChainElement::CallExpression(call) = &ch.expression {
                collect_sinks_from_call(
                    call,
                    lines,
                    local_fns,
                    schema,
                    in_tx,
                    true,
                    visited_fns,
                    out,
                );
            }
        }
        Expression::CallExpression(call) => {
            collect_sinks_from_call(
                call,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
        }
        Expression::ArrayExpression(arr) => {
            for elem in &arr.elements {
                if let Some(e) = elem.as_expression() {
                    collect_sinks_from_expr(
                        e,
                        lines,
                        local_fns,
                        schema,
                        in_tx,
                        in_optional_chain,
                        visited_fns,
                        out,
                    );
                }
            }
        }
        Expression::ConditionalExpression(cond) => {
            collect_sinks_from_expr(
                &cond.consequent,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
            collect_sinks_from_expr(
                &cond.alternate,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
        }
        Expression::LogicalExpression(log) => {
            collect_sinks_from_expr(
                &log.left,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
            collect_sinks_from_expr(
                &log.right,
                lines,
                local_fns,
                schema,
                in_tx,
                in_optional_chain,
                visited_fns,
                out,
            );
        }
        Expression::SequenceExpression(seq) => {
            for e in &seq.expressions {
                collect_sinks_from_expr(
                    e,
                    lines,
                    local_fns,
                    schema,
                    in_tx,
                    in_optional_chain,
                    visited_fns,
                    out,
                );
            }
        }
        Expression::ArrowFunctionExpression(f) => {
            for s in &f.body.statements {
                collect_sinks_from_stmt(
                    s,
                    lines,
                    local_fns,
                    schema,
                    in_tx,
                    in_optional_chain,
                    visited_fns,
                    out,
                );
            }
        }
        Expression::FunctionExpression(f) => {
            if let Some(body) = &f.body {
                for s in &body.statements {
                    collect_sinks_from_stmt(
                        s,
                        lines,
                        local_fns,
                        schema,
                        in_tx,
                        in_optional_chain,
                        visited_fns,
                        out,
                    );
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_sinks_from_call<'a>(
    call: &'a CallExpression<'a>,
    lines: &LineIndex,
    local_fns: &BTreeMap<String, &'a FunctionBody<'a>>,
    schema: &PrismaSchema,
    in_tx: bool,
    in_optional_chain: bool,
    visited_fns: &mut BTreeSet<String>,
    out: &mut CollectedSinks,
) {
    let ev = lines.ev(call.span);
    let parts = callee_chain_parts(&call.callee);

    // 1. Detect `prisma.$transaction(async () => { ... })`
    if parts.len() == 2 && parts[1] == "$transaction" && (parts[0] == "prisma" || parts[0] == "tx")
    {
        if let Some(arg) = call.arguments.first().and_then(|a| a.as_expression()) {
            collect_sinks_from_expr(arg, lines, local_fns, schema, true, false, visited_fns, out);
        }
        return;
    }

    // 2. Detect Prisma CRUD calls: `(prisma|tx).<model>.(delete|deleteMany|create|createMany|update|updateMany|upsert)`
    if parts.len() == 3 && (parts[0] == "prisma" || parts[0] == "tx") {
        let model = &parts[1];
        let method = parts[2].as_str();
        let (op, scope, rev) = match method {
            "delete" => (Some(EffectOp::Delete), Scope::Single, Reversibility::No),
            "deleteMany" => (Some(EffectOp::Delete), Scope::Collection, Reversibility::No),
            "create" => (Some(EffectOp::Create), Scope::Single, Reversibility::Yes),
            "createMany" => (
                Some(EffectOp::Create),
                Scope::Collection,
                Reversibility::Yes,
            ),
            "update" | "upsert" => (Some(EffectOp::Update), Scope::Single, Reversibility::Yes),
            "updateMany" => (
                Some(EffectOp::Update),
                Scope::Collection,
                Reversibility::Yes,
            ),
            _ => (None, Scope::Unknown, Reversibility::Unknown),
        };
        if let Some(op) = op {
            let model_camel = to_camel_case(model);
            let target = format!("db:prisma/{model_camel}/:id");
            let atomicity = if in_tx {
                Some(Atomicity::Atomic)
            } else {
                None
            };
            out.always_effects.push(Effect {
                op,
                target,
                reversible: rev,
                timing: Timing {
                    when: TimingPhase::Immediate,
                    delay: None,
                    cancellable_by: None,
                    atomicity,
                    on_cancel: None,
                },
                evidence: vec![ev.clone()],
                scope,
                detail: Some(format!("prisma.{model}.{method}")),
                expires: None,
            });

            // Expand Prisma `onDelete: Cascade` edges on delete / deleteMany
            if op == EffectOp::Delete {
                out.always_effects
                    .extend(schema.expand_cascades(&model_camel));
            }

            // Detect deferred search re-indexing (`indexVersion: null` / `indexStatus` in update data)
            if op == EffectOp::Update
                && let Some(arg) = call.arguments.first().and_then(|a| a.as_expression())
                && lines.snippet(arg.span()).contains("indexVersion: null")
            {
                out.always_effects.push(Effect {
                    op: EffectOp::Invalidate,
                    target: "db:search_index/links".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing {
                        when: TimingPhase::Deferred,
                        delay: Some("background worker re-indexing".into()),
                        cancellable_by: None,
                        atomicity: None,
                        on_cancel: None,
                    },
                    evidence: vec![ev.clone()],
                    scope: Scope::Collection,
                    detail: Some("links marked for deferred search re-indexing (indexVersion: null)".into()),
                    expires: None,
                });
            }
            return;
        }
    }

    // 3. Detect filesystem deletion calls: `removeFolder`, `removeFile`, `removeFiles`, `fs.rm`, `fs.rmdirSync`, `fs.unlink`
    let is_fs_delete = matches!(
        parts.last().map(String::as_str),
        Some("removeFolder" | "removeFile" | "removeFiles" | "rm" | "rmSync" | "rmdirSync" | "unlink" | "unlinkSync")
    );
    if is_fs_delete {
        let target = extract_fs_target(call, lines);
        out.always_effects.push(Effect {
            op: EffectOp::Delete,
            target,
            reversible: Reversibility::No,
            timing: Timing {
                when: TimingPhase::Immediate,
                delay: None,
                cancellable_by: None,
                atomicity: if in_tx {
                    Some(Atomicity::NonTransactionalSideEffect)
                } else {
                    None
                },
                on_cancel: None,
            },
            evidence: vec![ev],
            scope: if parts.last().map(String::as_str) == Some("removeFolder") {
                Scope::Collection
            } else {
                Scope::Single
            },
            detail: Some(if in_tx {
                "filesystem delete inside DB transaction (cannot roll back on DB failure)".into()
            } else {
                "filesystem delete".into()
            }),
            expires: None,
        });
        return;
    }

    // 4. Detect search index calls: `meiliClient?.index("links").deleteDocuments(...)` / `updateDocuments` / `addToSearch`
    let joined = parts.join(".");
    let is_search_call = joined.contains("meiliClient")
        || joined.contains("meilisearch")
        || joined.contains("searchIndex")
        || matches!(
            parts.last().map(String::as_str),
            Some("deleteDocuments" | "deleteDocument" | "updateDocuments" | "addDocuments" | "addToSearch")
        );
    if is_search_call {
        let last = parts.last().map(String::as_str).unwrap_or("");
        let op = if last.contains("delete") {
            EffectOp::Delete
        } else {
            EffectOp::Update
        };
        let eff = Effect {
            op,
            target: "db:search_index/links".into(),
            reversible: if op == EffectOp::Delete {
                Reversibility::No
            } else {
                Reversibility::Yes
            },
            timing: Timing {
                when: TimingPhase::Immediate,
                delay: None,
                cancellable_by: None,
                atomicity: if in_tx {
                    Some(Atomicity::NonTransactionalSideEffect)
                } else {
                    None
                },
                on_cancel: None,
            },
            evidence: vec![ev.clone()],
            scope: Scope::Collection,
            detail: Some(if in_optional_chain {
                "search index write/delete if search backend (Meilisearch) is configured".into()
            } else {
                "search index write/delete".into()
            }),
            expires: None,
        };
        if in_optional_chain {
            out.search_guard_ev.get_or_insert(ev);
            out.optional_search_effects.push(eff);
        } else {
            out.always_effects.push(eff);
        }
        return;
    }

    // 5. Follow local helper function calls (cycle-safe, e.g. deleteSubCollections, removeFromOrders)
    if let Some(callee_name) = ident_name(&call.callee)
        && let Some(helper_body) = local_fns.get(callee_name)
        && visited_fns.insert(callee_name.to_string())
    {
        for s in &helper_body.statements {
            collect_sinks_from_stmt(
                s,
                lines,
                local_fns,
                schema,
                in_tx,
                false,
                visited_fns,
                out,
            );
        }
    }

    // 6. Recurse into arguments (e.g. `Promise.all([...])`, `.map(async () => { ... })`, `.catch(...)`)
    // Also recurse into receiver expression for chained calls like `prisma.$transaction(...).catch(...)`
    if let Expression::StaticMemberExpression(m) = &call.callee {
        collect_sinks_from_expr(
            &m.object,
            lines,
            local_fns,
            schema,
            in_tx,
            in_optional_chain,
            visited_fns,
            out,
        );
    }
    for arg in &call.arguments {
        if let Some(e) = arg.as_expression() {
            collect_sinks_from_expr(
                e,
                lines,
                local_fns,
                schema,
                in_tx,
                false,
                visited_fns,
                out,
            );
        }
    }
}

fn extract_fs_target(call: &CallExpression<'_>, lines: &LineIndex) -> String {
    if let Some(first) = call.arguments.first().and_then(|a| a.as_expression()) {
        let raw = lines.snippet(first.span());
        if raw.contains("archives/preview/") {
            return "fs:archives/preview/:collectionId".into();
        }
        if raw.contains("archives/") {
            return "fs:archives/:collectionId".into();
        }
        if raw.contains("uploads/avatar/") {
            return "fs:uploads/avatar/:userId".into();
        }
    }
    "fs:archives/:target".into()
}

// ============================================================================
// Modal TSX component lowering
// ============================================================================

fn lower_modal_components(
    repo_root: &Path,
    router_hooks: &BTreeMap<String, RouterHookInfo>,
    route_stmts: &BTreeMap<(String, String), Vec<IrStmt>>,
    ir: &mut IrProgram,
) {
    let modal_dir = repo_root.join("apps/web/components/ModalContent");
    if !modal_dir.is_dir() {
        return;
    }

    for file in collect_ts_files(&modal_dir) {
        let Some(stem) = file.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !stem.contains("Modal") {
            continue;
        }
        let rel = rel_unix(repo_root, &file);
        let Ok(src) = fs::read_to_string(&file) else {
            continue;
        };
        let lines = LineIndex::new(&rel, src);
        let alloc = Allocator::default();
        let prog = Parser::new(&alloc, &lines.source, SourceType::tsx())
            .parse()
            .program;

        // Map local mutation variable names -> RouterHookInfo
        // e.g. `const deleteCollection = useDeleteCollection(...)`
        let module_state = collect_module_state_vars(&prog);
        let mut local_hooks: BTreeMap<String, &RouterHookInfo> = BTreeMap::new();
        let Some((comp_body, _)) = find_default_export_body(&prog) else {
            continue;
        };
        for stmt in &comp_body.statements {
            if let Statement::VariableDeclaration(vd) = stmt {
                for decl in &vd.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &decl.id
                        && let Some(init) = &decl.init
                        && let Expression::CallExpression(call) = unwrap_parens_and_await(init)
                        && let Some(hook_name) = ident_name(&call.callee)
                        && let Some(hook_info) = router_hooks.get(hook_name)
                    {
                        local_hooks.insert(id.name.as_str().to_string(), hook_info);
                    }
                }
            }
        }

        // Find `submit` function body inside component
        let mut submit_body = None;
        let mut submit_span = None;
        let mut submit_is_async = false;
        for stmt in &comp_body.statements {
            match stmt {
                Statement::VariableDeclaration(vd) => {
                    for decl in &vd.declarations {
                        if let BindingPattern::BindingIdentifier(id) = &decl.id
                            && (id.name.as_str() == "submit" || id.name.as_str() == "handleSubmit")
                            && let Some(init) = &decl.init
                            && let Some(fb) = fn_body_of(init)
                        {
                            submit_body = Some(fb);
                            submit_span = Some(decl.span);
                            submit_is_async = fn_is_async(init);
                        }
                    }
                }
                Statement::FunctionDeclaration(fd) => {
                    if let Some(id) = &fd.id
                        && (id.name.as_str() == "submit" || id.name.as_str() == "handleSubmit")
                        && let Some(fb) = &fd.body
                    {
                        submit_body = Some(fb.as_ref());
                        submit_span = Some(fd.span);
                        submit_is_async = fd.r#async;
                    }
                }
                _ => {}
            }
        }
        let (Some(submit_body), Some(submit_span)) = (submit_body, submit_span) else {
            continue;
        };

        // Find which mutation hook or direct fetch("/api/v1/...") `submit` triggers
        let mut matched_hook: Option<&RouterHookInfo> = None;
        let mut direct_fetch: Option<(String, String)> = None;
        let mut is_mutation_awaited = false;
        let mut ui_effects = Vec::new();

        walk_statements_for_exprs(&submit_body.statements, &mut |expr| {
            if let Expression::AwaitExpression(aw) = expr
                && let Expression::CallExpression(call) = &aw.argument
                && let Some(obj_name) = call_object_name(call)
                && local_hooks.contains_key(obj_name)
            {
                is_mutation_awaited = true;
            }
            if let Expression::CallExpression(call) = expr {
                let parts = callee_chain_parts(&call.callee);
                if parts.len() == 2
                    && (parts[1] == "mutateAsync" || parts[1] == "mutate")
                    && let Some(info) = local_hooks.get(&parts[0])
                {
                    matched_hook = Some(*info);
                } else if parts == ["onClose"] {
                    ui_effects.push((
                        EffectOp::StateChange,
                        "ui:modal".to_string(),
                        "closes modal".to_string(),
                        lines.ev(call.span),
                    ));
                } else if parts == ["router", "push"] {
                    let dest = call
                        .arguments
                        .first()
                        .and_then(|a| a.as_expression())
                        .and_then(lit_str)
                        .unwrap_or("/next");
                    ui_effects.push((
                        EffectOp::StateChange,
                        format!("ui:route{dest}"),
                        format!("navigates to {dest}"),
                        lines.ev(call.span),
                    ));
                } else if parts == ["signOut"] {
                    ui_effects.push((
                        EffectOp::StateChange,
                        "auth:session".to_string(),
                        "signs out user session".to_string(),
                        lines.ev(call.span),
                    ));
                }
            }
        });

        let mut fetch_calls = Vec::new();
        collect_fetch_calls_in_stmts(&submit_body.statements, &lines, &mut fetch_calls);
        if let Some((u, m)) = fetch_calls.into_iter().next() {
            direct_fetch = Some((normalize_api_url(&u), m));
        }

        let (method, route_path, hook_opt, hook_inv, hook_ev) = if let Some(h) = matched_hook {
            (
                h.method.clone(),
                h.route_path.clone(),
                h.optimistic_effects.clone(),
                h.invalidate_effects.clone(),
                Some(h.evidence.clone()),
            )
        } else if let Some((rp, m)) = direct_fetch {
            (m, rp, Vec::new(), Vec::new(), None)
        } else {
            continue;
        };

        // Match route to lowered API route statements
        let Some(backend_stmts) = route_stmts.get(&(method.clone(), route_path.clone())) else {
            continue;
        };

        let mut stmts = Vec::new();
        let is_optimistic = !hook_opt.is_empty() || !is_mutation_awaited;
        let phase = if is_optimistic {
            TimingPhase::Optimistic
        } else {
            TimingPhase::Immediate
        };

        for (op, target, detail, ev) in ui_effects {
            stmts.push(IrStmt::Emit(Effect {
                op,
                target,
                reversible: Reversibility::Yes,
                timing: Timing {
                    when: phase,
                    delay: None,
                    cancellable_by: None,
                    atomicity: None,
                    on_cancel: None,
                },
                evidence: vec![ev],
                scope: Scope::Session,
                detail: Some(detail),
                expires: None,
            }));
        }
        for eff in hook_opt {
            stmts.push(IrStmt::Emit(eff));
        }
        append_module_state_effects(
            &rel,
            &module_state,
            &submit_body.statements,
            &lines,
            &mut stmts,
        );
        if submit_is_async {
            append_optimistic_fetch_no_catch(
                &rel,
                &format!("{stem}_submit"),
                &submit_body.statements,
                &module_state,
                &lines,
                &mut stmts,
            );
        }
        stmts.extend(backend_stmts.clone());
        if !hook_inv.is_empty() {
            let inv_stmts: Vec<IrStmt> = hook_inv.into_iter().map(IrStmt::Emit).collect();
            append_on_success(&mut stmts, &inv_stmts);
        }

        let action_id = format!("ui.{stem}.submit");
        let mut evidence = vec![lines.ev(submit_span)];
        if let Some(hev) = hook_ev {
            evidence.push(hev);
        }

        ir.entries.insert(
            action_id.clone(),
            IrEntry {
                action: action_id.clone(),
                handler_name: action_id.clone(),
                triggers: vec![Trigger {
                    surface: Surface::Ui,
                    selector: format!("{stem}.submit"),
                    event: "submit".into(),
                    evidence,
                    role: Some("button".into()),
                    label: Some(stem.to_string()),
                    context: Some(format!("Modal calling {method} {route_path}")),
                }],
            },
        );
        ir.functions.insert(action_id, stmts);
    }
}

// ============================================================================
// AST & path helpers
// ============================================================================

fn parse_imports(repo_root: &Path, from_rel: &str, prog: &Program<'_>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let from_dir = Path::new(from_rel).parent().unwrap_or(Path::new(""));

    for stmt in &prog.body {
        let Statement::ImportDeclaration(imp) = stmt else {
            continue;
        };
        let src = imp.source.value.as_str();
        let Some(resolved) = resolve_ts_import(repo_root, from_dir, src) else {
            continue;
        };
        let Some(specifiers) = &imp.specifiers else {
            continue;
        };
        for spec in specifiers {
            match spec {
                ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                    map.insert(d.local.name.as_str().to_string(), resolved.clone());
                }
                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                    map.insert(s.local.name.as_str().to_string(), resolved.clone());
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => {}
            }
        }
    }
    map
}

fn resolve_ts_import(repo_root: &Path, from_dir: &Path, specifier: &str) -> Option<String> {
    let base = if let Some(rest) = specifier.strip_prefix("@/") {
        repo_root.join("apps/web").join(rest)
    } else if specifier.starts_with("./") || specifier.starts_with("../") {
        repo_root.join(from_dir).join(specifier)
    } else {
        return None;
    };

    for candidate in [
        base.clone(),
        base.with_extension("ts"),
        base.with_extension("tsx"),
        base.join("index.ts"),
        base.join("index.tsx"),
    ] {
        if candidate.is_file() {
            return Some(rel_unix(repo_root, &candidate));
        }
    }
    None
}

fn find_default_export_body<'a>(
    prog: &'a Program<'a>,
) -> Option<(&'a FunctionBody<'a>, oxc_span::Span)> {
    for stmt in &prog.body {
        if let Statement::ExportDefaultDeclaration(exp) = stmt {
            match &exp.declaration {
                oxc_ast::ast::ExportDefaultDeclarationKind::FunctionDeclaration(fd) => {
                    if let Some(body) = &fd.body {
                        return Some((body.as_ref(), fd.span));
                    }
                }
                _ => {
                    if let Some(expr) = exp.declaration.as_expression()
                        && let Some(body) = fn_body_of(expr)
                    {
                        return Some((body, expr.span()));
                    }
                }
            }
        }
    }
    None
}

fn index_all_functions<'a>(prog: &'a Program<'a>) -> BTreeMap<String, &'a FunctionBody<'a>> {
    let mut map = BTreeMap::new();
    for stmt in &prog.body {
        match stmt {
            Statement::FunctionDeclaration(fd) => {
                if let (Some(id), Some(body)) = (&fd.id, &fd.body) {
                    map.insert(id.name.as_str().to_string(), body.as_ref());
                }
            }
            Statement::ExportDefaultDeclaration(exp) => {
                if let oxc_ast::ast::ExportDefaultDeclarationKind::FunctionDeclaration(fd) =
                    &exp.declaration
                    && let (Some(id), Some(body)) = (&fd.id, &fd.body)
                {
                    map.insert(id.name.as_str().to_string(), body.as_ref());
                }
            }
            Statement::VariableDeclaration(vd) => {
                for decl in &vd.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &decl.id
                        && let Some(init) = &decl.init
                        && let Some(body) = fn_body_of(init)
                    {
                        map.insert(id.name.as_str().to_string(), body);
                    }
                }
            }
            _ => {}
        }
    }
    map
}

fn collect_method_if_chain<'a>(
    stmt: &'a Statement<'a>,
    out: &mut Vec<(String, Vec<&'a Statement<'a>>, oxc_span::Span)>,
) {
    let Statement::IfStatement(ifs) = stmt else {
        return;
    };
    if let Some(method) = extract_req_method_eq(&ifs.test) {
        out.push((method, collect_stmt_list(&ifs.consequent), ifs.span));
        if let Some(alt) = &ifs.alternate {
            collect_method_if_chain(alt, out);
        }
    }
}

fn extract_req_method_eq(expr: &Expression<'_>) -> Option<String> {
    let Expression::BinaryExpression(bin) = unwrap_parens_and_await(expr) else {
        return None;
    };
    if !matches!(
        bin.operator,
        BinaryOperator::StrictEquality | BinaryOperator::Equality
    ) {
        return None;
    }
    let left_is_method = is_req_method_expr(&bin.left);
    let right_is_method = is_req_method_expr(&bin.right);
    if left_is_method {
        lit_str(&bin.right).map(|s| s.to_ascii_uppercase())
    } else if right_is_method {
        lit_str(&bin.left).map(|s| s.to_ascii_uppercase())
    } else {
        None
    }
}

fn is_req_method_expr(expr: &Expression<'_>) -> bool {
    let Expression::StaticMemberExpression(m) = unwrap_parens_and_await(expr) else {
        return false;
    };
    m.property.name.as_str() == "method" && ident_name(&m.object) == Some("req")
}

fn stmt_calls_auth_check(stmt: &Statement<'_>, lines: &LineIndex) -> Option<String> {
    let mut found = None;
    walk_stmt_for_exprs(stmt, &mut |expr| {
        if found.is_none()
            && let Expression::CallExpression(call) = expr
            && matches!(ident_name(&call.callee), Some("verifyUser" | "verifyToken"))
        {
            found = Some(lines.ev(call.span));
        }
    });
    found
}

fn find_demo_guard_in_stmts(stmts: &[&Statement<'_>], lines: &LineIndex) -> Option<String> {
    for stmt in stmts {
        if let Statement::IfStatement(ifs) = stmt {
            let test_src = lines.snippet(ifs.test.span());
            if test_src.contains("NEXT_PUBLIC_DEMO") || test_src.contains("DEMO_MODE") {
                return Some(lines.ev(ifs.span));
            }
        }
    }
    None
}

fn stmt_is_reject_return(stmt: &Statement<'_>, lines: &LineIndex) -> bool {
    let s = lines.snippet(stmt.span());
    s.contains("return") && (s.contains("401") || s.contains("403") || s.contains("400") || s.contains("not accessible") || s.contains("Permission denied"))
}

fn collect_stmt_list<'a>(stmt: &'a Statement<'a>) -> Vec<&'a Statement<'a>> {
    match stmt {
        Statement::BlockStatement(b) => b.body.iter().collect(),
        other => vec![other],
    }
}

fn stmts_have_effect(stmts: &[IrStmt]) -> bool {
    for s in stmts {
        match s {
            IrStmt::Emit(_) | IrStmt::TryMutation { .. } | IrStmt::Call { .. } => return true,
            IrStmt::BranchSplit {
                then_body,
                else_body,
                ..
            } => {
                if stmts_have_effect(then_body) || stmts_have_effect(else_body) {
                    return true;
                }
            }
            IrStmt::GuardReturn { before_return, .. } => {
                if stmts_have_effect(before_return) {
                    return true;
                }
            }
        }
    }
    false
}

/// Append `onSuccess` effects only to non-rejected arms of an IR statement list.
fn append_on_success(stmts: &mut Vec<IrStmt>, extras: &[IrStmt]) {
    if let Some(last) = stmts.last_mut()
        && let IrStmt::BranchSplit {
            then_body,
            else_body,
            ..
        } = last
    {
        append_on_success(then_body, extras);
        append_on_success(else_body, extras);
        return;
    }
    let is_rejected = stmts
        .iter()
        .any(|s| matches!(s, IrStmt::Emit(e) if e.op == EffectOp::Rejected));
    if !is_rejected {
        stmts.extend_from_slice(extras);
    }
}

fn fn_body_of<'a>(expr: &'a Expression<'a>) -> Option<&'a FunctionBody<'a>> {
    match unwrap_parens_and_await(expr) {
        Expression::ArrowFunctionExpression(f) => Some(f.body.as_ref()),
        Expression::FunctionExpression(f) => f.body.as_deref(),
        _ => None,
    }
}

fn fn_is_async(expr: &Expression<'_>) -> bool {
    match unwrap_parens_and_await(expr) {
        Expression::ArrowFunctionExpression(f) => f.r#async,
        Expression::FunctionExpression(f) => f.r#async,
        _ => false,
    }
}

fn prop_key_name<'a>(key: &'a PropertyKey<'a>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StringLiteral(s) => Some(s.value.as_str().to_string()),
        _ => None,
    }
}

fn callee_chain_parts(expr: &Expression<'_>) -> Vec<String> {
    let mut parts = Vec::new();
    collect_chain_parts(expr, &mut parts);
    parts
}

fn collect_chain_parts(expr: &Expression<'_>, out: &mut Vec<String>) {
    match unwrap_parens_and_await(expr) {
        Expression::Identifier(id) => out.push(id.name.as_str().to_string()),
        Expression::StaticMemberExpression(m) => {
            collect_chain_parts(&m.object, out);
            out.push(m.property.name.as_str().to_string());
        }
        Expression::ChainExpression(ch) => {
            if let Some(m) = ch.expression.as_member_expression() {
                collect_chain_parts(m.object(), out);
                if let Some(name) = m.static_property_name() {
                    out.push(name.to_string());
                }
            } else if let ChainElement::CallExpression(c) = &ch.expression {
                collect_chain_parts(&c.callee, out);
            }
        }
        Expression::CallExpression(c) => {
            collect_chain_parts(&c.callee, out);
        }
        _ => {}
    }
}

fn call_member_name(call: &CallExpression<'_>) -> Option<String> {
    callee_chain_parts(&call.callee).into_iter().last()
}

fn call_object_name<'a>(call: &'a CallExpression<'a>) -> Option<&'a str> {
    match unwrap_parens_and_await(&call.callee) {
        Expression::StaticMemberExpression(m) => ident_name(&m.object),
        _ => None,
    }
}

fn walk_statements_for_exprs<'a>(stmts: &'a [Statement<'a>], f: &mut impl FnMut(&'a Expression<'a>)) {
    for stmt in stmts {
        walk_stmt_for_exprs(stmt, f);
    }
}

fn walk_stmt_for_exprs<'a>(stmt: &'a Statement<'a>, f: &mut impl FnMut(&'a Expression<'a>)) {
    match stmt {
        Statement::ExpressionStatement(es) => walk_expr(&es.expression, f),
        Statement::ReturnStatement(ret) => {
            if let Some(arg) = &ret.argument {
                walk_expr(arg, f);
            }
        }
        Statement::VariableDeclaration(vd) => {
            for decl in &vd.declarations {
                if let Some(init) = &decl.init {
                    walk_expr(init, f);
                }
            }
        }
        Statement::BlockStatement(b) => walk_statements_for_exprs(&b.body, f),
        Statement::IfStatement(ifs) => {
            walk_expr(&ifs.test, f);
            walk_stmt_for_exprs(&ifs.consequent, f);
            if let Some(alt) = &ifs.alternate {
                walk_stmt_for_exprs(alt, f);
            }
        }
        Statement::ForOfStatement(fo) => walk_stmt_for_exprs(&fo.body, f),
        Statement::ForInStatement(fi) => walk_stmt_for_exprs(&fi.body, f),
        Statement::ForStatement(fs_) => walk_stmt_for_exprs(&fs_.body, f),
        Statement::WhileStatement(w) => walk_stmt_for_exprs(&w.body, f),
        Statement::TryStatement(t) => {
            walk_statements_for_exprs(&t.block.body, f);
            if let Some(h) = &t.handler {
                walk_statements_for_exprs(&h.body.body, f);
            }
        }
        Statement::SwitchStatement(sw) => {
            for case in &sw.cases {
                walk_statements_for_exprs(&case.consequent, f);
            }
        }
        _ => {}
    }
}

fn walk_expr<'a>(expr: &'a Expression<'a>, f: &mut impl FnMut(&'a Expression<'a>)) {
    f(expr);
    match expr {
        Expression::ParenthesizedExpression(p) => walk_expr(&p.expression, f),
        Expression::AwaitExpression(a) => walk_expr(&a.argument, f),
        Expression::UnaryExpression(u) => {
            if u.operator != UnaryOperator::Void {
                walk_expr(&u.argument, f);
            }
        }
        Expression::BinaryExpression(b) => {
            walk_expr(&b.left, f);
            walk_expr(&b.right, f);
        }
        Expression::LogicalExpression(l) => {
            if matches!(l.operator, LogicalOperator::And | LogicalOperator::Or | LogicalOperator::Coalesce) {
                walk_expr(&l.left, f);
                walk_expr(&l.right, f);
            }
        }
        Expression::ConditionalExpression(c) => {
            walk_expr(&c.test, f);
            walk_expr(&c.consequent, f);
            walk_expr(&c.alternate, f);
        }
        Expression::CallExpression(c) => {
            walk_expr(&c.callee, f);
            for arg in &c.arguments {
                match arg {
                    Argument::SpreadElement(s) => walk_expr(&s.argument, f),
                    _ => {
                        if let Some(e) = arg.as_expression() {
                            walk_expr(e, f);
                        }
                    }
                }
            }
        }
        Expression::ChainExpression(ch) => match &ch.expression {
            ChainElement::CallExpression(c) => {
                walk_expr(&c.callee, f);
                for arg in &c.arguments {
                    if let Some(e) = arg.as_expression() {
                        walk_expr(e, f);
                    }
                }
            }
            ChainElement::TSNonNullExpression(n) => walk_expr(&n.expression, f),
            _ => {}
        },
        Expression::StaticMemberExpression(m) => walk_expr(&m.object, f),
        Expression::ArrayExpression(arr) => {
            for elem in &arr.elements {
                if let Some(e) = elem.as_expression() {
                    walk_expr(e, f);
                }
            }
        }
        Expression::ObjectExpression(obj) => {
            for prop in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop {
                    walk_expr(&p.value, f);
                }
            }
        }
        Expression::ArrowFunctionExpression(af) => walk_statements_for_exprs(&af.body.statements, f),
        Expression::FunctionExpression(fe) => {
            if let Some(b) = &fe.body {
                walk_statements_for_exprs(&b.statements, f);
            }
        }
        _ => {}
    }
}

fn collect_ts_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_ts_files_inner(dir, &mut out);
    out.sort();
    out
}

fn collect_ts_files_inner(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_ts_files_inner(&path, out);
        } else if path.is_file() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let is_ts = name.ends_with(".ts") || name.ends_with(".tsx");
            let is_test = name.ends_with(".test.ts")
                || name.ends_with(".test.tsx")
                || name.ends_with(".spec.ts")
                || name.ends_with(".d.ts");
            if is_ts && !is_test {
                out.push(path);
            }
        }
    }
}

fn route_path_from_file(api_root: &Path, file: &Path) -> String {
    let rel = file.strip_prefix(api_root).unwrap_or(file);
    let s = rel.to_string_lossy().replace('\\', "/");
    let stripped = s
        .strip_suffix(".tsx")
        .or_else(|| s.strip_suffix(".ts"))
        .unwrap_or(&s);
    let no_index = stripped
        .strip_suffix("/index")
        .or_else(|| if stripped == "index" { Some("") } else { None })
        .unwrap_or(stripped);
    if no_index.is_empty() {
        "/api".into()
    } else {
        format!("/api/{no_index}")
    }
}

fn route_slug(route_path: &str) -> String {
    route_path
        .trim_start_matches('/')
        .replace('/', "_")
        .replace(['[', ']', '.'], "")
        .replace('-', "_")
}

fn to_camel_case(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => first.to_ascii_lowercase().to_string() + chars.as_str(),
    }
}

fn rel_unix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
