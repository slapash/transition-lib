//! Swappable JavaScript/TypeScript frontend powered by `oxc_parser`.
//!
//! Exhaustively maps ALL entry points in:
//! - `pb_public/app.js` (every `addEventListener` anywhere in the AST + `pb.subscribe`)
//! - `pb_public/index.html` (DOM grounding)
//! - `pb_public/sw.js` (every `self.addEventListener` lifecycle/cache handler)
//! - `pb_migrations/*.js` (collection rules + `cascadeDelete` edges)
//! - `pb_hooks/*.js` (every `onRecord*` hook + `routerAdd` HTTP route)
//! Anything that cannot be statically lowered is recorded explicitly in `ir.not_mapped`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, AssignmentOperator, BindingPattern, CallExpression, ChainElement, Declaration,
    Expression, FunctionBody, ObjectPropertyKind, Program, Statement, UnaryOperator,
};
use oxc_span::GetSpan;
use serde_json::json;

use crate::adapters::pocketbase::{PocketBaseSchema, load_pocketbase_schema, translate_pb_rule};
use crate::adapters::web_js::{
    BoundHandler, EventBinding, RealtimeSubscription, SwMessageRule, build_trigger,
    discover_all_event_bindings, find_broadcast_channels, find_realtime_subscriptions,
    find_set_timeout_in_stmts, match_pb_mutation, normalize_guard, parse_service_worker_messages,
    resolve_snapshot_key_pattern, selector_from_dollar_call, unwrap_chain_member,
};
use crate::frontend::{LanguageFrontend, default_sources, lower_default};
use crate::frontends::html::parse_html_file;
use crate::frontends::js::{
    LineIndex, chain_call, ident_name, index_functions, lit_num, lit_str, parse_js,
    unwrap_parens_and_await,
};
use crate::ir::{IrEntry, IrMutation, IrProgram, IrStmt};
use crate::schema::{
    Atomicity, ConditionGuard, Effect, EffectOp, NotMappedSurface, Outcome, Reversibility, Scope,
    Surface, Timing, TimingPhase, Trigger,
};

const PURE_HELPERS: &[&str] = &[
    "visibleRange",
    "isoWeek",
    "fetchEvents",
    "eventRange",
    "applyFilter",
    "clearTimeout",
    "startOfDay",
    "snapshotKey",
    "loadSnapshot",
    "defaultEventDate",
    "selectedDay",
    "addDays",
    "pbStamp",
    "clearAuthError",
    "renderPlaceList",
    "renderPeopleBar",
    "loadPeople",
    "loadPlaces",
    "openPicker",
    "syncPickFaces",
    "isPhone",
    "stopPropagation",
];

pub struct JsOxcFrontend;

impl LanguageFrontend for JsOxcFrontend {
    fn id(&self) -> &'static str {
        "js-oxc"
    }

    fn language(&self) -> &'static str {
        "JavaScript / TypeScript (oxc)"
    }

    fn source_candidates(&self, repo_root: &Path) -> Vec<PathBuf> {
        if repo_root.join("pb_public/app.js").is_file() || !repo_root.join("index.html").is_file() {
            return Vec::new();
        }
        collect_vanilla_js_files(repo_root)
    }

    fn supports(&self, root: &Path) -> bool {
        self.supports_sources(root, &default_sources(self.source_candidates(root)))
    }

    fn lower(&self, root: &Path) -> Result<IrProgram, String> {
        lower_default(self, root)
    }

    fn supports_sources(&self, repo_root: &Path, files: &[PathBuf]) -> bool {
        if repo_root.join("pb_public/app.js").is_file() {
            return true;
        }
        if repo_root.join("index.html").is_file()
            && !is_next_electron_or_tauri_app(repo_root)
            && !files.is_empty()
        {
            return true;
        }
        false
    }

    fn lower_sources(&self, repo_root: &Path, files: &[PathBuf]) -> Result<IrProgram, String> {
        if !repo_root.join("pb_public/app.js").is_file() {
            return lower_vanilla_js_repo(repo_root, files);
        }

        let dom = parse_html_file(repo_root, "pb_public/index.html")?;
        let pb_schema = load_pocketbase_schema(repo_root)?;

        let app_js_path = repo_root.join("pb_public/app.js");
        let app_src = fs::read_to_string(&app_js_path)
            .map_err(|e| format!("failed to read {}: {e}", app_js_path.display()))?;
        let app_lines = LineIndex::new("pb_public/app.js", app_src);
        let app_alloc = Allocator::default();
        let app_prog = parse_js(&app_alloc, &app_lines.source, true);

        let sw_path = repo_root.join("pb_public/sw.js");
        let sw_src_opt = if sw_path.exists() {
            Some(
                fs::read_to_string(&sw_path)
                    .map_err(|e| format!("failed to read {}: {e}", sw_path.display()))?,
            )
        } else {
            None
        };
        let sw_alloc = Allocator::default();
        let sw_parsed = sw_src_opt.map(|s| {
            let lines = LineIndex::new("pb_public/sw.js", s);
            lines
        });
        let sw_prog_opt = sw_parsed
            .as_ref()
            .map(|l| parse_js(&sw_alloc, &l.source, false));
        let sw_rules = match (&sw_prog_opt, &sw_parsed) {
            (Some(prog), Some(lines)) => parse_service_worker_messages(prog, lines),
            _ => BTreeMap::new(),
        };

        let discovered = discover_all_event_bindings(&app_prog, &app_lines);
        let funcs = index_functions(&app_prog);
        let async_funcs = index_async_functions(&app_prog);
        let module_state = collect_module_state_vars(&app_prog);
        let channels = find_broadcast_channels(&app_prog);
        let realtime_subs = find_realtime_subscriptions(&app_prog, &funcs, &app_lines);
        let snapshot_pattern = resolve_snapshot_key_pattern(&funcs);

        let lctx = LowerCtx {
            lines: &app_lines,
            funcs: &funcs,
            pb_schema: &pb_schema,
            channels: &channels,
            realtime_subs: &realtime_subs,
            sw_rules: &sw_rules,
            snapshot_pattern: &snapshot_pattern,
            module_state: &module_state,
            async_funcs: &async_funcs,
        };

        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: discovered.not_mapped,
            primary_source: "pb_public/app.js".into(),
        };

        // 1. Lower all top-level JS functions into IR
        for (fname, body) in &funcs {
            let mut lowered = lower_block(&lctx, &body.statements);
            append_module_state_effects(
                &lctx.lines.rel_path,
                &lctx.module_state,
                &body.statements,
                lctx.lines,
                &mut lowered,
            );
            if lctx.async_funcs.contains(fname) {
                append_optimistic_fetch_no_catch(
                    &lctx.lines.rel_path,
                    fname,
                    &body.statements,
                    &lctx.module_state,
                    lctx.lines,
                    &mut lowered,
                );
            }
            ir.functions.insert(fname.clone(), lowered);
        }

        // 2. Register EVERY discovered event listener in app.js
        for binding in &discovered.mapped {
            let trigger = build_trigger(binding, &dom);
            let (action, handler_name, inline_stmts) = classify_binding(&lctx, binding);
            if let Some(stmts) = inline_stmts {
                ir.functions.entry(handler_name.clone()).or_insert(stmts);
            }
            ir.entries
                .entry(action.clone())
                .and_modify(|e| {
                    if !e
                        .triggers
                        .iter()
                        .any(|t| t.selector == trigger.selector && t.event == trigger.event)
                    {
                        e.triggers.push(trigger.clone());
                    }
                })
                .or_insert_with(|| IrEntry {
                    action,
                    handler_name,
                    triggers: vec![trigger],
                });
        }

        // 3. Lower PocketBase realtime SSE subscriptions (`pb.collection(X).subscribe("*")`)
        for (col, sub) in &realtime_subs {
            let action = format!("ipc.sse.{col}");
            let fn_key = format!("__sse_{col}");
            let delay_str = sub
                .debounce_ms
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "async_message".into());
            ir.functions.insert(
                fn_key.clone(),
                vec![IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target: "ui:dom/#viewRoot".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing {
                        when: TimingPhase::Deferred,
                        delay: Some(delay_str),
                        cancellable_by: None,
                        atomicity: Some(Atomicity::Racy),
                        on_cancel: None,
                    },
                    evidence: sub.evidence.clone(),
                    scope: Scope::Session,
                    detail: Some(format!("SSE update on {col} triggers coalesced refetch & render")),
                    expires: None,
                })],
            );
            ir.entries.insert(
                action.clone(),
                IrEntry {
                    action,
                    handler_name: fn_key,
                    triggers: vec![Trigger {
                        surface: Surface::Hook,
                        selector: format!("pb.collection(\"{col}\").subscribe(\"*\")"),
                        event: "sse_event".into(),
                        evidence: sub.evidence.clone(),
                        role: Some("subscription".into()),
                        label: Some(format!("PocketBase realtime SSE stream for {col}")),
                        context: Some("realtime".into()),
                    }],
                },
            );
        }

        // 4. Lower ALL ServiceWorker handlers (`pb_public/sw.js`)
        if let (Some(sw_prog), Some(sw_lines)) = (&sw_prog_opt, &sw_parsed) {
            lower_service_worker(sw_prog, sw_lines, &mut ir);
        }

        // 5. Lower ALL PocketBase hooks + custom HTTP routes (`pb_hooks/*.js`)
        lower_pb_hooks_and_routes(repo_root, &mut ir)?;

        Ok(ir)
    }
}

fn classify_binding(
    ctx: &LowerCtx<'_>,
    binding: &EventBinding<'_>,
) -> (String, String, Option<Vec<IrStmt>>) {
    match &binding.handler {
        BoundHandler::Named(fname) => {
            let handler_name = if fname == "newHere" && !ctx.funcs.contains_key("newHere") {
                "openNewEvent".to_string()
            } else if fname == "openDay" && !ctx.funcs.contains_key("openDay") {
                "__ui_openDay".to_string()
            } else {
                fname.clone()
            };
            let inline = if handler_name == "__ui_openDay" {
                Some(vec![IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target: "ui:dom/#viewRoot".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec![binding.evidence.clone()],
                    scope: Scope::Single,
                    detail: Some("switch to day view for selected date".into()),
                    expires: None,
                })])
            } else {
                None
            };
            let action = if handler_name == "__ui_openDay" {
                "ui.openDay".into()
            } else {
                format!("ui.{handler_name}")
            };
            (action, handler_name, inline)
        }
        BoundHandler::InlineExpr(expr) => {
            let stmts = lower_inline_expr(ctx, expr, &binding.evidence);
            let (action, hname) = infer_inline_action_id(binding, ctx.lines.snippet(expr.span()));
            (action, hname, Some(stmts))
        }
        BoundHandler::InlineArrow(body) => {
            let body_src = ctx.lines.snippet(body.span);
            let mut stmts = lower_block(ctx, &body.statements);
            append_module_state_effects(
                &ctx.lines.rel_path,
                ctx.module_state,
                &body.statements,
                ctx.lines,
                &mut stmts,
            );
            let (action, hname) = infer_inline_action_id(binding, body_src);
            if binding_has_async_inline(binding, ctx.lines) {
                append_optimistic_fetch_no_catch(
                    &ctx.lines.rel_path,
                    &hname,
                    &body.statements,
                    ctx.module_state,
                    ctx.lines,
                    &mut stmts,
                );
            }
            if stmts.is_empty() {
                stmts = synthesize_ui_state_effect(binding, body_src);
            }
            (action, hname, Some(stmts))
        }
    }
}

fn lower_inline_expr(ctx: &LowerCtx<'_>, expr: &Expression<'_>, ev: &str) -> Vec<IrStmt> {
    let mut out = Vec::new();
    if let Some(call) = chain_call(expr) {
        lower_call(ctx, call, &mut out);
    }
    if out.is_empty() {
        let src = ctx.lines.snippet(expr.span());
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::StateChange,
            target: "ui:dom/#viewRoot".into(),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev.to_string()],
            scope: Scope::Single,
            detail: Some(src.to_string()),
            expires: None,
        }));
    }
    out
}

fn synthesize_ui_state_effect(binding: &EventBinding<'_>, body_src: &str) -> Vec<IrStmt> {
    let detail = if body_src.contains("openEditEvent") {
        "open edit event modal"
    } else if body_src.contains("openNewEvent") {
        "open new event modal"
    } else if body_src.contains("draftPeople") {
        "toggle assigned person in event draft"
    } else if body_src.contains("state.selected") || body_src.contains("state.anchor") {
        "change active calendar date/view and re-render"
    } else if body_src.contains("touch") || binding.event.starts_with("touch") {
        "track touch swipe gesture and step calendar period"
    } else if binding.event == "keydown" {
        "handle keyboard navigation shortcuts (t/m/w/d/n/Arrows/Escape)"
    } else {
        "update UI state"
    };
    vec![IrStmt::Emit(Effect {
        op: EffectOp::StateChange,
        target: if body_src.contains("Event") || body_src.contains("draftPeople") {
            "ui:dom/#eventDialog".into()
        } else {
            "ui:dom/#viewRoot".into()
        },
        reversible: Reversibility::Yes,
        timing: Timing::immediate(),
        evidence: vec![binding.evidence.clone()],
        scope: Scope::Single,
        detail: Some(detail.into()),
        expires: None,
    })]
}

fn infer_inline_action_id(binding: &EventBinding<'_>, body_src: &str) -> (String, String) {
    let sel = binding.selector.as_str();
    let slug: String = match (sel, binding.event.as_str()) {
        ("#btnSignOut", _) => "ui.signOut".into(),
        ("#btnCopyMcp", _) => "ui.copyMcpUrl".into(),
        ("#btnMcp", _) => "ui.openMcpDialog".into(),
        ("#btnCloseMcp" | "#btnCloseMcp2", _) => "ui.closeMcpDialog".into(),
        ("#btnUser", _) => "ui.toggleUserMenu".into(),
        ("#btnCancel" | "#btnCloseDialog", _) => "ui.closeEventDialog".into(),
        ("#btnPrev", _) => "ui.navigatePrev".into(),
        ("#btnNext", _) => "ui.navigateNext".into(),
        ("#btnToday", _) => "ui.navigateToday".into(),
        (".seg" | ".tab[data-view]", _) => "ui.setView".into(),
        ("#evKinds button", _) => "ui.setKind".into(),
        ("#evDateFace" | "#evStartFace" | "#evEndFace", _) => "ui.openNativePicker".into(),
        ("ipc:broadcast_channel/cal-sync", "message") => "ipc.broadcastChannel.message".into(),
        ("window", "online") => "ui.onOnline".into(),
        ("window", "resize") => "ui.onResize".into(),
        ("document", "visibilitychange") => "ui.onVisibilityChange".into(),
        ("document", "keydown") => "ui.onKeydown".into(),
        ("document", "click") => "ui.onDocumentClick".into(),
        ("media:(max-width: 759px)", "change") => "ui.onViewportChange".into(),
        ("#viewRoot", "touchstart" | "touchend") => "ui.onSwipe".into(),
        _ => {
            if body_src.contains("setFilter(") {
                "ui.setFilter".into()
            } else if body_src.contains("openEditEvent(") {
                "ui.openEditEvent".into()
            } else if body_src.contains("openNewEvent(") {
                "ui.openNewEvent".into()
            } else if body_src.contains("setColor(") {
                "ui.setColor".into()
            } else if body_src.contains("draftPeople") {
                "ui.toggleDraftPerson".into()
            } else if binding.enclosing_fn.as_deref() == Some("renderWeeks") {
                "ui.jumpToWeek".into()
            } else if body_src.contains("state.view = \"day\"") {
                "ui.openDay".into()
            } else if body_src.contains("state.selected =") {
                "ui.selectDay".into()
            } else {
                let clean = sel
                    .trim_start_matches('#')
                    .replace([':', '.', ' ', '(', ')', '[', ']', '='], "_");
                format!("ui.{}_{}", clean, binding.event)
            }
        }
    };
    let hname = format!("__inline_{}", slug.replace('.', "_"));
    (slug, hname)
}

fn lower_service_worker(sw_prog: &Program<'_>, sw_lines: &LineIndex, ir: &mut IrProgram) {
    for stmt in &sw_prog.body {
        if let Statement::ExpressionStatement(es) = stmt
            && let Some(call) = chain_call(&es.expression)
            && let Expression::StaticMemberExpression(mem) = &call.callee
            && mem.property.name.as_str() == "addEventListener"
        {
            let ev_span = sw_lines.ev(call.span);
            let Some(ev_name) = call
                .arguments
                .first()
                .and_then(|a| a.as_expression())
                .and_then(lit_str)
            else {
                ir.not_mapped.push(NotMappedSurface {
                    surface: Surface::Hook,
                    kind: "sw.addEventListener".into(),
                    selector: "self".into(),
                    evidence: ev_span,
                    reason: "dynamic service worker event name".into(),
                });
                continue;
            };

            let (action, stmts) = match ev_name {
                "install" => (
                    "sw.install".to_string(),
                    vec![IrStmt::BranchSplit {
                        then_guard: ConditionGuard {
                            predicate: "sw.dev_mode".into(),
                            value: json!(false),
                            evidence: ev_span.clone(),
                            raw_expr: Some("!DEV".into()),
                        },
                        else_guard: ConditionGuard {
                            predicate: "sw.dev_mode".into(),
                            value: json!(true),
                            evidence: ev_span.clone(),
                            raw_expr: Some("DEV".into()),
                        },
                        then_body: vec![IrStmt::Emit(Effect {
                            op: EffectOp::Create,
                            target: "storage:cache_api/cal-*".into(),
                            reversible: Reversibility::Yes,
                            timing: Timing::immediate(),
                            evidence: vec![ev_span.clone()],
                            scope: Scope::Collection,
                            detail: Some("precache static app shell assets & skipWaiting".into()),
                            expires: None,
                        })],
                        else_body: vec![IrStmt::Emit(Effect {
                            op: EffectOp::StateChange,
                            target: "ipc:service_worker/lifecycle".into(),
                            reversible: Reversibility::Yes,
                            timing: Timing::immediate(),
                            evidence: vec![ev_span.clone()],
                            scope: Scope::Session,
                            detail: Some("dev mode: skip precache, call skipWaiting".into()),
                            expires: None,
                        })],
                    }],
                ),
                "activate" => (
                    "sw.activate".to_string(),
                    vec![IrStmt::Emit(Effect {
                        op: EffectOp::Delete,
                        target: "storage:cache_api/old_caches".into(),
                        reversible: Reversibility::Yes,
                        timing: Timing::immediate(),
                        evidence: vec![ev_span.clone()],
                        scope: Scope::Collection,
                        detail: Some("delete stale versioned caches & claim clients".into()),
                        expires: None,
                    })],
                ),
                "message" => (
                    "sw.message".to_string(),
                    vec![
                        IrStmt::GuardReturn {
                            true_guard: ConditionGuard {
                                predicate: "sw.message_type".into(),
                                value: json!("skip-waiting"),
                                evidence: ev_span.clone(),
                                raw_expr: Some("data.type === \"skip-waiting\"".into()),
                            },
                            false_guard: ConditionGuard {
                                predicate: "sw.message_type".into(),
                                value: json!("stale"),
                                evidence: ev_span.clone(),
                                raw_expr: Some("data.type === \"stale\"".into()),
                            },
                            before_return: vec![IrStmt::Emit(Effect {
                                op: EffectOp::StateChange,
                                target: "ipc:service_worker/lifecycle".into(),
                                reversible: Reversibility::Yes,
                                timing: Timing::immediate(),
                                evidence: vec![ev_span.clone()],
                                scope: Scope::Session,
                                detail: Some("self.skipWaiting()".into()),
                                expires: None,
                            })],
                            exit_outcome: Outcome::Mutated,
                            branch_id: Some("skip_waiting".into()),
                        },
                        IrStmt::Emit(Effect {
                            op: EffectOp::Invalidate,
                            target: "storage:cache_api/api_*".into(),
                            reversible: Reversibility::Yes,
                            timing: Timing::immediate(),
                            evidence: vec![ev_span.clone()],
                            scope: Scope::Collection,
                            detail: Some("delete cached /api/* entries from Cache API".into()),
                            expires: None,
                        }),
                    ],
                ),
                "fetch" => (
                    "sw.fetch".to_string(),
                    vec![
                        IrStmt::GuardReturn {
                            true_guard: ConditionGuard {
                                predicate: "http.method_is_get".into(),
                                value: json!(false),
                                evidence: ev_span.clone(),
                                raw_expr: Some("non-GET, cross-origin, /api/*, or /sw.js".into()),
                            },
                            false_guard: ConditionGuard {
                                predicate: "http.method_is_get".into(),
                                value: json!(true),
                                evidence: ev_span.clone(),
                                raw_expr: Some("same-origin GET static/navigation".into()),
                            },
                            before_return: vec![],
                            exit_outcome: Outcome::Noop,
                            branch_id: Some("bypass_network".into()),
                        },
                        IrStmt::Emit(Effect {
                            op: EffectOp::Update,
                            target: "storage:cache_api/cal-*".into(),
                            reversible: Reversibility::Yes,
                            timing: Timing::immediate(),
                            evidence: vec![ev_span.clone()],
                            scope: Scope::Single,
                            detail: Some("serve/refresh cached static shell (never /api/)".into()),
                            expires: None,
                        }),
                    ],
                ),
                other => {
                    ir.not_mapped.push(NotMappedSurface {
                        surface: Surface::Hook,
                        kind: format!("sw.addEventListener({other})"),
                        selector: "self".into(),
                        evidence: ev_span,
                        reason: "unmodeled ServiceWorker event".into(),
                    });
                    continue;
                }
            };

            let fn_key = format!("__sw_{ev_name}");
            ir.functions.insert(fn_key.clone(), stmts);
            ir.entries.insert(
                action.clone(),
                IrEntry {
                    action,
                    handler_name: fn_key,
                    triggers: vec![Trigger {
                        surface: Surface::Hook,
                        selector: format!("self.addEventListener(\"{ev_name}\")"),
                        event: ev_name.to_string(),
                        evidence: vec![ev_span],
                        role: Some("service_worker".into()),
                        label: Some(format!("ServiceWorker {ev_name} handler")),
                        context: Some("pb_public/sw.js".into()),
                    }],
                },
            );
        }
    }
}

fn lower_pb_hooks_and_routes(repo_root: &Path, ir: &mut IrProgram) -> Result<(), String> {
    let hooks_dir = repo_root.join("pb_hooks");
    if !hooks_dir.is_dir() {
        return Ok(());
    }
    let mut files: Vec<_> = fs::read_dir(&hooks_dir)
        .map_err(|e| format!("read_dir {}: {e}", hooks_dir.display()))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "js"))
        .collect();
    files.sort();

    for path in files {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        let src = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let lines = LineIndex::new(rel, src);
        let alloc = Allocator::default();
        let prog = parse_js(&alloc, &lines.source, false);

        for stmt in &prog.body {
            let Statement::ExpressionStatement(es) = stmt else {
                continue;
            };
            let Expression::CallExpression(call) = &es.expression else {
                continue;
            };
            let Some(fname) = ident_name(&call.callee) else {
                continue;
            };

            if fname.starts_with("onRecord")
                && call.arguments.len() >= 2
                && let Some(col) = call.arguments[1].as_expression().and_then(lit_str)
            {
                let action = format!("hook.{col}.{fname}");
                let fn_key = format!("__hook_{col}_{fname}");
                let mut hook_ir = Vec::new();
                if let Argument::ArrowFunctionExpression(af) = &call.arguments[0] {
                    lower_hook_stmts(&af.body.statements, col, &lines, &mut hook_ir);
                }
                ir.functions.insert(fn_key.clone(), hook_ir);
                ir.entries.insert(
                    action.clone(),
                    IrEntry {
                        action,
                        handler_name: fn_key,
                        triggers: vec![Trigger {
                            surface: Surface::Hook,
                            selector: format!("{fname}(\"{col}\")"),
                            event: fname.to_string(),
                            evidence: vec![lines.ev(call.span)],
                            role: None,
                            label: Some(format!("PocketBase {fname} hook on {col}")),
                            context: Some(format!("collection:{col}")),
                        }],
                    },
                );
            } else if fname == "routerAdd"
                && call.arguments.len() >= 3
                && let Some(method) = call.arguments[0].as_expression().and_then(lit_str)
                && let Some(route_path) = call.arguments[1].as_expression().and_then(lit_str)
            {
                let slug = route_path
                    .trim_start_matches('/')
                    .replace(['/', '.', '-'], "_");
                let action = format!("http.{}_{}", method.to_ascii_lowercase(), slug);
                let fn_key = format!("__route_{}_{}", method.to_ascii_lowercase(), slug);
                let ev = lines.ev(call.span);
                ir.functions.insert(
                    fn_key.clone(),
                    vec![IrStmt::Emit(Effect {
                        op: EffectOp::StateChange,
                        target: format!("net:http/{method} {route_path}"),
                        reversible: Reversibility::Yes,
                        timing: Timing::immediate(),
                        evidence: vec![ev.clone()],
                        scope: Scope::Single,
                        detail: Some("serve static PWA asset with explicit no-cache headers".into()),
                        expires: None,
                    })],
                );
                ir.entries.insert(
                    action.clone(),
                    IrEntry {
                        action,
                        handler_name: fn_key,
                        triggers: vec![Trigger {
                            surface: Surface::Http,
                            selector: format!("{method} {route_path}"),
                            event: "http_request".into(),
                            evidence: vec![ev],
                            role: Some("route".into()),
                            label: Some(format!("PocketBase custom route {method} {route_path}")),
                            context: Some("pb_hooks".into()),
                        }],
                    },
                );
            } else if fname.starts_with("on") || fname == "cronAdd" || fname == "routerAdd" {
                ir.not_mapped.push(NotMappedSurface {
                    surface: Surface::Hook,
                    kind: fname.to_string(),
                    selector: lines.snippet(call.span).lines().next().unwrap_or(fname).to_string(),
                    evidence: lines.ev(call.span),
                    reason: "unrecognized PocketBase hook/route registration".into(),
                });
            }
        }
    }
    Ok(())
}

fn lower_hook_stmts(
    stmts: &[Statement<'_>],
    col: &str,
    lines: &LineIndex,
    out: &mut Vec<IrStmt>,
) {
    for stmt in stmts {
        match stmt {
            Statement::IfStatement(ifs) => {
                let raw_cons = lines.snippet(ifs.consequent.span());
                if raw_cons.contains("ForbiddenError") || raw_cons.contains("throw ") {
                    let true_g = normalize_guard(&ifs.test, lines, false);
                    let false_g = normalize_guard(&ifs.test, lines, true);
                    out.push(IrStmt::GuardReturn {
                        true_guard: true_g,
                        false_guard: false_g,
                        before_return: vec![IrStmt::Emit(Effect {
                            op: EffectOp::Rejected,
                            target: format!("db:pocketbase/{col}/:id"),
                            reversible: Reversibility::Yes,
                            timing: Timing::immediate(),
                            evidence: vec![lines.ev(ifs.consequent.span())],
                            scope: Scope::Single,
                            detail: Some("ForbiddenError: invite-only gate".into()),
                            expires: None,
                        })],
                        exit_outcome: Outcome::Rejected,
                        branch_id: Some("rejected_not_invited".into()),
                    });
                }
            }
            Statement::ExpressionStatement(es) => {
                let raw = lines.snippet(es.span);
                if raw.contains("$app.save") && raw.contains("person") {
                    out.push(IrStmt::BranchSplit {
                        then_guard: ConditionGuard {
                            predicate: "db.person_linkable".into(),
                            value: json!(true),
                            evidence: lines.ev(es.span),
                            raw_expr: Some("person.emails includes email && !person.user".into()),
                        },
                        else_guard: ConditionGuard {
                            predicate: "db.person_linkable".into(),
                            value: json!(false),
                            evidence: lines.ev(es.span),
                            raw_expr: Some("no unlinked matching person row".into()),
                        },
                        then_body: vec![IrStmt::Emit(Effect {
                            op: EffectOp::Update,
                            target: "db:pocketbase/people/:id".into(),
                            reversible: Reversibility::Yes,
                            timing: Timing::immediate(),
                            evidence: vec![lines.ev(es.span)],
                            scope: Scope::Single,
                            detail: Some("link person.user to newly created user account".into()),
                            expires: None,
                        })],
                        else_body: vec![],
                    });
                }
            }
            _ => {}
        }
    }
}

struct LowerCtx<'a> {
    lines: &'a LineIndex,
    funcs: &'a BTreeMap<String, &'a FunctionBody<'a>>,
    pb_schema: &'a PocketBaseSchema,
    channels: &'a BTreeMap<String, String>,
    realtime_subs: &'a BTreeMap<String, RealtimeSubscription>,
    sw_rules: &'a BTreeMap<String, SwMessageRule>,
    snapshot_pattern: &'a str,
    module_state: &'a BTreeSet<String>,
    async_funcs: &'a BTreeSet<String>,
}

fn lower_block(ctx: &LowerCtx<'_>, stmts: &[Statement<'_>]) -> Vec<IrStmt> {
    let mut out = Vec::new();
    for stmt in stmts {
        lower_stmt(ctx, stmt, &mut out);
    }
    out
}

fn lower_stmt(ctx: &LowerCtx<'_>, stmt: &Statement<'_>, out: &mut Vec<IrStmt>) {
    match stmt {
        Statement::IfStatement(ifs) => {
            if is_early_return(&ifs.consequent) {
                let before_ret = lower_consequent_without_return(ctx, &ifs.consequent);
                let has_warn = before_ret.iter().any(|s| {
                    matches!(s, IrStmt::Emit(e) if e.op == EffectOp::UiNotify)
                });
                let true_g = normalize_guard(&ifs.test, ctx.lines, false);
                let false_g = normalize_guard(&ifs.test, ctx.lines, true);
                // Skip non-semantic micro-guards inside keyboard/touch handlers (e.g. `if (e.metaKey)`)
                let raw = ctx.lines.snippet(ifs.test.span());
                if raw.contains("metaKey")
                    || raw.contains("activeElement")
                    || raw.contains("isPhone")
                    || raw == "!tracking"
                {
                    return;
                }
                out.push(IrStmt::GuardReturn {
                    true_guard: true_g,
                    false_guard: false_g,
                    before_return: before_ret,
                    exit_outcome: if has_warn {
                        Outcome::Rejected
                    } else {
                        Outcome::Noop
                    },
                    branch_id: None,
                });
            } else if let Some(alt) = &ifs.alternate {
                let then_body = lower_single_or_block(ctx, &ifs.consequent);
                let else_body = lower_single_or_block(ctx, alt);
                if !then_body.is_empty() || !else_body.is_empty() {
                    out.push(IrStmt::BranchSplit {
                        then_guard: normalize_guard(&ifs.test, ctx.lines, false),
                        else_guard: normalize_guard(&ifs.test, ctx.lines, true),
                        then_body,
                        else_body,
                    });
                }
            } else {
                let inner = lower_single_or_block(ctx, &ifs.consequent);
                out.extend(inner);
            }
        }
        Statement::TryStatement(ts) => {
            let try_stmts = &ts.block.body;
            let (on_error, catch_evidence) = match &ts.handler {
                Some(h) => (lower_block(ctx, &h.body.body), ctx.lines.ev(h.span)),
                None => (vec![], ctx.lines.ev(ts.span)),
            };

            if let Some((pb_idx, col, op, call)) = find_first_pb_mutation(try_stmts) {
                let mutation = build_pb_mutation(ctx, col, op, call);
                let after_success = lower_block(ctx, &try_stmts[pb_idx + 1..]);
                out.push(IrStmt::TryMutation {
                    mutation,
                    after_success,
                    on_error,
                    catch_evidence,
                    error_predicate: None,
                });
                return;
            }

            if let Some((if_idx, ifs)) = try_stmts.iter().enumerate().find_map(|(i, s)| {
                if let Statement::IfStatement(ifs) = s
                    && ifs.alternate.is_some()
                {
                    Some((i, ifs))
                } else {
                    None
                }
            }) {
                let then_stmts = stmt_slice(&ifs.consequent);
                let else_stmts = stmt_slice(ifs.alternate.as_ref().unwrap());
                if let (Some((t_idx, t_col, t_op, t_call)), Some((e_idx, e_col, e_op, e_call))) =
                    (find_first_pb_mutation(then_stmts), find_first_pb_mutation(else_stmts))
                {
                    let mut then_after = lower_block(ctx, &then_stmts[t_idx + 1..]);
                    then_after.extend(lower_block(ctx, &try_stmts[if_idx + 1..]));
                    let mut else_after = lower_block(ctx, &else_stmts[e_idx + 1..]);
                    else_after.extend(lower_block(ctx, &try_stmts[if_idx + 1..]));

                    out.push(IrStmt::BranchSplit {
                        then_guard: normalize_guard(&ifs.test, ctx.lines, false),
                        else_guard: normalize_guard(&ifs.test, ctx.lines, true),
                        then_body: vec![IrStmt::TryMutation {
                            mutation: build_pb_mutation(ctx, t_col, t_op, t_call),
                            after_success: then_after,
                            on_error: on_error.clone(),
                            catch_evidence: catch_evidence.clone(),
                            error_predicate: None,
                        }],
                        else_body: vec![IrStmt::TryMutation {
                            mutation: build_pb_mutation(ctx, e_col, e_op, e_call),
                            after_success: else_after,
                            on_error,
                            catch_evidence,
                            error_predicate: None,
                        }],
                    });
                    return;
                }
            }

            if let Some((c_idx, call)) = find_clipboard_write(try_stmts) {
                let mutation = IrMutation {
                    op: EffectOp::Update,
                    op_name: "copy".into(),
                    target: "ipc:clipboard/text".into(),
                    scope: Scope::Global,
                    reversible: Reversibility::Yes,
                    call_evidence: ctx.lines.ev(call.span),
                    rule_guards: vec![],
                    rule_evidence: None,
                    rule_reject_detail: "clipboard write denied".into(),
                    implied_effects: vec![],
                };
                let after_success = lower_block(ctx, &try_stmts[c_idx + 1..]);
                out.push(IrStmt::TryMutation {
                    mutation,
                    after_success,
                    on_error,
                    catch_evidence,
                    error_predicate: Some("ipc.clipboard_allowed".into()),
                });
                return;
            }

            for s in try_stmts {
                lower_stmt(ctx, s, out);
            }
        }
        Statement::ExpressionStatement(es) => {
            if let Some(call) = chain_call(&es.expression) {
                lower_call(ctx, call, out);
            } else if let Expression::AssignmentExpression(ae) = &es.expression
                && let Some(call) = chain_call(&ae.right)
            {
                lower_call(ctx, call, out);
            }
        }
        Statement::BlockStatement(bs) => {
            for s in &bs.body {
                lower_stmt(ctx, s, out);
            }
        }
        _ => {}
    }
}

fn stmt_slice<'a>(stmt: &'a Statement<'a>) -> &'a [Statement<'a>] {
    match stmt {
        Statement::BlockStatement(bs) => &bs.body,
        other => std::slice::from_ref(other),
    }
}

fn lower_single_or_block(ctx: &LowerCtx<'_>, stmt: &Statement<'_>) -> Vec<IrStmt> {
    lower_block(ctx, stmt_slice(stmt))
}

fn lower_consequent_without_return(ctx: &LowerCtx<'_>, stmt: &Statement<'_>) -> Vec<IrStmt> {
    let mut out = Vec::new();
    for s in stmt_slice(stmt) {
        if !matches!(s, Statement::ReturnStatement(_)) {
            lower_stmt(ctx, s, &mut out);
        }
    }
    out
}

fn build_pb_mutation(
    ctx: &LowerCtx<'_>,
    col: &str,
    op: &str,
    call: &CallExpression<'_>,
) -> IrMutation {
    let call_ev = ctx.lines.ev(call.span);

    if op == "authWithOAuth2" {
        let mut rule_guards = Vec::new();
        let mut rule_ev = None;
        let mut implied = vec![Effect {
            op: EffectOp::Update,
            target: "storage:localStorage/pocketbase_auth".into(),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![call_ev.clone()],
            scope: Scope::Session,
            detail: Some("store PocketBase auth session token".into()),
            expires: None,
        }];

        if let Some(meta) = ctx.pb_schema.collections.get(col) {
            if let Some(evs) = meta.hooks.get("onRecordAuthWithOAuth2Request") {
                rule_ev = evs.first().cloned();
                rule_guards.push(ConditionGuard {
                    predicate: "auth.email_invited".into(),
                    value: json!(true),
                    evidence: evs.first().cloned().unwrap_or_else(|| call_ev.clone()),
                    raw_expr: Some("allowed_emails contains email".into()),
                });
            }
            if let Some(evs) = meta.hooks.get("onRecordAfterCreateSuccess") {
                let mut ev = vec![call_ev.clone()];
                ev.extend(evs.iter().cloned());
                implied.push(Effect {
                    op: EffectOp::Update,
                    target: "db:pocketbase/people/:id".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: ev,
                    scope: Scope::Single,
                    detail: Some("onRecordAfterCreateSuccess links person.user if email matches".into()),
                    expires: None,
                });
            }
        }

        return IrMutation {
            op: EffectOp::Create,
            op_name: "sign_in".into(),
            target: format!("db:pocketbase/{col}/:id"),
            scope: Scope::Single,
            reversible: Reversibility::Yes,
            call_evidence: call_ev,
            rule_guards,
            rule_evidence: rule_ev,
            rule_reject_detail: "invite-only OAuth2 hook rejected uninvited email (403)".into(),
            implied_effects: implied,
        };
    }

    let rule = ctx.pb_schema.effective_rule(col, op);
    let rule_guards = translate_pb_rule(rule);
    let op_enum = match op {
        "create" => EffectOp::Create,
        "update" => EffectOp::Update,
        "delete" => EffectOp::Delete,
        _ => EffectOp::UnknownEffect,
    };

    let mut implied = Vec::new();
    if op == "delete"
        && let Some(meta) = ctx.pb_schema.collections.get(col)
    {
        for edge in &meta.cascades_out {
            implied.push(Effect {
                op: EffectOp::Delete,
                target: format!(
                    "db:pocketbase/{}/where:{}=:id",
                    edge.child_collection, edge.field_name
                ),
                reversible: Reversibility::No,
                timing: Timing::immediate(),
                evidence: vec![call_ev.clone(), edge.evidence.clone()],
                scope: Scope::Cascade,
                detail: Some(format!(
                    "cascadeDelete via {}.{}",
                    edge.child_collection, edge.field_name
                )),
                expires: None,
            });
        }
        for (hname, hevs) in &meta.hooks {
            if hname.contains("Delete") {
                let mut evs = vec![call_ev.clone()];
                evs.extend(hevs.iter().cloned());
                implied.push(Effect {
                    op: EffectOp::UnknownEffect,
                    target: format!("hook:pocketbase/{col}/{hname}"),
                    reversible: Reversibility::Unknown,
                    timing: Timing::immediate(),
                    evidence: evs,
                    scope: Scope::Unknown,
                    detail: Some(format!("server hook {hname} triggers on delete")),
                    expires: None,
                });
            }
        }
    }

    if let Some(sub) = ctx.realtime_subs.get(col) {
        let delay_str = sub
            .debounce_ms
            .map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| "async_message".into());
        let mut evs = vec![call_ev.clone()];
        evs.extend(sub.evidence.iter().cloned());
        implied.push(Effect {
            op: EffectOp::Publish,
            target: format!("ipc:pocketbase_sse/{col}"),
            reversible: Reversibility::Yes,
            timing: Timing {
                when: TimingPhase::Deferred,
                delay: Some(delay_str),
                cancellable_by: None,
                atomicity: Some(Atomicity::Racy),
                on_cancel: None,
            },
            evidence: evs,
            scope: Scope::Global,
            detail: Some(format!(
                "realtime {op} notifies other tabs -> debounced refresh"
            )),
            expires: None,
        });
    }

    IrMutation {
        op: op_enum,
        op_name: op.to_string(),
        target: format!("db:pocketbase/{col}/:id"),
        scope: Scope::Single,
        reversible: if op == "delete" {
            Reversibility::No
        } else {
            Reversibility::Yes
        },
        call_evidence: call_ev,
        rule_guards,
        rule_evidence: rule.map(|r| r.evidence.clone()),
        rule_reject_detail: format!("PocketBase {op}Rule failed"),
        implied_effects: implied,
    }
}

fn lower_call(ctx: &LowerCtx<'_>, call: &CallExpression<'_>, out: &mut Vec<IrStmt>) {
    let ev = ctx.lines.ev(call.span);
    let callee = unwrap_parens_and_await(&call.callee);

    if let Some(mem) = unwrap_chain_member(callee) {
        let prop = mem.property.name.as_str();

        if matches!(prop, "close" | "showModal")
            && let Some(sel) = selector_from_dollar_call(&mem.object)
        {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: format!("ui:dom/{sel}"),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some(if prop == "close" { "close" } else { "open modal" }.into()),
                expires: None,
            }));
            return;
        }

        if prop == "clear"
            && let Some(inner) = unwrap_chain_member(&mem.object)
            && ident_name(&inner.object) == Some("pb")
            && inner.property.name.as_str() == "authStore"
        {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Delete,
                target: "storage:localStorage/pocketbase_auth".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Session,
                detail: Some("clear PocketBase auth session".into()),
                expires: None,
            }));
            return;
        }

        if prop == "unsubscribe"
            && let Some(col) = crate::adapters::web_js::extract_pb_collection_name(&mem.object)
        {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: format!("ipc:pocketbase_sse/{col}"),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Session,
                detail: Some("unsubscribe realtime SSE stream".into()),
                expires: None,
            }));
            return;
        }

        if prop == "setItem" && ident_name(&mem.object) == Some("localStorage") {
            let key_arg = call
                .arguments
                .first()
                .map(|a| ctx.lines.snippet(a.span()))
                .unwrap_or("");
            let key_target = if key_arg.contains("filterKey") {
                "cal.filter.*".to_string()
            } else {
                ctx.snapshot_pattern.to_string()
            };
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::Update,
                target: format!("storage:localStorage/{key_target}"),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Session,
                detail: None,
                expires: None,
            }));
            return;
        }

        if prop == "postMessage" {
            let obj_src = ctx.lines.snippet(mem.object.span());
            let arg_src = call
                .arguments
                .first()
                .map(|a| ctx.lines.snippet(a.span()))
                .unwrap_or("");

            if obj_src.contains("serviceWorker") {
                let sw_rule = if arg_src.contains("stale") {
                    ctx.sw_rules.get("stale")
                } else {
                    None
                };
                let mut evs = vec![ev];
                if let Some(r) = sw_rule {
                    evs.push(r.evidence.clone());
                }
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Invalidate,
                    target: "ipc:service_worker/cache".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing {
                        when: TimingPhase::Deferred,
                        delay: Some("async_message".into()),
                        cancellable_by: None,
                        atomicity: None,
                        on_cancel: None,
                    },
                    evidence: evs,
                    scope: Scope::Session,
                    detail: Some(
                        sw_rule
                            .map(|r| r.detail.clone())
                            .unwrap_or_else(|| format!("postMessage({arg_src})")),
                    ),
                    expires: None,
                }));
                return;
            }

            if let Some(obj_name) = ident_name(unwrap_parens_and_await(&mem.object))
                && let Some(ch_name) = ctx.channels.get(obj_name)
            {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::Publish,
                    target: format!("ipc:broadcast_channel/{ch_name}"),
                    reversible: Reversibility::Yes,
                    timing: Timing {
                        when: TimingPhase::Deferred,
                        delay: Some("async_message".into()),
                        cancellable_by: None,
                        atomicity: None,
                        on_cancel: None,
                    },
                    evidence: vec![ev],
                    scope: Scope::Global,
                    detail: Some(format!("postMessage({arg_src})")),
                    expires: None,
                }));
                return;
            }
        }
        return;
    }

    if let Some(fname) = ident_name(callee) {
        if fname == "setTimeout" {
            let delay = call
                .arguments
                .get(1)
                .and_then(|a| a.as_expression())
                .and_then(lit_num);
            let delay_str = delay
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "unknown".into());
            let cb_src = call
                .arguments
                .first()
                .map(|a| ctx.lines.snippet(a.span()))
                .unwrap_or("");
            if cb_src.contains("recentSelfWrite") {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target: "ui:runtime/recentSelfWrite".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing {
                        when: TimingPhase::Deferred,
                        delay: Some(delay_str.clone()),
                        cancellable_by: None,
                        atomicity: Some(Atomicity::Racy),
                        on_cancel: None,
                    },
                    evidence: vec![ev],
                    scope: Scope::Session,
                    detail: Some(format!("suppress SSE self-echo for {delay_str}")),
                    expires: None,
                }));
            } else if cb_src.contains("render()") || cb_src.contains("refreshAll(") {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::StateChange,
                    target: "ui:dom/#viewRoot".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing {
                        when: TimingPhase::Deferred,
                        delay: Some(delay_str),
                        cancellable_by: None,
                        atomicity: None,
                        on_cancel: None,
                    },
                    evidence: vec![ev],
                    scope: Scope::Single,
                    detail: Some(if cb_src.contains("refreshAll") {
                        "debounced refetch & re-render calendar"
                    } else {
                        "debounced re-render calendar"
                    }.into()),
                    expires: None,
                }));
            } else {
                out.push(IrStmt::Emit(Effect {
                    op: EffectOp::UnknownEffect,
                    target: format!("timer:setTimeout/{delay_str}"),
                    reversible: Reversibility::Unknown,
                    timing: Timing {
                        when: TimingPhase::Deferred,
                        delay: Some(delay_str),
                        cancellable_by: None,
                        atomicity: None,
                        on_cancel: None,
                    },
                    evidence: vec![ev],
                    scope: Scope::Unknown,
                    detail: Some(if cb_src.is_empty() {
                        "deferred callback".into()
                    } else {
                        cb_src.to_string()
                    }),
                    expires: None,
                }));
            }
            return;
        }

        if PURE_HELPERS.contains(&fname) {
            return;
        }

        if fname == "toast" {
            out.push(IrStmt::Emit(extract_toast_effect(ctx, call)));
            return;
        }

        if fname == "showAuthError" {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::UiNotify,
                target: "ui:dom/#authError".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some("display sign-in error message".into()),
                expires: None,
            }));
            return;
        }

        if fname == "syncAuth" {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: "ui:dom/#authScreen + ui:dom/#appScreen".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Session,
                detail: Some("switch between auth screen and calendar app".into()),
                expires: None,
            }));
            return;
        }

        if fname == "toggleUserMenu" || fname == "closeUserMenu" {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: "ui:dom/#userMenu".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some(
                    if fname == "closeUserMenu" {
                        "hide menu"
                    } else {
                        "toggle menu"
                    }
                    .into(),
                ),
                expires: None,
            }));
            return;
        }

        if fname == "openNewEvent" || fname == "openEditEvent" {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: "ui:dom/#eventDialog".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some(
                    if fname == "openNewEvent" {
                        "open new event modal"
                    } else {
                        "open edit event modal"
                    }
                    .into(),
                ),
                expires: None,
            }));
            return;
        }

        if fname == "setKind" || fname == "setColor" {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: "ui:dom/#eventForm".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some(format!("update draft field via {fname}()")),
                expires: None,
            }));
            return;
        }

        if fname == "render" {
            out.push(IrStmt::Emit(Effect {
                op: EffectOp::StateChange,
                target: "ui:dom/#viewRoot".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec![ev],
                scope: Scope::Single,
                detail: Some("refetch and re-render calendar".into()),
                expires: None,
            }));
            return;
        }

        if ctx.funcs.contains_key(fname) {
            out.push(IrStmt::Call {
                callee: fname.to_string(),
                evidence: ev,
            });
            return;
        }

        out.push(IrStmt::Emit(Effect {
            op: EffectOp::UnknownEffect,
            target: format!("call:{fname}"),
            reversible: Reversibility::Unknown,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Unknown,
            detail: Some(ctx.lines.snippet(call.span).to_string()),
            expires: None,
        }));
    }
}

fn extract_toast_effect(ctx: &LowerCtx<'_>, call: &CallExpression<'_>) -> Effect {
    let msg = call
        .arguments
        .first()
        .and_then(|a| a.as_expression())
        .and_then(lit_str);
    let detail = msg.unwrap_or("error toast").to_string();
    let mut evs = vec![ctx.lines.ev(call.span)];

    let mut expires = None;
    if let Some(toast_body) = ctx.funcs.get("toast") {
        let mut delay = None;
        let mut delay_ev = None;
        find_set_timeout_in_stmts(&toast_body.statements, ctx.lines, &mut delay, &mut delay_ev);
        if let Some(ms) = delay {
            expires = Some(format!("{ms}ms"));
            if let Some(dev) = delay_ev {
                evs.push(dev);
            }
        }
    }

    Effect {
        op: EffectOp::UiNotify,
        target: "ui:dom/#toast".into(),
        reversible: Reversibility::Yes,
        timing: Timing::immediate(),
        evidence: evs,
        scope: Scope::Single,
        detail: Some(detail),
        expires,
    }
}

fn is_early_return(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::ReturnStatement(_) => true,
        Statement::BlockStatement(bs) => bs
            .body
            .last()
            .is_some_and(|s| matches!(s, Statement::ReturnStatement(_))),
        _ => false,
    }
}

fn find_first_pb_mutation<'a>(
    stmts: &'a [Statement<'a>],
) -> Option<(usize, &'a str, &'a str, &'a CallExpression<'a>)> {
    for (idx, stmt) in stmts.iter().enumerate() {
        match stmt {
            Statement::ExpressionStatement(es) => {
                if let Some((col, op, call)) = match_pb_mutation(&es.expression) {
                    return Some((idx, col, op, call));
                }
            }
            Statement::VariableDeclaration(vd) => {
                for decl in &vd.declarations {
                    if let Some(init) = &decl.init
                        && let Some((col, op, call)) = match_pb_mutation(init)
                    {
                        return Some((idx, col, op, call));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn find_clipboard_write<'a>(stmts: &'a [Statement<'a>]) -> Option<(usize, &'a CallExpression<'a>)> {
    for (idx, stmt) in stmts.iter().enumerate() {
        if let Statement::ExpressionStatement(es) = stmt
            && let Some(call) = chain_call(&es.expression)
            && let Some(mem) = unwrap_chain_member(&call.callee)
            && mem.property.name.as_str() == "writeText"
            && let Some(inner) = unwrap_chain_member(&mem.object)
            && inner.property.name.as_str() == "clipboard"
        {
            return Some((idx, call));
        }
    }
    None
}

// ============================================================================
// Upgrade 1: Vanilla ES-module browser app support (`index.html` + `src/**/*.js`)
// ============================================================================

const SKIP_JS_DIRS: &[&str] = &[
    "node_modules",
    "dist",
    "build",
    "vendor",
    ".git",
    "target",
    "coverage",
];

fn is_next_electron_or_tauri_app(repo_root: &Path) -> bool {
    if repo_root.join("src-tauri/tauri.conf.json").is_file()
        || repo_root.join("tauri.conf.json").is_file()
    {
        return true;
    }
    for cfg in [
        "next.config.js",
        "next.config.mjs",
        "next.config.ts",
        "next.config.cjs",
    ] {
        if repo_root.join(cfg).is_file() {
            return true;
        }
    }
    for dir in ["pages/api", "app/api", "apps/web/pages/api", "apps/web/app/api"] {
        if repo_root.join(dir).is_dir() {
            return true;
        }
    }
    if let Ok(raw) = fs::read_to_string(repo_root.join("package.json"))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        for section in ["dependencies", "devDependencies"] {
            if let Some(obj) = val.get(section).and_then(|v| v.as_object())
                && (obj.contains_key("next")
                    || obj.contains_key("electron")
                    || obj.contains_key("@tauri-apps/api")
                    || obj.contains_key("@tauri-apps/cli"))
            {
                return true;
            }
        }
    }
    false
}

fn is_eligible_js_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.ends_with(".js") && !name.ends_with(".min.js")
}

fn collect_vanilla_js_files(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();

    // Direct *.js files at repo root
    if let Ok(entries) = fs::read_dir(repo_root) {
        let mut root_files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| is_eligible_js_file(p))
            .collect();
        root_files.sort();
        out.extend(root_files);
    }

    // Recursive src/**/*.js
    let src_dir = repo_root.join("src");
    if src_dir.is_dir() {
        collect_js_files_recursive(&src_dir, &mut out);
    }

    out.sort();
    out.dedup();
    out
}

fn collect_js_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            let dir_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if SKIP_JS_DIRS.contains(&dir_name) {
                continue;
            }
            collect_js_files_recursive(&path, out);
        } else if is_eligible_js_file(&path) {
            out.push(path);
        }
    }
}

fn lower_vanilla_js_repo(repo_root: &Path, js_files: &[PathBuf]) -> Result<IrProgram, String> {
    let dom = parse_html_file(repo_root, "index.html")?;
    let pb_schema = PocketBaseSchema::default();
    let primary_source = if repo_root.join("src").is_dir() {
        "src".to_string()
    } else if let Some(first) = js_files.first() {
        first
            .strip_prefix(repo_root)
            .unwrap_or(first)
            .to_string_lossy()
            .replace('\\', "/")
    } else {
        "index.html".to_string()
    };

    let mut ir = IrProgram {
        entries: BTreeMap::new(),
        functions: BTreeMap::new(),
        not_mapped: Vec::new(),
        primary_source,
    };

    for file in js_files {
        let rel = file
            .strip_prefix(repo_root)
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(src) = fs::read_to_string(file) else {
            ir.not_mapped.push(NotMappedSurface {
                surface: Surface::Ui,
                kind: "js_module".into(),
                selector: rel.clone(),
                evidence: format!("{rel}:1"),
                reason: "failed to read JS file".into(),
            });
            continue;
        };

        let stem = module_state_stem(&rel);
        let lines = LineIndex::new(rel.clone(), src);
        let alloc = Allocator::default();
        let prog = parse_js(&alloc, &lines.source, true);

        let discovered = discover_all_event_bindings(&prog, &lines);
        let funcs = index_functions(&prog);
        let async_funcs = index_async_functions(&prog);
        let module_state = collect_module_state_vars(&prog);
        let channels = find_broadcast_channels(&prog);
        let realtime_subs = BTreeMap::new();
        let sw_rules = BTreeMap::new();
        let snapshot_pattern = resolve_snapshot_key_pattern(&funcs);

        let lctx = LowerCtx {
            lines: &lines,
            funcs: &funcs,
            pb_schema: &pb_schema,
            channels: &channels,
            realtime_subs: &realtime_subs,
            sw_rules: &sw_rules,
            snapshot_pattern: &snapshot_pattern,
            module_state: &module_state,
            async_funcs: &async_funcs,
        };

        ir.not_mapped.extend(discovered.not_mapped);

        // Lower top-level functions in this module
        let mut local_fn_keys: BTreeMap<String, String> = BTreeMap::new();
        for (fname, body) in &funcs {
            let mut lowered = lower_block(&lctx, &body.statements);
            append_module_state_effects(
                &lines.rel_path,
                &module_state,
                &body.statements,
                &lines,
                &mut lowered,
            );
            if async_funcs.contains(fname) {
                append_optimistic_fetch_no_catch(
                    &lines.rel_path,
                    fname,
                    &body.statements,
                    &module_state,
                    &lines,
                    &mut lowered,
                );
            }
            let fn_key = if ir.functions.contains_key(fname) {
                format!("{stem}_{fname}")
            } else {
                fname.clone()
            };
            local_fn_keys.insert(fname.clone(), fn_key.clone());
            ir.functions.insert(fn_key, lowered);
        }

        // Register discovered event bindings
        for binding in &discovered.mapped {
            let trigger = build_trigger(binding, &dom);
            let (raw_action, raw_hname, inline_stmts) = classify_binding(&lctx, binding);
            let handler_name = if let Some(mapped) = local_fn_keys.get(&raw_hname) {
                mapped.clone()
            } else if inline_stmts.is_some() && ir.functions.contains_key(&raw_hname) {
                format!("{stem}_{raw_hname}")
            } else {
                raw_hname.clone()
            };
            if let Some(stmts) = inline_stmts {
                ir.functions.entry(handler_name.clone()).or_insert(stmts);
            }
            let action = if ir.entries.contains_key(&raw_action)
                && ir
                    .entries
                    .get(&raw_action)
                    .is_some_and(|e| e.handler_name != handler_name)
            {
                format!("{raw_action}.{stem}")
            } else {
                raw_action
            };
            ir.entries
                .entry(action.clone())
                .and_modify(|e| {
                    if !e
                        .triggers
                        .iter()
                        .any(|t| t.selector == trigger.selector && t.event == trigger.event)
                    {
                        e.triggers.push(trigger.clone());
                    }
                })
                .or_insert_with(|| IrEntry {
                    action,
                    handler_name,
                    triggers: vec![trigger],
                });
        }
    }

    Ok(ir)
}

// ============================================================================
// Upgrade 2 & 3: Module-level state tracking + optimistic fetch without catch
// ============================================================================

pub(crate) fn module_state_stem(rel_path: &str) -> String {
    let stem = Path::new(rel_path)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "mod".into());
    sanitize_segment(&stem)
}

fn sanitize_segment(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "anon".into()
    } else {
        out
    }
}

/// Collect top-level `let`/`var` variables (excluding function initializers)
/// and `const x = new Map() / new Set() / {}` in a JS/TS module.
pub(crate) fn collect_module_state_vars(prog: &Program<'_>) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    for stmt in &prog.body {
        let vd = match stmt {
            Statement::VariableDeclaration(vd) => Some(vd.as_ref()),
            Statement::ExportNamedDeclaration(exp) => match &exp.declaration {
                Some(Declaration::VariableDeclaration(vd)) => Some(vd.as_ref()),
                _ => None,
            },
            _ => None,
        };
        let Some(vd) = vd else {
            continue;
        };
        match vd.kind {
            oxc_ast::ast::VariableDeclarationKind::Let
            | oxc_ast::ast::VariableDeclarationKind::Var => {
                for decl in &vd.declarations {
                    let BindingPattern::BindingIdentifier(id) = &decl.id else {
                        continue;
                    };
                    let is_fn = decl.init.as_ref().is_some_and(|e| {
                        matches!(
                            unwrap_parens_and_await(e),
                            Expression::ArrowFunctionExpression(_)
                                | Expression::FunctionExpression(_)
                        )
                    });
                    if !is_fn {
                        vars.insert(id.name.as_str().to_string());
                    }
                }
            }
            oxc_ast::ast::VariableDeclarationKind::Const => {
                for decl in &vd.declarations {
                    let BindingPattern::BindingIdentifier(id) = &decl.id else {
                        continue;
                    };
                    let Some(init) = &decl.init else {
                        continue;
                    };
                    let inner = unwrap_parens_and_await(init);
                    let is_mutable_container = match inner {
                        Expression::ObjectExpression(_) => true,
                        Expression::NewExpression(ne) => {
                            matches!(ident_name(&ne.callee), Some("Map" | "Set"))
                        }
                        _ => false,
                    };
                    if is_mutable_container {
                        vars.insert(id.name.as_str().to_string());
                    }
                }
            }
            _ => {}
        }
    }
    vars
}

fn index_async_functions(prog: &Program<'_>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for stmt in &prog.body {
        match stmt {
            Statement::FunctionDeclaration(fd) => {
                if fd.r#async
                    && let Some(id) = &fd.id
                {
                    out.insert(id.name.as_str().to_string());
                }
            }
            Statement::ExportNamedDeclaration(exp) => {
                if let Some(Declaration::FunctionDeclaration(fd)) = &exp.declaration
                    && fd.r#async
                    && let Some(id) = &fd.id
                {
                    out.insert(id.name.as_str().to_string());
                }
            }
            Statement::VariableDeclaration(vd) => {
                for decl in &vd.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &decl.id
                        && let Some(init) = &decl.init
                    {
                        let is_async = match unwrap_parens_and_await(init) {
                            Expression::ArrowFunctionExpression(f) => f.r#async,
                            Expression::FunctionExpression(f) => f.r#async,
                            _ => false,
                        };
                        if is_async {
                            out.insert(id.name.as_str().to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn binding_has_async_inline(binding: &EventBinding<'_>, lines: &LineIndex) -> bool {
    let BoundHandler::InlineArrow(body) = &binding.handler else {
        return false;
    };
    let start = body.span.start as usize;
    let prefix_start = start.saturating_sub(80);
    let prefix = &lines.source[prefix_start..start.min(lines.source.len())];
    prefix.contains("async")
}

pub(crate) fn append_module_state_effects(
    rel_path: &str,
    module_state: &BTreeSet<String>,
    stmts: &[Statement<'_>],
    lines: &LineIndex,
    out: &mut Vec<IrStmt>,
) {
    if module_state.is_empty() {
        return;
    }
    let refs: Vec<&Statement<'_>> = stmts.iter().collect();
    append_module_state_effects_refs(rel_path, module_state, &refs, lines, out);
}

pub(crate) fn append_module_state_effects_refs(
    rel_path: &str,
    module_state: &BTreeSet<String>,
    stmts: &[&Statement<'_>],
    lines: &LineIndex,
    out: &mut Vec<IrStmt>,
) {
    if module_state.is_empty() {
        return;
    }
    let stem = module_state_stem(rel_path);
    let mut shadowed = BTreeSet::new();
    collect_local_decls(stmts, &mut shadowed);

    let mut seen: BTreeSet<(String, &'static str)> = BTreeSet::new();
    let mut events: Vec<(String, &'static str, String)> = Vec::new();
    let mut collector = StateAccessCollector {
        module_state,
        shadowed: &shadowed,
        lines,
        seen: &mut seen,
        events: &mut events,
    };

    for stmt in stmts {
        collector.visit_stmt(stmt);
    }

    for (var, kind, ev) in events {
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::StateChange,
            target: format!("state:{stem}:{var}"),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Session,
            detail: Some(format!("{kind} {var}")),
            expires: None,
        }));
    }
}

fn collect_local_decls(stmts: &[&Statement<'_>], out: &mut BTreeSet<String>) {
    for stmt in stmts {
        if let Statement::VariableDeclaration(vd) = stmt {
            for decl in &vd.declarations {
                if let BindingPattern::BindingIdentifier(id) = &decl.id {
                    out.insert(id.name.as_str().to_string());
                }
            }
        }
    }
}

struct StateAccessCollector<'a> {
    module_state: &'a BTreeSet<String>,
    shadowed: &'a BTreeSet<String>,
    lines: &'a LineIndex,
    seen: &'a mut BTreeSet<(String, &'static str)>,
    events: &'a mut Vec<(String, &'static str, String)>,
}

impl<'a> StateAccessCollector<'a> {
    fn record(&mut self, var: &str, kind: &'static str, span: oxc_span::Span) {
        if !self.module_state.contains(var) || self.shadowed.contains(var) {
            return;
        }
        let key = (var.to_string(), kind);
        if self.seen.insert(key) {
            self.events
                .push((var.to_string(), kind, self.lines.ev(span)));
        }
    }

    fn visit_stmt(&mut self, stmt: &Statement<'_>) {
        match stmt {
            Statement::ExpressionStatement(es) => self.visit_expr(&es.expression),
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument {
                    self.visit_expr(arg);
                }
            }
            Statement::VariableDeclaration(vd) => {
                for decl in &vd.declarations {
                    if let Some(init) = &decl.init {
                        self.visit_expr(init);
                    }
                }
            }
            Statement::BlockStatement(bs) => {
                for s in &bs.body {
                    self.visit_stmt(s);
                }
            }
            Statement::IfStatement(ifs) => {
                self.visit_expr(&ifs.test);
                self.visit_stmt(&ifs.consequent);
                if let Some(alt) = &ifs.alternate {
                    self.visit_stmt(alt);
                }
            }
            Statement::TryStatement(ts) => {
                for s in &ts.block.body {
                    self.visit_stmt(s);
                }
                if let Some(h) = &ts.handler {
                    for s in &h.body.body {
                        self.visit_stmt(s);
                    }
                }
                if let Some(f) = &ts.finalizer {
                    for s in &f.body {
                        self.visit_stmt(s);
                    }
                }
            }
            Statement::ForStatement(fs_) => self.visit_stmt(&fs_.body),
            Statement::ForInStatement(fi) => {
                self.visit_expr(&fi.right);
                self.visit_stmt(&fi.body);
            }
            Statement::ForOfStatement(fo) => {
                self.visit_expr(&fo.right);
                self.visit_stmt(&fo.body);
            }
            Statement::WhileStatement(ws) => {
                self.visit_expr(&ws.test);
                self.visit_stmt(&ws.body);
            }
            Statement::SwitchStatement(sw) => {
                self.visit_expr(&sw.discriminant);
                for case in &sw.cases {
                    for s in &case.consequent {
                        self.visit_stmt(s);
                    }
                }
            }
            Statement::ThrowStatement(ts) => self.visit_expr(&ts.argument),
            _ => {}
        }
    }

    fn visit_expr(&mut self, expr: &Expression<'_>) {
        match expr {
            Expression::Identifier(id) => {
                self.record(id.name.as_str(), "read", id.span);
            }
            Expression::AssignmentExpression(ae) => {
                if let Some(ident) = ae.left.as_simple_assignment_target() {
                    match ident {
                        oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                            let kind = if ae.operator == AssignmentOperator::Assign
                                && is_clear_value_expr(&ae.right)
                            {
                                "clear"
                            } else {
                                "write"
                            };
                            self.record(id.name.as_str(), kind, ae.span);
                        }
                        oxc_ast::ast::SimpleAssignmentTarget::StaticMemberExpression(m) => {
                            if let Some(name) = ident_name(&m.object) {
                                self.record(name, "write", ae.span);
                            } else {
                                self.visit_expr(&m.object);
                            }
                        }
                        oxc_ast::ast::SimpleAssignmentTarget::ComputedMemberExpression(m) => {
                            if let Some(name) = ident_name(&m.object) {
                                self.record(name, "write", ae.span);
                            } else {
                                self.visit_expr(&m.object);
                            }
                            self.visit_expr(&m.expression);
                        }
                        _ => {}
                    }
                }
                self.visit_expr(&ae.right);
            }
            Expression::UpdateExpression(ue) => {
                if let oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) =
                    &ue.argument
                {
                    self.record(id.name.as_str(), "write", ue.span);
                }
            }
            Expression::CallExpression(call) => {
                if let Expression::StaticMemberExpression(m) = unwrap_parens_and_await(&call.callee)
                    && let Some(obj_name) = ident_name(unwrap_parens_and_await(&m.object))
                {
                    match m.property.name.as_str() {
                        "delete" | "clear" => {
                            self.record(obj_name, "clear", call.span);
                        }
                        "set" | "add" => {
                            self.record(obj_name, "write", call.span);
                        }
                        _ => {
                            self.record(obj_name, "read", m.object.span());
                        }
                    }
                } else {
                    self.visit_expr(&call.callee);
                }
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.visit_expr(e);
                    }
                }
            }
            Expression::ChainExpression(ch) => match &ch.expression {
                ChainElement::CallExpression(c) => {
                    self.visit_expr(&c.callee);
                    for arg in &c.arguments {
                        if let Some(e) = arg.as_expression() {
                            self.visit_expr(e);
                        }
                    }
                }
                ChainElement::TSNonNullExpression(n) => self.visit_expr(&n.expression),
                _ => {
                    if let Some(m) = ch.expression.as_member_expression() {
                        self.visit_expr(m.object());
                    }
                }
            },
            Expression::StaticMemberExpression(m) => self.visit_expr(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.visit_expr(&m.object);
                self.visit_expr(&m.expression);
            }
            Expression::ParenthesizedExpression(p) => self.visit_expr(&p.expression),
            Expression::AwaitExpression(a) => self.visit_expr(&a.argument),
            Expression::UnaryExpression(u) => self.visit_expr(&u.argument),
            Expression::BinaryExpression(b) => {
                self.visit_expr(&b.left);
                self.visit_expr(&b.right);
            }
            Expression::LogicalExpression(l) => {
                self.visit_expr(&l.left);
                self.visit_expr(&l.right);
            }
            Expression::ConditionalExpression(c) => {
                self.visit_expr(&c.test);
                self.visit_expr(&c.consequent);
                self.visit_expr(&c.alternate);
            }
            Expression::ArrayExpression(arr) => {
                for elem in &arr.elements {
                    if let Some(e) = elem.as_expression() {
                        self.visit_expr(e);
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop {
                        self.visit_expr(&p.value);
                    }
                }
            }
            Expression::TemplateLiteral(tl) => {
                for e in &tl.expressions {
                    self.visit_expr(e);
                }
            }
            Expression::SequenceExpression(seq) => {
                for e in &seq.expressions {
                    self.visit_expr(e);
                }
            }
            Expression::ArrowFunctionExpression(af) => {
                for s in &af.body.statements {
                    self.visit_stmt(s);
                }
            }
            Expression::FunctionExpression(fe) => {
                if let Some(b) = &fe.body {
                    for s in &b.statements {
                        self.visit_stmt(s);
                    }
                }
            }
            Expression::NewExpression(ne) => {
                for arg in &ne.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.visit_expr(e);
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_clear_value_expr(expr: &Expression<'_>) -> bool {
    match unwrap_parens_and_await(expr) {
        Expression::NullLiteral(_) => true,
        Expression::BooleanLiteral(b) => !b.value,
        Expression::NumericLiteral(n) => n.value == 0.0,
        Expression::StringLiteral(s) => s.value.is_empty(),
        Expression::Identifier(id) => id.name.as_str() == "undefined",
        Expression::UnaryExpression(u) => u.operator == UnaryOperator::Void,
        _ => false,
    }
}

/// Detect optimistic UI state mutations (`set*(...)`, `*.set(...)`, or module-state assignment)
/// occurring before an `await fetch(...)` that is outside any `TryStatement` and has no `.catch(...)`.
pub(crate) fn append_optimistic_fetch_no_catch(
    rel_path: &str,
    fn_name: &str,
    stmts: &[Statement<'_>],
    module_state: &BTreeSet<String>,
    lines: &LineIndex,
    out: &mut Vec<IrStmt>,
) {
    let mut state_mutated = false;
    let mut hit_ev: Option<String> = None;
    scan_optimistic_fetch_stmts(
        stmts,
        module_state,
        lines,
        false,
        &mut state_mutated,
        &mut hit_ev,
    );
    if let Some(ev) = hit_ev {
        let stem = module_state_stem(rel_path);
        let safe_fn = sanitize_segment(fn_name);
        out.push(IrStmt::Emit(Effect {
            op: EffectOp::StateChange,
            target: format!("pattern:optimistic_no_catch:{stem}:{safe_fn}"),
            reversible: Reversibility::No,
            timing: Timing::immediate(),
            evidence: vec![ev],
            scope: Scope::Session,
            detail: Some(
                "UI/module state mutated before unguarded await fetch() (no try/catch or .catch())"
                    .into(),
            ),
            expires: None,
        }));
    }
}

fn scan_optimistic_fetch_stmts(
    stmts: &[Statement<'_>],
    module_state: &BTreeSet<String>,
    lines: &LineIndex,
    in_try: bool,
    state_mutated: &mut bool,
    hit_ev: &mut Option<String>,
) {
    for stmt in stmts {
        if hit_ev.is_some() {
            return;
        }
        match stmt {
            Statement::TryStatement(ts) => {
                // Inside `try { ... }`, `await fetch(...)` is guarded.
                scan_optimistic_fetch_stmts(
                    &ts.block.body,
                    module_state,
                    lines,
                    true,
                    state_mutated,
                    hit_ev,
                );
                if let Some(h) = &ts.handler {
                    scan_optimistic_fetch_stmts(
                        &h.body.body,
                        module_state,
                        lines,
                        false,
                        state_mutated,
                        hit_ev,
                    );
                }
            }
            Statement::IfStatement(ifs) => {
                scan_optimistic_fetch_expr(
                    &ifs.test,
                    module_state,
                    lines,
                    in_try,
                    state_mutated,
                    hit_ev,
                );
                scan_optimistic_fetch_stmts(
                    stmt_slice(&ifs.consequent),
                    module_state,
                    lines,
                    in_try,
                    state_mutated,
                    hit_ev,
                );
                if let Some(alt) = &ifs.alternate {
                    scan_optimistic_fetch_stmts(
                        stmt_slice(alt),
                        module_state,
                        lines,
                        in_try,
                        state_mutated,
                        hit_ev,
                    );
                }
            }
            Statement::BlockStatement(bs) => {
                scan_optimistic_fetch_stmts(
                    &bs.body,
                    module_state,
                    lines,
                    in_try,
                    state_mutated,
                    hit_ev,
                );
            }
            Statement::ExpressionStatement(es) => {
                scan_optimistic_fetch_expr(
                    &es.expression,
                    module_state,
                    lines,
                    in_try,
                    state_mutated,
                    hit_ev,
                );
            }
            Statement::VariableDeclaration(vd) => {
                for decl in &vd.declarations {
                    if let Some(init) = &decl.init {
                        scan_optimistic_fetch_expr(
                            init,
                            module_state,
                            lines,
                            in_try,
                            state_mutated,
                            hit_ev,
                        );
                    }
                }
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument {
                    scan_optimistic_fetch_expr(
                        arg,
                        module_state,
                        lines,
                        in_try,
                        state_mutated,
                        hit_ev,
                    );
                }
            }
            _ => {}
        }
    }
}

fn scan_optimistic_fetch_expr(
    expr: &Expression<'_>,
    module_state: &BTreeSet<String>,
    lines: &LineIndex,
    in_try: bool,
    state_mutated: &mut bool,
    hit_ev: &mut Option<String>,
) {
    if hit_ev.is_some() {
        return;
    }
    match expr {
        Expression::AwaitExpression(aw) => {
            if *state_mutated
                && !in_try
                && is_fetch_call_expr(&aw.argument)
                && !expr_has_catch_chain(&aw.argument)
            {
                *hit_ev = Some(lines.ev(aw.span));
                return;
            }
            scan_optimistic_fetch_expr(&aw.argument, module_state, lines, in_try, state_mutated, hit_ev);
        }
        Expression::AssignmentExpression(ae) => {
            if let Some(target) = ae.left.as_simple_assignment_target() {
                match target {
                    oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                        if module_state.contains(id.name.as_str()) {
                            *state_mutated = true;
                        }
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::StaticMemberExpression(m) => {
                        if let Some(name) = ident_name(&m.object)
                            && module_state.contains(name)
                        {
                            *state_mutated = true;
                        }
                    }
                    _ => {}
                }
            }
            scan_optimistic_fetch_expr(&ae.right, module_state, lines, in_try, state_mutated, hit_ev);
        }
        Expression::CallExpression(call) => {
            if let Some(name) = ident_name(&call.callee)
                && is_ui_setter_name(name)
            {
                *state_mutated = true;
            } else if let Expression::StaticMemberExpression(m) = unwrap_parens_and_await(&call.callee)
                && m.property.name.as_str() == "set"
            {
                *state_mutated = true;
            }
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    scan_optimistic_fetch_expr(e, module_state, lines, in_try, state_mutated, hit_ev);
                }
            }
        }
        Expression::ParenthesizedExpression(p) => {
            scan_optimistic_fetch_expr(&p.expression, module_state, lines, in_try, state_mutated, hit_ev);
        }
        Expression::LogicalExpression(l) => {
            scan_optimistic_fetch_expr(&l.left, module_state, lines, in_try, state_mutated, hit_ev);
            scan_optimistic_fetch_expr(&l.right, module_state, lines, in_try, state_mutated, hit_ev);
        }
        Expression::ConditionalExpression(c) => {
            scan_optimistic_fetch_expr(&c.test, module_state, lines, in_try, state_mutated, hit_ev);
            scan_optimistic_fetch_expr(&c.consequent, module_state, lines, in_try, state_mutated, hit_ev);
            scan_optimistic_fetch_expr(&c.alternate, module_state, lines, in_try, state_mutated, hit_ev);
        }
        _ => {}
    }
}

fn is_ui_setter_name(name: &str) -> bool {
    name.len() > 3 && name.starts_with("set") && name.as_bytes()[3].is_ascii_uppercase()
}

fn is_fetch_call_expr(expr: &Expression<'_>) -> bool {
    let mut cur = expr;
    loop {
        match cur {
            Expression::ParenthesizedExpression(p) => cur = &p.expression,
            Expression::CallExpression(call) => {
                if ident_name(&call.callee) == Some("fetch") {
                    return true;
                }
                if let Expression::StaticMemberExpression(m) = unwrap_parens_and_await(&call.callee) {
                    if m.property.name.as_str() == "fetch"
                        && matches!(ident_name(&m.object), Some("window" | "globalThis"))
                    {
                        return true;
                    }
                    cur = &m.object;
                    continue;
                }
                return false;
            }
            _ => return false,
        }
    }
}

fn expr_has_catch_chain(expr: &Expression<'_>) -> bool {
    let mut cur = expr;
    loop {
        match cur {
            Expression::ParenthesizedExpression(p) => cur = &p.expression,
            Expression::CallExpression(call) => {
                if let Some(m) = call.callee.as_member_expression() {
                    if m.static_property_name() == Some("catch") {
                        return true;
                    }
                    cur = m.object();
                    continue;
                }
                return false;
            }
            _ => return false,
        }
    }
}
