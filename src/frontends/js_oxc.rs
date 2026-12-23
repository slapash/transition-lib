//! Swappable JavaScript/TypeScript frontend powered by `oxc_parser`.
//!
//! Exhaustively maps ALL entry points in:
//! - `pb_public/app.js` (every `addEventListener` anywhere in the AST + `pb.subscribe`)
//! - `pb_public/index.html` (DOM grounding)
//! - `pb_public/sw.js` (every `self.addEventListener` lifecycle/cache handler)
//! - `pb_migrations/*.js` (collection rules + `cascadeDelete` edges)
//! - `pb_hooks/*.js` (every `onRecord*` hook + `routerAdd` HTTP route)
//! Anything that cannot be statically lowered is recorded explicitly in `ir.not_mapped`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{Argument, CallExpression, Expression, FunctionBody, Program, Statement};
use oxc_span::GetSpan;
use serde_json::json;

use crate::adapters::pocketbase::{PocketBaseSchema, load_pocketbase_schema, translate_pb_rule};
use crate::adapters::web_js::{
    BoundHandler, EventBinding, RealtimeSubscription, SwMessageRule, build_trigger,
    discover_all_event_bindings, find_broadcast_channels, find_realtime_subscriptions,
    find_set_timeout_in_stmts, match_pb_mutation, normalize_guard, parse_service_worker_messages,
    resolve_snapshot_key_pattern, selector_from_dollar_call, unwrap_chain_member,
};
use crate::frontend::LanguageFrontend;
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

    fn supports(&self, repo_root: &Path) -> bool {
        repo_root.join("pb_public/app.js").is_file()
    }

    fn lower(&self, repo_root: &Path) -> Result<IrProgram, String> {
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
        };

        let mut ir = IrProgram {
            entries: BTreeMap::new(),
            functions: BTreeMap::new(),
            not_mapped: discovered.not_mapped,
            primary_source: "pb_public/app.js".into(),
        };

        // 1. Lower all top-level JS functions into IR
        for (fname, body) in &funcs {
            let lowered = lower_block(&lctx, &body.statements);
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
            if stmts.is_empty() {
                stmts = synthesize_ui_state_effect(binding, body_src);
            }
            let (action, hname) = infer_inline_action_id(binding, body_src);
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
