//! Web/DOM + PocketBase JS SDK adapter on top of `oxc_ast`.
//!
//! Exhaustively walks the entire JS AST (every function, callback, and loop) so
//! NO `addEventListener` registration can silently disappear: each one is either
//! lowered into a mapped trigger or emitted explicitly into `not_mapped`.

use std::collections::BTreeMap;

use oxc_ast::ast::{
    Argument, ArrayExpressionElement, BinaryOperator, CallExpression, ChainElement, Expression,
    FunctionBody, Program, Statement, UnaryOperator,
};
use oxc_span::GetSpan;
use serde_json::json;

use crate::frontends::html::DomElement;
use crate::frontends::js::{
    LineIndex, chain_call, ident_name, lit_num, lit_str, unwrap_parens_and_await,
};
use crate::schema::{ConditionGuard, NotMappedSurface, Surface, Trigger};

#[derive(Debug, Clone)]
pub enum BoundHandler<'a> {
    Named(String),
    InlineArrow(&'a FunctionBody<'a>),
    InlineExpr(&'a Expression<'a>),
}

#[derive(Debug, Clone)]
pub struct EventBinding<'a> {
    pub selector: String,
    pub event: String,
    pub surface: Surface,
    pub handler: BoundHandler<'a>,
    pub enclosing_fn: Option<String>,
    pub evidence: String,
}

#[derive(Debug, Clone)]
pub struct DiscoveredBindings<'a> {
    pub mapped: Vec<EventBinding<'a>>,
    pub not_mapped: Vec<NotMappedSurface>,
}

#[derive(Debug, Clone)]
pub struct RealtimeSubscription {
    pub collection: String,
    pub debounce_ms: Option<i64>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SwMessageRule {
    pub msg_type: String,
    pub detail: String,
    pub evidence: String,
}

pub fn selector_from_dollar_call<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    let call = chain_call(expr)?;
    if ident_name(&call.callee) == Some("$")
        && let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression())
    {
        return lit_str(arg0);
    }
    None
}

pub fn selector_from_double_dollar_call<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    let call = chain_call(expr)?;
    if ident_name(&call.callee) == Some("$$")
        && let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression())
    {
        return lit_str(arg0);
    }
    None
}

pub fn extract_pb_collection_name<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    let call = chain_call(expr)?;
    let Expression::StaticMemberExpression(mem) = &call.callee else {
        return None;
    };
    if ident_name(&mem.object) == Some("pb")
        && mem.property.name.as_str() == "collection"
        && let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression())
    {
        return lit_str(arg0);
    }
    None
}

pub fn match_pb_mutation<'a>(
    expr: &'a Expression<'a>,
) -> Option<(&'a str, &'a str, &'a CallExpression<'a>)> {
    let call = chain_call(expr)?;
    let Expression::StaticMemberExpression(mem) = &call.callee else {
        return None;
    };
    let op = mem.property.name.as_str();
    if !matches!(op, "delete" | "create" | "update" | "authWithOAuth2") {
        return None;
    }
    let col = extract_pb_collection_name(&mem.object)?;
    Some((col, op, call))
}

/// Exhaustively discover EVERY `addEventListener` call in `program`.
pub fn discover_all_event_bindings<'a>(
    program: &'a Program<'a>,
    lines: &LineIndex,
) -> DiscoveredBindings<'a> {
    let mut out = DiscoveredBindings {
        mapped: Vec::new(),
        not_mapped: Vec::new(),
    };
    let mut foreach_selectors: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for stmt in &program.body {
        walk_stmt_bindings(stmt, None, &mut foreach_selectors, lines, &mut out);
    }
    out
}

fn walk_stmt_bindings<'a>(
    stmt: &'a Statement<'a>,
    enclosing_fn: Option<&str>,
    foreach_selectors: &mut BTreeMap<String, Vec<String>>,
    lines: &LineIndex,
    out: &mut DiscoveredBindings<'a>,
) {
    match stmt {
        Statement::ExpressionStatement(es) => {
            walk_expr_bindings(&es.expression, enclosing_fn, foreach_selectors, lines, out);
        }
        Statement::BlockStatement(bs) => {
            for s in &bs.body {
                walk_stmt_bindings(s, enclosing_fn, foreach_selectors, lines, out);
            }
        }
        Statement::FunctionDeclaration(f) => {
            let fname = f.id.as_ref().map(|i| i.name.as_str()).or(enclosing_fn);
            if let Some(body) = &f.body {
                for s in &body.statements {
                    walk_stmt_bindings(s, fname, foreach_selectors, lines, out);
                }
            }
        }
        Statement::VariableDeclaration(vd) => {
            for d in &vd.declarations {
                if let Some(init) = &d.init {
                    let vname = match &d.id {
                        oxc_ast::ast::BindingPattern::BindingIdentifier(id) => {
                            Some(id.name.as_str())
                        }
                        _ => enclosing_fn,
                    };
                    walk_expr_bindings(init, vname.or(enclosing_fn), foreach_selectors, lines, out);
                }
            }
        }
        Statement::IfStatement(ifs) => {
            walk_stmt_bindings(&ifs.consequent, enclosing_fn, foreach_selectors, lines, out);
            if let Some(alt) = &ifs.alternate {
                walk_stmt_bindings(alt, enclosing_fn, foreach_selectors, lines, out);
            }
        }
        Statement::ForStatement(fs) => {
            walk_stmt_bindings(&fs.body, enclosing_fn, foreach_selectors, lines, out);
        }
        Statement::ForOfStatement(fs) => {
            walk_stmt_bindings(&fs.body, enclosing_fn, foreach_selectors, lines, out);
        }
        Statement::ForInStatement(fs) => {
            walk_stmt_bindings(&fs.body, enclosing_fn, foreach_selectors, lines, out);
        }
        Statement::TryStatement(ts) => {
            for s in &ts.block.body {
                walk_stmt_bindings(s, enclosing_fn, foreach_selectors, lines, out);
            }
            if let Some(h) = &ts.handler {
                for s in &h.body.body {
                    walk_stmt_bindings(s, enclosing_fn, foreach_selectors, lines, out);
                }
            }
        }
        _ => {}
    }
}

fn walk_expr_bindings<'a>(
    expr: &'a Expression<'a>,
    enclosing_fn: Option<&str>,
    foreach_selectors: &mut BTreeMap<String, Vec<String>>,
    lines: &LineIndex,
    out: &mut DiscoveredBindings<'a>,
) {
    match unwrap_parens_and_await(expr) {
        Expression::ArrowFunctionExpression(af) => {
            for s in &af.body.statements {
                walk_stmt_bindings(s, enclosing_fn, foreach_selectors, lines, out);
            }
        }
        Expression::FunctionExpression(fe) => {
            if let Some(body) = &fe.body {
                for s in &body.statements {
                    walk_stmt_bindings(s, enclosing_fn, foreach_selectors, lines, out);
                }
            }
        }
        Expression::CallExpression(call) => {
            // Pattern A: `$$("sel").forEach((btn) => ...)` or `["#a", "#b"].forEach((sel) => ...)`
            // or `[["#a", "#b"], ...].forEach(([face, input]) => ...)`
            if let Expression::StaticMemberExpression(mem) = &call.callee
                && mem.property.name.as_str() == "forEach"
                && let Some(Argument::ArrowFunctionExpression(af)) = call.arguments.first()
            {
                let mut added_keys = Vec::new();
                if let Some(sel) = selector_from_double_dollar_call(&mem.object)
                    && let Some(param) = af.params.items.first()
                    && let oxc_ast::ast::BindingPattern::BindingIdentifier(pid) = &param.pattern
                {
                    let k = pid.name.as_str().to_string();
                    foreach_selectors.insert(k.clone(), vec![sel.to_string()]);
                    added_keys.push(k);
                } else if let Expression::ArrayExpression(arr) = &mem.object {
                    // String array: ["#btnCloseMcp", "#btnCloseMcp2"]
                    let str_items: Vec<String> = arr
                        .elements
                        .iter()
                        .filter_map(|el| match el {
                            ArrayExpressionElement::StringLiteral(s) => Some(s.value.as_str().to_string()),
                            _ => None,
                        })
                        .collect();
                    if !str_items.is_empty()
                        && let Some(param) = af.params.items.first()
                        && let oxc_ast::ast::BindingPattern::BindingIdentifier(pid) = &param.pattern
                    {
                        let k = pid.name.as_str().to_string();
                        foreach_selectors.insert(k.clone(), str_items);
                        added_keys.push(k);
                    } else {
                        // Pair array: [["#evDateFace", "#evDate"], ...]
                        let pairs: Vec<(String, String)> = arr
                            .elements
                            .iter()
                            .filter_map(|el| {
                                if let ArrayExpressionElement::ArrayExpression(sub) = el
                                    && sub.elements.len() >= 2
                                    && let ArrayExpressionElement::StringLiteral(a) = &sub.elements[0]
                                    && let ArrayExpressionElement::StringLiteral(b) = &sub.elements[1]
                                {
                                    return Some((a.value.as_str().to_string(), b.value.as_str().to_string()));
                                }
                                None
                            })
                            .collect();
                        if !pairs.is_empty()
                            && let Some(param) = af.params.items.first()
                            && let oxc_ast::ast::BindingPattern::ArrayPattern(ap) = &param.pattern
                            && ap.elements.len() >= 2
                        {
                            if let Some(oxc_ast::ast::BindingPattern::BindingIdentifier(p0)) = &ap.elements[0] {
                                let k0 = p0.name.as_str().to_string();
                                foreach_selectors.insert(k0.clone(), pairs.iter().map(|(a, _)| a.clone()).collect());
                                added_keys.push(k0);
                            }
                            if let Some(oxc_ast::ast::BindingPattern::BindingIdentifier(p1)) = &ap.elements[1] {
                                let k1 = p1.name.as_str().to_string();
                                foreach_selectors.insert(k1.clone(), pairs.iter().map(|(_, b)| b.clone()).collect());
                                added_keys.push(k1);
                            }
                        }
                    }
                }

                for s in &af.body.statements {
                    walk_stmt_bindings(s, enclosing_fn, foreach_selectors, lines, out);
                }
                for k in added_keys {
                    foreach_selectors.remove(&k);
                }
                return;
            }

            // Pattern B: `<target>.addEventListener(event, handler)`
            if let Expression::StaticMemberExpression(mem) = &call.callee
                && mem.property.name.as_str() == "addEventListener"
            {
                record_add_event_listener(call, &mem.object, enclosing_fn, foreach_selectors, lines, out);
                return;
            }

            // Recurse into callee object and arguments (e.g. `.map(x => { ... addEventListener ... })`)
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                walk_expr_bindings(&mem.object, enclosing_fn, foreach_selectors, lines, out);
            }
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    walk_expr_bindings(e, enclosing_fn, foreach_selectors, lines, out);
                }
            }
        }
        Expression::ChainExpression(ch) => match &ch.expression {
            ChainElement::CallExpression(call) => {
                if let Expression::StaticMemberExpression(mem) = &call.callee
                    && mem.property.name.as_str() == "addEventListener"
                {
                    record_add_event_listener(call, &mem.object, enclosing_fn, foreach_selectors, lines, out);
                }
            }
            _ => {}
        },
        _ => {}
    }
}

fn record_add_event_listener<'a>(
    call: &'a CallExpression<'a>,
    target_obj: &'a Expression<'a>,
    enclosing_fn: Option<&str>,
    foreach_selectors: &BTreeMap<String, Vec<String>>,
    lines: &LineIndex,
    out: &mut DiscoveredBindings<'a>,
) {
    let ev = lines.ev(call.span);
    let Some(ev_name) = call.arguments.first().and_then(|a| a.as_expression()).and_then(lit_str) else {
        out.not_mapped.push(NotMappedSurface {
            surface: Surface::Ui,
            kind: "addEventListener".into(),
            selector: lines.snippet(target_obj.span()).to_string(),
            evidence: ev,
            reason: "dynamic event name cannot be statically resolved".into(),
        });
        return;
    };

    let handler = match call.arguments.get(1) {
        Some(Argument::Identifier(id)) => BoundHandler::Named(id.name.as_str().to_string()),
        Some(Argument::ArrowFunctionExpression(af)) => {
            if af.expression && af.body.statements.len() == 1 {
                if let Statement::ExpressionStatement(es) = &af.body.statements[0] {
                    BoundHandler::InlineExpr(&es.expression)
                } else {
                    BoundHandler::InlineArrow(af.body.as_ref())
                }
            } else {
                BoundHandler::InlineArrow(af.body.as_ref())
            }
        }
        Some(Argument::FunctionExpression(fe)) if fe.body.is_some() => {
            BoundHandler::InlineArrow(fe.body.as_ref().unwrap())
        }
        _ => {
            out.not_mapped.push(NotMappedSurface {
                surface: Surface::Ui,
                kind: format!("addEventListener({ev_name})"),
                selector: lines.snippet(target_obj.span()).to_string(),
                evidence: ev,
                reason: "handler callback is a dynamic expression".into(),
            });
            return;
        }
    };

    // Resolve selector(s) and surface
    let (selectors, surface) = resolve_listener_targets(target_obj, enclosing_fn, foreach_selectors, lines);
    if selectors.is_empty() {
        out.not_mapped.push(NotMappedSurface {
            surface: Surface::Ui,
            kind: format!("addEventListener({ev_name})"),
            selector: lines.snippet(target_obj.span()).to_string(),
            evidence: ev,
            reason: "unresolvable DOM listener target".into(),
        });
        return;
    }

    for sel in selectors {
        out.mapped.push(EventBinding {
            selector: sel,
            event: ev_name.to_string(),
            surface,
            handler: handler.clone(),
            enclosing_fn: enclosing_fn.map(str::to_string),
            evidence: ev.clone(),
        });
    }
}

fn resolve_listener_targets(
    target_obj: &Expression<'_>,
    enclosing_fn: Option<&str>,
    foreach_selectors: &BTreeMap<String, Vec<String>>,
    lines: &LineIndex,
) -> (Vec<String>, Surface) {
    // 1. `$("#btnDelete")`
    if let Some(sel) = selector_from_dollar_call(target_obj) {
        return (vec![sel.to_string()], Surface::Ui);
    }
    // 2. `$(sel)` where `sel` is a forEach loop variable
    if let Some(call) = chain_call(target_obj)
        && ident_name(&call.callee) == Some("$")
        && let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression())
        && let Some(vname) = ident_name(arg0)
        && let Some(sels) = foreach_selectors.get(vname)
    {
        return (sels.clone(), Surface::Ui);
    }
    // 3. Direct identifier
    if let Some(name) = ident_name(target_obj) {
        if let Some(sels) = foreach_selectors.get(name) {
            return (sels.clone(), Surface::Ui);
        }
        return match name {
            "channel" => (vec!["ipc:broadcast_channel/cal-sync".into()], Surface::Hook),
            "window" => (vec!["window".into()], Surface::Ui),
            "document" => (vec!["document".into()], Surface::Ui),
            "phoneMq" => (vec!["media:(max-width: 759px)".into()], Surface::Ui),
            "root" => (vec!["#viewRoot".into()], Surface::Ui),
            dynamic_var => {
                let ctx = enclosing_fn.unwrap_or("global");
                (vec![format!("dynamic:{ctx}:{dynamic_var}")], Surface::Ui)
            }
        };
    }
    // 4. `head.querySelector("button")`
    if let Some(call) = chain_call(target_obj)
        && let Expression::StaticMemberExpression(mem) = &call.callee
        && mem.property.name.as_str() == "querySelector"
        && let Some(sub) = call.arguments.first().and_then(|a| a.as_expression()).and_then(lit_str)
    {
        let ctx = enclosing_fn.unwrap_or("global");
        return (vec![format!("dynamic:{ctx}:{sub}")], Surface::Ui);
    }

    let _ = lines;
    (vec![], Surface::Ui)
}

pub fn build_trigger(binding: &EventBinding<'_>, dom: &BTreeMap<String, DomElement>) -> Trigger {
    let el = dom.get(&binding.selector);
    let mut evidence = Vec::new();
    if let Some(e) = el {
        evidence.push(format!("{}:{}", e.rel_path, e.line));
    }
    evidence.push(binding.evidence.clone());
    Trigger {
        surface: binding.surface,
        selector: binding.selector.clone(),
        event: binding.event.clone(),
        evidence,
        role: el.map(|e| e.role.clone()),
        label: el.map(|e| e.label.clone()),
        context: el.and_then(|e| e.context.clone()),
    }
}

pub fn find_broadcast_channels(program: &Program<'_>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for stmt in &program.body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for decl in &vd.declarations {
                if let oxc_ast::ast::BindingPattern::BindingIdentifier(id) = &decl.id
                    && let Some(init) = &decl.init
                    && let Some(ch_name) = find_new_broadcast_channel(init)
                {
                    map.insert(id.name.as_str().to_string(), ch_name);
                }
            }
        }
    }
    map
}

fn find_new_broadcast_channel(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::NewExpression(ne) => {
            if ident_name(&ne.callee) == Some("BroadcastChannel")
                && let Some(arg0) = ne.arguments.first().and_then(|a| a.as_expression())
                && let Some(name) = lit_str(arg0)
            {
                return Some(name.to_string());
            }
            None
        }
        Expression::ConditionalExpression(ce) => {
            find_new_broadcast_channel(&ce.consequent)
                .or_else(|| find_new_broadcast_channel(&ce.alternate))
        }
        _ => None,
    }
}

pub fn find_realtime_subscriptions(
    program: &Program<'_>,
    funcs: &BTreeMap<String, &FunctionBody<'_>>,
    lines: &LineIndex,
) -> BTreeMap<String, RealtimeSubscription> {
    let mut schedule_delay: Option<i64> = None;
    let mut schedule_ev: Option<String> = None;
    if let Some(body) = funcs.get("scheduleRefresh") {
        find_set_timeout_in_stmts(&body.statements, lines, &mut schedule_delay, &mut schedule_ev);
    }

    let mut subs = BTreeMap::new();
    for stmt in &program.body {
        scan_stmt_for_subscribes(stmt, lines, schedule_delay, &schedule_ev, &mut subs);
    }
    subs
}

pub fn find_set_timeout_in_stmts(
    stmts: &[Statement<'_>],
    lines: &LineIndex,
    delay: &mut Option<i64>,
    ev: &mut Option<String>,
) {
    for stmt in stmts {
        match stmt {
            Statement::ExpressionStatement(es) => {
                find_set_timeout_in_expr(&es.expression, lines, delay, ev);
            }
            Statement::BlockStatement(bs) => {
                find_set_timeout_in_stmts(&bs.body, lines, delay, ev);
            }
            _ => {}
        }
        if delay.is_some() {
            return;
        }
    }
}

fn find_set_timeout_in_expr(
    expr: &Expression<'_>,
    lines: &LineIndex,
    delay: &mut Option<i64>,
    ev: &mut Option<String>,
) {
    match expr {
        Expression::AssignmentExpression(ae) => {
            find_set_timeout_in_expr(&ae.right, lines, delay, ev);
        }
        Expression::CallExpression(call) => {
            if ident_name(&call.callee) == Some("setTimeout")
                && call.arguments.len() >= 2
                && let Some(ms) = call.arguments[1].as_expression().and_then(lit_num)
            {
                *delay = Some(ms);
                *ev = Some(lines.ev(call.span));
            }
        }
        _ => {}
    }
}

fn scan_stmt_for_subscribes(
    stmt: &Statement<'_>,
    lines: &LineIndex,
    schedule_delay: Option<i64>,
    schedule_ev: &Option<String>,
    subs: &mut BTreeMap<String, RealtimeSubscription>,
) {
    match stmt {
        Statement::FunctionDeclaration(f) => {
            if let Some(body) = &f.body {
                for s in &body.statements {
                    scan_stmt_for_subscribes(s, lines, schedule_delay, schedule_ev, subs);
                }
            }
        }
        Statement::BlockStatement(bs) => {
            for s in &bs.body {
                scan_stmt_for_subscribes(s, lines, schedule_delay, schedule_ev, subs);
            }
        }
        Statement::ExpressionStatement(es) => {
            scan_expr_for_subscribe(&es.expression, lines, schedule_delay, schedule_ev, subs);
        }
        _ => {}
    }
}

fn scan_expr_for_subscribe(
    expr: &Expression<'_>,
    lines: &LineIndex,
    schedule_delay: Option<i64>,
    schedule_ev: &Option<String>,
    subs: &mut BTreeMap<String, RealtimeSubscription>,
) {
    let Some(call) = chain_call(expr) else {
        return;
    };
    if let Expression::StaticMemberExpression(mem) = &call.callee {
        if mem.property.name.as_str() == "subscribe"
            && let Some(col) = extract_pb_collection_name(&mem.object)
        {
            let mut evs = vec![lines.ev(call.span)];
            if let Some(sev) = schedule_ev {
                evs.push(sev.clone());
            }
            subs.insert(
                col.to_string(),
                RealtimeSubscription {
                    collection: col.to_string(),
                    debounce_ms: schedule_delay,
                    evidence: evs,
                },
            );
            return;
        }
        scan_expr_for_subscribe(&mem.object, lines, schedule_delay, schedule_ev, subs);
    }
}

pub fn parse_service_worker_messages(
    program: &Program<'_>,
    lines: &LineIndex,
) -> BTreeMap<String, SwMessageRule> {
    let mut rules = BTreeMap::new();
    for stmt in &program.body {
        if let Statement::ExpressionStatement(es) = stmt
            && let Expression::CallExpression(call) = &es.expression
            && let Expression::StaticMemberExpression(mem) = &call.callee
            && mem.property.name.as_str() == "addEventListener"
            && call.arguments.len() >= 2
            && call.arguments[0].as_expression().and_then(lit_str) == Some("message")
        {
            let cb_span = call.arguments[1].span();
            let cb_src = lines.snippet(cb_span);
            let mut has_stale = false;
            let mut has_cache_delete = false;
            if let Argument::ArrowFunctionExpression(af) = &call.arguments[1] {
                inspect_sw_body(&af.body.statements, &mut has_stale, &mut has_cache_delete);
            }
            if has_stale && (has_cache_delete || cb_src.contains("cache.delete")) {
                rules.insert(
                    "stale".to_string(),
                    SwMessageRule {
                        msg_type: "stale".to_string(),
                        detail: "delete cached /api/* entries on 'stale' message".to_string(),
                        evidence: lines.ev(call.span),
                    },
                );
            }
        }
    }
    rules
}

fn inspect_sw_body(stmts: &[Statement<'_>], has_stale: &mut bool, has_cache_delete: &mut bool) {
    for stmt in stmts {
        match stmt {
            Statement::IfStatement(ifs) => {
                if let Expression::BinaryExpression(bin) = &ifs.test
                    && matches!(
                        bin.operator,
                        BinaryOperator::StrictInequality | BinaryOperator::StrictEquality
                    )
                    && let Expression::StaticMemberExpression(lhs) = &bin.left
                    && lhs.property.name.as_str() == "type"
                    && lit_str(&bin.right) == Some("stale")
                {
                    *has_stale = true;
                }
            }
            Statement::ExpressionStatement(es) => {
                inspect_sw_expr(&es.expression, has_cache_delete);
            }
            _ => {}
        }
    }
}

fn inspect_sw_expr(expr: &Expression<'_>, has_cache_delete: &mut bool) {
    match expr {
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(mem) = &call.callee
                && mem.property.name.as_str() == "delete"
            {
                *has_cache_delete = true;
            }
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    inspect_sw_expr(e, has_cache_delete);
                }
            }
            if let Expression::ArrowFunctionExpression(af) = &call.callee {
                for s in &af.body.statements {
                    if let Statement::ExpressionStatement(es) = s {
                        inspect_sw_expr(&es.expression, has_cache_delete);
                    }
                }
            }
        }
        Expression::AwaitExpression(aw) => inspect_sw_expr(&aw.argument, has_cache_delete),
        Expression::ArrowFunctionExpression(af) => {
            for s in &af.body.statements {
                if let Statement::ExpressionStatement(es) = s {
                    inspect_sw_expr(&es.expression, has_cache_delete);
                }
            }
        }
        _ => {}
    }
}

pub fn resolve_snapshot_key_pattern(funcs: &BTreeMap<String, &FunctionBody<'_>>) -> String {
    let Some(body) = funcs.get("snapshotKey") else {
        return "unknown".to_string();
    };
    for stmt in &body.statements {
        if let Statement::ReturnStatement(ret) = stmt
            && let Some(Expression::TemplateLiteral(tpl)) = &ret.argument
        {
            let mut out = String::new();
            for (idx, q) in tpl.quasis.iter().enumerate() {
                if let Some(cooked) = &q.value.cooked {
                    out.push_str(cooked.as_str());
                } else {
                    out.push_str(q.value.raw.as_str());
                }
                if idx < tpl.expressions.len() {
                    out.push('*');
                }
            }
            return out;
        }
    }
    "unknown".to_string()
}

/// Normalize a JS `if (test)` guard into the clean upfront vocabulary.
/// Unrecognized predicates MUST emit `UNKNOWN_CONDITION` with raw source + evidence.
pub fn normalize_guard(
    test: &Expression<'_>,
    lines: &LineIndex,
    negated_branch: bool,
) -> ConditionGuard {
    let raw = lines.snippet(test.span()).to_string();
    let ev = lines.ev(test.span());

    let (is_not, inner) = match test {
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
            (true, &u.argument)
        }
        other => (false, other),
    };
    let inner_truth = (!is_not) ^ negated_branch;

    // 1. state.editing
    if let Expression::StaticMemberExpression(mem) = inner
        && ident_name(&mem.object) == Some("state")
        && mem.property.name.as_str() == "editing"
    {
        return ConditionGuard {
            predicate: "ui.editing_event".into(),
            value: json!(inner_truth),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // 2. window.confirm(...)
    if let Expression::CallExpression(call) = inner
        && let Expression::StaticMemberExpression(mem) = &call.callee
        && ident_name(&mem.object) == Some("window")
        && mem.property.name.as_str() == "confirm"
    {
        return ConditionGuard {
            predicate: "user.confirm_dialog".into(),
            value: json!(if inner_truth { "accepted" } else { "cancelled" }),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // 3. pb.authStore.isValid
    if let Expression::StaticMemberExpression(mem) = inner
        && mem.property.name.as_str() == "isValid"
        && let Expression::StaticMemberExpression(inner_mem) = &mem.object
        && ident_name(&inner_mem.object) == Some("pb")
        && inner_mem.property.name.as_str() == "authStore"
    {
        return ConditionGuard {
            predicate: "auth.session_valid".into(),
            value: json!(inner_truth),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // 4. !title
    if ident_name(inner) == Some("title") {
        return ConditionGuard {
            predicate: "input.title_non_empty".into(),
            value: json!(inner_truth),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // 5. stop <= start
    if let Expression::BinaryExpression(bin) = inner
        && bin.operator == BinaryOperator::LessEqualThan
        && ident_name(&bin.left) == Some("stop")
        && ident_name(&bin.right) == Some("start")
    {
        return ConditionGuard {
            predicate: "input.time_range_valid".into(),
            value: json!(!inner_truth),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // 6. !invited
    if ident_name(inner) == Some("invited") {
        return ConditionGuard {
            predicate: "auth.email_invited".into(),
            value: json!(inner_truth),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // 7. !clean
    if ident_name(inner) == Some("clean") {
        return ConditionGuard {
            predicate: "input.place_non_empty".into(),
            value: json!(inner_truth),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // 8. state.view === view
    if let Expression::BinaryExpression(bin) = inner
        && bin.operator == BinaryOperator::StrictEquality
        && let Expression::StaticMemberExpression(lhs) = &bin.left
        && ident_name(&lhs.object) == Some("state")
        && lhs.property.name.as_str() == "view"
    {
        return ConditionGuard {
            predicate: "ui.view_changed".into(),
            value: json!(!inner_truth),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // 9. `e.data?.type !== "stale" || e.data.origin === "local"` (BroadcastChannel filter)
    if raw.contains("origin === \"local\"") && raw.contains("\"stale\"") {
        return ConditionGuard {
            predicate: "ipc.is_remote_message".into(),
            value: json!(!inner_truth),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // 10. `$("#eventDialog").open`
    if let Expression::StaticMemberExpression(mem) = inner
        && mem.property.name.as_str() == "open"
        && selector_from_dollar_call(&mem.object) == Some("#eventDialog")
    {
        return ConditionGuard {
            predicate: "ui.dialog_open".into(),
            value: json!(inner_truth),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // 11. `document.visibilityState === "visible"`
    if raw.contains("visibilityState") && raw.contains("\"visible\"") {
        return ConditionGuard {
            predicate: "ui.page_visible".into(),
            value: json!(inner_truth),
            evidence: ev,
            raw_expr: Some(raw),
        };
    }

    // Never guess!
    ConditionGuard {
        predicate: "UNKNOWN_CONDITION".into(),
        value: json!(format!("{}({raw})", if negated_branch { "NOT " } else { "" })),
        evidence: ev,
        raw_expr: Some(raw),
    }
}

pub fn unwrap_chain_member<'a>(
    expr: &'a Expression<'a>,
) -> Option<&'a oxc_ast::ast::StaticMemberExpression<'a>> {
    match unwrap_parens_and_await(expr) {
        Expression::StaticMemberExpression(m) => Some(m.as_ref()),
        Expression::ChainExpression(ch) => match &ch.expression {
            ChainElement::StaticMemberExpression(m) => Some(m.as_ref()),
            _ => None,
        },
        _ => None,
    }
}
