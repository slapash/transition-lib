//! Language-agnostic symbolic path walker over `IrProgram`.
//!
//! ZERO imports from `oxc_*`, Python, C, or any language AST.
//! Every swappable `LanguageFrontend` lowers to `IrProgram`, and this single
//! deterministic compiler produces `ActionTransition` / `TransitionLibrary`.

use std::collections::HashSet;

use serde_json::json;

use crate::ir::{IrProgram, IrStmt};
use crate::schema::{
    ActionTransition, Branch, ConditionGuard, Effect, EffectOp, LibrarySummary, MappingStatus,
    Outcome, Reversibility, Scope, Timing, TimingPhase, TransitionLibrary, Trigger,
};

pub fn compile_library(
    ir: &IrProgram,
    app: &str,
    commit: &str,
    frontends: Vec<String>,
) -> TransitionLibrary {
    let actions: Vec<ActionTransition> = ir
        .entries
        .keys()
        .map(|action| compile_action(ir, app, commit, action))
        .collect();

    let total_actions = actions.len();
    let mapped_actions = actions
        .iter()
        .filter(|a| a.status == MappingStatus::Mapped)
        .count();
    let partial_actions = actions
        .iter()
        .filter(|a| a.status == MappingStatus::Partial)
        .count();
    let mapped_triggers: usize = actions.iter().map(|a| a.triggers.len().max(1)).sum();
    // A skipped source is a coverage warning, not a known entry point.
    let not_mapped_surfaces = ir
        .not_mapped
        .iter()
        .filter(|item| item.kind != crate::schema::SIZE_LIMIT_KIND)
        .count();
    let total_entry_points = mapped_triggers + not_mapped_surfaces;
    let actions_with_irreversible_effects = actions
        .iter()
        .filter(|a| {
            a.branches
                .iter()
                .flat_map(|b| &b.effects)
                .any(|e| e.reversible == Reversibility::No)
        })
        .count();
    let total_unknowns = actions.iter().map(|a| a.unknown_count).sum();

    TransitionLibrary {
        dsl_version: "0.1".into(),
        app: app.to_string(),
        commit: commit.to_string(),
        frontends,
        summary: LibrarySummary {
            total_entry_points,
            total_actions,
            mapped_actions,
            partial_actions,
            not_mapped_surfaces,
            actions_with_irreversible_effects,
            total_unknowns,
        },
        source_hashes: Default::default(),
        actions,
        not_mapped: ir.not_mapped.clone(),
    }
}

pub fn compile_action(
    ir: &IrProgram,
    app: &str,
    commit: &str,
    action: &str,
) -> ActionTransition {
    let (handler_name, triggers): (String, Vec<Trigger>) = match ir.entries.get(action) {
        Some(entry) => (entry.handler_name.clone(), entry.triggers.clone()),
        None => {
            let fallback = action.strip_prefix("ui.").unwrap_or(action).to_string();
            (fallback, vec![])
        }
    };

    let branches = walk_ir_handler(ir, &handler_name);
    let unknown_count = branches
        .iter()
        .map(|b| {
            b.effects
                .iter()
                .filter(|e| e.op == EffectOp::UnknownEffect)
                .count()
                + b.guards
                    .iter()
                    .filter(|g| g.predicate == "UNKNOWN_CONDITION")
                    .count()
        })
        .sum();

    let status = if unknown_count == 0 {
        MappingStatus::Mapped
    } else {
        MappingStatus::Partial
    };

    ActionTransition {
        dsl_version: "0.1".into(),
        app: app.to_string(),
        commit: commit.to_string(),
        action: action.to_string(),
        status,
        triggers,
        branches,
        unknown_count,
    }
}

pub fn walk_ir_handler(ir: &IrProgram, handler_name: &str) -> Vec<Branch> {
    let Some(stmts) = ir.functions.get(handler_name) else {
        let ev = format!("{}:0", ir.primary_source);
        return vec![Branch {
            id: "unresolved_handler".into(),
            guards: vec![],
            effects: vec![Effect {
                op: EffectOp::UnknownEffect,
                target: format!("fn:{handler_name}"),
                reversible: Reversibility::Unknown,
                timing: Timing::immediate(),
                evidence: vec![ev.clone()],
                scope: Scope::Unknown,
                detail: Some("handler function definition not found".into()),
                expires: None,
            }],
            outcome: Outcome::Unknown,
            evidence: vec![ev],
            next_actions: vec![],
            blocks_on_stdin: None,
        }];
    };

    let mut stack = vec![handler_name.to_string()];
    let raw = walk_stmts(ir, stmts, &[], &[], &mut stack);
    disambiguate_branch_ids(raw)
}

fn walk_stmts(
    ir: &IrProgram,
    stmts: &[IrStmt],
    guards: &[ConditionGuard],
    effects: &[Effect],
    call_stack: &mut Vec<String>,
) -> Vec<Branch> {
    let mut branches = Vec::new();
    let mut cur_guards = guards.to_vec();
    let mut cur_effects = effects.to_vec();

    for (idx, stmt) in stmts.iter().enumerate() {
        let rest = &stmts[idx + 1..];
        match stmt {
            IrStmt::GuardReturn {
                true_guard,
                false_guard,
                before_return,
                exit_outcome,
                branch_id,
            } => {
                // Early-return branch
                if is_guard_consistent(&cur_guards, true_guard) {
                    let mut br_guards = cur_guards.clone();
                    push_guard_unique(&mut br_guards, true_guard.clone());
                    let mut br_effects = cur_effects.clone();
                    collect_linear_effects(ir, before_return, call_stack, None, &mut br_effects);
                    let outcome = if *exit_outcome != Outcome::Noop {
                        *exit_outcome
                    } else if br_effects.is_empty() {
                        Outcome::Noop
                    } else {
                        Outcome::Mutated
                    };
                    branches.push(Branch {
                        id: branch_id
                            .clone()
                            .unwrap_or_else(|| name_guard_branch(true_guard)),
                        guards: br_guards,
                        effects: dedup_effects(br_effects),
                        outcome,
                        evidence: vec![true_guard.evidence.clone()],
                        next_actions: vec![],
                        blocks_on_stdin: None,
                    });
                }
                // Continuation requires false_guard
                if !is_guard_consistent(&cur_guards, false_guard) {
                    return branches;
                }
                push_guard_unique(&mut cur_guards, false_guard.clone());
            }
            IrStmt::BranchSplit {
                then_guard,
                else_guard,
                then_body,
                else_body,
            } => {
                // Fork execution across both arms + the continuation `rest`
                if is_guard_consistent(&cur_guards, then_guard) {
                    let mut tg = cur_guards.clone();
                    push_guard_unique(&mut tg, then_guard.clone());
                    let mut seq = then_body.clone();
                    seq.extend_from_slice(rest);
                    branches.extend(walk_stmts(ir, &seq, &tg, &cur_effects, call_stack));
                }
                if is_guard_consistent(&cur_guards, else_guard) {
                    let mut eg = cur_guards.clone();
                    push_guard_unique(&mut eg, else_guard.clone());
                    let mut seq = else_body.clone();
                    seq.extend_from_slice(rest);
                    branches.extend(walk_stmts(ir, &seq, &eg, &cur_effects, call_stack));
                }
                return branches;
            }
            IrStmt::TryMutation {
                mutation,
                after_success,
                on_error,
                catch_evidence,
                error_predicate,
            } => {
                let err_pred = error_predicate
                    .as_deref()
                    .unwrap_or("net.backend_reachable");

                // A. Success path: rules pass + transport/permission OK
                let mut ok_guards = cur_guards.clone();
                let mut ok_consistent = true;
                for rg in &mutation.rule_guards {
                    if !is_guard_consistent(&ok_guards, rg) {
                        ok_consistent = false;
                        break;
                    }
                    push_guard_unique(&mut ok_guards, rg.clone());
                }
                let ok_err_guard = ConditionGuard {
                    predicate: err_pred.into(),
                    value: json!(true),
                    evidence: mutation.call_evidence.clone(),
                    raw_expr: None,
                };
                if ok_consistent && is_guard_consistent(&ok_guards, &ok_err_guard) {
                    push_guard_unique(&mut ok_guards, ok_err_guard);

                    let mut ok_effects = cur_effects.clone();
                    let mut main_ev = vec![mutation.call_evidence.clone()];
                    if let Some(re) = &mutation.rule_evidence {
                        main_ev.push(re.clone());
                    }
                    ok_effects.push(Effect {
                        op: mutation.op,
                        target: mutation.target.clone(),
                        reversible: mutation.reversible,
                        timing: Timing::immediate(),
                        evidence: main_ev,
                        scope: mutation.scope,
                        detail: None,
                        expires: None,
                    });

                    // Walk after_success + rest (supporting nested mutations / conditionals!)
                    let mut cont = after_success.clone();
                    cont.extend_from_slice(rest);
                    if cont.iter().any(|s| {
                        matches!(
                            s,
                            IrStmt::BranchSplit { .. }
                                | IrStmt::TryMutation { .. }
                                | IrStmt::GuardReturn { .. }
                        )
                    }) {
                        let sub_branches =
                            walk_stmts(ir, &cont, &ok_guards, &ok_effects, call_stack);
                        for mut sb in sub_branches {
                            sb.effects.extend(mutation.implied_effects.clone());
                            sb.effects = dedup_effects(sb.effects);
                            branches.push(sb);
                        }
                    } else {
                        collect_linear_effects(ir, &cont, call_stack, None, &mut ok_effects);
                        ok_effects.extend(mutation.implied_effects.clone());

                        let ok_id = if mutation.op_name.ends_with('e') {
                            format!("{}d", mutation.op_name)
                        } else {
                            format!("{}ed", mutation.op_name)
                        };
                        branches.push(Branch {
                            id: ok_id,
                            guards: ok_guards,
                            effects: dedup_effects(ok_effects),
                            outcome: Outcome::Mutated,
                            evidence: vec![mutation.call_evidence.clone()],
                            next_actions: vec![],
                            blocks_on_stdin: None,
                        });
                    }
                }

                // Collect error-handler effects once
                let mut err_effects = Vec::new();
                collect_linear_effects(ir, on_error, call_stack, None, &mut err_effects);

                // B. Rule-rejected path
                if !mutation.rule_guards.is_empty() {
                    let mut rej_guards = cur_guards.clone();
                    let mut rej_consistent = true;
                    for rg in &mutation.rule_guards {
                        let neg = negate_rule_guard(rg);
                        if !is_guard_consistent(&rej_guards, &neg) {
                            rej_consistent = false;
                            break;
                        }
                        push_guard_unique(&mut rej_guards, neg);
                    }
                    let reach_guard = ConditionGuard {
                        predicate: err_pred.into(),
                        value: json!(true),
                        evidence: mutation.call_evidence.clone(),
                        raw_expr: None,
                    };
                    if rej_consistent && is_guard_consistent(&rej_guards, &reach_guard) {
                        push_guard_unique(&mut rej_guards, reach_guard);

                        let mut rej_ev = Vec::new();
                        if let Some(re) = &mutation.rule_evidence {
                            rej_ev.push(re.clone());
                        }
                        rej_ev.push(mutation.call_evidence.clone());

                        let mut rej_effects = vec![Effect {
                            op: EffectOp::Rejected,
                            target: mutation.target.clone(),
                            reversible: Reversibility::Yes,
                            timing: Timing::immediate(),
                            evidence: rej_ev.clone(),
                            scope: mutation.scope,
                            detail: Some(mutation.rule_reject_detail.clone()),
                            expires: None,
                        }];
                        rej_effects.extend(err_effects.clone());

                        let rej_id = if mutation
                            .rule_guards
                            .iter()
                            .any(|g| g.predicate == "auth.email_invited")
                        {
                            "rejected_not_invited".into()
                        } else {
                            "rejected_unauthenticated".into()
                        };

                        branches.push(Branch {
                            id: rej_id,
                            guards: rej_guards,
                            effects: dedup_effects(rej_effects),
                            outcome: Outcome::Rejected,
                            evidence: rej_ev,
                            next_actions: vec![],
                            blocks_on_stdin: None,
                        });
                    }
                }

                // C. Network / runtime failure path
                let fail_guard = ConditionGuard {
                    predicate: err_pred.into(),
                    value: json!(false),
                    evidence: catch_evidence.clone(),
                    raw_expr: None,
                };
                if is_guard_consistent(&cur_guards, &fail_guard) {
                    let mut net_guards = cur_guards.clone();
                    push_guard_unique(&mut net_guards, fail_guard);
                    let mut net_effects = vec![Effect {
                        op: EffectOp::Rejected,
                        target: mutation.target.clone(),
                        reversible: Reversibility::Yes,
                        timing: Timing::immediate(),
                        evidence: vec![catch_evidence.clone()],
                        scope: mutation.scope,
                        detail: Some(if err_pred == "ipc.clipboard_allowed" {
                            "clipboard write denied; fallback toast".into()
                        } else {
                            "network or server error caught".into()
                        }),
                        expires: None,
                    }];
                    net_effects.extend(err_effects);

                    branches.push(Branch {
                        id: if err_pred == "ipc.clipboard_allowed" {
                            "clipboard_denied".into()
                        } else {
                            "failed_network".into()
                        },
                        guards: net_guards,
                        effects: dedup_effects(net_effects),
                        outcome: Outcome::Rejected,
                        evidence: vec![catch_evidence.clone()],
                        next_actions: vec![],
                        blocks_on_stdin: None,
                    });
                }

                return branches;
            }
            IrStmt::Emit(eff) => cur_effects.push(eff.clone()),
            IrStmt::Call { callee, evidence } => {
                expand_call(ir, callee, evidence, call_stack, None, &mut cur_effects);
            }
        }
    }

    if !cur_effects.is_empty() || branches.is_empty() {
        let ev = cur_effects
            .last()
            .and_then(|e| e.evidence.first().cloned())
            .into_iter()
            .collect();
        let outcome = if cur_effects.iter().any(|e| e.op == EffectOp::Rejected) {
            Outcome::Rejected
        } else if cur_effects.is_empty() {
            Outcome::Noop
        } else {
            Outcome::Mutated
        };
        branches.push(Branch {
            id: infer_terminal_branch_id(&cur_effects),
            guards: cur_guards,
            effects: dedup_effects(cur_effects),
            outcome,
            evidence: ev,
            next_actions: vec![],
            blocks_on_stdin: None,
        });
    }

    branches
}

fn infer_terminal_branch_id(effects: &[Effect]) -> String {
    for eff in effects {
        match eff.op {
            EffectOp::Delete => return "deleted".into(),
            EffectOp::Create => return "created".into(),
            EffectOp::Update if eff.target.starts_with("db:") => return "updated".into(),
            EffectOp::Rejected => return "rejected".into(),
            _ => {}
        }
    }
    if effects.is_empty() {
        "noop".into()
    } else {
        "completed".into()
    }
}

fn disambiguate_branch_ids(mut branches: Vec<Branch>) -> Vec<Branch> {
    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    for b in &branches {
        *counts.entry(b.id.clone()).or_insert(0) += 1;
    }
    let mut seen: std::collections::BTreeMap<String, usize> = Default::default();
    for b in &mut branches {
        if counts.get(&b.id).copied().unwrap_or(0) > 1 {
            let n = seen.entry(b.id.clone()).or_insert(0);
            *n += 1;
            b.id = format!("{}_{}", b.id, n);
        }
    }
    branches
}

fn is_guard_consistent(existing: &[ConditionGuard], next: &ConditionGuard) -> bool {
    if next.predicate == "UNKNOWN_CONDITION" {
        return true;
    }
    for g in existing {
        if g.predicate == next.predicate && g.value != next.value {
            return false;
        }
    }
    true
}

fn push_guard_unique(guards: &mut Vec<ConditionGuard>, next: ConditionGuard) {
    if next.predicate != "UNKNOWN_CONDITION"
        && guards
            .iter()
            .any(|g| g.predicate == next.predicate && g.value == next.value)
    {
        return;
    }
    guards.push(next);
}

fn collect_linear_effects(
    ir: &IrProgram,
    stmts: &[IrStmt],
    call_stack: &mut Vec<String>,
    call_site_ev: Option<&str>,
    out: &mut Vec<Effect>,
) {
    for stmt in stmts {
        match stmt {
            IrStmt::Emit(eff) => {
                let mut cloned = eff.clone();
                if let Some(cs) = call_site_ev
                    && !cloned.evidence.iter().any(|x| x == cs)
                {
                    cloned.evidence.insert(0, cs.to_string());
                }
                out.push(cloned);
            }
            IrStmt::Call { callee, evidence } => {
                expand_call(ir, callee, evidence, call_stack, call_site_ev, out);
            }
            IrStmt::TryMutation {
                mutation,
                after_success,
                ..
            } => {
                // Inside helper calls (e.g. rememberPlace called from saveEvent), emit
                // the best-effort side effect with its call-site evidence.
                let mut evs = Vec::new();
                if let Some(cs) = call_site_ev {
                    evs.push(cs.to_string());
                }
                evs.push(mutation.call_evidence.clone());
                if let Some(re) = &mutation.rule_evidence {
                    evs.push(re.clone());
                }
                out.push(Effect {
                    op: mutation.op,
                    target: mutation.target.clone(),
                    reversible: mutation.reversible,
                    timing: Timing::immediate(),
                    evidence: evs,
                    scope: mutation.scope,
                    detail: Some("conditional helper side-effect".into()),
                    expires: None,
                });
                collect_linear_effects(ir, after_success, call_stack, call_site_ev, out);
                out.extend(mutation.implied_effects.clone());
            }
            IrStmt::GuardReturn { .. } | IrStmt::BranchSplit { .. } => {}
        }
    }
}

fn expand_call(
    ir: &IrProgram,
    callee: &str,
    call_ev: &str,
    call_stack: &mut Vec<String>,
    outer_site_ev: Option<&str>,
    out: &mut Vec<Effect>,
) {
    if call_stack.iter().any(|x| x == callee) || call_stack.len() >= 6 {
        return;
    }
    let Some(body) = ir.functions.get(callee) else {
        out.push(Effect {
            op: EffectOp::UnknownEffect,
            target: format!("call:{callee}"),
            reversible: Reversibility::Unknown,
            timing: Timing::immediate(),
            evidence: vec![call_ev.to_string()],
            scope: Scope::Unknown,
            detail: Some(format!("unresolved callee {callee}")),
            expires: None,
        });
        return;
    };
    call_stack.push(callee.to_string());
    let site = outer_site_ev.unwrap_or(call_ev);
    collect_linear_effects(ir, body, call_stack, Some(site), out);
    call_stack.pop();
}

fn name_guard_branch(guard: &ConditionGuard) -> String {
    match (guard.predicate.as_str(), guard.value.as_bool(), guard.value.as_str()) {
        ("ui.editing_event", Some(false), _) => "not_editing".into(),
        ("user.confirm_dialog", _, Some("cancelled")) => "confirm_cancelled".into(),
        ("user.confirm_title_matches", Some(false), _) => "rejected_title_mismatch".into(),
        ("auth.token_valid", Some(false), _) => "rejected_invalid_token".into(),
        ("auth.email_invited", Some(false), _) => "rejected_not_invited".into(),
        ("db.record_exists", Some(false), _) => "rejected_not_found".into(),
        ("input.title_non_empty", Some(false), _) => "invalid_empty_title".into(),
        ("input.time_range_valid", Some(false), _) => "invalid_time_range".into(),
        ("input.date_valid", Some(false), _) => "invalid_date".into(),
        ("input.time_valid", Some(false), _) => "invalid_time".into(),
        ("input.people_resolved", Some(false), _) => "invalid_unknown_person".into(),
        ("input.color_valid", Some(false), _) => "invalid_color".into(),
        ("input.place_non_empty", Some(false), _) => "invalid_empty_place".into(),
        ("input.has_changes", Some(false), _) => "noop_no_changes".into(),
        ("ui.view_changed", Some(false), _) => "noop_same_view".into(),
        _ => format!(
            "guard_{}_{}",
            guard.predicate.replace('.', "_"),
            guard.value.to_string().trim_matches('"').to_ascii_lowercase()
        ),
    }
}

fn negate_rule_guard(guard: &ConditionGuard) -> ConditionGuard {
    let val = if let Some(b) = guard.value.as_bool() {
        json!(!b)
    } else if guard.predicate == "auth.role" {
        json!("none")
    } else {
        json!(format!("not:{}", guard.value))
    };
    ConditionGuard {
        predicate: guard.predicate.clone(),
        value: val,
        evidence: guard.evidence.clone(),
        raw_expr: guard.raw_expr.clone(),
    }
}

fn dedup_effects(effects: Vec<Effect>) -> Vec<Effect> {
    let mut seen: HashSet<(EffectOp, String, TimingPhase)> = HashSet::new();
    let mut out = Vec::new();
    for eff in effects {
        let key = (eff.op, eff.target.clone(), eff.timing.when);
        if seen.insert(key) {
            out.push(eff);
        }
    }
    out
}
