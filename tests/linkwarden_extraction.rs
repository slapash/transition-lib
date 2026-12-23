use std::collections::BTreeMap;
use std::path::Path;

use serde_json::json;
use tlib::frontend::FrontendRegistry;
use tlib::frontends::ts_nextjs::TsNextjsFrontend;
use tlib::query::TransitionStore;
use tlib::schema::{Atomicity, EffectOp, Outcome, Reversibility, TimingPhase};
use tlib::vocab::validate_predicate;
use tlib::{extract_repo_with_registry, git_short_sha};

fn linkwarden_root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/repos/linkwarden"))
}

fn registry() -> FrontendRegistry {
    let mut reg = FrontendRegistry::empty();
    reg.register(Box::new(TsNextjsFrontend));
    reg
}

#[test]
fn linkwarden_extracts_real_repo_and_cascades() {
    let root = linkwarden_root();
    let reg = registry();
    let lib = extract_repo_with_registry(&reg, root, Some("ts-nextjs"), Some("linkwarden"))
        .expect("TsNextjsFrontend should lower real Linkwarden");

    let sha = git_short_sha(root);
    assert_eq!(lib.commit, sha);
    assert_eq!(lib.frontends, vec!["ts-nextjs"]);

    eprintln!(
        "Linkwarden @ {sha}: {} actions ({} mapped, {} partial), {} not_mapped, {} irreversible actions",
        lib.summary.total_actions,
        lib.summary.mapped_actions,
        lib.summary.partial_actions,
        lib.summary.not_mapped_surfaces,
        lib.summary.actions_with_irreversible_effects,
    );

    // Must extract dozens of real Linkwarden actions (API routes + modals)
    assert!(
        lib.actions.len() >= 25,
        "expected >= 25 extracted Linkwarden actions, got {}",
        lib.actions.len()
    );

    // Must honestly record unmapped API routes (e.g. GET-only, auth proxy, webhooks)
    assert!(
        !lib.not_mapped.is_empty(),
        "expected non-empty not_mapped list for unlowerable API routes"
    );

    // Every emitted guard predicate MUST belong to the canonical upfront vocabulary
    for action in &lib.actions {
        for br in &action.branches {
            for g in &br.guards {
                assert!(
                    validate_predicate(&g.predicate, &g.value),
                    "invalid guard in {}: {} = {}",
                    action.action,
                    g.predicate,
                    g.value
                );
            }
        }
    }

    // Verify Prisma schema.prisma cascade evidence is present on collection deletion
    let col_del = lib
        .actions
        .iter()
        .find(|a| a.action == "http.delete_api_v1_collections_id")
        .expect("expected http.delete_api_v1_collections_id");
    let has_schema_cascade = col_del
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .any(|e| {
            e.op == EffectOp::Delete
                && e.evidence
                    .iter()
                    .any(|ev| ev.starts_with("packages/prisma/schema.prisma:"))
        });
    assert!(
        has_schema_cascade,
        "expected Prisma schema.prisma cascade delete evidence on collection delete"
    );
}

#[test]
fn linkwarden_delete_collection_modal_matches_mvp_spec() {
    let root = linkwarden_root();
    let reg = registry();
    let lib = extract_repo_with_registry(&reg, root, Some("ts-nextjs"), Some("linkwarden"))
        .expect("extraction should succeed");

    let modal = lib
        .actions
        .iter()
        .find(|a| a.action == "ui.DeleteCollectionModal.submit")
        .expect("expected ui.DeleteCollectionModal.submit");

    eprintln!(
        "ui.DeleteCollectionModal.submit branches ({}):",
        modal.branches.len()
    );
    for b in &modal.branches {
        eprintln!(
            "  - {} outcome={:?} guards={:?} effects={}",
            b.id,
            b.outcome,
            b.guards
                .iter()
                .map(|g| format!("{}={}", g.predicate, g.value))
                .collect::<Vec<_>>(),
            b.effects.len()
        );
        for e in &b.effects {
            eprintln!(
                "      {:?} {} rev={:?} when={:?} atom={:?} ev={:?}",
                e.op, e.target, e.reversible, e.timing.when, e.timing.atomicity, e.evidence
            );
        }
    }

    let store = TransitionStore::new(lib.actions.clone());

    // 1. Demo mode ON -> REJECTED
    let mut given_demo = BTreeMap::new();
    given_demo.insert("auth.session_valid".into(), json!(true));
    given_demo.insert("app.demo_mode".into(), json!(true));
    let res_demo = store.before("linkwarden", "ui.DeleteCollectionModal.submit", &given_demo);
    assert_eq!(res_demo.matching_branches.len(), 1);
    assert_eq!(res_demo.matching_branches[0].outcome, Outcome::Rejected);
    assert!(
        res_demo.matching_branches[0]
            .effects
            .iter()
            .any(|e| e.op == EffectOp::Rejected)
    );
    // Optimistic UI state fires even before server answers
    assert!(
        res_demo.matching_branches[0]
            .effects
            .iter()
            .any(|e| e.timing.when == TimingPhase::Optimistic),
        "expected optimistic UI effects on DeleteCollectionModal.submit"
    );

    // 2. Owner (search configured) -> irreversible collection/link/membership/FS/search delete + dashboard/order update
    let mut given_owner = BTreeMap::new();
    given_owner.insert("auth.session_valid".into(), json!(true));
    given_owner.insert("app.demo_mode".into(), json!(false));
    given_owner.insert("auth.role".into(), json!("owner"));
    given_owner.insert("app.search_configured".into(), json!(true));
    let res_owner = store.before("linkwarden", "ui.DeleteCollectionModal.submit", &given_owner);
    assert_eq!(res_owner.matching_branches.len(), 1);
    assert!(res_owner.has_irreversible);
    let owner_effs = &res_owner.matching_branches[0].effects;
    assert!(
        owner_effs
            .iter()
            .any(|e| e.op == EffectOp::Delete
                && e.target == "db:prisma/collection/:id"
                && e.reversible == Reversibility::No),
        "owner must delete collection irreversibly"
    );
    assert!(
        owner_effs
            .iter()
            .any(|e| e.op == EffectOp::Delete
                && e.target == "db:prisma/link/:id"
                && e.reversible == Reversibility::No),
        "owner must delete links inside collection"
    );
    assert!(
        owner_effs
            .iter()
            .any(|e| e.op == EffectOp::Delete
                && e.target == "db:prisma/usersAndCollections/:id"),
        "owner must delete memberships"
    );
    assert!(
        owner_effs
            .iter()
            .any(|e| e.op == EffectOp::Delete
                && e.target.starts_with("fs:archives/")
                && e.reversible == Reversibility::No
                && e.timing.atomicity == Some(Atomicity::NonTransactionalSideEffect)),
        "owner must flag FS archive deletion as non-transactional side effect inside $transaction"
    );
    assert!(
        owner_effs
            .iter()
            .any(|e| e.op == EffectOp::Delete && e.target == "db:search_index/links"),
        "owner with search configured must delete from search index"
    );
    assert!(
        owner_effs
            .iter()
            .any(|e| e.op == EffectOp::Update && e.target == "db:prisma/user/:id"),
        "owner must update user collection order"
    );
    assert!(
        owner_effs
            .iter()
            .any(|e| e.target == "db:prisma/dashboardSection/:id"),
        "owner must update dashboard section layout"
    );
    assert!(
        owner_effs
            .iter()
            .any(|e| e.timing.when == TimingPhase::Optimistic && e.target == "cache:collections"),
        "owner must include optimistic React Query cache update from packages/router/collections.tsx"
    );
    assert!(
        owner_effs
            .iter()
            .any(|e| e.timing.when == TimingPhase::Optimistic && e.target == "ui:route/collections"),
        "owner must include optimistic navigation to /collections"
    );

    // 2b. Owner (search NOT configured) -> omits search index delete
    let mut given_owner_no_search = given_owner.clone();
    given_owner_no_search.insert("app.search_configured".into(), json!(false));
    let res_owner_ns = store.before(
        "linkwarden",
        "ui.DeleteCollectionModal.submit",
        &given_owner_no_search,
    );
    assert_eq!(res_owner_ns.matching_branches.len(), 1);
    assert!(
        !res_owner_ns.matching_branches[0]
            .effects
            .iter()
            .any(|e| e.op == EffectOp::Delete && e.target == "db:search_index/links"),
        "owner without search configured should not delete from search index"
    );

    // 2c. Owner with app.search_configured omitted -> names it in missing_conditions
    let mut given_owner_partial = BTreeMap::new();
    given_owner_partial.insert("auth.session_valid".into(), json!(true));
    given_owner_partial.insert("app.demo_mode".into(), json!(false));
    given_owner_partial.insert("auth.role".into(), json!("owner"));
    let res_partial = store.before(
        "linkwarden",
        "ui.DeleteCollectionModal.submit",
        &given_owner_partial,
    );
    assert_eq!(res_partial.matching_branches.len(), 2);
    assert!(
        res_partial
            .missing_conditions
            .iter()
            .any(|m| m.predicate == "app.search_configured"),
        "expected missing_conditions to name app.search_configured"
    );

    // 3. Member -> leaves collection (deletes only membership), links survive, deferred re-indexing
    let mut given_member = BTreeMap::new();
    given_member.insert("auth.session_valid".into(), json!(true));
    given_member.insert("app.demo_mode".into(), json!(false));
    given_member.insert("auth.role".into(), json!("member"));
    let res_member = store.before(
        "linkwarden",
        "ui.DeleteCollectionModal.submit",
        &given_member,
    );
    assert_eq!(res_member.matching_branches.len(), 1);
    let member_effs = &res_member.matching_branches[0].effects;
    assert!(
        member_effs
            .iter()
            .any(|e| e.op == EffectOp::Delete && e.target == "db:prisma/usersAndCollections/:id"),
        "member must delete their membership"
    );
    assert!(
        !member_effs
            .iter()
            .any(|e| e.op == EffectOp::Delete && e.target == "db:prisma/collection/:id"),
        "member MUST NOT delete the collection"
    );
    assert!(
        !member_effs
            .iter()
            .any(|e| e.op == EffectOp::Delete && e.target == "db:prisma/link/:id"),
        "member MUST NOT delete links — links survive"
    );
    assert!(
        member_effs.iter().any(|e| e.timing.when == TimingPhase::Deferred
            && e.target == "db:search_index/links"),
        "member must trigger deferred search re-indexing"
    );

    // 4. Role "none" -> REJECTED (no onSuccess cache invalidations!)
    let mut given_none = BTreeMap::new();
    given_none.insert("auth.session_valid".into(), json!(true));
    given_none.insert("app.demo_mode".into(), json!(false));
    given_none.insert("auth.role".into(), json!("none"));
    let res_none = store.before("linkwarden", "ui.DeleteCollectionModal.submit", &given_none);
    assert_eq!(res_none.matching_branches.len(), 1);
    assert_eq!(res_none.matching_branches[0].outcome, Outcome::Rejected);
    assert!(
        !res_none.matching_branches[0]
            .effects
            .iter()
            .any(|e| e.op == EffectOp::Invalidate && e.target.starts_with("cache:")),
        "rejected 'none' branch must NOT emit onSuccess cache invalidations"
    );
}

#[test]
fn linkwarden_extraction_is_byte_identical_deterministic() {
    let root = linkwarden_root();
    let reg = registry();

    let a = extract_repo_with_registry(&reg, root, Some("ts-nextjs"), Some("linkwarden"))
        .expect("first extraction");
    let b = extract_repo_with_registry(&reg, root, Some("ts-nextjs"), Some("linkwarden"))
        .expect("second extraction");

    let ja = serde_json::to_string_pretty(&a).unwrap();
    let jb = serde_json::to_string_pretty(&b).unwrap();
    assert_eq!(ja, jb, "two extractions of the same commit must be byte-identical");
}
