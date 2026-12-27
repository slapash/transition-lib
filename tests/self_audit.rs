//! Self-hosting audit: `trans-state` extracts its own hardened Rust codebase and audits itself via GraphQL.

use std::path::Path;

use trans_state::compose::ServiceIndex;
use trans_state::extract_repo;
use trans_state::graphql::execute_graphql;
use trans_state::schema::EffectOp;

const SELF_REPO: &str = env!("CARGO_MANIFEST_DIR");

#[test]
fn trans_state_self_audit_verifies_hardened_invariants() {
    let lib = extract_repo(Path::new(SELF_REPO)).unwrap();
    assert_eq!(lib.frontends, vec!["rust"]);
    assert_eq!(
        lib.not_mapped.len(),
        0,
        "trans-state must have zero unsafe blocks / not_mapped surfaces"
    );

    let names: Vec<&str> = lib.actions.iter().map(|a| a.action.as_str()).collect();
    for expected in [
        "cli.trans-state.extract",
        "cli.trans-state.before",
        "cli.trans-state.resolve",
        "cli.trans-state.graphql",
        "cli.trans-state.serve",
        "cli.trans-state.frontends",
        "http.get_health",
        "http.get_v1_apps",
        "http.post_v1_resolve",
        "http.post_v1_before",
        "http.post_graphql",
        "http.get_graphql_sdl",
    ] {
        assert!(
            names.contains(&expected),
            "missing self-extracted action {expected}; got {names:?}"
        );
    }

    // Hardened invariant #1: ZERO DELETE effects anywhere in trans-state!
    let deletes: Vec<_> = lib
        .actions
        .iter()
        .flat_map(|a| a.branches.iter().flat_map(|b| &b.effects))
        .filter(|e| e.op == EffectOp::Delete)
        .collect();
    assert!(deletes.is_empty(), "trans-state must never delete files: {deletes:?}");

    // Hardened invariant #2: ZERO external subprocess executions anywhere in trans-state!
    let procs: Vec<_> = lib
        .actions
        .iter()
        .flat_map(|a| a.branches.iter().flat_map(|b| &b.effects))
        .filter(|e| e.target.starts_with("proc:exec/"))
        .collect();
    assert!(
        procs.is_empty(),
        "hardened trans-state must spawn ZERO subprocesses (git replaced by pure-Rust HEAD reader): {procs:?}"
    );

    // Audit via our own GraphQL API
    let mut index = ServiceIndex::new();
    index.add_library(lib);

    let res = execute_graphql(
        &index,
        r#"{
          extractWithOut: action(app: "transition-lib", name: "cli.trans-state.extract") {
            hasIrreversible(given: { cli.arg_provided: true })
            transitions(given: { cli.arg_provided: true }) {
              effects { op target reversible detail evidence }
            }
          }
          extractStdout: action(app: "transition-lib", name: "cli.trans-state.extract") {
            hasIrreversible(given: { cli.arg_provided: false })
          }
          serve: action(app: "transition-lib", name: "cli.trans-state.serve") {
            hasIrreversible
            transitions { effects { op target timing { when delay cancellableBy } } }
          }
          graphqlValid: action(app: "transition-lib", name: "http.post_graphql") {
            hasIrreversible(given: { input.json_valid: true })
            hasUnknown(given: { input.json_valid: true })
            transitions(given: { input.json_valid: true }) { outcome }
          }
          graphqlInvalid: action(app: "transition-lib", name: "http.post_graphql") {
            transitions(given: { input.json_valid: false }) { outcome effects { op target } }
          }
        }"#,
        None,
    );
    assert!(res.get("errors").is_none(), "GraphQL self-audit errors: {res}");

    // `trans-state extract --out <path>` writes file irreversibly, with ZERO subprocesses
    assert_eq!(res["data"]["extractWithOut"]["hasIrreversible"], true);
    let effs = res["data"]["extractWithOut"]["transitions"][0]["effects"]
        .as_array()
        .unwrap();
    assert!(effs.iter().any(|e| e["target"] == "fs:<out_path>"));
    assert!(!effs.iter().any(|e| e["target"] == "proc:exec/git"));

    // Without `--out`, `trans-state extract` is strictly non-irreversible
    assert_eq!(res["data"]["extractStdout"]["hasIrreversible"], false);

    // `trans-state serve` binds a recurring TCP listener, zero irreversible effects
    assert_eq!(res["data"]["serve"]["hasIrreversible"], false);
    let serve_effs = res["data"]["serve"]["transitions"][0]["effects"]
        .as_array()
        .unwrap();
    assert!(serve_effs.iter().any(|e| e["target"] == "net:tcp/<bind_addr>"));

    // `POST /graphql` cleanly splits into Ok (noop/read-only) vs Err (400 rejected)
    assert_eq!(res["data"]["graphqlValid"]["hasIrreversible"], false);
    assert_eq!(res["data"]["graphqlValid"]["hasUnknown"], false);
    assert_eq!(res["data"]["graphqlValid"]["transitions"][0]["outcome"], "noop");
    assert_eq!(res["data"]["graphqlInvalid"]["transitions"][0]["outcome"], "rejected");

    // Hardened invariant #3: deeply nested GraphQL DoS query is cleanly rejected
    let deep = "{ a ".repeat(25) + "x" + &" }".repeat(25);
    let dos_res = execute_graphql(&index, &deep, None);
    assert!(
        dos_res["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("maximum nesting depth")
    );
}
