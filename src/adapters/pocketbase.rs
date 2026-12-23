//! PocketBase framework adapter using native `oxc_ast`.
//!
//! Deterministically replays `pb_migrations/*.js` (`up` callbacks only) in sorted
//! filename order to resolve effective collection rules and `cascadeDelete` edges,
//! and scans `pb_hooks/*.js` for `onRecord*` hooks.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, AssignmentOperator, AssignmentTarget, BindingPattern,
    Expression, ObjectExpression, ObjectPropertyKind, PropertyKey, Statement,
};
use oxc_span::GetSpan;
use serde_json::json;

use crate::frontends::js::{
    LineIndex, ident_name, is_null_lit, lit_bool, lit_str, parse_js,
};
use crate::schema::ConditionGuard;

const RULE_NAMES: &[&str] = &["listRule", "viewRule", "createRule", "updateRule", "deleteRule"];

#[derive(Debug, Clone)]
pub struct RuleBinding {
    pub expr: Option<String>, // None = superuser-only in PocketBase
    pub evidence: String,
}

#[derive(Debug, Clone)]
pub struct CascadeEdge {
    pub child_collection: String,
    pub field_name: String,
    pub parent_collection: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Default)]
pub struct CollectionMeta {
    pub name: String,
    pub rules: BTreeMap<String, RuleBinding>,
    pub cascades_out: Vec<CascadeEdge>,
    pub hooks: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct PocketBaseSchema {
    pub collections: BTreeMap<String, CollectionMeta>,
}

impl PocketBaseSchema {
    pub fn ensure(&mut self, name: &str) -> &mut CollectionMeta {
        self.collections
            .entry(name.to_string())
            .or_insert_with(|| CollectionMeta {
                name: name.to_string(),
                ..Default::default()
            })
    }

    pub fn effective_rule(&self, collection: &str, op: &str) -> Option<&RuleBinding> {
        let key = match op {
            "list" => "listRule",
            "view" => "viewRule",
            "create" => "createRule",
            "update" => "updateRule",
            "delete" => "deleteRule",
            _ => return None,
        };
        self.collections.get(collection)?.rules.get(key)
    }
}

pub fn translate_pb_rule(rule: Option<&RuleBinding>) -> Vec<ConditionGuard> {
    let Some(rule) = rule else {
        return vec![ConditionGuard {
            predicate: "UNKNOWN_CONDITION".into(),
            value: json!("missing_collection_rule"),
            evidence: "pb_migrations:0".into(),
            raw_expr: None,
        }];
    };

    let Some(raw) = &rule.expr else {
        return vec![ConditionGuard {
            predicate: "auth.role".into(),
            value: json!("superuser"),
            evidence: rule.evidence.clone(),
            raw_expr: Some("null (superuser only)".into()),
        }];
    };

    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    match normalized.as_str() {
        "" => vec![],
        r#"@request.auth.id != """# | "@request.auth.id != ''" => vec![ConditionGuard {
            predicate: "auth.session_valid".into(),
            value: json!(true),
            evidence: rule.evidence.clone(),
            raw_expr: Some(raw.clone()),
        }],
        "owner = @request.auth.id"
        | r#"@request.auth.id != "" && owner = @request.auth.id"#
        | "@request.auth.id != '' && owner = @request.auth.id" => vec![
            ConditionGuard {
                predicate: "auth.session_valid".into(),
                value: json!(true),
                evidence: rule.evidence.clone(),
                raw_expr: Some(raw.clone()),
            },
            ConditionGuard {
                predicate: "auth.role".into(),
                value: json!("owner"),
                evidence: rule.evidence.clone(),
                raw_expr: Some(raw.clone()),
            },
        ],
        _ => vec![ConditionGuard {
            predicate: "UNKNOWN_CONDITION".into(),
            value: json!(normalized),
            evidence: rule.evidence.clone(),
            raw_expr: Some(raw.clone()),
        }],
    }
}

pub fn load_pocketbase_schema(repo_root: &Path) -> Result<PocketBaseSchema, String> {
    let mut schema = PocketBaseSchema::default();

    let mig_dir = repo_root.join("pb_migrations");
    if mig_dir.is_dir() {
        let mut files: Vec<_> = fs::read_dir(&mig_dir)
            .map_err(|e| format!("read_dir {}: {e}", mig_dir.display()))?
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
            let src = fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            let lines = LineIndex::new(rel, src);
            let alloc = Allocator::default();
            let prog = parse_js(&alloc, &lines.source, false);
            replay_migration_up(&prog.body, &lines, &mut schema);
        }
    }

    let hooks_dir = repo_root.join("pb_hooks");
    if hooks_dir.is_dir() {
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
            let src = fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            let lines = LineIndex::new(rel, src);
            let alloc = Allocator::default();
            let prog = parse_js(&alloc, &lines.source, false);
            parse_hooks(&prog.body, &lines, &mut schema);
        }
    }

    Ok(schema)
}

fn replay_migration_up(stmts: &[Statement<'_>], lines: &LineIndex, schema: &mut PocketBaseSchema) {
    // Find migrate(upFn, downFn) and walk ONLY upFn.
    let mut up_stmts: Option<&[Statement<'_>]> = None;
    for stmt in stmts {
        if let Statement::ExpressionStatement(es) = stmt
            && let Expression::CallExpression(call) = &es.expression
            && ident_name(&call.callee) == Some("migrate")
            && let Some(first_arg) = call.arguments.first()
        {
            match first_arg {
                Argument::ArrowFunctionExpression(af) => {
                    up_stmts = Some(&af.body.statements);
                    break;
                }
                Argument::FunctionExpression(fe) => {
                    if let Some(body) = &fe.body {
                        up_stmts = Some(&body.statements);
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    let Some(body) = up_stmts else {
        return;
    };

    let mut var_to_col: BTreeMap<String, String> = BTreeMap::new();
    let mut rule_objects: BTreeMap<String, BTreeMap<String, RuleBinding>> = BTreeMap::new();

    for stmt in body {
        visit_migration_stmt(stmt, lines, schema, &mut var_to_col, &mut rule_objects);
    }
}

fn visit_migration_stmt(
    stmt: &Statement<'_>,
    lines: &LineIndex,
    schema: &mut PocketBaseSchema,
    var_to_col: &mut BTreeMap<String, String>,
    rule_objects: &mut BTreeMap<String, BTreeMap<String, RuleBinding>>,
) {
    match stmt {
        Statement::VariableDeclaration(vd) => {
            for decl in &vd.declarations {
                let BindingPattern::BindingIdentifier(id) = &decl.id else {
                    continue;
                };
                let Some(init) = &decl.init else {
                    continue;
                };
                let vname = id.name.as_str().to_string();

                match init {
                    // const ownerRules = { deleteRule: ... }
                    Expression::ObjectExpression(obj) => {
                        let extracted = extract_rules_from_object(obj, lines);
                        if !extracted.is_empty() {
                            rule_objects.insert(vname, extracted);
                        }
                    }
                    // const events = app.findCollectionByNameOrId("events")
                    Expression::CallExpression(call) => {
                        if let Expression::StaticMemberExpression(mem) = &call.callee
                            && mem.property.name.as_str() == "findCollectionByNameOrId"
                            && let Some(arg0) = call.arguments.first().and_then(|a| a.as_expression())
                            && let Some(cname) = lit_str(arg0)
                        {
                            var_to_col.insert(vname, cname.to_string());
                            schema.ensure(cname);
                        }
                    }
                    // const events = new Collection({ name: "events", ... })
                    Expression::NewExpression(ne) => {
                        if ident_name(&ne.callee) == Some("Collection")
                            && let Some(arg0) = ne.arguments.first().and_then(|a| a.as_expression())
                            && let Expression::ObjectExpression(obj) = arg0
                        {
                            let props = object_props(obj);
                            let Some(cname) = props.get("name").and_then(|e| lit_str(e)) else {
                                continue;
                            };
                            var_to_col.insert(vname, cname.to_string());
                            let meta = schema.ensure(cname);
                            for &rname in RULE_NAMES {
                                meta.rules.entry(rname.to_string()).or_insert_with(|| RuleBinding {
                                    expr: None,
                                    evidence: lines.ev(obj.span),
                                });
                            }
                            // Apply spread rule objects e.g. ...ownerRules
                            for prop in &obj.properties {
                                if let ObjectPropertyKind::SpreadProperty(sp) = prop
                                    && let Some(sname) = ident_name(&sp.argument)
                                    && let Some(rules) = rule_objects.get(sname)
                                {
                                    for (k, v) in rules {
                                        meta.rules.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                            // Explicit rules on Collection literal
                            for (k, v) in extract_rules_from_object(obj, lines) {
                                meta.rules.insert(k, v);
                            }

                            // Detect cascadeDelete fields
                            if let Some(Expression::ArrayExpression(arr)) = props.get("fields") {
                                for elem in &arr.elements {
                                    if let ArrayExpressionElement::ObjectExpression(fobj) = elem {
                                        let fprops = object_props(fobj);
                                        if fprops.get("cascadeDelete").and_then(|e| lit_bool(e)) == Some(true) {
                                            let fname = fprops
                                                .get("name")
                                                .and_then(|e| lit_str(e))
                                                .unwrap_or("unknown")
                                                .to_string();
                                            if let Some(parent) = fprops
                                                .get("collectionId")
                                                .and_then(|e| resolve_col_id(e, var_to_col))
                                            {
                                                schema.ensure(&parent).cascades_out.push(CascadeEdge {
                                                    child_collection: cname.to_string(),
                                                    field_name: fname,
                                                    parent_collection: parent,
                                                    evidence: lines.ev(fobj.span),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Statement::ExpressionStatement(es) => {
            if let Expression::AssignmentExpression(ae) = &es.expression
                && ae.operator == AssignmentOperator::Assign
                && let AssignmentTarget::StaticMemberExpression(lhs) = &ae.left
                && let Some(vname) = ident_name(&lhs.object)
                && let Some(cname) = var_to_col.get(vname).cloned()
            {
                let prop = lhs.property.name.as_str();
                if RULE_NAMES.contains(&prop) {
                    let meta = schema.ensure(&cname);
                    if is_null_lit(&ae.right) {
                        meta.rules.insert(
                            prop.to_string(),
                            RuleBinding {
                                expr: None,
                                evidence: lines.ev(ae.span),
                            },
                        );
                    } else if let Some(s) = lit_str(&ae.right) {
                        meta.rules.insert(
                            prop.to_string(),
                            RuleBinding {
                                expr: Some(s.to_string()),
                                evidence: lines.ev(ae.span),
                            },
                        );
                    }
                }
            }
        }
        Statement::IfStatement(ifs) => {
            visit_migration_stmt(&ifs.consequent, lines, schema, var_to_col, rule_objects);
            if let Some(alt) = &ifs.alternate {
                visit_migration_stmt(alt, lines, schema, var_to_col, rule_objects);
            }
        }
        Statement::BlockStatement(bs) => {
            for s in &bs.body {
                visit_migration_stmt(s, lines, schema, var_to_col, rule_objects);
            }
        }
        _ => {}
    }
}

fn object_props<'a>(obj: &'a ObjectExpression<'a>) -> BTreeMap<String, &'a Expression<'a>> {
    let mut map = BTreeMap::new();
    for p in &obj.properties {
        if let ObjectPropertyKind::ObjectProperty(op) = p {
            let key = match &op.key {
                PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
                PropertyKey::StringLiteral(s) => Some(s.value.as_str().to_string()),
                _ => None,
            };
            if let Some(k) = key {
                map.insert(k, &op.value);
            }
        }
    }
    map
}

fn extract_rules_from_object(
    obj: &ObjectExpression<'_>,
    lines: &LineIndex,
) -> BTreeMap<String, RuleBinding> {
    let mut out = BTreeMap::new();
    let props = object_props(obj);
    for &rname in RULE_NAMES {
        if let Some(expr) = props.get(rname) {
            if is_null_lit(expr) {
                out.insert(
                    rname.to_string(),
                    RuleBinding {
                        expr: None,
                        evidence: lines.ev(expr.span()),
                    },
                );
            } else if let Some(s) = lit_str(expr) {
                out.insert(
                    rname.to_string(),
                    RuleBinding {
                        expr: Some(s.to_string()),
                        evidence: lines.ev(expr.span()),
                    },
                );
            }
        }
    }
    out
}

fn resolve_col_id(expr: &Expression<'_>, var_to_col: &BTreeMap<String, String>) -> Option<String> {
    if let Expression::StaticMemberExpression(mem) = expr
        && let Some(vname) = ident_name(&mem.object)
    {
        return var_to_col.get(vname).cloned();
    }
    None
}

fn parse_hooks(stmts: &[Statement<'_>], lines: &LineIndex, schema: &mut PocketBaseSchema) {
    for stmt in stmts {
        if let Statement::ExpressionStatement(es) = stmt
            && let Expression::CallExpression(call) = &es.expression
            && let Some(hname) = ident_name(&call.callee)
            && hname.starts_with("onRecord")
            && call.arguments.len() >= 2
            && let Some(arg1) = call.arguments[1].as_expression()
            && let Some(cname) = lit_str(arg1)
        {
            schema
                .ensure(cname)
                .hooks
                .entry(hname.to_string())
                .or_default()
                .push(lines.ev(call.span));
        }
    }
}
