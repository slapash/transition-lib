//! Pure-Rust, zero-dependency GraphQL query parser, SDL schema, and executor over `ServiceIndex`.
//!
//! Supports standard GraphQL queries (`{ ... }` and `query Op($var: Type) { ... }`),
//! `$variables`, field aliases, arbitrary nested selection sets, and selective field
//! projection — so any agent queries ONLY the exact fields it needs across apps and OS layers.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::cli_bind::{BeforeCommandResult, before_command};
use crate::compose::{BeforeRequest, ComposedBeforeResult, LinkedEffect, ServiceIndex};
use crate::schema::{ActionTransition, MappingStatus, Surface};

const MAX_QUERY_BYTES: usize = 64 * 1024;
const MAX_NESTING_DEPTH: usize = 16;

pub const GRAPHQL_SDL: &str = r#"type Query {
  apps: [AppInfo!]!
  resolve(query: String!, surface: String, app: String): [ResolvedTrigger!]!
  action(app: String!, name: String!): ActionView!
  beforeCommand(cmd: String!, given: JSON, depth: Int): CommandBeforeView!
}

type CommandBeforeView {
  command: String!
  binary: String!
  matchedApp: String
  matchedAction: String
  status: String!
  boundGiven: JSON!
  hasIrreversible: Boolean!
  hasUnknown: Boolean!
  blocksOnStdin: Boolean!
  transitions: [Branch!]!
  missingConditions: [MissingCondition!]!
  linked: [LinkedEffect!]!
}

type AppInfo {
  app: String!
  commit: String!
  frontends: [String!]!
  totalActions: Int!
  notMappedSurfaces: Int!
}

type ResolvedTrigger {
  app: String!
  commit: String!
  action: String!
  status: String!
  trigger: Trigger!
}

type ActionView {
  app: String!
  commit: String!
  action: String!
  status: String!
  unknownCount: Int!
  triggers: [Trigger!]!
  transitions(given: JSON, depth: Int): [Branch!]!
  missingConditions(given: JSON): [MissingCondition!]!
  hasIrreversible(given: JSON, depth: Int): Boolean!
  hasUnknown(given: JSON, depth: Int): Boolean!
  linked(given: JSON, depth: Int): [LinkedEffect!]!
}

type Trigger {
  surface: String!
  selector: String!
  event: String!
  role: String
  label: String
  context: String
  evidence: [String!]!
}

type Branch {
  id: String!
  outcome: String!
  guards: [ConditionGuard!]!
  effects: [Effect!]!
  evidence: [String!]!
  nextActions: [String!]!
  blocksOnStdin: Boolean
}

type ConditionGuard {
  predicate: String!
  value: JSON!
  evidence: String!
  rawExpr: String
}

type Effect {
  op: String!
  target: String!
  scope: String!
  reversible: String!
  detail: String
  expires: String
  timing: Timing!
  evidence: [String!]!
}

type Timing {
  when: String!
  delay: String
  cancellableBy: String
  atomicity: String
  onCancel: String
}

type MissingCondition {
  predicate: String!
  possibleValues: [JSON!]!
  observe: String!
}

type LinkedEffect {
  viaTarget: String!
  app: String!
  commit: String!
  action: String!
  status: String!
  hasIrreversible: Boolean!
  hasUnknown: Boolean!
  transitions: [Branch!]!
  missingConditions: [MissingCondition!]!
  linked: [LinkedEffect!]!
}
"#;

// ── Minimal GraphQL AST & Lexer/Parser ───────────────────────────────────────

#[derive(Debug, Clone)]
struct Selection {
    alias: Option<String>,
    name: String,
    args: BTreeMap<String, GqlValue>,
    subfields: Vec<Selection>,
}

#[derive(Debug, Clone)]
enum GqlValue {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Enum(String),
    Variable(String),
    List(Vec<GqlValue>),
    Object(BTreeMap<String, GqlValue>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Dollar,
    Ident(String),
    Str(String),
    Int(i64),
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b',' {
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'{' => {
                tokens.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(Token::RBrace);
                i += 1;
            }
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            b':' => {
                tokens.push(Token::Colon);
                i += 1;
            }
            b'$' => {
                tokens.push(Token::Dollar);
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = input[i..].chars().next().unwrap();
                    i += ch.len_utf8();
                    if ch == '"' {
                        closed = true;
                        break;
                    }
                    if ch == '\\' {
                        let Some(esc) = input[i..].chars().next() else {
                            return Err("unterminated escape in string".into());
                        };
                        i += esc.len_utf8();
                        match esc {
                            '"' => s.push('"'),
                            '\\' => s.push('\\'),
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            other => s.push(other),
                        }
                    } else {
                        s.push(ch);
                    }
                }
                if !closed {
                    return Err("unterminated GraphQL string literal".into());
                }
                tokens.push(Token::Str(s));
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                if b == b'-' {
                    i += 1;
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let raw = &input[start..i];
                let n = raw
                    .parse::<i64>()
                    .map_err(|_| format!("invalid integer literal `{raw}`"))?;
                tokens.push(Token::Int(n));
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
                tokens.push(Token::Ident(input[start..i].to_string()));
            }
            _ => {
                return Err(format!(
                    "unexpected character `{}` in GraphQL query",
                    input[i..].chars().next().unwrap_or('?')
                ));
            }
        }
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_NESTING_DEPTH {
            return Err(format!(
                "GraphQL query exceeds maximum nesting depth ({MAX_NESTING_DEPTH})"
            ));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn expect(&mut self, expected: &Token) -> Result<(), String> {
        match self.next() {
            Some(ref t) if t == expected => Ok(()),
            other => Err(format!("expected {expected:?}, got {other:?}")),
        }
    }

    fn parse_document(&mut self) -> Result<Vec<Selection>, String> {
        // Optional `query [Name] [($var: Type, ...)]` header
        if let Some(Token::Ident(kw)) = self.peek() {
            if kw == "query" {
                self.next();
                if matches!(self.peek(), Some(Token::Ident(_))) {
                    self.next();
                }
                if matches!(self.peek(), Some(Token::LParen)) {
                    // Skip variable definitions `($a: Type, ...)`
                    let mut depth = 0usize;
                    while let Some(tok) = self.next() {
                        match tok {
                            Token::LParen => depth += 1,
                            Token::RParen => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            } else if kw == "mutation" || kw == "subscription" {
                return Err(format!("`{kw}` operations are not supported; trans-state is read-only"));
            }
        }
        self.parse_selection_set()
    }

    fn parse_selection_set(&mut self) -> Result<Vec<Selection>, String> {
        self.enter()?;
        self.expect(&Token::LBrace)?;
        let mut fields = Vec::new();
        while !matches!(self.peek(), Some(Token::RBrace) | None) {
            fields.push(self.parse_field()?);
        }
        self.expect(&Token::RBrace)?;
        self.leave();
        Ok(fields)
    }

    fn parse_field(&mut self) -> Result<Selection, String> {
        let first = match self.next() {
            Some(Token::Ident(s)) => s,
            other => return Err(format!("expected field name, got {other:?}")),
        };
        let (alias, name) = if matches!(self.peek(), Some(Token::Colon)) {
            self.next();
            let real = match self.next() {
                Some(Token::Ident(s)) => s,
                other => return Err(format!("expected aliased field name, got {other:?}")),
            };
            (Some(first), real)
        } else {
            (None, first)
        };

        let mut args = BTreeMap::new();
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            while !matches!(self.peek(), Some(Token::RParen) | None) {
                let k = match self.next() {
                    Some(Token::Ident(s)) => s,
                    other => return Err(format!("expected argument name, got {other:?}")),
                };
                self.expect(&Token::Colon)?;
                let v = self.parse_value()?;
                args.insert(k, v);
            }
            self.expect(&Token::RParen)?;
        }

        let subfields = if matches!(self.peek(), Some(Token::LBrace)) {
            self.parse_selection_set()?
        } else {
            Vec::new()
        };

        Ok(Selection {
            alias,
            name,
            args,
            subfields,
        })
    }

    fn parse_value(&mut self) -> Result<GqlValue, String> {
        match self.next() {
            Some(Token::Str(s)) => Ok(GqlValue::String(s)),
            Some(Token::Int(n)) => Ok(GqlValue::Int(n)),
            Some(Token::Dollar) => match self.next() {
                Some(Token::Ident(v)) => Ok(GqlValue::Variable(v)),
                other => Err(format!("expected variable name after '$', got {other:?}")),
            },
            Some(Token::Ident(id)) => match id.as_str() {
                "true" => Ok(GqlValue::Bool(true)),
                "false" => Ok(GqlValue::Bool(false)),
                "null" => Ok(GqlValue::Null),
                _ => Ok(GqlValue::Enum(id)),
            },
            Some(Token::LBracket) => {
                self.enter()?;
                let mut items = Vec::new();
                while !matches!(self.peek(), Some(Token::RBracket) | None) {
                    items.push(self.parse_value()?);
                }
                self.expect(&Token::RBracket)?;
                self.leave();
                Ok(GqlValue::List(items))
            }
            Some(Token::LBrace) => {
                self.enter()?;
                let mut map = BTreeMap::new();
                while !matches!(self.peek(), Some(Token::RBrace) | None) {
                    let k = match self.next() {
                        Some(Token::Ident(s)) | Some(Token::Str(s)) => s,
                        other => return Err(format!("expected object key, got {other:?}")),
                    };
                    self.expect(&Token::Colon)?;
                    let v = self.parse_value()?;
                    map.insert(k, v);
                }
                self.expect(&Token::RBrace)?;
                self.leave();
                Ok(GqlValue::Object(map))
            }
            other => Err(format!("expected GraphQL value, got {other:?}")),
        }
    }
}

fn eval_value(val: &GqlValue, vars: &Map<String, Value>) -> Result<Value, String> {
    match val {
        GqlValue::Null => Ok(Value::Null),
        GqlValue::Bool(b) => Ok(Value::Bool(*b)),
        GqlValue::Int(n) => Ok(json!(n)),
        GqlValue::String(s) | GqlValue::Enum(s) => Ok(Value::String(s.clone())),
        GqlValue::Variable(name) => vars
            .get(name)
            .cloned()
            .ok_or_else(|| format!("missing GraphQL variable `${name}`")),
        GqlValue::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(eval_value(item, vars)?);
            }
            Ok(Value::Array(out))
        }
        GqlValue::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k.clone(), eval_value(v, vars)?);
            }
            Ok(Value::Object(out))
        }
    }
}

// ── Executor ─────────────────────────────────────────────────────────────────

/// Execute a GraphQL query against `ServiceIndex`, returning standard `{ "data": ... }`
/// or `{ "errors": [{ "message": "..." }] }` JSON.
pub fn execute_graphql(
    index: &ServiceIndex,
    query: &str,
    variables: Option<&Value>,
) -> Value {
    if query.len() > MAX_QUERY_BYTES {
        return gql_error(format!(
            "GraphQL query exceeds maximum size ({MAX_QUERY_BYTES} bytes)"
        ));
    }
    let vars = variables
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let tokens = match tokenize(query) {
        Ok(t) => t,
        Err(e) => return gql_error(e),
    };
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let selections = match parser.parse_document() {
        Ok(s) => s,
        Err(e) => return gql_error(e),
    };

    let mut data = Map::new();
    let mut errors = Vec::new();

    for sel in &selections {
        let out_key = sel.alias.as_ref().unwrap_or(&sel.name).clone();
        match eval_root_field(index, sel, &vars) {
            Ok(v) => {
                data.insert(out_key, v);
            }
            Err(e) => {
                errors.push(json!({ "message": e, "path": [out_key] }));
            }
        }
    }

    if errors.is_empty() {
        json!({ "data": data })
    } else {
        json!({ "data": data, "errors": errors })
    }
}

fn gql_error(msg: String) -> Value {
    json!({ "errors": [{ "message": msg }] })
}

fn eval_root_field(
    index: &ServiceIndex,
    sel: &Selection,
    vars: &Map<String, Value>,
) -> Result<Value, String> {
    match sel.name.as_str() {
        "__schemaSdl" => Ok(Value::String(GRAPHQL_SDL.to_string())),
        "apps" => {
            let apps = index.list_apps();
            let mut out = Vec::with_capacity(apps.len());
            for a in apps {
                let raw = json!({
                    "app": a.app,
                    "commit": a.commit,
                    "frontends": a.frontends,
                    "totalActions": a.total_actions,
                    "notMappedSurfaces": a.not_mapped_surfaces,
                });
                out.push(project_selection(&raw, &sel.subfields)?);
            }
            Ok(Value::Array(out))
        }
        "resolve" => {
            let q = req_str_arg(sel, "query", vars)?;
            let surface = opt_str_arg(sel, "surface", vars)?
                .map(|s| parse_surface(&s))
                .transpose()?;
            let app = opt_str_arg(sel, "app", vars)?;
            let matches = index.resolve(surface, &q, app.as_deref());
            let mut out = Vec::with_capacity(matches.len());
            for m in matches {
                let raw = json!({
                    "app": m.app,
                    "commit": m.commit,
                    "action": m.action,
                    "status": status_str(m.status),
                    "trigger": trigger_json(&m.trigger),
                });
                out.push(project_selection(&raw, &sel.subfields)?);
            }
            Ok(Value::Array(out))
        }
        "action" => {
            let app = req_str_arg(sel, "app", vars)?;
            let name = req_str_arg(sel, "name", vars)?;
            eval_action_view(index, &app, &name, &sel.subfields, vars)
        }
        "beforeCommand" => {
            let cmd = req_str_arg(sel, "cmd", vars)?;
            let given = opt_given_arg(sel, vars)?;
            let depth = opt_int_arg(sel, "depth", vars)?.unwrap_or(1).max(0) as usize;
            let res = before_command(index, &cmd, &given, depth);
            let raw = command_before_json(&res);
            project_selection(&raw, &sel.subfields)
        }
        other => Err(format!("unknown root field `{other}`")),
    }
}

fn eval_action_view(
    index: &ServiceIndex,
    app: &str,
    name: &str,
    subfields: &[Selection],
    vars: &Map<String, Value>,
) -> Result<Value, String> {
    if subfields.is_empty() {
        return Err("`action` requires a selection set".into());
    }

    let base_tr: Option<&ActionTransition> = index.get_action(app, name);
    let base_before = index.before_composed(&BeforeRequest {
        app: app.to_string(),
        action: name.to_string(),
        given: BTreeMap::new(),
        depth: 0,
        fields: None,
    });

    let mut out = Map::new();
    for field in subfields {
        let out_key = field.alias.as_ref().unwrap_or(&field.name).clone();
        let val = match field.name.as_str() {
            "app" => json!(base_before.app),
            "commit" => json!(base_before.commit),
            "action" => json!(base_before.action),
            "status" => json!(status_str(base_before.status)),
            "unknownCount" => json!(base_tr.map(|t| t.unknown_count).unwrap_or(1)),
            "triggers" => {
                let trigs = base_tr
                    .map(|t| t.triggers.iter().map(trigger_json).collect::<Vec<_>>())
                    .unwrap_or_default();
                let mut arr = Vec::with_capacity(trigs.len());
                for t in trigs {
                    arr.push(project_selection(&t, &field.subfields)?);
                }
                Value::Array(arr)
            }
            "transitions" => {
                let composed = run_before_for_field(index, app, name, field, vars)?;
                let mut arr = Vec::with_capacity(composed.matching_branches.len());
                for br in &composed.matching_branches {
                    let raw = branch_json(br);
                    arr.push(project_selection(&raw, &field.subfields)?);
                }
                Value::Array(arr)
            }
            "missingConditions" => {
                let composed = run_before_for_field(index, app, name, field, vars)?;
                let mut arr = Vec::with_capacity(composed.missing_conditions.len());
                for mc in &composed.missing_conditions {
                    let raw = json!({
                        "predicate": mc.predicate,
                        "possibleValues": mc.possible_values,
                        "observe": mc.observe,
                    });
                    arr.push(project_selection(&raw, &field.subfields)?);
                }
                Value::Array(arr)
            }
            "hasIrreversible" => {
                let composed = run_before_for_field(index, app, name, field, vars)?;
                json!(composed.has_irreversible)
            }
            "hasUnknown" => {
                let composed = run_before_for_field(index, app, name, field, vars)?;
                json!(composed.has_unknown)
            }
            "linked" => {
                let depth = opt_int_arg(field, "depth", vars)?.unwrap_or(1).max(0) as usize;
                let given = opt_given_arg(field, vars)?;
                let composed = index.before_composed(&BeforeRequest {
                    app: app.to_string(),
                    action: name.to_string(),
                    given,
                    depth,
                    fields: None,
                });
                let mut arr = Vec::with_capacity(composed.linked_effects.len());
                for link in &composed.linked_effects {
                    let raw = linked_json(link);
                    arr.push(project_selection(&raw, &field.subfields)?);
                }
                Value::Array(arr)
            }
            other => return Err(format!("unknown field `{other}` on ActionView")),
        };
        out.insert(out_key, val);
    }

    Ok(Value::Object(out))
}

fn run_before_for_field(
    index: &ServiceIndex,
    app: &str,
    name: &str,
    field: &Selection,
    vars: &Map<String, Value>,
) -> Result<ComposedBeforeResult, String> {
    let given = opt_given_arg(field, vars)?;
    let depth = opt_int_arg(field, "depth", vars)?.unwrap_or(0).max(0) as usize;
    Ok(index.before_composed(&BeforeRequest {
        app: app.to_string(),
        action: name.to_string(),
        given,
        depth,
        fields: None,
    }))
}

fn project_selection(raw: &Value, subfields: &[Selection]) -> Result<Value, String> {
    if subfields.is_empty() {
        return Ok(raw.clone());
    }
    let Some(obj) = raw.as_object() else {
        return Ok(raw.clone());
    };
    let mut out = Map::new();
    for sel in subfields {
        let out_key = sel.alias.as_ref().unwrap_or(&sel.name).clone();
        let Some(val) = obj.get(&sel.name) else {
            return Err(format!("unknown field `{}`", sel.name));
        };
        let projected = if sel.subfields.is_empty() {
            val.clone()
        } else if let Some(arr) = val.as_array() {
            let mut items = Vec::with_capacity(arr.len());
            for item in arr {
                items.push(project_selection(item, &sel.subfields)?);
            }
            Value::Array(items)
        } else {
            project_selection(val, &sel.subfields)?
        };
        out.insert(out_key, projected);
    }
    Ok(Value::Object(out))
}

fn trigger_json(t: &crate::schema::Trigger) -> Value {
    json!({
        "surface": serde_json::to_value(t.surface).unwrap_or(Value::Null),
        "selector": t.selector,
        "event": t.event,
        "role": t.role,
        "label": t.label,
        "context": t.context,
        "evidence": t.evidence,
    })
}

fn branch_json(b: &crate::schema::Branch) -> Value {
    json!({
        "id": b.id,
        "outcome": serde_json::to_value(b.outcome).unwrap_or(Value::Null),
        "guards": b.guards.iter().map(|g| json!({
            "predicate": g.predicate,
            "value": g.value,
            "evidence": g.evidence,
            "rawExpr": g.raw_expr,
        })).collect::<Vec<_>>(),
        "effects": b.effects.iter().map(|e| json!({
            "op": serde_json::to_value(e.op).unwrap_or(Value::Null),
            "target": e.target,
            "scope": serde_json::to_value(e.scope).unwrap_or(Value::Null),
            "reversible": serde_json::to_value(e.reversible).unwrap_or(Value::Null),
            "detail": e.detail,
            "expires": e.expires,
            "timing": {
                "when": serde_json::to_value(e.timing.when).unwrap_or(Value::Null),
                "delay": e.timing.delay,
                "cancellableBy": e.timing.cancellable_by,
                "atomicity": e.timing.atomicity.map(|a| serde_json::to_value(a).unwrap_or(Value::Null)),
                "onCancel": e.timing.on_cancel,
            },
            "evidence": e.evidence,
        })).collect::<Vec<_>>(),
        "evidence": b.evidence,
        "nextActions": b.next_actions,
        "blocksOnStdin": b.blocks_on_stdin,
    })
}

fn command_before_json(r: &BeforeCommandResult) -> Value {
    json!({
        "command": r.command,
        "binary": r.binary,
        "matchedApp": r.matched_app,
        "matchedAction": r.matched_action,
        "status": status_str(r.status),
        "boundGiven": r.bound_given,
        "hasIrreversible": r.has_irreversible,
        "hasUnknown": r.has_unknown,
        "blocksOnStdin": r.blocks_on_stdin,
        "transitions": r.matching_branches.iter().map(branch_json).collect::<Vec<_>>(),
        "missingConditions": r.missing_conditions.iter().map(|m| json!({
            "predicate": m.predicate,
            "possibleValues": m.possible_values,
            "observe": m.observe,
        })).collect::<Vec<_>>(),
        "linked": r.linked_effects.iter().map(linked_json).collect::<Vec<_>>(),
    })
}

fn linked_json(l: &LinkedEffect) -> Value {
    json!({
        "viaTarget": l.via_target,
        "app": l.app,
        "commit": l.commit,
        "action": l.action,
        "status": status_str(l.status),
        "hasIrreversible": l.has_irreversible,
        "hasUnknown": l.has_unknown,
        "transitions": l.matching_branches.iter().map(branch_json).collect::<Vec<_>>(),
        "missingConditions": l.missing_conditions.iter().map(|m| json!({
            "predicate": m.predicate,
            "possibleValues": m.possible_values,
            "observe": m.observe,
        })).collect::<Vec<_>>(),
        "linked": l.linked_effects.iter().map(linked_json).collect::<Vec<_>>(),
    })
}

fn status_str(s: MappingStatus) -> &'static str {
    match s {
        MappingStatus::Mapped => "MAPPED",
        MappingStatus::Partial => "PARTIAL",
        MappingStatus::NotMapped => "NOT_MAPPED",
    }
}

fn req_str_arg(sel: &Selection, name: &str, vars: &Map<String, Value>) -> Result<String, String> {
    opt_str_arg(sel, name, vars)?
        .ok_or_else(|| format!("missing required argument `{name}` on `{}`", sel.name))
}

fn opt_str_arg(
    sel: &Selection,
    name: &str,
    vars: &Map<String, Value>,
) -> Result<Option<String>, String> {
    let Some(v) = sel.args.get(name) else {
        return Ok(None);
    };
    let ev = eval_value(v, vars)?;
    match ev {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s)),
        other => Err(format!("argument `{name}` must be String, got {other}")),
    }
}

fn opt_int_arg(
    sel: &Selection,
    name: &str,
    vars: &Map<String, Value>,
) -> Result<Option<i64>, String> {
    let Some(v) = sel.args.get(name) else {
        return Ok(None);
    };
    let ev = eval_value(v, vars)?;
    match ev {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| format!("argument `{name}` must be Int")),
        other => Err(format!("argument `{name}` must be Int, got {other}")),
    }
}

fn opt_given_arg(
    sel: &Selection,
    vars: &Map<String, Value>,
) -> Result<BTreeMap<String, Value>, String> {
    let Some(v) = sel.args.get("given") else {
        return Ok(BTreeMap::new());
    };
    let ev = eval_value(v, vars)?;
    let Some(obj) = ev.as_object() else {
        return Err("argument `given` must be an object".into());
    };
    let mut out = BTreeMap::new();
    for (k, val) in obj {
        // Normalize GraphQL-friendly `ui_editing_event` -> `ui.editing_event` if needed
        let canonical_key = if k.contains('.') {
            k.clone()
        } else if let Some((prefix, rest)) = k.split_once('_')
            && matches!(
                prefix,
                "ui" | "user" | "auth" | "input" | "db" | "net" | "storage" | "ipc" | "sw"
                    | "http" | "os" | "cli"
            )
        {
            format!("{prefix}.{rest}")
        } else {
            k.clone()
        };
        out.insert(canonical_key, val.clone());
    }
    Ok(out)
}

fn parse_surface(s: &str) -> Result<Surface, String> {
    match s.to_ascii_lowercase().as_str() {
        "ui" => Ok(Surface::Ui),
        "mcp" => Ok(Surface::Mcp),
        "http" => Ok(Surface::Http),
        "cli" => Ok(Surface::Cli),
        "dbus" => Ok(Surface::Dbus),
        "hook" => Ok(Surface::Hook),
        other => Err(format!("unknown surface `{other}`")),
    }
}
