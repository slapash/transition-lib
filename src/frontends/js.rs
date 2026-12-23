//! Native JS/TS AST frontend powered by `oxc_parser` (in-process, zero Node runtime).

use std::collections::BTreeMap;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    BindingPattern, ChainElement, Expression, FunctionBody, Program, Statement,
};
use oxc_parser::Parser;
use oxc_span::{SourceType, Span};

/// Precomputed newline byte offsets for O(log N) Span -> 1-based line number lookup.
#[derive(Debug, Clone)]
pub struct LineIndex {
    pub rel_path: String,
    pub source: String,
    line_starts: Vec<u32>,
}

impl LineIndex {
    pub fn new(rel_path: impl Into<String>, source: String) -> Self {
        let mut line_starts = vec![0u32];
        for (idx, b) in source.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push((idx + 1) as u32);
            }
        }
        Self {
            rel_path: rel_path.into(),
            source,
            line_starts,
        }
    }

    pub fn line_of(&self, span: Span) -> usize {
        match self.line_starts.binary_search(&span.start) {
            Ok(i) => i + 1,
            Err(i) => i,
        }
    }

    pub fn ev(&self, span: Span) -> String {
        format!("{}:{}", self.rel_path, self.line_of(span))
    }

    pub fn snippet(&self, span: Span) -> &str {
        let s = (span.start as usize).min(self.source.len());
        let e = (span.end as usize).min(self.source.len());
        if s <= e {
            self.source[s..e].trim()
        } else {
            ""
        }
    }
}

pub fn parse_js<'a>(allocator: &'a Allocator, source: &'a str, is_module: bool) -> Program<'a> {
    let st = if is_module {
        SourceType::mjs()
    } else {
        SourceType::cjs()
    };
    let ret = Parser::new(allocator, source, st).parse();
    ret.program
}

/// Index top-level function declarations and arrow/function-expression variables by name.
pub fn index_functions<'a>(program: &'a Program<'a>) -> BTreeMap<String, &'a FunctionBody<'a>> {
    let mut map = BTreeMap::new();
    for stmt in &program.body {
        match stmt {
            Statement::FunctionDeclaration(fn_decl) => {
                if let (Some(id), Some(body)) = (&fn_decl.id, &fn_decl.body) {
                    map.insert(id.name.as_str().to_string(), body.as_ref());
                }
            }
            Statement::VariableDeclaration(var_decl) => {
                for decl in &var_decl.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &decl.id
                        && let Some(init) = &decl.init
                    {
                        match init {
                            Expression::FunctionExpression(f) => {
                                if let Some(body) = &f.body {
                                    map.insert(id.name.as_str().to_string(), body.as_ref());
                                }
                            }
                            Expression::ArrowFunctionExpression(f) => {
                                map.insert(id.name.as_str().to_string(), f.body.as_ref());
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    map
}

pub fn lit_str<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    match expr {
        Expression::StringLiteral(s) => Some(s.value.as_str()),
        _ => None,
    }
}

pub fn lit_num(expr: &Expression<'_>) -> Option<i64> {
    match expr {
        Expression::NumericLiteral(n) => Some(n.value as i64),
        _ => None,
    }
}

pub fn lit_bool(expr: &Expression<'_>) -> Option<bool> {
    match expr {
        Expression::BooleanLiteral(b) => Some(b.value),
        _ => None,
    }
}

pub fn is_null_lit(expr: &Expression<'_>) -> bool {
    matches!(expr, Expression::NullLiteral(_))
}

pub fn unwrap_parens_and_await<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    loop {
        match expr {
            Expression::ParenthesizedExpression(p) => expr = &p.expression,
            Expression::AwaitExpression(a) => expr = &a.argument,
            _ => return expr,
        }
    }
}

pub fn ident_name<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    match expr {
        Expression::Identifier(id) => Some(id.name.as_str()),
        _ => None,
    }
}

pub fn chain_call<'a>(expr: &'a Expression<'a>) -> Option<&'a oxc_ast::ast::CallExpression<'a>> {
    match unwrap_parens_and_await(expr) {
        Expression::CallExpression(c) => Some(c.as_ref()),
        Expression::ChainExpression(ch) => match &ch.expression {
            ChainElement::CallExpression(c) => Some(c.as_ref()),
            _ => None,
        },
        _ => None,
    }
}
