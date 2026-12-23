//! Pure-Rust indentation-aware Python block/statement parser (zero Python runtime).

#[derive(Debug, Clone)]
pub struct PyFunction {
    pub name: String,
    pub decorators: Vec<String>,
    pub line: usize,
    pub docstring: Option<String>,
    pub body: Vec<PyStmt>,
}

#[derive(Debug, Clone)]
pub enum PyStmt {
    If {
        test: String,
        line: usize,
        body: Vec<PyStmt>,
    },
    For {
        line: usize,
        body: Vec<PyStmt>,
    },
    Try {
        line: usize,
        body: Vec<PyStmt>,
        except_body: Vec<PyStmt>,
    },
    Return {
        expr: String,
        line: usize,
    },
    Expr {
        text: String,
        line: usize,
    },
}

#[derive(Debug, Clone)]
struct LogicalLine {
    indent: usize,
    line_no: usize,
    text: String,
}

pub fn parse_python_functions(source: &str) -> Vec<PyFunction> {
    let lines = build_logical_lines(source);
    let mut funcs = Vec::new();
    let mut pending_decorators: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let ll = &lines[i];
        if ll.indent == 0 && ll.text.starts_with('@') {
            pending_decorators.push(ll.text.clone());
            i += 1;
            continue;
        }
        if ll.indent == 0 && (ll.text.starts_with("async def ") || ll.text.starts_with("def ")) {
            let def_line = ll.line_no;
            let rest = ll
                .text
                .strip_prefix("async def ")
                .or_else(|| ll.text.strip_prefix("def "))
                .unwrap_or("");
            let name = rest
                .split('(')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let decorators = std::mem::take(&mut pending_decorators);
            i += 1;
            let body_indent = lines
                .get(i)
                .filter(|next| next.indent > 0)
                .map(|next| next.indent)
                .unwrap_or(4);
            let (mut body, next_i) = parse_block(&lines, i, body_indent);
            i = next_i;

            // Pull leading docstring if present
            let mut docstring = None;
            if let Some(PyStmt::Expr { text, .. }) = body.first()
                && (text.starts_with("\"\"\"") || text.starts_with("'''"))
            {
                let trimmed = text
                    .trim_matches('"')
                    .trim_matches('\'')
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !trimmed.is_empty() {
                    docstring = Some(trimmed);
                }
                body.remove(0);
            }

            funcs.push(PyFunction {
                name,
                decorators,
                line: def_line,
                docstring,
                body,
            });
            continue;
        }

        if ll.indent == 0 {
            pending_decorators.clear();
        }
        i += 1;
    }

    funcs
}

fn parse_block(lines: &[LogicalLine], mut i: usize, min_indent: usize) -> (Vec<PyStmt>, usize) {
    let mut out = Vec::new();
    while i < lines.len() {
        let ll = &lines[i];
        if ll.indent < min_indent {
            break;
        }
        if ll.indent > min_indent {
            i += 1;
            continue;
        }

        if let Some(rest) = ll.text.strip_prefix("if ").or_else(|| ll.text.strip_prefix("elif ")) {
            let test = rest.trim_end_matches(':').trim().to_string();
            let line = ll.line_no;
            i += 1;
            let child_indent = lines
                .get(i)
                .filter(|n| n.indent > ll.indent)
                .map(|n| n.indent)
                .unwrap_or(ll.indent + 4);
            let (body, next_i) = parse_block(lines, i, child_indent);
            i = next_i;
            out.push(PyStmt::If { test, line, body });
            continue;
        }

        if ll.text.starts_with("for ") {
            let line = ll.line_no;
            i += 1;
            let child_indent = lines
                .get(i)
                .filter(|n| n.indent > ll.indent)
                .map(|n| n.indent)
                .unwrap_or(ll.indent + 4);
            let (body, next_i) = parse_block(lines, i, child_indent);
            i = next_i;
            out.push(PyStmt::For { line, body });
            continue;
        }

        if ll.text.starts_with("try:") {
            let line = ll.line_no;
            i += 1;
            let child_indent = lines
                .get(i)
                .filter(|n| n.indent > ll.indent)
                .map(|n| n.indent)
                .unwrap_or(ll.indent + 4);
            let (body, mut next_i) = parse_block(lines, i, child_indent);
            let mut except_body = Vec::new();
            while next_i < lines.len()
                && lines[next_i].indent == ll.indent
                && lines[next_i].text.starts_with("except")
            {
                next_i += 1;
                let ex_indent = lines
                    .get(next_i)
                    .filter(|n| n.indent > ll.indent)
                    .map(|n| n.indent)
                    .unwrap_or(ll.indent + 4);
                let (eb, after_ex) = parse_block(lines, next_i, ex_indent);
                except_body.extend(eb);
                next_i = after_ex;
            }
            i = next_i;
            out.push(PyStmt::Try {
                line,
                body,
                except_body,
            });
            continue;
        }

        if let Some(expr) = ll.text.strip_prefix("return ") {
            out.push(PyStmt::Return {
                expr: expr.trim().to_string(),
                line: ll.line_no,
            });
            i += 1;
            continue;
        }
        if ll.text == "return" {
            out.push(PyStmt::Return {
                expr: String::new(),
                line: ll.line_no,
            });
            i += 1;
            continue;
        }

        if ll.text.starts_with("else:") {
            i += 1;
            let child_indent = lines
                .get(i)
                .filter(|n| n.indent > ll.indent)
                .map(|n| n.indent)
                .unwrap_or(ll.indent + 4);
            let (eb, next_i) = parse_block(lines, i, child_indent);
            out.extend(eb);
            i = next_i;
            continue;
        }

        out.push(PyStmt::Expr {
            text: ll.text.clone(),
            line: ll.line_no,
        });
        i += 1;
    }
    (out, i)
}

/// Join multi-line bracketed expressions and triple-quoted strings into logical Python lines.
fn build_logical_lines(source: &str) -> Vec<LogicalLine> {
    let mut out = Vec::new();
    let mut cur_text = String::new();
    let mut cur_indent = 0usize;
    let mut cur_line = 0usize;
    let mut depth: i32 = 0;
    let mut in_triple: Option<&'static [u8]> = None;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = strip_py_comment(raw_line, in_triple);
        let trimmed = stripped.trim();

        if cur_text.is_empty() {
            if trimmed.is_empty() {
                continue;
            }
            cur_indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
            cur_line = line_no;
            cur_text.push_str(trimmed);
        } else {
            cur_text.push(' ');
            cur_text.push_str(trimmed);
        }

        update_delimiters(trimmed, &mut depth, &mut in_triple);

        if depth <= 0 && in_triple.is_none() && !trimmed.ends_with('\\') {
            depth = 0;
            out.push(LogicalLine {
                indent: cur_indent,
                line_no: cur_line,
                text: std::mem::take(&mut cur_text),
            });
        }
    }

    if !cur_text.is_empty() {
        out.push(LogicalLine {
            indent: cur_indent,
            line_no: cur_line,
            text: cur_text,
        });
    }
    out
}

fn strip_py_comment<'a>(line: &'a str, in_triple: Option<&[u8]>) -> &'a str {
    if in_triple.is_some() {
        return line;
    }
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            if bytes[i..].starts_with(b"\"\"\"") || bytes[i..].starts_with(b"'''") {
                return line;
            }
            quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn update_delimiters(line: &str, depth: &mut i32, in_triple: &mut Option<&'static [u8]>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        if let Some(tq) = *in_triple {
            if bytes[i..].starts_with(tq) {
                *in_triple = None;
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"\"\"\"") {
            *in_triple = Some(b"\"\"\"");
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"'''") {
            *in_triple = Some(b"'''");
            i += 3;
            continue;
        }
        match bytes[i] {
            b'"' | b'\'' => quote = Some(bytes[i]),
            b'(' | b'[' | b'{' => *depth += 1,
            b')' | b']' | b'}' => *depth -= 1,
            _ => {}
        }
        i += 1;
    }
}
