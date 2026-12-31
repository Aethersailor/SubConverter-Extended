use super::{MAX_BYTES, invalid};
use minijinja::{
    Environment, Error,
    machinery::{Token, tokenize},
    syntax::SyntaxConfig,
};
use sce_config::{FetchContext, Settings};
use std::{collections::HashSet, fs::File, io::Read, time::Instant};

use super::expression::{Lexeme, expression};

fn rewrite(
    tokens: &[Lexeme<'_>],
    text: &str,
    output: &mut String,
    cursor: &mut usize,
    includes: &mut Vec<String>,
    loops: &mut usize,
) -> Result<(), Error> {
    use Token::*;
    let body = &tokens[1..];
    let Some((_, first)) = body.first() else {
        return Err(invalid());
    };
    let last = body.last().ok_or_else(invalid)?.1;
    let block = matches!(tokens[0].0, BlockStart);
    let tag = if !block {
        let expr = expression(body, text, *loops)?;
        // A TOML local is already a literal. If the template provides
        // the surrounding quotes, avoid emitting ""value"" in YAML/JSON.
        if text[..tokens[0].1.start_offset as usize].ends_with('"')
            && text[last.end_offset as usize..]
                .trim_ascii_start()
                .starts_with("}}\"")
            && matches!(
                body,
                [(Ident("local"), _), (Dot, _), ..]
                    | [
                        (Ident("default"), _),
                        (ParenOpen, _),
                        (Ident("local"), _),
                        (Dot, _),
                        ..
                    ]
            )
        {
            format!("__quoted_local({expr})")
        } else {
            expr
        }
    } else {
        match body {
            [(Ident("include" | "extends"), _), (Str(name), _)] => {
                includes.push(name.to_string());
                return Ok(());
            }
            [(Ident("include" | "extends"), _), (String(name), _)] => {
                includes.push(name.to_string());
                return Ok(());
            }
            [(Ident("for"), _), rest @ ..] => {
                let (args, seq, pairs) = match rest {
                    [
                        (Ident(k), _),
                        (Comma, _),
                        (Ident(v), _),
                        (Ident("in"), _),
                        seq @ ..,
                    ] => (format!("{k},{v}"), seq, true),
                    [(Ident(k), _), (Ident("in"), _), seq @ ..] => (k.to_string(), seq, false),
                    _ => return Err(invalid()),
                };
                let source = expression(seq, text, *loops)?;
                if *loops > 0 {
                    let start = tokens[0].1.start_offset as usize;
                    output.push_str(&text[*cursor..start]);
                    *cursor = start;
                    output.push_str(&format!("{{% set __outer_{} = loop %}}", *loops));
                }
                *loops += 1;
                if pairs {
                    format!("for {args} in __pairs({source})")
                } else {
                    format!("for {args} in {source}")
                }
            }
            [(Ident("endfor"), _)] => {
                *loops = loops.checked_sub(1).ok_or_else(invalid)?;
                return Ok(());
            }
            [(Ident("if"), _), cond @ ..] => format!("if {}", expression(cond, text, *loops)?),
            [(Ident("elif"), _), cond @ ..] | [(Ident("else"), _), (Ident("if"), _), cond @ ..] => {
                format!("elif {}", expression(cond, text, *loops)?)
            }
            [(Ident("else" | "endif" | "endblock"), _)] | [(Ident("block"), _), (Ident(_), _)] => {
                return Ok(());
            }
            [(Ident("set"), _), (_, start), ..] => {
                let eq = body
                    .iter()
                    .position(|(t, _)| matches!(t, Assign))
                    .ok_or_else(invalid)?;
                if eq < 2 {
                    return Err(invalid());
                }
                let path = &text[start.start_offset as usize..body[eq - 1].1.end_offset as usize];
                if !path
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
                {
                    return Err(invalid());
                }
                let rhs = expression(&body[eq + 1..], text, *loops)?;
                format!("set __assigned = __assign(\"{path}\",{rhs})")
            }
            _ => return Err(invalid()),
        }
    };
    output.push_str(&text[*cursor..first.start_offset as usize]);
    output.push_str(&tag);
    *cursor = last.end_offset as usize;
    Ok(())
}

fn prepare(text: &str, syntax: &SyntaxConfig) -> Result<(String, Vec<String>), Error> {
    // Inja recognizes line statements only in column zero. Translate
    // before adding loop and block bindings so they cannot hide the prefix.
    let lines;
    let text = if text.starts_with("#~#") || text.contains("\n#~#") {
        lines = text
            .split_inclusive('\n')
            .fold(String::new(), |mut buf, line| {
                if let Some(tag) = line.strip_prefix("#~#") {
                    buf.push_str("{% ");
                    buf.push_str(tag.trim_ascii_end());
                    buf.push_str(" %}\n");
                } else {
                    buf.push_str(line);
                }
                buf
            });
        &lines
    } else {
        text
    };
    // MiniJinja does not lex '^'. Keep byte offsets and resolve operators
    // against the original source, including strings and comments.
    let masked = text.contains('^').then(|| text.replace('^', "+"));
    let mut includes = Vec::new();
    let mut output = String::new();
    let mut cursor = 0;
    let mut tokens: Vec<Lexeme> = Vec::new();
    let mut loops = 0usize;
    for token in tokenize(
        masked.as_deref().unwrap_or(text),
        false,
        syntax.clone(),
        Default::default(),
    ) {
        match token? {
            (Token::TemplateData(_), _) => (),
            (Token::BlockEnd | Token::VariableEnd, end) => {
                use Token::*;
                let Some((tag, start)) = tokens.first() else {
                    return Err(invalid());
                };
                let block = matches!(tag, BlockStart);
                let mut begin = "";
                let mut finish = "";
                let mut distance = None;
                match &tokens[1..] {
                    [(Ident("include"), _), ..] if block => {
                        begin = "{% set __scope = __include_scope(true) %}";
                        finish = "{% set __scope = __include_scope(false) %}";
                    }
                    [(Ident("block"), _), ..] if block => {
                        finish = "{% if __levels > 0 %}{% set __levels = __levels - 1 %}{{ super() }}{% else %}";
                    }
                    [(Ident("endblock"), _), ..] if block => begin = "{% endif %}",
                    [
                        (Ident("super"), _),
                        (ParenOpen, _),
                        (Int(n), _),
                        (ParenClose, _),
                    ] if !block && *n > 1 => {
                        // Skip intermediate blocks using the renderer's own
                        // inheritance chain, scope, recursion and fuel limits.
                        distance = Some(*n - 1);
                        finish = "{% endwith +%}";
                    }
                    _ => (),
                }
                if !begin.is_empty() || distance.is_some() {
                    output.push_str(&text[cursor..start.start_offset as usize]);
                    cursor = start.start_offset as usize;
                    output.push_str(begin);
                }
                if let Some(n) = distance {
                    output.push_str(&format!("{{% with __levels = {n} %}}{{{{ super() }}}}"));
                    cursor = end.end_offset as usize;
                } else {
                    rewrite(
                        &tokens,
                        text,
                        &mut output,
                        &mut cursor,
                        &mut includes,
                        &mut loops,
                    )?;
                }
                if block || !finish.is_empty() {
                    let stop = end.end_offset as usize;
                    output.push_str(&text[cursor..stop]);
                    output.push_str(finish);
                    cursor = stop;
                    if block && text[..stop].ends_with("%}") {
                        cursor += text[stop..]
                            .bytes()
                            .take_while(|b| matches!(b, b' ' | b'\t'))
                            .count();
                    }
                }
                tokens.clear();
            }
            token => {
                if tokens.len() >= 4096 {
                    return Err(invalid());
                }
                tokens.push(token);
            }
        }
    }
    output.push_str(&text[cursor..]);
    Ok((output, includes))
}

pub(super) fn compile(
    env: &mut Environment<'_>,
    text: &str,
    s: &Settings,
    ctx: FetchContext,
    deadline: Instant,
) -> Result<String, Error> {
    let syntax = SyntaxConfig::default();
    env.set_syntax(syntax.clone());
    env.add_global("__levels", 0);
    let (root, includes) = prepare(text, &syntax)?;
    if includes.is_empty() {
        return Ok(root);
    }
    let scope = s
        .root
        .join(&s.template_path)
        .canonicalize()
        .map_err(|_| invalid())?;
    let mut remaining = MAX_BYTES.checked_sub(root.len()).ok_or_else(invalid)?;
    let mut seen = HashSet::new();
    let mut pending: Vec<_> = includes.into_iter().map(|name| (name, 1)).collect();
    // Inja resolves static includes during parsing, even in inactive branches.
    // The environment has no fallback file loader.
    while let Some((name, depth)) = pending.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if depth > 16 || seen.len() > 1024 || Instant::now() >= deadline {
            return Err(invalid());
        }
        let path = s
            .resolve_local(scope.join(&name), ctx)
            .map_err(|_| invalid())?;
        if !path.starts_with(&scope) {
            return Err(invalid());
        }
        let mut source = String::new();
        File::open(path)
            .and_then(|f| f.take(remaining as u64 + 1).read_to_string(&mut source))
            .map_err(|_| invalid())?;
        if source.len() > remaining {
            return Err(invalid());
        }
        let (compiled, children) = prepare(&source, &syntax)?;
        remaining = remaining.checked_sub(compiled.len()).ok_or_else(invalid)?;
        env.add_template_owned(name, compiled)?;
        pending.extend(children.into_iter().map(|name| (name, depth + 1)));
    }
    Ok(root)
}
