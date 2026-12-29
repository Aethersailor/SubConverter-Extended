use super::{MAX_BYTES, invalid};
use minijinja::{
    Environment, Error,
    machinery::{Span, Token, tokenize},
    syntax::SyntaxConfig,
};
use sce_config::{FetchContext, Settings};
use std::{collections::HashSet, fs::File, io::Read, time::Instant};

type Lexeme<'a> = (Token<'a>, Span);

// Use the same tokenizer as the renderer. Rewrites never touch quoted
// expressions, comments, or literal text in the generated configuration.
fn rewrite(
    tokens: &[Lexeme<'_>],
    text: &str,
    output: &mut String,
    cursor: &mut usize,
    includes: &mut Vec<String>,
) -> Result<(), Error> {
    use Token::*;
    let block = matches!(tokens.first(), Some((BlockStart, _)));
    let body = &tokens[1..];
    let mut pairs = false;
    if block {
        match body {
            [(Ident("include" | "extends"), _), (Str(name), _)] => includes.push(name.to_string()),
            [(Ident("include" | "extends"), _), (String(name), _)] => {
                includes.push(name.to_string())
            }
            [
                (Ident("for"), _),
                (Ident(_), _),
                (Comma, _),
                (Ident(_), _),
                (Ident("in"), _),
                ..,
            ] => pairs = true,
            [
                (
                    Ident(
                        "if" | "elif" | "else" | "endif" | "for" | "endfor" | "block" | "endblock",
                    ),
                    _,
                ),
                ..,
            ] => (),
            [(Ident("set"), _), ..] if body.iter().any(|(t, _)| matches!(t, Assign)) => (),
            _ => return Err(invalid()),
        }
    }
    let mut emit = |span: Span, replacement: &str| {
        output.push_str(&text[*cursor..span.start_offset as usize]);
        output.push_str(replacement);
        *cursor = span.end_offset as usize;
    };
    let mut stack = Vec::new();
    // An optional value becomes [value] or []. Inja default(a, b) is lazy:
    // (__optional(a) or [b])[0] evaluates a once, and b only when absent.
    let boolean = !block
        && body
            .iter()
            .any(|(token, _)| matches!(token, Ident("or" | "and")));
    let mut skip = 0;
    for (index, (token, span)) in body.iter().enumerate() {
        if index < skip {
            continue;
        }
        if index == 0 && boolean {
            emit(
                Span {
                    end_offset: span.start_offset,
                    ..*span
                },
                "not not (",
            );
        }
        match token {
            Ident("else")
                if block && index == 0 && matches!(body.get(1), Some((Ident("if"), _))) =>
            {
                emit(
                    Span {
                        end_offset: body[1].1.end_offset,
                        ..*span
                    },
                    "elif",
                );
                skip = 2;
            }
            // Only default() may traverse absent intermediate variables.
            Ident(root)
                if matches!(&body[..index], [.., (Ident("default"), _), (ParenOpen, _)])
                    && matches!(body.get(index + 1), Some((Dot, _))) =>
            {
                let mut end = index;
                let mut path = std::string::String::new();
                while let [(Dot, _), (Ident(_) | Int(_), field), ..] = &body[end + 1..] {
                    if !path.is_empty() {
                        path.push('.');
                    }
                    path.push_str(&text[field.start_offset as usize..field.end_offset as usize]);
                    end += 2;
                }
                if end > index && matches!(body.get(end + 1), Some((Comma, _))) {
                    emit(
                        Span {
                            end_offset: body[end].1.end_offset,
                            ..*span
                        },
                        &format!("__lookup({root}, \"{path}\")"),
                    );
                    skip = end + 1;
                }
            }
            Ident("default") if matches!(body.get(index + 1), Some((ParenOpen, _))) => {
                emit(*span, "(__optional")
            }
            ParenOpen | BracketOpen | BraceOpen => {
                if stack.len() >= 32 {
                    return Err(invalid());
                }
                stack.push(
                    matches!(token, ParenOpen)
                        && matches!(body.get(index.wrapping_sub(1)), Some((Ident("default"), _))),
                );
            }
            Comma if stack.last() == Some(&true) => emit(*span, ") or ["),
            ParenClose | BracketClose | BraceClose => {
                if stack.pop().ok_or_else(invalid)? {
                    emit(*span, "])[0]");
                }
            }
            Ident("in") if index == 4 && pairs => emit(*span, "in __pairs("),
            Ident(name) if matches!(&body[..index], [.., (Ident("loop"), _), (Dot, _)]) => {
                match *name {
                    "index" => emit(*span, "index0"),
                    "index1" => emit(*span, "index"),
                    "is_first" => emit(*span, "first"),
                    "is_last" => emit(*span, "last"),
                    _ => (),
                }
            }
            Ident("null") => emit(*span, "none"),
            _ => (),
        }
    }
    if (pairs || boolean)
        && let Some((_, end)) = body.last()
    {
        emit(
            Span {
                start_offset: end.end_offset,
                ..*end
            },
            ")",
        );
    }
    Ok(())
}

fn prepare(text: &str, syntax: &SyntaxConfig) -> Result<(String, Vec<String>), Error> {
    let mut includes = Vec::new();
    let mut output = String::new();
    let mut cursor = 0;
    let mut tokens = Vec::new();
    for token in tokenize(text, false, syntax.clone(), Default::default()) {
        match token? {
            (Token::TemplateData(_), _) => (),
            (Token::BlockEnd | Token::VariableEnd, _) => {
                if tokens.is_empty() {
                    return Err(invalid());
                }
                rewrite(&tokens, text, &mut output, &mut cursor, &mut includes)?;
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
    let syntax = SyntaxConfig::builder()
        .line_statement_prefix("#~#")
        .build()?;
    env.set_syntax(syntax.clone());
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
        let limit = match s.max_allowed_download_size {
            0 => remaining,
            max => max.min(remaining),
        };
        let mut source = String::new();
        File::open(path)
            .and_then(|f| f.take(limit as u64 + 1).read_to_string(&mut source))
            .map_err(|_| invalid())?;
        if source.len() > limit {
            return Err(invalid());
        }
        let (compiled, children) = prepare(&source, &syntax)?;
        remaining = remaining.checked_sub(compiled.len()).ok_or_else(invalid)?;
        env.add_template_owned(name, compiled)?;
        pending.extend(children.into_iter().map(|name| (name, depth + 1)));
    }
    Ok(root)
}
