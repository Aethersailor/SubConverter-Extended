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
    let assignment = block && matches!(body.first(), Some((Ident("set"), _)));
    let boolean = (!block || assignment)
        && body
            .iter()
            .any(|(token, _)| matches!(token, Ident("or" | "and")));
    let mut skip = 0;
    if assignment {
        let eq = body
            .iter()
            .position(|(t, _)| matches!(t, Assign))
            .ok_or_else(invalid)?;
        if eq < 2 || eq % 2 != 0 || eq + 1 >= body.len() {
            return Err(invalid());
        }
        let mut path = Vec::new();
        for (index, (part, span)) in body[1..eq].iter().enumerate() {
            if index % 2 == 1 {
                if !matches!(part, Dot) {
                    return Err(invalid());
                }
            } else if matches!(part, Ident(_) | Int(_)) {
                path.push(&text[span.start_offset as usize..span.end_offset as usize]);
            } else {
                return Err(invalid());
            }
        }
        // Inja stores assignments, including nested keys, in the render's
        // shared data tree. They remain visible after loops and includes.
        let name = serde_json::to_string(&path.join(".")).map_err(|_| invalid())?;
        emit(
            Span {
                end_offset: body[eq].1.end_offset,
                ..body[1].1
            },
            &format!("__assigned = __assign({name}, "),
        );
        skip = eq + 1;
    }
    for (index, (token, span)) in body.iter().enumerate() {
        if index < skip {
            continue;
        }
        if boolean && (index == 0 || matches!(body[index - 1].0, Assign)) {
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
            // Inja checks a whole path against statement assignments before
            // falling back to the original request, local or global input.
            Ident(root)
                if (matches!(*root, "request" | "global" | "local")
                    && !matches!(&body[..index], [.., (Dot, _)])
                    || matches!(&body[..index], [.., (Ident("default"), _), (ParenOpen, _)]))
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
                let input = matches!(*root, "request" | "global" | "local");
                if end > index && (input || matches!(body.get(end + 1), Some((Comma, _)))) {
                    let lookup = if input {
                        format!("__input(\"{root}.{path}\")")
                    } else {
                        format!("__lookup({root}, \"{path}\")")
                    };
                    emit(
                        Span {
                            end_offset: body[end].1.end_offset,
                            ..*span
                        },
                        &lookup,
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
    if (pairs || boolean || assignment)
        && let Some((_, end)) = body.last()
    {
        emit(
            Span {
                start_offset: end.end_offset,
                ..*end
            },
            if assignment && boolean { "))" } else { ")" },
        );
    }
    Ok(())
}

// MiniJinja's lexer rejects '^'. A same-width placeholder lets it locate
// operators without rewriting carets in regexes, comments or literal text.
fn powers<'a>(text: &'a str, syntax: &SyntaxConfig) -> Result<std::borrow::Cow<'a, str>, Error> {
    if !text.contains('^') && !text.contains("**") {
        return Ok(text.into());
    }
    let masked = text.replace('^', "+");
    let mut out = String::new();
    let mut cursor = 0;
    let mut depth = 0usize;
    let mut pending = Vec::new();
    let mut unary = false;
    for lexeme in tokenize(&masked, false, syntax.clone(), Default::default()) {
        use Token::*;
        let (token, span) = lexeme?;
        let i = span.start_offset as usize;
        let power = matches!(token, Plus) && text.as_bytes().get(i) == Some(&b'^');
        // Inja associates a ^ b ^ c to the right. Close nested exponents
        // at the first lower-precedence operator at the same nesting depth.
        if !power
            && !(unary && matches!(token, Plus | Minus))
            && matches!(
                token,
                Plus | Minus
                    | Mul
                    | Div
                    | FloorDiv
                    | Mod
                    | Comma
                    | Colon
                    | Tilde
                    | Eq
                    | Ne
                    | Gt
                    | Gte
                    | Lt
                    | Lte
                    | Pipe
                    | BracketClose
                    | ParenClose
                    | BraceClose
                    | VariableEnd
                    | BlockEnd
                    | Ident("if" | "else" | "and" | "or" | "in" | "is")
            )
        {
            while pending.last() == Some(&depth) {
                out.push_str(&text[cursor..i]);
                out.push(')');
                cursor = i;
                pending.pop();
            }
        }
        match token {
            Pow => return Err(invalid()),
            ParenOpen | BraceOpen | BracketOpen => depth += 1,
            ParenClose | BraceClose | BracketClose => {
                depth = depth.checked_sub(1).ok_or_else(invalid)?
            }
            Plus if power => {
                if pending.len() >= 32 {
                    return Err(invalid());
                }
                out.push_str(&text[cursor..i]);
                out.push_str(" ** __exponent(");
                cursor = i + 1;
                pending.push(depth);
            }
            _ => (),
        }
        unary = power;
    }
    if cursor == 0 {
        return Ok(text.into());
    }
    out.push_str(&text[cursor..]);
    Ok(out.into())
}

fn prepare(text: &str, syntax: &SyntaxConfig) -> Result<(String, Vec<String>), Error> {
    let normalized = powers(text, syntax)?;
    let text = normalized.as_ref();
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
