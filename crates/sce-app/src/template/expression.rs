//! Translate the v1 expression grammar into MiniJinja calls. The lexer
//! supplies all token boundaries. Operators inside strings are never changed.
use super::invalid;
use minijinja::{
    Error,
    machinery::{Span, Token},
};

pub(super) type Lexeme<'a> = (Token<'a>, Span);

pub(super) fn expression(tokens: &[Lexeme<'_>], text: &str, loops: usize) -> Result<String, Error> {
    let mut parser = Parser {
        tokens,
        text,
        loops,
    };
    let result = parser.expr(1, 0)?;
    if !parser.tokens.is_empty() {
        return Err(invalid());
    }
    Ok(result)
}

struct Parser<'a> {
    tokens: &'a [Lexeme<'a>],
    text: &'a str,
    loops: usize,
}

impl<'a> Parser<'a> {
    fn take(&mut self) -> Result<&'a Lexeme<'a>, Error> {
        let (token, rest) = self.tokens.split_first().ok_or_else(invalid)?;
        self.tokens = rest;
        Ok(token)
    }

    // Inja's 'and' and 'or' have equal precedence and both yield a boolean.
    // Keep them lazy, as for default(). Only exponentiation associates right.
    fn expr(&mut self, min: u8, depth: usize) -> Result<String, Error> {
        use Token::*;
        if depth > 48 {
            return Err(invalid());
        }
        let mut lhs = self.atom(depth)?;
        let mut count = 0;
        while let Some((op, span)) = self.tokens.first() {
            let name = &self.text[span.start_offset as usize..span.end_offset as usize];
            let priority = match op {
                Ident("and" | "or") => 1,
                Eq | Ne | Gt | Gte | Lt | Lte | Ident("in") => 2,
                Plus if name == "^" => 5,
                Plus | Minus => 3,
                Mul | Div | Mod => 4,
                _ => break,
            };
            if priority < min {
                break;
            }
            count += 1;
            if count > 128 {
                return Err(invalid());
            }
            self.take()?;
            let rhs = self.expr(priority + u8::from(name != "^"), depth + 1)?;
            lhs = match name {
                "and" | "or" => format!("(not not ({lhs} {name} {rhs}))"),
                "in" => format!("__contains({lhs},{rhs})"),
                _ => format!("__binary(\"{name}\",{lhs},{rhs})"),
            };
        }
        Ok(lhs)
    }

    fn atom(&mut self, depth: usize) -> Result<String, Error> {
        use Token::*;
        let (token, span) = self.take()?;
        let start = span.start_offset as usize;
        let raw = &self.text[start..span.end_offset as usize];
        match token {
            Int(_) | Int128(_) | Float(_) | Str(_) | String(_) | Ident("true" | "false") => {
                Ok(raw.to_owned())
            }
            Ident("null") => Ok("none".into()),
            Ident("not") => Ok(format!("(not {})", self.expr(5, depth + 1)?)),
            Minus => {
                let (Int(_) | Int128(_) | Float(_), number) = self.take()? else {
                    return Err(invalid());
                };
                Ok(self.text[start..number.end_offset as usize].to_owned())
            }
            ParenOpen => {
                let inner = self.expr(1, depth + 1)?;
                if !matches!(self.take()?.0, ParenClose) {
                    return Err(invalid());
                }
                Ok(format!("({inner})"))
            }
            BracketOpen | BraceOpen => {
                let mut level = 1;
                loop {
                    let (item, span) = self.take()?;
                    match item {
                        BracketOpen | BraceOpen => {
                            level += 1;
                            if level > 32 {
                                return Err(invalid());
                            }
                        }
                        BracketClose | BraceClose => {
                            level -= 1;
                            if level == 0 {
                                let source = &self.text[start..span.end_offset as usize];
                                let value = serde_json::from_str::<serde_json::Value>(source)
                                    .map_err(|_| invalid())?;
                                return Ok(format!(
                                    "__literal({})",
                                    serde_json::to_string(&value.to_string())
                                        .map_err(|_| invalid())?
                                ));
                            }
                        }
                        _ => (),
                    }
                }
            }
            Ident(name) if matches!(self.tokens.first(), Some((ParenOpen, _))) => {
                self.call(name, depth)
            }
            Ident(root) => {
                // The Inja lexer includes '.', '-' and '/' in identifiers.
                let mut end = span.end_offset;
                while let Some((Ident(_) | Int(_) | Float(_) | Dot | Minus | Div, part)) =
                    self.tokens.first()
                {
                    if part.start_offset != end {
                        break;
                    }
                    end = part.end_offset;
                    self.take()?;
                }
                let path = &self.text[start..end as usize];
                if self.loops > 0
                    && *root == "loop"
                    && let Some(fields) = path.strip_prefix("loop.")
                {
                    return self.loop_field(fields);
                }
                if matches!(*root, "request" | "local" | "global") && path.len() > root.len()
                    || path
                        .split('.')
                        .next()
                        .is_some_and(|s| s.contains(['-', '/']))
                {
                    return Ok(format!("__input(\"{path}\")"));
                }
                if let Some((root, fields)) = path.split_once('.') {
                    return Ok(format!("__lookup({root},\"{fields}\")"));
                }
                Ok(path.to_owned())
            }
            _ => Err(invalid()),
        }
    }

    fn loop_field(&self, mut field: &str) -> Result<String, Error> {
        let mut level = self.loops;
        while let Some(rest) = field.strip_prefix("parent.") {
            level = level.checked_sub(1).ok_or_else(invalid)?;
            field = rest;
        }
        let object = if level == self.loops {
            "loop".to_owned()
        } else {
            format!("__outer_{level}")
        };
        let attr = match field {
            "index" => "index0",
            "index1" => "index",
            "is_first" => "first",
            "is_last" => "last",
            _ => field,
        };
        Ok(format!("{object}.{attr}"))
    }

    fn call(&mut self, name: &str, depth: usize) -> Result<String, Error> {
        use Token::*;
        self.take()?;
        let mut args = Vec::new();
        if !matches!(self.tokens.first(), Some((ParenClose, _))) {
            loop {
                if args.len() >= 3 {
                    return Err(invalid());
                }
                args.push(self.expr(1, depth + 1)?);
                if !matches!(self.tokens.first(), Some((Comma, _))) {
                    break;
                }
                self.take()?;
            }
        }
        if !matches!(self.take()?.0, ParenClose) {
            return Err(invalid());
        }
        // Inja rejects unknown calls and wrong arities even in inactive blocks.
        match (name, args.as_slice()) {
            ("default", [a, b]) => return Ok(format!("(__optional({a}) or [{b}])[0]")),
            ("super", []) => return Ok("super()".into()),
            ("super", [n]) if n == "1" => return Ok("super()".into()),
            (
                "at" | "divisibleBy" | "existsIn" | "join" | "round" | "trim_of" | "find"
                | "append" | "set" | "startsWith" | "endsWith",
                [_, _],
            )
            | (
                "capitalize" | "even" | "exists" | "first" | "float" | "int" | "isArray"
                | "isBoolean" | "isFloat" | "isInteger" | "isNumber" | "isObject" | "isString"
                | "last" | "length" | "lower" | "max" | "min" | "odd" | "range" | "sort" | "upper"
                | "UrlEncode" | "UrlDecode" | "trim" | "getLink" | "bool" | "string" | "fetch",
                [_],
            )
            | ("replace" | "split", [_, _, _]) => (),
            _ => return Err(invalid()),
        }
        let args = args
            .into_iter()
            .map(|value| format!("__required({value})"))
            .collect::<Vec<_>>();
        Ok(format!("{name}({})", args.join(",")))
    }
}
