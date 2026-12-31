//! Provider filters run in Mihomo's regexp2. The server uses PCRE2 with
//! UTF-8 but without UCP, so preserve ASCII classes and first-match priority.
use sce_core::{
    Provider,
    group::{Selector, pattern},
};
use serde_json::{Value, json};
use std::fmt::Write;

fn shorthand(c: char) -> Option<&'static str> {
    Some(match c {
        'd' => "[0-9]",
        'D' => "[^0-9]",
        's' => r"[\x09-\x0D\x20]",
        'S' => r"[^\x09-\x0D\x20]",
        'w' => "(?-i:[A-Za-z0-9_])",
        'W' => "(?-i:[^A-Za-z0-9_])",
        'b' => "(?-i:(?<![A-Za-z0-9_])(?=[A-Za-z0-9_])|(?<=[A-Za-z0-9_])(?![A-Za-z0-9_]))",
        'B' => "(?-i:(?<=[A-Za-z0-9_])(?=[A-Za-z0-9_])|(?<![A-Za-z0-9_])(?![A-Za-z0-9_]))",
        _ => return None,
    })
}

fn folded(c: char, caseless: bool) -> Option<&'static str> {
    match (caseless, c) {
        (true, 'i' | 'I') => Some("(?-i:[Ii])"),
        (true, 's' | 'S') => Some(r"(?-i:[Ss\x{17F}])"),
        _ => None,
    }
}

fn take(rest: &mut &str) -> Option<char> {
    let c = rest.chars().next()?;
    *rest = &rest[c.len_utf8()..];
    Some(c)
}

fn through(rest: &mut &str, stop: char, out: &mut String) -> Option<()> {
    let (part, tail) = rest.split_once(stop)?;
    out.push_str(part);
    out.push(stop);
    *rest = tail;
    Some(())
}

fn escape(c: char, rest: &mut &str, out: &mut String) -> Option<()> {
    if "CEhHKNoQRvVX".contains(c) {
        return None;
    }
    out.push('\\');
    out.push(c);
    match c {
        'c' => out.push(take(rest)?),
        'p' | 'P' if rest.starts_with('{') => through(rest, '}', out)?,
        'p' | 'P' => out.push(take(rest)?),
        'k' if rest.starts_with('<') => through(rest, '>', out)?,
        'k' if rest.starts_with('\'') => {
            out.push(take(rest)?);
            through(rest, '\'', out)?;
        }
        _ => {}
    }
    Some(())
}

fn class(rest: &mut &str, caseless: bool, out: &mut String) -> Option<()> {
    let start = *rest;
    let negated = rest.starts_with('^');
    if negated {
        take(rest)?;
    }
    let mut literal = String::new();
    let mut alternatives = Vec::new();
    let mut previous = None;
    loop {
        let c = take(rest)?;
        if c == ']' && previous.is_some() {
            break;
        }
        let replacement = if c == '\\' {
            let code = take(rest)?;
            if let Some(expr) = shorthand(code).filter(|_| !matches!(code, 'b' | 'B')) {
                Some(expr)
            } else {
                escape(code, rest, &mut literal)?;
                None
            }
        } else {
            if c == '[' && (rest.starts_with(':') || previous == Some('-')) {
                return None;
            }
            if c == '-'
                && caseless
                && previous.is_some()
                && !rest.starts_with(']')
                && !(previous.is_some_and(|p: char| p.is_ascii_digit())
                    && rest.starts_with(|p: char| p.is_ascii_digit()))
            {
                return None;
            }
            let replacement = folded(c, caseless);
            if replacement.is_none() {
                if "[]^".contains(c) {
                    literal.push('\\');
                }
                literal.push(c);
            }
            replacement
        };
        if let Some(expr) = replacement {
            if !literal.is_empty() {
                alternatives.push(format!("[{literal}]"));
                literal.clear();
            }
            alternatives.push(expr.to_owned());
        }
        previous = Some(c);
    }
    if alternatives.is_empty() {
        out.push('[');
        out.push_str(&start[..start.len() - rest.len()]);
    } else {
        if !literal.is_empty() {
            alternatives.push(format!("[{literal}]"));
        }
        out.push_str(if negated { "(?!(?:" } else { "(?:" });
        out.push_str(&alternatives.join("|"));
        out.push_str(if negated { r"))[\s\S]" } else { ")" });
    }
    Some(())
}

fn convert(mut rest: &str) -> Option<String> {
    let mut out = String::new();
    let mut modes = Vec::new();
    let mut mode = (false, false);
    while let Some(c) = take(&mut rest) {
        match c {
            '\\' => {
                let code = take(&mut rest)?;
                if let Some(expr) = shorthand(code) {
                    out.push_str(expr);
                } else {
                    escape(code, &mut rest, &mut out)?;
                }
            }
            '[' => class(&mut rest, mode.0, &mut out)?,
            '#' if mode.1 => {
                out.push('#');
                through(&mut rest, '\n', &mut out)?;
            }
            '(' => {
                out.push('(');
                if rest.starts_with('*') || rest.starts_with("?P") {
                    return None;
                }
                if rest.starts_with("?#") {
                    through(&mut rest, ')', &mut out)?;
                    continue;
                }
                modes.push(mode);
                if rest.starts_with("?<") && !rest.starts_with("?<!") && !rest.starts_with("?<=") {
                    through(&mut rest, '>', &mut out)?;
                } else if let Some(name) = rest.strip_prefix("?'") {
                    out.push_str("?'");
                    rest = name;
                    through(&mut rest, '\'', &mut out)?;
                } else if let Some(options) = rest.strip_prefix('?') {
                    let flags = options.find(|ch| !"ixmsn-".contains(ch))?;
                    let end = options[flags..].chars().next()?;
                    if flags == 0 && "=!<>".contains(end) {
                        continue;
                    }
                    if !matches!(end, ':' | ')') {
                        return None;
                    }
                    let mut enable = true;
                    for flag in options[..flags].chars() {
                        match flag {
                            '-' => enable = false,
                            'i' => mode.0 = enable,
                            'x' => mode.1 = enable,
                            _ => {}
                        }
                    }
                    if end == ')' {
                        modes.pop();
                    }
                    out.push_str(&rest[..flags + 2]);
                    rest = &rest[flags + 2..];
                }
            }
            ')' => {
                mode = modes.pop()?;
                out.push(c);
            }
            '*' | '+' | '?' if rest.starts_with('+') => return None,
            _ => match folded(c, mode.0) {
                Some(expr) => out.push_str(expr),
                None => out.push(c),
            },
        }
    }
    Some(out)
}

pub(super) fn append(items: &mut Vec<Value>, provider: &Provider, lines: &[String]) -> Option<()> {
    let unsupported =
        pattern(r"(?:^|[^\\])(?:\\\\)*\\(?:[1-9]|g|k[<'][0-9])|\(\?\(|\(\?[imnsx-]*x[imnsx-]*\)")?;
    let mut rules = Vec::new();
    let mut empty = None;
    for line in lines {
        if line.starts_with("script:") {
            return None;
        }
        let Some((expr, emoji)) = sce_config::split_replacement(line, ',') else {
            continue;
        };
        if expr.is_empty() || emoji.is_empty() {
            continue;
        }
        // Plain expressions need no source selection. Building a Selector
        // would compile the same pattern again before the empty-name test.
        let expr = if expr.starts_with("!!") {
            let selector = Selector::new(expr);
            if !matches!(selector.kind, "" | "GROUP" | "GROUPID" | "INSERT") {
                return None;
            }
            if !selector.source(provider.group, &provider.source.tag) || selector.filter.is_empty()
            {
                continue;
            }
            selector.filter
        } else {
            expr
        };
        let Some(compiled) = pattern(expr) else {
            continue;
        };
        // Partial translation changes which emoji wins. Omit all additions
        // for this provider when a valid expression cannot be translated.
        if unsupported.is_match(expr.as_bytes()).ok()? {
            return None;
        }
        if empty.is_none() && compiled.is_match(b"").ok()? {
            empty = Some(emoji);
        }
        rules.push((expr, convert(expr)?, emoji));
    }
    if rules.is_empty() {
        return Some(());
    }
    let mut prefix = "sce_emoji_".to_owned();
    while rules.iter().any(|(expr, _, _)| expr.contains(&prefix)) {
        prefix.push('_');
    }
    let header = (0..)
        .map(|i| format!("SCE{i}:"))
        .find(|h| rules.iter().all(|(_, _, emoji)| !emoji.starts_with(h)))?;
    // Encode the first rune in the matching slot. Decoding consumes the
    // header once, even if another rule matches the rewritten name.
    let name = format!("{prefix}name");
    let mut selector = format!(r"\A(?<{name}>(?:");
    let mut target = header.clone();
    for (i, (_, expr, _)) in rules.iter().enumerate() {
        let _ = write!(
            selector,
            r"(?=[\s\S]*?(?m:(?:{expr})))(?<{prefix}{i}>[\s\S])|"
        );
        let _ = write!(target, ":_${{{prefix}{i}}}");
    }
    selector.push_str(r"[\s\S])[\s\S]*)\z");
    let _ = write!(target, ":_${{{name}}}");
    items.push(json!({"pattern":selector, "target":target}));
    for (i, (_, _, emoji)) in rules.iter().enumerate() {
        let pattern = format!(
            r"\A{header}(?::_){{{}}}[\s\S](?::_){{{}}}(?<{name}>[\s\S]*)\z",
            i + 1,
            rules.len() - i
        );
        let target = format!("{} ${{{name}}}", emoji.replace('$', "$$"));
        items.push(json!({"pattern":pattern,"target":target}));
    }
    let pattern = format!(
        r"\A{header}(?::_){{{}}}(?<{name}>[\s\S]*)\z",
        rules.len() + 1
    );
    items.push(json!({"pattern":pattern,"target":format!("${{{name}}}")}));
    if let Some(emoji) = empty {
        items.push(json!({"pattern":r"\A\z","target":format!("{} ",emoji.replace('$',"$$"))}));
    }
    Some(())
}
