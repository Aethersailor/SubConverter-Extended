mod expression;
mod functions;
mod syntax;
mod variables;

use minijinja::{Environment, Error, ErrorKind, UndefinedBehavior, Value, value::ValueKind};
use sce_config::{ExternalConfig, FetchContext, Settings};
use sce_core::{Query, Target};
use std::{
    io::{self, Write},
    sync::{Arc, RwLock},
    time::Instant,
};

const MAX_BYTES: usize = 64 << 20;

fn invalid() -> Error {
    Error::from(ErrorKind::InvalidOperation)
}

struct Output {
    bytes: Vec<u8>,
    charge: Option<sce_runtime::Permit>,
    deadline: Instant,
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if sce_runtime::cancelled()
            || Instant::now() >= self.deadline
            || bytes.len() > MAX_BYTES - self.bytes.len()
        {
            return Err(io::Error::other("template output limit"));
        }
        let needed = self.bytes.len() + bytes.len();
        if needed > self.bytes.capacity() {
            let size = needed
                .max(self.bytes.capacity().saturating_mul(2))
                .min(MAX_BYTES);
            if let Some(permit) = &mut self.charge {
                permit.resize(size).map_err(io::Error::other)?
            }
            self.bytes
                .try_reserve_exact(size - self.bytes.len())
                .map_err(io::Error::other)?;
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Stage<'a> {
    External,
    Base(Option<&'a ExternalConfig>, Option<&'a BaseCache>),
}

#[derive(Default)]
pub struct BaseCache(std::sync::OnceLock<Base>);

struct Base {
    source: String,
    absent: Vec<String>,
    rendered: String,
}

// Recognize only the expression compiler's pure conditionals, defaults and
// literal input lookups. A bare request object, any indirect lookup, file
// inclusion, mutation or callback excludes the entire program.
fn base_inputs(env: &Environment<'_>) -> Option<Vec<String>> {
    use minijinja::{
        machinery::{Token, tokenize},
        syntax::SyntaxConfig,
    };
    if env.templates().count() != 1 {
        return None;
    }
    let tpl = env.get_template("<string>").ok()?;
    let mut tokens = tokenize(
        tpl.source(),
        false,
        SyntaxConfig::default(),
        Default::default(),
    );
    let mut absent = Vec::new();
    while let Some(token) = tokens.next() {
        let (Token::Ident(name), _) = token.ok()? else {
            continue;
        };
        match name {
            "if" | "else" | "elif" | "endif" | "or" | "and" | "not" | "true" | "false"
            | "__optional" | "__required" | "__binary" | "__quoted_local" | "bool" => (),
            "__input" => {
                let (Token::ParenOpen, _) = tokens.next()?.ok()? else {
                    return None;
                };
                let (Token::Str(path), _) = tokens.next()?.ok()? else {
                    return None;
                };
                let (Token::ParenClose, _) = tokens.next()?.ok()? else {
                    return None;
                };
                if path.starts_with("global.")
                    || path.starts_with("local.")
                    || path == "request.target"
                {
                    continue;
                }
                if !path.starts_with("request.") {
                    return None;
                }
                absent.push(variables::pointer(path).ok()?);
            }
            _ => return None,
        }
    }
    Some(absent)
}

pub fn render_external(
    s: &Arc<Settings>,
    text: &str,
    q: &Query,
    target: Target,
    ctx: FetchContext,
    deadline: Instant,
) -> Result<String, &'static str> {
    let output = run(s, text, q, target, Stage::External, ctx, deadline)?;
    if output.is_empty() {
        return Err("empty external template");
    }
    Ok(output)
}

pub fn render(
    p: &crate::convert::Plan,
    text: &str,
    ctx: FetchContext,
    cache: Option<&BaseCache>,
) -> Result<String, &'static str> {
    run(
        p.settings,
        text,
        p.q,
        p.target,
        Stage::Base(p.ext.as_deref(), cache),
        ctx,
        p.deadline,
    )
}

pub fn dynamic(text: &str) -> bool {
    ["{{", "{%", "{#", "#~#"]
        .iter()
        .any(|tag| text.contains(tag))
}

fn compile(
    s: &Settings,
    text: &str,
    ctx: FetchContext,
    deadline: Instant,
) -> Result<Environment<'static>, Error> {
    // Keep just the most recent trusted program. No request variables,
    // callbacks, deadlines or fetched resources are installed on this copy.
    static LAST: RwLock<Option<(String, Environment<'static>)>> = RwLock::new(None);
    let reusable = ctx == FetchContext::TrustedConfig && text.len() <= 256 * 1024;
    if reusable
        && let Some((_, env)) = LAST
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(input, _)| input == text)
    {
        return Ok(env.clone());
    }
    let mut env = Environment::empty();
    env.set_debug(false);
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    env.set_trim_blocks(true);
    env.set_lstrip_blocks(true);
    env.set_keep_trailing_newline(true);
    env.set_recursion_limit(64);
    env.set_fuel(Some(2_000_000));
    functions::register_static(&mut env);
    let root = syntax::compile(&mut env, text, s, ctx, deadline)?;
    // Includes and parent templates are local files with their own lifetime.
    let standalone = env.templates().next().is_none();
    env.add_template_owned("<string>", root)?;
    if reusable && standalone {
        *LAST.write().unwrap_or_else(|e| e.into_inner()) = Some((text.to_owned(), env.clone()));
    }
    Ok(env)
}

fn run(
    s: &Arc<Settings>,
    text: &str,
    q: &Query,
    target: Target,
    stage: Stage<'_>,
    ctx: FetchContext,
    deadline: Instant,
) -> Result<String, &'static str> {
    const FAILED: &str = "template render failed";
    if text.len() > MAX_BYTES || Instant::now() >= deadline {
        return Err(FAILED);
    }
    if !dynamic(text) {
        return Ok(text.to_owned());
    }

    let (base, ext, cache) = match stage {
        Stage::External => (false, None, None),
        Stage::Base(ext, cache) => (true, ext, cache),
    };
    let variables = variables::Variables::new(s, q, target, ext, base).map_err(|_| FAILED)?;
    let cache = cache.filter(|_| ctx == FetchContext::TrustedConfig && text.len() <= 256 * 1024);
    if let Some(entry) = cache.and_then(|c| c.0.get())
        && entry.source == text
        && variables.static_clash_inputs(&entry.absent)
    {
        return Ok(entry.rendered.clone());
    }
    let mut env = compile(s, text, ctx, deadline).map_err(|_| FAILED)?;
    let publish = cache
        .filter(|c| c.0.get().is_none())
        .and_then(|cache| Some((cache, base_inputs(&env)?)))
        .filter(|(_, paths)| variables.static_clash_inputs(paths));
    env.set_formatter(move |out, state, value| {
        if Instant::now() >= deadline
            || value.is_undefined()
            || (value.is_number()
                && !value.is_integer()
                && !f64::try_from(value.clone())?.is_finite())
        {
            return Err(invalid());
        }
        if value.kind() == ValueKind::Bool {
            return out
                .write_str(if value.is_true() { "true" } else { "false" })
                .map_err(|_| invalid());
        }
        if matches!(
            value.kind(),
            ValueKind::Seq | ValueKind::Map | ValueKind::Iterable
        ) {
            let mut json = Output {
                bytes: Vec::new(),
                charge: sce_runtime::working(0).map_err(|_| invalid())?,
                deadline,
            };
            serde_json::to_writer(&mut json, value).map_err(|_| invalid())?;
            let text = String::from_utf8(json.bytes).map_err(|_| invalid())?;
            return minijinja::escape_formatter(out, state, &Value::from(text));
        }
        if value.is_none() {
            return Ok(());
        }
        minijinja::escape_formatter(out, state, value)
    });
    variables.register(&mut env, deadline);
    let toml = ext.is_some_and(|ext| ext.document.format == sce_config::Format::Toml);
    env.add_function("__quoted_local", move |v: Value| {
        if toml
            && let Some(s) = v
                .as_str()
                .and_then(|s| s.strip_prefix('"')?.strip_suffix('"'))
        {
            return Value::from(s.to_owned());
        }
        v
    });
    functions::register(&mut env, s, ctx, deadline, base);
    let mut output = Output {
        bytes: Vec::new(),
        charge: sce_runtime::working(0).map_err(|_| FAILED)?,
        deadline,
    };
    env.get_template("<string>")
        .and_then(|template| {
            template.render_captured_to(Value::from_dyn_object(variables), &mut output)
        })
        .map_err(|_| FAILED)?;
    sce_runtime::keep(output.charge);
    let rendered = String::from_utf8(output.bytes).map_err(|_| FAILED)?;
    if let Some((cache, absent)) = publish
        && rendered.len() <= 64 * 1024
    {
        let _ = cache.0.set(Base {
            source: text.to_owned(),
            absent,
            rendered: rendered.clone(),
        });
    }
    Ok(rendered)
}
