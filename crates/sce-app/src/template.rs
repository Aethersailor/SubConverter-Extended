mod expression;
mod functions;
mod syntax;
mod variables;

use minijinja::{Environment, Error, ErrorKind, UndefinedBehavior, Value, value::ValueKind};
use sce_config::{ExternalConfig, FetchContext, Settings};
use sce_core::{Query, Target};
use std::{
    io::{self, Write},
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
    Base(Option<&'a ExternalConfig>),
}

pub fn render_external(
    s: &Settings,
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
    s: &Settings,
    text: &str,
    q: &Query,
    target: Target,
    ext: Option<&ExternalConfig>,
    ctx: FetchContext,
    deadline: Instant,
) -> Result<String, &'static str> {
    run(s, text, q, target, Stage::Base(ext), ctx, deadline)
}

fn run(
    s: &Settings,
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
    if !["{{", "{%", "{#", "#~#"]
        .iter()
        .any(|tag| text.contains(tag))
    {
        return Ok(text.to_owned());
    }

    let (base, ext) = match stage {
        Stage::External => (false, None),
        Stage::Base(ext) => (true, ext),
    };
    let mut env = Environment::empty();
    env.set_debug(false);
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    env.set_trim_blocks(true);
    env.set_lstrip_blocks(true);
    env.set_keep_trailing_newline(true);
    env.set_recursion_limit(64);
    env.set_fuel(Some(2_000_000));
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
    let variables = variables::Variables::new(s, q, target, ext, base).map_err(|_| FAILED)?;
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
    let root = syntax::compile(&mut env, text, s, ctx, deadline).map_err(|_| FAILED)?;
    let mut output = Output {
        bytes: Vec::new(),
        charge: sce_runtime::working(0).map_err(|_| FAILED)?,
        deadline,
    };
    env.template_from_str(&root)
        .and_then(|template| {
            template.render_captured_to(Value::from_dyn_object(variables), &mut output)
        })
        .map_err(|_| FAILED)?;
    sce_runtime::keep(output.charge);
    String::from_utf8(output.bytes).map_err(|_| FAILED)
}
