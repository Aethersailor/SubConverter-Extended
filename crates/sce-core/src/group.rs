use crate::Node;
use pcre2::bytes::{Regex, RegexBuilder};

pub fn pattern(expr: &str) -> Option<Regex> {
    RegexBuilder::new()
        .utf(true)
        .multi_line(true)
        .build(expr)
        .ok()
}

fn range(spec: &str, value: i32) -> bool {
    spec.split(',').fold(false, |prev, term| {
        let negative = term.starts_with('!');
        let v = term.trim_start_matches('!');
        let matches = if let Ok(n) = v.parse::<i32>() {
            n == value
        } else if let Some(min) = v.strip_suffix('+') {
            min.parse::<i32>().is_ok_and(|n| n <= value)
        } else if let Some(max) = v.strip_suffix('-') {
            max.parse::<i32>().is_ok_and(|n| n >= value)
        } else if let Some((a, b)) = v.split_once('-') {
            a.parse::<i32>().is_ok_and(|n| n <= value) && b.parse::<i32>().is_ok_and(|n| n >= value)
        } else {
            return prev;
        };
        if negative { !matches } else { prev || matches }
    })
}

pub struct Selector<'a> {
    pub kind: &'a str,
    pub value: &'a str,
    pub filter: &'a str,
    restriction: Option<Regex>,
    name: Option<Regex>,
}

impl<'a> Selector<'a> {
    pub fn new(input: &'a str) -> Self {
        let ((kind, value), filter) = if let Some(selector) = input.strip_prefix("!!") {
            let (head, filter) = selector.split_once("!!").unwrap_or((selector, ""));
            (head.split_once('=').unwrap_or(("INVALID", "")), filter)
        } else {
            (("", ""), input)
        };
        Self {
            kind,
            value,
            filter,
            restriction: if kind == "TYPE" {
                pattern(&format!(r"\A(?:{value})\z"))
            } else {
                pattern(value)
            },
            name: pattern(filter),
        }
    }
    pub fn source(&self, id: i32, tag: &str) -> bool {
        match self.kind {
            "" => true,
            "GROUPID" => range(self.value, id),
            "INSERT" => range(self.value, -id),
            "GROUP" => self
                .restriction
                .as_ref()
                .is_some_and(|re| re.is_match(tag.as_bytes()).unwrap_or(false)),
            _ => false,
        }
    }
    pub fn matches(&self, node: &Node) -> bool {
        let matches = |v: &str| {
            self.restriction
                .as_ref()
                .is_some_and(|re| re.is_match(v.as_bytes()).unwrap_or(false))
        };
        let selected = match self.kind {
            "TYPE" => {
                let ty = node.data["type"].as_str().unwrap_or_default();
                if ty == "http" && node.data["tls"] == true {
                    matches("HTTPS")
                } else {
                    !ty.is_empty() && matches(&ty.to_ascii_uppercase())
                }
            }
            "SERVER" => matches(node.data["server"].as_str().unwrap_or_default()),
            "PORT" => range(
                self.value,
                node.data["port"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .or_else(|| node.data["port"].as_str()?.parse::<u16>().ok())
                    .unwrap_or_default()
                    .into(),
            ),
            _ => self.source(node.group, &node.tag),
        };
        selected
            && self
                .name
                .as_ref()
                .is_some_and(|re| re.is_match(node.name().as_bytes()).unwrap_or(false))
    }
}

pub struct Group<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub selectors: Vec<&'a str>,
    pub url: Option<&'a str>,
    pub times: Vec<u32>,
}

impl<'a> Group<'a> {
    pub fn parse(line: &'a str) -> Option<Self> {
        let mut fields = line.split('`');
        let name = fields.next()?;
        let kind = fields.next()?;
        if name.is_empty() || kind.is_empty() {
            return None;
        }
        let mut selectors = fields.collect::<Vec<_>>();
        let mut times = Vec::new();
        let mut url = None;
        if kind == "select"
            && selectors.len() > 1
            && selectors
                .last()
                .is_some_and(|s| s.starts_with("http://") || s.starts_with("https://"))
        {
            url = selectors.pop();
        }
        if matches!(kind, "url-test" | "fallback" | "load-balance" | "smart")
            && selectors.len() >= 3
        {
            times = selectors
                .pop()?
                .split(',')
                .map(|v| v.parse().unwrap_or_default())
                .collect();
            url = selectors.pop();
        }
        Some(Self {
            name,
            kind,
            selectors,
            url,
            times,
        })
    }
    pub fn members(&self, nodes: &[Node]) -> Vec<String> {
        let mut names = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for select in &self.selectors {
            if let Some(literal) = select.strip_prefix("[]") {
                if seen.insert(literal) {
                    names.push(literal.to_string())
                }
            } else {
                let selector = Selector::new(select);
                for node in nodes {
                    if selector.matches(node) && seen.insert(node.name()) {
                        names.push(node.name().to_string())
                    }
                }
            }
        }
        names
    }
}
