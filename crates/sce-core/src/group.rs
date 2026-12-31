use crate::Node;
pub use sce_regex::Regex;

pub fn pattern(expr: &str) -> Option<Regex> {
    Regex::search(expr)
}

pub fn full_pattern(expr: &str) -> Option<Regex> {
    Regex::full(expr)
}

fn range(spec: &str, value: i32) -> bool {
    let unsigned = |raw: &str| {
        raw.parse::<i32>()
            .ok()
            .filter(|_| raw.bytes().all(|b| b.is_ascii_digit()))
    };
    spec.split(',').fold(false, |prev, term| {
        let negative = term.starts_with('!');
        let v = term.strip_prefix('!').unwrap_or(term);
        if let Some(n) = unsigned(v.strip_prefix('-').unwrap_or(v)) {
            // The legacy !-N form compares against the captured magnitude.
            let signed = if v.starts_with('-') { -n } else { n };
            return if negative {
                n != value
            } else {
                prev || signed == value
            };
        }
        if let Some((a, b)) = v.split_once('-')
            && let (Some(a), Some(b)) = (unsigned(a), unsigned(b))
        {
            let matches = (a..=b).contains(&value);
            return if negative { !matches } else { prev || matches };
        }
        prev || !negative
            && (v
                .strip_suffix('+')
                .and_then(unsigned)
                .is_some_and(|n| n <= value)
                || v.strip_suffix('-')
                    .and_then(unsigned)
                    .is_some_and(|n| n >= value))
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
        let (kind, value, filter) = if let Some((kind, expr)) = input
            .strip_prefix("!!")
            .and_then(|selector| selector.split_once('='))
            .filter(|(key, _)| {
                matches!(
                    *key,
                    "GROUP" | "GROUPID" | "INSERT" | "SERVER" | "TYPE" | "PORT"
                )
            }) {
            // The numeric range grammar itself accepts '!', so it consumes
            // the longest valid prefix. Other selectors use a nonempty,
            // shortest match before the optional name filter.
            let split = if matches!(kind, "GROUPID" | "INSERT") {
                let end = expr
                    .bytes()
                    .take_while(|b| b.is_ascii_digit() || b"-+!,".contains(b))
                    .count();
                (end < expr.len())
                    .then(|| expr[..end].rfind("!!"))
                    .flatten()
            } else {
                expr.as_bytes()
                    .windows(2)
                    .enumerate()
                    .skip(1)
                    .find_map(|(i, pair)| (pair == b"!!").then_some(i))
            };
            if let Some(i) = split.filter(|&i| i > 0) {
                (kind, &expr[..i], &expr[i + 2..])
            } else {
                (kind, expr, "")
            }
        } else {
            ("", "", input)
        };
        Self {
            kind,
            value,
            filter,
            restriction: match kind {
                "TYPE" => full_pattern(value),
                "GROUP" | "SERVER" => pattern(value),
                _ => None,
            },
            name: (!filter.is_empty()).then(|| pattern(filter)).flatten(),
        }
    }
    pub fn valid_range(&self) -> bool {
        !self.value.is_empty()
            && self
                .value
                .bytes()
                .all(|b| b.is_ascii_digit() || b"-+!,".contains(&b))
    }
    pub fn source(&self, id: i32, tag: &str) -> bool {
        match self.kind {
            "" => true,
            "GROUPID" | "INSERT" => {
                self.valid_range()
                    && range(self.value, if self.kind == "GROUPID" { id } else { -id })
            }
            "GROUP" => self
                .restriction
                .as_ref()
                .is_some_and(|re| re.is_match(tag.as_bytes()).unwrap_or(false)),
            _ => false,
        }
    }
    fn selected(&self, node: &Node) -> bool {
        let matches = |v: &str| {
            self.restriction
                .as_ref()
                .is_some_and(|re| re.is_match(v.as_bytes()).unwrap_or(false))
        };
        match self.kind {
            "TYPE" => {
                let ty = node.protocol();
                !ty.is_empty() && matches(&ty.to_ascii_uppercase())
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
        }
    }
    pub fn matches(&self, node: &Node) -> bool {
        self.selected(node)
            && (self.filter.is_empty()
                || self
                    .name
                    .as_ref()
                    .is_some_and(|re| re.is_match(node.name().as_bytes()).unwrap_or(false)))
    }
    pub fn rename(&self, node: &Node, replacement: &str) -> Option<String> {
        if !self.selected(node) {
            return None;
        }
        self.name.as_ref()?.replace(node.name(), replacement)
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
        let mut fields = line.split_terminator('`');
        let name = fields.next()?;
        let kind = fields.next()?;
        let mut selectors = fields.collect::<Vec<_>>();
        let mut times = Vec::new();
        let mut url = None;
        match kind {
            "select" | "relay" | "ssid" if !selectors.is_empty() => {
                // Provider references are stored separately in the original
                // group model. Only the final non-provider can be a probe URL.
                if kind == "select"
                    && let Some(i) = selectors
                        .iter()
                        .rposition(|s| !s.starts_with("!!PROVIDER="))
                    && let Some((scheme, _)) = selectors[i].split_once("://")
                    && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
                {
                    url = Some(selectors.remove(i));
                }
            }
            "url-test" | "fallback" | "load-balance" | "smart" if selectors.len() >= 3 => {
                times = selectors
                    .pop()?
                    .split(',')
                    .take(3)
                    .map(|v| {
                        let v = v.trim_start();
                        let v = v.strip_prefix('+').unwrap_or(v);
                        let end = v.bytes().take_while(u8::is_ascii_digit).count();
                        v[..end].parse::<i32>().unwrap_or_default() as u32
                    })
                    .collect();
                url = selectors.pop();
            }
            _ => return None,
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
                // A literal is an explicit position, including a repeated
                // relay hop. Only regex matches deduplicate against it.
                if !nodes.is_empty() {
                    seen.insert(literal);
                }
                names.push(literal.to_string());
            } else if !nodes.is_empty() {
                // The common catch-all needs no PCRE2 scan. This shortcut
                // applies only to member selection, never to substitution.
                let selector = (*select != ".*").then(|| Selector::new(select));
                for node in nodes {
                    if selector.as_ref().is_none_or(|s| s.matches(node)) {
                        let name = node.name();
                        if seen.insert(name) {
                            names.push(name.to_owned());
                        }
                    }
                }
            }
        }
        names
    }
}
