//! Keep YAML scalar style until merge keys and health-check numbers have
//! been interpreted. Deserializing straight into JSON loses that distinction.
use serde::de::{
    Deserialize, DeserializeSeed, Deserializer, EnumAccess, Error, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use serde_json::{Map, Value};
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    collections::VecDeque,
    fmt,
};

pub(super) fn parse(source: &str, stash: bool) -> serde_yaml_ng::Result<Value> {
    let source = source.trim_start_matches('\u{feff}');
    // serde_yaml_ng rejects separators and leading zeros on !!int before
    // handing the scalar to a visitor. Ask the YAML parser which values are
    // tagged, including aliases, without interpreting keys or scanning for
    // anchors ourselves. Only the original document supplies output values.
    if !source.contains("!!int") && !source.contains("!<tag:yaml.org,2002:int>") {
        return Template::read(source, stash, None);
    }
    // Escape the temporary local tag first. Quoted strings and comments
    // are never visited as tags and the probe's values are discarded.
    let probe = source
        .replace("!_int", "!_old")
        .replace("!!int", "!_int")
        .replace("!<tag:yaml.org,2002:int>", "!_int");
    let mut tags = IntegerTags::default();
    Template::read(&probe, stash, Some(&tags))?;
    tags.position.set(0);
    tags.resolving = true;
    Template::read(source, stash, Some(&tags))
}

#[derive(Default)]
struct IntegerTags {
    position: Cell<usize>,
    tagged: RefCell<VecDeque<usize>>,
    resolving: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Root,
    Group,
    Health,
    Other,
}

// Keep the original span when serde_yaml_ng lends the key. Escaped and
// block scalars have no such span and are necessarily strings.
struct Key<'a>(Cow<'a, str>);

impl<'de> Deserialize<'de> for Key<'de> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = Key<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a YAML mapping key")
            }
            fn visit_borrowed_str<E: Error>(self, s: &'de str) -> Result<Key<'de>, E> {
                Ok(Key(Cow::Borrowed(s)))
            }
            fn visit_str<E: Error>(self, s: &str) -> Result<Key<'de>, E> {
                Ok(Key(Cow::Owned(s.to_string())))
            }
        }
        de.deserialize_str(KeyVisitor)
    }
}

#[derive(Clone, Copy)]
struct Template<'a> {
    source: &'a str,
    stash: bool,
    field: Field,
    tags: Option<&'a IntegerTags>,
}

impl<'de> DeserializeSeed<'de> for Template<'de> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Value, D::Error> {
        if let Some(tags) = self.tags {
            let position = tags.position.get() + 1;
            tags.position.set(position);
            if tags.resolving && tags.tagged.borrow().front() == Some(&position) {
                tags.tagged.borrow_mut().pop_front();
                return Ok(super::groups::health_number(&String::deserialize(de)?)
                    .filter(|n| n.is_i64() || n.is_u64())
                    .unwrap_or(Value::Null));
            }
        }
        de.deserialize_any(self)
    }
}

impl<'a> Template<'a> {
    fn read(
        source: &'a str,
        stash: bool,
        tags: Option<&'a IntegerTags>,
    ) -> serde_yaml_ng::Result<Value> {
        Self {
            source,
            stash,
            field: Field::Root,
            tags,
        }
        .deserialize(serde_yaml_ng::Deserializer::from_str(source))
    }
    fn plain(&self, text: &str) -> bool {
        let Some(range) = self.source.substr_range(text) else {
            return false;
        };
        let prefix = &self.source[..range.start];
        let quoted = prefix.ends_with(['\'', '"']);
        let mut tag = if quoted {
            &prefix[..prefix.len() - 1]
        } else {
            prefix
        }
        .trim_end();
        if let Some((before, anchor)) =
            tag.rsplit_once(|c: char| c.is_whitespace() || "{[,".contains(c))
            && anchor.starts_with('&')
        {
            tag = before.trim_end();
        }
        tag.ends_with("!!merge")
            || tag.ends_with("!<tag:yaml.org,2002:merge>")
            || !quoted && !tag.ends_with("!!str") && !tag.ends_with("!<tag:yaml.org,2002:str>")
    }
}

impl<'de> Visitor<'de> for Template<'de> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a YAML template value")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
        let mut fields = Map::new();
        let mut merges = Vec::new();
        let mut ambiguous = false;
        while let Some(Key(key)) = map.next_key()? {
            if key == "<<" && self.plain(&key) {
                // Preserve the bounded health-only group traversal.
                if self.field == Field::Group {
                    ambiguous |= fields
                        .insert("<<".into(), map.next_value_seed(self)?)
                        .is_some();
                    continue;
                }
                match map.next_value_seed(self)? {
                    Value::Array(items) => merges.extend(items.into_iter().rev()),
                    value => merges.push(value),
                }
                continue;
            }
            let field = match key.as_ref() {
                "proxy-groups" if self.field == Field::Root && !self.stash => Field::Group,
                "timeout" | "expected-status" | "lazy" => Field::Health,
                _ => Field::Other,
            };
            let value = map.next_value_seed(Self { field, ..self })?;
            // Clash only reads selected defaults from its template groups.
            // A quoted "<<" there must not become a health merge source.
            if key != "<<" || self.field != Field::Group {
                if self.field == Field::Group
                    && matches!(
                        key.as_ref(),
                        "name" | "type" | "timeout" | "expected-status" | "lazy"
                    )
                    && fields.contains_key(key.as_ref())
                {
                    ambiguous = true;
                }
                fields.insert(key.into_owned(), value);
            }
        }
        // Explicit fields (even null) win, followed by the most recent
        // merge key. Within each sequence the first source has priority.
        for source in merges.into_iter().rev() {
            let Value::Object(entries) = source else {
                return Err(M::Error::custom("invalid YAML merge source"));
            };
            for (name, value) in entries {
                fields.entry(name).or_insert(value);
            }
        }
        Ok(if ambiguous {
            Value::Null
        } else {
            Value::Object(fields)
        })
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Value, S::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_borrowed_str<E: Error>(self, text: &'de str) -> Result<Value, E> {
        if self.field == Field::Health
            && self.plain(text)
            && let Some(value) = super::groups::health_number(text)
        {
            return Ok(value);
        }
        self.visit_str(text)
    }

    fn visit_str<E: Error>(self, text: &str) -> Result<Value, E> {
        Ok(text.into())
    }
    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Value, A::Error> {
        let (tag, value) = data.variant::<String>()?;
        if tag == "_int"
            && let Some(tags) = self.tags
            && !tags.resolving
        {
            tags.tagged.borrow_mut().push_back(tags.position.get());
            return value.newtype_variant::<String>().map(Value::String);
        }
        if self.field == Field::Health && tag != "!" {
            return value.newtype_variant::<String>().map(Value::String);
        }
        value.newtype_variant_seed(self)
    }
    fn visit_none<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_i64<E: Error>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_i128<E: Error>(self, value: i128) -> Result<Value, E> {
        Ok(value.to_string().into())
    }
    fn visit_u128<E: Error>(self, value: u128) -> Result<Value, E> {
        Ok(value.to_string().into())
    }
    fn visit_f64<E: Error>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }
}
