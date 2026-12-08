use anyhow::{Context, Result, ensure};
use clash_client_core::config::PROFILE_LIMIT;
use serde::{Deserialize, Deserializer, de};
use std::{fmt, thread};
use yaml_serde::{Mapping, Value};

pub(crate) fn parse(source: &str) -> Result<Value> {
    ensure!(
        source.len() <= PROFILE_LIMIT,
        "Profile exceeds the import size limit"
    );
    // Match the core's lexical decoding, nesting limit, and alias budget. Use
    // its stack size so the depth check runs before a small Node-API worker's
    // stack is exhausted. Avoid including private YAML excerpts in errors.
    let parsed = thread::scope(|scope| -> Result<_> {
        let parser = thread::Builder::new()
            .name("harmony-profile-yaml".into())
            .stack_size(8 << 20)
            .spawn_scoped(scope, || {
                let options = serde_saphyr::options! {
                    strict_booleans: true,
                    reject_unsupported_tags: true,
                    ignore_binary_tag_for_string: true,
                    non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
                    budget: serde_saphyr::budget! { max_depth: 32 },
                    with_snippet: false,
                };
                serde_saphyr::with_deserializer_from_str_with_options(source, options, |de| {
                    de::DeserializeSeed::deserialize(Shape::Map(Fields::Profile), de)
                })
            })?;
        parser
            .join()
            .map_err(|_| anyhow::anyhow!("Profile YAML parser panicked"))?
            .map_err(Into::into)
    })?;
    let map = parsed.as_mapping().context("Expected a profile mapping")?;
    ensure!(
        map.contains_key("proxies") || map.contains_key("proxy-providers"),
        "Expected proxies or proxy-providers"
    );
    Ok(parsed)
}

pub(crate) fn render(prepared: String) -> Result<String> {
    if prepared.contains("<<") {
        // yaml_serde can emit a literal `<<` key bare. The core would then
        // interpret it as a second merge, so quote special keys at emission.
        let value: Value = yaml_serde::from_str(&prepared)?;
        let options = serde_saphyr::ser_options! { folded_wrap_chars: usize::MAX };
        Ok(serde_saphyr::to_string_with_options(&value, options)?)
    } else {
        Ok(prepared)
    }
}

#[derive(Clone, Copy)]
enum Shape {
    Value,
    Text,
    TextList,
    Map(Fields),
    List(Fields),
}

#[derive(Clone, Copy)]
enum Fields {
    Profile,
    Module,
    Group,
    Providers,
    Provider,
    Dns,
    HttpAction,
    TextKeys,
}

impl Fields {
    fn value(self, key: &Value) -> Shape {
        use Fields::*;
        use Shape::*;

        match (self, key.as_str()) {
            (Profile, Some("proxy-providers" | "rule-providers")) => Map(Providers),
            (Profile, Some("profile-modules")) => List(Module),
            (Profile, Some("proxy-groups")) => List(Group),
            (Profile, Some("http-actions")) => List(HttpAction),
            (Profile, Some("dns")) => Map(Dns),
            (Profile, Some("sub-rules" | "hosts")) | (Module, Some("hosts")) => Map(TextKeys),
            (Dns, Some("nameserver-policy" | "proxy-server-nameserver-policy")) => Map(TextKeys),
            (Group, Some("app-route-source-ids" | "node-name-contains")) => Map(TextKeys),
            (Providers, _) => Map(Provider),
            (Module, Some("name"))
            | (Group, Some("name" | "empty-fallback"))
            | (Provider, Some("proxy" | "dialer-proxy"))
            | (HttpAction, Some("proxy")) => Text,
            (Group, Some("proxies" | "use")) => TextList,
            _ => Value,
        }
    }
}

impl<'de> de::DeserializeSeed<'de> for Shape {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        match self {
            Self::Text => {
                Ok(Option::<String>::deserialize(deserializer)?.map_or(Value::Null, Value::from))
            }
            _ => deserializer.deserialize_any(self),
        }
    }
}

impl<'de> de::Visitor<'de> for Shape {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a profile YAML value of the expected shape")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        self.scalar(value, de::Unexpected::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        self.scalar(value, de::Unexpected::Signed(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        self.scalar(value, de::Unexpected::Unsigned(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        self.scalar(value, de::Unexpected::Float(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        self.scalar(value, de::Unexpected::Str(value))
    }

    fn visit_seq<S: de::SeqAccess<'de>>(self, mut sequence: S) -> Result<Value, S::Error> {
        let item = match self {
            Self::List(fields) => Self::Map(fields),
            Self::TextList => Self::Text,
            Self::Value => Self::Value,
            _ => return Err(de::Error::invalid_type(de::Unexpected::Seq, &self)),
        };
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(item)? {
            values.push(value);
        }
        Ok(Value::Sequence(values))
    }

    fn visit_map<M: de::MapAccess<'de>>(self, mut entries: M) -> Result<Value, M::Error> {
        let fields = match self {
            Self::Map(fields) => fields,
            // Anchor definitions can live in arbitrary template maps. Keep
            // their key text too, so distinct lexical names survive aliases.
            Self::Value => Fields::TextKeys,
            _ => return Err(de::Error::invalid_type(de::Unexpected::Map, &self)),
        };
        let mut map = Mapping::new();
        loop {
            let key = match fields {
                Fields::Providers | Fields::TextKeys => {
                    entries.next_key::<String>()?.map(Value::from)
                }
                _ => entries.next_key::<Value>()?,
            };
            let Some(key) = key else { break };
            let shape = fields.value(&key);
            if map.insert(key, entries.next_value_seed(shape)?).is_some() {
                return Err(de::Error::custom(match fields {
                    Fields::Providers => "Duplicate provider name",
                    _ => "Duplicate profile YAML name",
                }));
            }
        }
        Ok(Value::Mapping(map))
    }
}

impl Shape {
    fn scalar<E: de::Error>(
        self,
        value: impl Into<Value>,
        found: de::Unexpected<'_>,
    ) -> Result<Value, E> {
        match self {
            Self::Value => Ok(value.into()),
            _ => Err(de::Error::invalid_type(found, &self)),
        }
    }
}
