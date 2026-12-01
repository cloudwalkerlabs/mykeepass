//! Bounded scalar decoding and strict JSON envelopes.
use std::{collections::HashSet, fmt};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::value::RawValue;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::model::Command;

/// A bounded string that never exposes its contents through Debug.
#[derive(Clone, PartialEq, Eq, Hash, Zeroize, ZeroizeOnDrop, Serialize)]
#[serde(transparent)]
pub struct Text<const MIN: usize, const MAX: usize>(pub String);
impl<const MIN: usize, const MAX: usize> fmt::Debug for Text<MIN, MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
impl<'de, const MIN: usize, const MAX: usize> Deserialize<'de> for Text<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = Self(String::deserialize(d)?);
        let length = value.0.chars().count();
        if !(MIN..=MAX).contains(&length) {
            return Err(de::Error::custom("invalid string length"));
        }
        Ok(value)
    }
}

/// An opaque token; role and lifetime checks belong to the capability owner.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Token(pub Text<22, 128>);
impl<'de> Deserialize<'de> for Token {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = Text::deserialize(d)?;
        if !value
            .0
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(de::Error::custom("invalid token"));
        }
        Ok(Self(value))
    }
}

/// Decimal u64, never a JSON number.
pub struct Counter(pub u64);
impl Serialize for Counter {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}
impl<'de> Deserialize<'de> for Counter {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = Text::<1, 20>::deserialize(d)?;
        if !value.0.bytes().all(|b| b.is_ascii_digit())
            || (value.0.len() > 1 && value.0.starts_with('0'))
        {
            return Err(de::Error::custom("invalid counter"));
        }
        value
            .0
            .parse()
            .map(Self)
            .map_err(|_| de::Error::custom("invalid counter"))
    }
}

/// Canonical lowercase UUID.
#[derive(Serialize)]
#[serde(transparent)]
pub struct Uuid(pub Text<36, 36>);
impl<'de> Deserialize<'de> for Uuid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = Text::<36, 36>::deserialize(d)?;
        if !value.0.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        }) {
            return Err(de::Error::custom("invalid UUID"));
        }
        Ok(Self(value))
    }
}

/// A bounded unsigned JSON integer.
#[derive(Serialize)]
#[serde(transparent)]
pub struct Integer<const MIN: u64, const MAX: u64>(pub u64);
impl<'de, const MIN: u64, const MAX: u64> Deserialize<'de> for Integer<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = u64::deserialize(d)?;
        if !(MIN..=MAX).contains(&value) {
            return Err(de::Error::custom("integer out of range"));
        }
        Ok(Self(value))
    }
}

/// Array whose maximum length is enforced during decoding, before growing it.
#[derive(Serialize)]
#[serde(transparent)]
pub struct List<T, const MAX: usize>(pub Vec<T>);
impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for List<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Items<T, const MAX: usize>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Items<T, MAX> {
            type Value = List<T, MAX>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(value) = a.next_element()? {
                    if items.len() == MAX {
                        return Err(de::Error::custom("array too long"));
                    }
                    items.push(value);
                }
                Ok(List(items))
            }
        }
        d.deserialize_seq(Items::<T, MAX>(std::marker::PhantomData))
    }
}

/// Optional means absent, not explicit null.
pub(crate) fn optional<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    jsonrpc: Text<3, 3>,
    id: Text<1, 128>,
    method: Text<1, 128>,
    #[serde(borrow)]
    params: &'a RawValue,
}

pub(crate) struct Request {
    pub id: Text<1, 128>,
    pub command: Command,
}

pub(crate) struct Failure {
    pub id: Option<Text<1, 128>>,
    pub code: i32,
    pub kind: &'static str,
}
impl Failure {
    pub const fn new(code: i32, kind: &'static str) -> Self {
        Self {
            id: None,
            code,
            kind,
        }
    }
}

/// Validate every key at every depth before serde's tagged-enum buffering can
/// collapse duplicates. Scratch keys and decoded escaped strings wipe on drop.
struct Unique;
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Check;
        impl<'de> Visitor<'de> for Check {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON value")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                let mut keys = HashSet::new();
                while let Some(key) = a.next_key::<Text<0, 262_144>>()? {
                    if !keys.insert(key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    a.next_value::<Unique>()?;
                }
                Ok(Unique)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                while a.next_element::<Unique>()?.is_some() {}
                Ok(Unique)
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_string<E: de::Error>(self, s: String) -> Result<Unique, E> {
                drop(Zeroizing::new(s));
                Ok(Unique)
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Unique, E> {
                Ok(Unique)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique)
            }
        }
        d.deserialize_any(Check)
    }
}

pub(crate) fn parse(bytes: &[u8]) -> Result<Request, Failure> {
    if let Err(error) = serde_json::from_slice::<Unique>(bytes) {
        // Syntax errors and invalid UTF-8 are parse errors; duplicate keys are
        // valid JSON syntax but invalid protocol requests. Never expose serde text.
        return Err(if error.is_data() {
            Failure::new(-32_600, "invalidRequest")
        } else {
            Failure::new(-32_700, "parse")
        });
    }
    let envelope: Envelope<'_> =
        serde_json::from_slice(bytes).map_err(|_| Failure::new(-32_600, "invalidRequest"))?;
    if envelope.jsonrpc.0 != "2.0" {
        return Err(Failure::new(-32_600, "invalidRequest"));
    }
    let failure = |code, kind| Failure {
        id: Some(envelope.id.clone()),
        code,
        kind,
    };
    if !Command::METHODS.contains(&envelope.method.0.as_str()) {
        return Err(failure(-32_601, "unknownMethod"));
    }
    let command = Command::decode(&envelope.method.0, envelope.params.get())
        .map_err(|_| failure(-32_602, "invalidParams"))?;
    if !command.valid() {
        return Err(failure(-32_602, "invalidParams"));
    }
    Ok(Request {
        id: envelope.id,
        command,
    })
}

/// Routing is only a bounded syntactic hint. Strict decoding happens on the
/// engine worker; malformed traffic cannot escape the lane's resource budget.
pub(crate) fn is_control(bytes: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Route {
        method: Text<1, 128>,
    }
    serde_json::from_slice::<Route>(bytes).is_ok_and(|route| {
        matches!(
            route.method.0.as_str(),
            "engine.status"
                | "engine.cancel"
                | "engine.shutdown"
                | "vault.lock"
                | "platform.reply"
                | "transfer.abort"
        )
    })
}

/// Header identity is reserved at synchronous submission, so duplicate active
/// IDs cannot race an earlier response's reception before full worker decoding.
pub(crate) fn header(bytes: &[u8]) -> Option<Text<1, 128>> {
    let envelope: Envelope<'_> = serde_json::from_slice(bytes).ok()?;
    (envelope.jsonrpc.0 == "2.0").then_some(envelope.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn corpus() -> Result<Value, Box<dyn std::error::Error>> {
        Ok(serde_json::from_str(include_str!(
            "../../../protocol/v1/fixtures/cases.json"
        ))?)
    }

    #[test]
    fn shared_request_corpus_and_registry() -> Result<(), Box<dyn std::error::Error>> {
        let corpus = corpus()?;
        let registry: Value =
            serde_json::from_str(include_str!("../../../protocol/v1/methods.json"))?;
        let names: HashSet<_> = registry
            .as_object()
            .ok_or("registry")?
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(names, Command::METHODS.iter().copied().collect());
        let mut covered = HashSet::new();
        for scenario in corpus["scenarios"].as_array().ok_or("scenarios")? {
            for message in scenario["messages"].as_array().ok_or("messages")? {
                if message.get("id").is_some() && message.get("method").is_some() {
                    let bytes = serde_json::to_vec(message)?;
                    assert!(parse(&bytes).is_ok(), "{}", scenario["name"]);
                    covered.insert(message["method"].as_str().ok_or("method")?);
                    let mut extra = message.clone();
                    extra["params"]["unknown"] = json!(true);
                    assert!(parse(&serde_json::to_vec(&extra)?).is_err());
                }
            }
        }
        assert_eq!(
            covered, names,
            "every registered method needs a positive typed fixture"
        );
        for case in corpus["invalidMessages"]
            .as_array()
            .ok_or("invalidMessages")?
        {
            assert!(
                parse(&serde_json::to_vec(&case["message"])?).is_err(),
                "{}",
                case["name"]
            );
        }
        Ok(())
    }

    #[test]
    fn duplicate_keys_unicode_and_sanitized_failures() -> Result<(), Box<dyn std::error::Error>> {
        for bytes in [
            br#"{"jsonrpc":"2.0","id":"x","method":"vault.lock","params":{},"id":"y"}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":"x","method":"vault.unlock","params":{"fileHandle":"synthetic_file_handle_001","credentials":{"password":"never-echo","pass\u0077ord":"never-echo"}}}"#,
        ] {
            let failure = parse(bytes).err().ok_or("duplicate accepted")?;
            assert_eq!(failure.code,-32600);
            assert!(failure.id.is_none());
        }
        for bytes in [b"{".as_slice(), b"\xff", b"\xef\xbb\xbf{}", b"NaN"] {
            let failure = parse(bytes).err().ok_or("malformed input accepted")?;
            assert_eq!(failure.code, -32700);
        }
        assert!(is_control(br#"{"method":"vault.l\u006fck"}"#));
        assert_eq!(
            format!("{:?}", Text::<0, 128>("never-echo".into())),
            "[REDACTED]"
        );
        Ok(())
    }

    #[test]
    fn scalar_and_conditional_limits() -> Result<(), Box<dyn std::error::Error>> {
        for text in ["0", "18446744073709551615"] {
            assert!(serde_json::from_value::<Counter>(json!(text)).is_ok());
        }
        for text in ["00", "+1", "-1", "18446744073709551616", "١"] {
            assert!(serde_json::from_value::<Counter>(json!(text)).is_err());
        }
        assert!(serde_json::from_value::<Token>(json!("x".repeat(22))).is_ok());
        for token in [
            "x".repeat(21),
            "x".repeat(129),
            "!".repeat(22),
            "é".repeat(22),
        ] {
            assert!(serde_json::from_value::<Token>(json!(token)).is_err());
        }
        let cases = [
            (
                "entry.update",
                json!({"mutation":{"session":"synthetic_session_000001","expectedRevision":"1","mutationId":"synthetic_mutation_00001"},"entryId":"00000000-0000-4000-8000-000000000001","patch":{}}),
            ),
            (
                "platform.reply",
                json!({"operationId":"synthetic_operation_001","outcome":"ok"}),
            ),
            (
                "platform.reply",
                json!({"operationId":"synthetic_operation_001","outcome":"cancelled","fileHandle":"synthetic_file_handle_001"}),
            ),
            (
                "transfer.begin",
                json!({"purpose":"attachmentImport","direction":"upload","bytes":0}),
            ),
            (
                "entries.search",
                json!({"session":"synthetic_session_000001","query":"","filter":"all","limit":1,"cursor":null}),
            ),
        ];
        for (method, params) in cases {
            let bytes = serde_json::to_vec(
                &json!({"jsonrpc":"2.0","id":"x","method":method,"params":params}),
            )?;
            let failure = parse(&bytes).err().ok_or("invalid params accepted")?;
            assert_eq!(failure.code, -32602);
        }
        assert!(serde_json::from_value::<List<Text<0, 1>, 2>>(json!(["a", "b"])).is_ok());
        assert!(serde_json::from_value::<List<Text<0, 1>, 2>>(json!(["a", "b", "c"])).is_err());
        assert!(serde_json::from_value::<Text<0, 1>>(json!("é")).is_ok());
        Ok(())
    }
}
