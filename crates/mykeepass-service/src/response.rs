//! Owned, wiping protocol outcomes. No raw response values escape the service.
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

pub(crate) struct Json(pub Value);
impl Drop for Json {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}
fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => {
            for v in a {
                wipe(v);
            }
        }
        Value::Object(o) => {
            for v in o.values_mut() {
                wipe(v);
            }
        }
        _ => {}
    }
}

#[derive(Clone)]
pub(crate) struct Body {
    pub bytes: Zeroizing<Vec<u8>>,
    pub error: bool,
}
impl Body {
    pub fn result(value: Value) -> Self {
        Self::encode(Json(value), false)
    }
    pub fn failure(code: i32, kind: &'static str) -> Self {
        Self::failure_receipt(code, kind, None)
    }
    pub fn failure_receipt(code: i32, kind: &'static str, receipt: Option<Value>) -> Self {
        let mut value =
            Json(json!({"code":code,"message":kind,"data":{"kind":kind,"retryable":false}}));
        if let Some(receipt) = receipt {
            value.0["data"]["receipt"] = receipt;
        }
        Self::encode(value, true)
    }
    fn encode(value: Json, error: bool) -> Self {
        // A fixed-capacity zeroizing writer avoids reallocating plaintext and
        // rejects an oversized result before it can consume a reserved slot.
        struct Limited(Zeroizing<Vec<u8>>);
        impl std::io::Write for Limited {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0.len() + bytes.len() > 262_144 - 1024 {
                    return Err(std::io::Error::other("response limit"));
                }
                self.0.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let size = encoded_len(&value.0);
        if size > 262_144 - 1024 {
            return Self::failure(-32603, "internal");
        }
        let mut output = Limited(Zeroizing::new(Vec::with_capacity(size)));
        let encoded = serde_json::to_writer(&mut output, &value.0).is_ok();
        drop(value);
        if encoded {
            Self {
                bytes: output.0,
                error,
            }
        } else {
            Self::failure(-32603, "internal")
        }
    }
}

pub(crate) fn envelope(id: Option<&str>, body: &Body) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::with_capacity(body.bytes.len() + 1024));
    output.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
    // JSON serialization of this bounded string cannot fail.
    let encoded = Json(id.map_or(Value::Null, |s| Value::String(s.into())));
    let encoded = Zeroizing::new(encoded.0.to_string());
    output.extend_from_slice(encoded.as_bytes());
    output.extend_from_slice(if body.error {
        b",\"error\":"
    } else {
        b",\"result\":"
    });
    output.extend_from_slice(&body.bytes);
    output.push(b'}');
    output
}

pub(crate) fn encoded_len(value: &Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    let _ = serde_json::to_writer(&mut count, value);
    count.0
}
