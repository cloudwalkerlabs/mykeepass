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
        Self {
            bytes: Zeroizing::new(value.0.to_string().into_bytes()),
            error,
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
