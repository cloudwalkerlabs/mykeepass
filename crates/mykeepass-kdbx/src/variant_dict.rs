//! KDBX 4 `VariantDictionary` codec.
//!
//! Preserves exact entry ordering and unrecognized value types for lossless
//! round-tripping of `KdfParameters` and `PublicCustomData`.

use crate::error::KdbxError;

const VARIANT_DICT_VERSION: u16 = 0x0100;

const TYPE_END: u8 = 0x00;
const TYPE_UINT32: u8 = 0x04;
const TYPE_UINT64: u8 = 0x05;
const TYPE_BOOL: u8 = 0x08;
const TYPE_INT32: u8 = 0x0C;
const TYPE_INT64: u8 = 0x0D;
const TYPE_STRING: u8 = 0x18;
const TYPE_BYTES: u8 = 0x42;

/// A typed value stored inside a KDBX 4 `VariantDictionary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VariantValue {
    /// 32-bit unsigned integer (`0x04`).
    UInt32(u32),
    /// 64-bit unsigned integer (`0x05`).
    UInt64(u64),
    /// Boolean (`0x08`).
    Bool(bool),
    /// 32-bit signed integer (`0x0C`).
    Int32(i32),
    /// 64-bit signed integer (`0x0D`).
    Int64(i64),
    /// UTF-8 string (`0x18`).
    String(String),
    /// Raw byte array (`0x42`).
    Bytes(Vec<u8>),
    /// Unrecognized variant type tag preserved losslessly.
    Unknown {
        /// Raw type tag byte.
        tag: u8,
        /// Raw payload bytes.
        bytes: Vec<u8>,
    },
}

/// Ordered key-value map serialized in KDBX 4 `KdfParameters` and `PublicCustomData`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VariantDictionary {
    version: u16,
    entries: Vec<(String, VariantValue)>,
}

impl VariantDictionary {
    /// Creates a new empty `VariantDictionary` with version `0x0100`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: VARIANT_DICT_VERSION,
            entries: Vec::new(),
        }
    }

    /// Returns `true` if the dictionary has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns all entries in their preserved order.
    #[must_use]
    pub fn entries(&self) -> &[(String, VariantValue)] {
        &self.entries
    }

    /// Inserts or replaces an entry while preserving order for existing keys.
    pub fn set(&mut self, key: impl Into<String>, value: VariantValue) {
        let key = key.into();
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k == &key) {
            *existing = value;
        } else {
            self.entries.push((key, value));
        }
    }

    /// Looks up a value by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&VariantValue> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Looks up a byte-array entry.
    #[must_use]
    pub fn get_bytes(&self, key: &str) -> Option<&[u8]> {
        match self.get(key) {
            Some(VariantValue::Bytes(bytes)) => Some(bytes.as_slice()),
            _ => None,
        }
    }

    /// Looks up a `u32` entry.
    #[must_use]
    pub fn get_u32(&self, key: &str) -> Option<u32> {
        match self.get(key) {
            Some(VariantValue::UInt32(v)) => Some(*v),
            _ => None,
        }
    }

    /// Looks up a `u64` entry.
    #[must_use]
    pub fn get_u64(&self, key: &str) -> Option<u64> {
        match self.get(key) {
            Some(VariantValue::UInt64(v)) => Some(*v),
            _ => None,
        }
    }

    /// Looks up a string entry.
    #[must_use]
    pub fn get_string(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(VariantValue::String(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Decodes a `VariantDictionary` from KDBX 4 binary bytes.
    ///
    /// # Errors
    /// Returns [`KdbxError::MalformedHeader`] if the buffer is truncated or has an unsupported version.
    #[allow(clippy::too_many_lines)]
    pub fn decode(data: &[u8]) -> Result<Self, KdbxError> {
        if data.len() < 2 {
            return Err(KdbxError::MalformedHeader(
                "VariantDictionary truncated before version".into(),
            ));
        }
        let version = u16::from_le_bytes([data[0], data[1]]);
        if (version & 0xFF00) != VARIANT_DICT_VERSION {
            return Err(KdbxError::MalformedHeader(format!(
                "unsupported VariantDictionary version: 0x{version:04x}"
            )));
        }

        let mut pos = 2;
        let mut entries = Vec::new();

        while pos < data.len() {
            let val_type = data[pos];
            pos += 1;
            if val_type == TYPE_END {
                return Ok(Self { version, entries });
            }

            if pos + 4 > data.len() {
                return Err(KdbxError::MalformedHeader(
                    "VariantDictionary truncated reading key length".into(),
                ));
            }
            let key_len =
                u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                    as usize;
            pos += 4;

            if pos + key_len > data.len() {
                return Err(KdbxError::MalformedHeader(
                    "VariantDictionary truncated reading key bytes".into(),
                ));
            }
            let key = String::from_utf8(data[pos..pos + key_len].to_vec()).map_err(|e| {
                KdbxError::MalformedHeader(format!("VariantDictionary key is not UTF-8: {e}"))
            })?;
            pos += key_len;

            if pos + 4 > data.len() {
                return Err(KdbxError::MalformedHeader(
                    "VariantDictionary truncated reading value length".into(),
                ));
            }
            let val_len =
                u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                    as usize;
            pos += 4;

            if pos + val_len > data.len() {
                return Err(KdbxError::MalformedHeader(
                    "VariantDictionary truncated reading value bytes".into(),
                ));
            }
            let raw = &data[pos..pos + val_len];
            pos += val_len;

            let value = match val_type {
                TYPE_UINT32 => {
                    let arr: [u8; 4] = raw.try_into().map_err(|_| {
                        KdbxError::MalformedHeader("VariantDictionary UInt32 length != 4".into())
                    })?;
                    VariantValue::UInt32(u32::from_le_bytes(arr))
                }
                TYPE_UINT64 => {
                    let arr: [u8; 8] = raw.try_into().map_err(|_| {
                        KdbxError::MalformedHeader("VariantDictionary UInt64 length != 8".into())
                    })?;
                    VariantValue::UInt64(u64::from_le_bytes(arr))
                }
                TYPE_BOOL => {
                    if raw.len() != 1 {
                        return Err(KdbxError::MalformedHeader(
                            "VariantDictionary Bool length != 1".into(),
                        ));
                    }
                    VariantValue::Bool(raw[0] != 0)
                }
                TYPE_INT32 => {
                    let arr: [u8; 4] = raw.try_into().map_err(|_| {
                        KdbxError::MalformedHeader("VariantDictionary Int32 length != 4".into())
                    })?;
                    VariantValue::Int32(i32::from_le_bytes(arr))
                }
                TYPE_INT64 => {
                    let arr: [u8; 8] = raw.try_into().map_err(|_| {
                        KdbxError::MalformedHeader("VariantDictionary Int64 length != 8".into())
                    })?;
                    VariantValue::Int64(i64::from_le_bytes(arr))
                }
                TYPE_STRING => {
                    let s = String::from_utf8(raw.to_vec()).map_err(|e| {
                        KdbxError::MalformedHeader(format!(
                            "VariantDictionary String is not UTF-8: {e}"
                        ))
                    })?;
                    VariantValue::String(s)
                }
                TYPE_BYTES => VariantValue::Bytes(raw.to_vec()),
                tag => VariantValue::Unknown {
                    tag,
                    bytes: raw.to_vec(),
                },
            };

            entries.push((key, value));
        }

        Err(KdbxError::MalformedHeader(
            "VariantDictionary missing terminator byte".into(),
        ))
    }

    /// Encodes the `VariantDictionary` into KDBX 4 binary format.
    ///
    /// # Errors
    /// Returns [`KdbxError::MalformedHeader`] if any key or value exceeds `u32::MAX` bytes.
    pub fn encode(&self) -> Result<Vec<u8>, KdbxError> {
        let mut out = Vec::new();
        let version = if self.version == 0 {
            VARIANT_DICT_VERSION
        } else {
            self.version
        };
        out.extend_from_slice(&version.to_le_bytes());

        for (key, value) in &self.entries {
            let (tag, payload): (u8, Vec<u8>) = match value {
                VariantValue::UInt32(v) => (TYPE_UINT32, v.to_le_bytes().to_vec()),
                VariantValue::UInt64(v) => (TYPE_UINT64, v.to_le_bytes().to_vec()),
                VariantValue::Bool(v) => (TYPE_BOOL, vec![u8::from(*v)]),
                VariantValue::Int32(v) => (TYPE_INT32, v.to_le_bytes().to_vec()),
                VariantValue::Int64(v) => (TYPE_INT64, v.to_le_bytes().to_vec()),
                VariantValue::String(s) => (TYPE_STRING, s.as_bytes().to_vec()),
                VariantValue::Bytes(b) => (TYPE_BYTES, b.clone()),
                VariantValue::Unknown { tag, bytes } => (*tag, bytes.clone()),
            };

            let key_len = u32::try_from(key.len()).map_err(|_| {
                KdbxError::MalformedHeader("VariantDictionary key exceeds u32::MAX".into())
            })?;
            let val_len = u32::try_from(payload.len()).map_err(|_| {
                KdbxError::MalformedHeader("VariantDictionary value exceeds u32::MAX".into())
            })?;

            out.push(tag);
            out.extend_from_slice(&key_len.to_le_bytes());
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(&val_len.to_le_bytes());
            out.extend_from_slice(&payload);
        }

        out.push(TYPE_END);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variant_dictionary_round_trip() -> Result<(), KdbxError> {
        let mut dict = VariantDictionary::new();
        dict.set("u32", VariantValue::UInt32(42));
        dict.set("u64", VariantValue::UInt64(1_048_576));
        dict.set("flag", VariantValue::Bool(true));
        dict.set("i32", VariantValue::Int32(-7));
        dict.set("i64", VariantValue::Int64(-99_000_000_000));
        dict.set("name", VariantValue::String("mykeepass".into()));
        dict.set("raw", VariantValue::Bytes(vec![1, 2, 3, 4]));
        dict.set(
            "custom",
            VariantValue::Unknown {
                tag: 0x77,
                bytes: vec![0xAA, 0xBB],
            },
        );

        let encoded = dict.encode()?;
        let decoded = VariantDictionary::decode(&encoded)?;
        assert_eq!(decoded, dict);
        Ok(())
    }
}
