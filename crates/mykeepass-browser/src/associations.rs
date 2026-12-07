//! Browser pairing associations stored in root group `CustomData["KeePassXC-Browser Settings"]`.

use mykeepass_kdbx::{CustomData, CustomDataItem, Database, VaultTime};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use crate::{BROWSER_SETTINGS_CUSTOM_DATA_KEY, BrowserError};

/// A paired browser extension association stored in the vault's root group `CustomData`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserAssociation {
    /// Human-readable pairing identifier (e.g. `"Firefox on Laptop"`).
    pub id: String,
    /// Base64-encoded public identification key (`idKey`) supplied by the browser extension.
    pub key: String,
}

/// Computes the KeePassXC-compatible database hash (lowercase hex SHA-256 of root group UUID).
#[must_use]
pub fn compute_database_hash(db: &Database) -> String {
    let digest = Sha256::digest(db.root.uuid.as_bytes());
    hex::encode(digest)
}

/// Reads all browser associations from the root group's `KeePassXC-Browser Settings` `CustomData`.
///
/// Supports both KeePassXC's `{ "entries": [ { "id": ..., "key": ... } ] }` format and
/// flat `{ "<id>": "<key>" }` maps used by some compatible clients.
#[must_use]
pub fn load_associations(custom_data: &CustomData) -> Vec<BrowserAssociation> {
    let Some(raw) = custom_data.get(BROWSER_SETTINGS_CUSTOM_DATA_KEY) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    parse_associations_value(&val)
}

fn parse_associations_value(val: &Value) -> Vec<BrowserAssociation> {
    let mut out = Vec::new();
    if let Some(arr) = val.get("entries").and_then(Value::as_array) {
        for item in arr {
            if let (Some(id), Some(key)) = (
                item.get("id").and_then(Value::as_str),
                item.get("key").and_then(Value::as_str),
            ) {
                out.push(BrowserAssociation {
                    id: id.to_owned(),
                    key: key.to_owned(),
                });
            }
        }
        return out;
    }
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            if let Some(key_str) = v.as_str() {
                out.push(BrowserAssociation {
                    id: k.clone(),
                    key: key_str.to_owned(),
                });
            }
        }
    }
    out
}

/// Upserts `association` into `custom_data` while preserving any unrelated JSON keys inside
/// `KeePassXC-Browser Settings`.
///
/// # Errors
///
/// Returns [`BrowserError::Protocol`] if JSON serialization fails.
pub fn upsert_association(
    custom_data: &mut CustomData,
    association: &BrowserAssociation,
) -> Result<(), BrowserError> {
    let mut root_obj = custom_data
        .get(BROWSER_SETTINGS_CUSTOM_DATA_KEY)
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    let mut entries = parse_associations_value(&Value::Object(root_obj.clone()));
    if let Some(existing) = entries.iter_mut().find(|e| e.id == association.id) {
        existing.key.clone_from(&association.key);
    } else {
        entries.push(association.clone());
    }

    let entries_val = serde_json::to_value(&entries)
        .map_err(|e| BrowserError::Protocol(format!("failed to encode associations: {e}")))?;
    root_obj.insert("entries".to_owned(), entries_val);
    write_browser_settings(custom_data, &root_obj)
}

/// Removes an association by `id` from `custom_data`. Returns `true` if removed.
///
/// # Errors
///
/// Returns [`BrowserError::Protocol`] if JSON serialization fails.
pub fn remove_association(custom_data: &mut CustomData, id: &str) -> Result<bool, BrowserError> {
    let mut root_obj = custom_data
        .get(BROWSER_SETTINGS_CUSTOM_DATA_KEY)
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    let mut entries = parse_associations_value(&Value::Object(root_obj.clone()));
    let before = entries.len();
    entries.retain(|e| e.id != id);
    if entries.len() == before {
        return Ok(false);
    }

    let entries_val = serde_json::to_value(&entries)
        .map_err(|e| BrowserError::Protocol(format!("failed to encode associations: {e}")))?;
    root_obj.insert("entries".to_owned(), entries_val);
    write_browser_settings(custom_data, &root_obj)?;
    Ok(true)
}

fn write_browser_settings(
    custom_data: &mut CustomData,
    root_obj: &Map<String, Value>,
) -> Result<(), BrowserError> {
    let serialized = serde_json::to_string(&Value::Object(root_obj.clone())).map_err(|e| {
        BrowserError::Protocol(format!("failed to serialize browser settings: {e}"))
    })?;

    if let Some(item) = custom_data
        .items
        .iter_mut()
        .find(|i| i.key == BROWSER_SETTINGS_CUSTOM_DATA_KEY)
    {
        item.value = serialized;
        item.last_modification_time = Some(VaultTime::now());
    } else {
        custom_data.items.push(CustomDataItem {
            key: BROWSER_SETTINGS_CUSTOM_DATA_KEY.to_owned(),
            value: serialized,
            last_modification_time: Some(VaultTime::now()),
            unknown_elements: Vec::new(),
        });
    }
    Ok(())
}

/// Returns `true` if `(id, key)` matches an existing stored association.
#[must_use]
pub fn verify_association(associations: &[BrowserAssociation], id: &str, key: &str) -> bool {
    associations
        .iter()
        .any(|assoc| assoc.id == id && assoc.key == key)
}
