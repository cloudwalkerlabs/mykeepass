//! S2 entry/group editing draft types and lossless KDBX entry application.
//!
//! Updating an entry preserves all unknown XML elements, `History`,
//! `<Binaries>`, and `KPEX_PASSKEY_*` attributes untouched.

use std::collections::HashSet;

use mykeepass_core::PASSKEY_ATTRIBUTE_PREFIX;
use mykeepass_kdbx::{
    Entry, EntryString, EntryValue, FIELD_NOTES, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL,
    FIELD_USERNAME,
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Editable custom field submitted by the UI or tests.
#[derive(Debug, Clone)]
pub struct CustomFieldInput {
    /// Custom field name (cannot collide with standard or `KPEX_PASSKEY_*` keys).
    pub key: String,
    /// Custom field value (secret-wrapped).
    pub value: SecretString,
    /// Whether to mark `Protected="True"` in KDBX XML.
    pub protected: bool,
}

/// Editable draft for creating or updating an entry.
#[derive(Debug, Clone)]
pub struct EntryDraftInput {
    /// `None` to create a new entry; `Some(uuid)` to update an existing entry.
    pub editing_uuid: Option<Uuid>,
    /// Target group UUID (new entry's parent, or destination group if moved).
    pub group_uuid: Uuid,
    /// Entry title.
    pub title: String,
    /// Entry username.
    pub username: String,
    /// Entry password (secret-wrapped).
    pub password: SecretString,
    /// Entry URL.
    pub url: String,
    /// Semicolon/comma tags.
    pub tags: String,
    /// Entry notes.
    pub notes: String,
    /// Non-standard custom string fields.
    pub custom_fields: Vec<CustomFieldInput>,
}

/// Validates and applies `draft` onto `entry` without touching `KPEX_PASSKEY_*`,
/// unknown XML fields, attachments, or history snapshots.
///
/// # Errors
/// Returns a validation error if the title is empty or a custom field uses a
/// reserved key.
pub fn apply_draft_to_entry(entry: &mut Entry, draft: &EntryDraftInput) -> Result<(), String> {
    validate_draft(draft)?;

    // Preserve any `KPEX_PASSKEY_*` attributes untouched for lossless round-tripping.
    let preserved_passkeys: Vec<EntryString> = entry
        .strings
        .iter()
        .filter(|s| s.key.starts_with(PASSKEY_ATTRIBUTE_PREFIX))
        .cloned()
        .collect();

    entry.strings.clear();
    entry.set_field(
        FIELD_TITLE,
        EntryValue::Plain(Zeroizing::new(draft.title.trim().to_owned())),
    );
    entry.set_field(
        FIELD_USERNAME,
        EntryValue::Plain(Zeroizing::new(draft.username.clone())),
    );
    entry.set_field(
        FIELD_PASSWORD,
        EntryValue::Protected(draft.password.clone()),
    );
    entry.set_field(
        FIELD_URL,
        EntryValue::Plain(Zeroizing::new(draft.url.clone())),
    );
    entry.set_field(
        FIELD_NOTES,
        EntryValue::Plain(Zeroizing::new(draft.notes.clone())),
    );
    entry.tags.clone_from(&draft.tags);

    for cf in &draft.custom_fields {
        let val = if cf.protected {
            EntryValue::Protected(cf.value.clone())
        } else {
            EntryValue::Plain(Zeroizing::new(cf.value.expose_secret().to_owned()))
        };
        entry.set_field(cf.key.trim(), val);
    }

    entry.strings.extend(preserved_passkeys);
    Ok(())
}

pub(crate) fn validate_draft(draft: &EntryDraftInput) -> Result<(), String> {
    if draft.title.trim().is_empty() {
        return Err("Entry title cannot be empty".into());
    }
    let mut keys = HashSet::new();
    for cf in &draft.custom_fields {
        let key = cf.key.trim();
        if key.is_empty() {
            return Err("Custom field name cannot be empty".into());
        }
        if !keys.insert(key) {
            return Err(format!("Custom field '{key}' is duplicated"));
        }
        if key.starts_with(PASSKEY_ATTRIBUTE_PREFIX) {
            return Err(
                "Passkey attributes are managed internally and cannot be edited here".into(),
            );
        }
        if matches!(
            key,
            FIELD_TITLE | FIELD_USERNAME | FIELD_PASSWORD | FIELD_URL | FIELD_NOTES
        ) {
            return Err(format!(
                "'{key}' is a standard field and cannot be duplicated"
            ));
        }
    }

    Ok(())
}
