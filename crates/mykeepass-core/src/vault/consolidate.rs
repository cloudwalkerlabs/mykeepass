//! Manual consolidation of two distinct records in one unlocked vault.
use std::collections::HashMap;

use super::{VaultError, VaultService, delete_from_database, is_entry_in_recycle_bin};
use mykeepass_kdbx::{Entry, EntryString, FIELD_TITLE, FIELD_URL, FIELD_USERNAME, VaultTime};
use mykeepass_passkey::KPEX_PASSKEY_PREFIX;
use uuid::Uuid;

/// Ordered pair bound to the reviewed vault revision.
#[derive(Debug, Clone, Copy)]
pub struct EntryMerge {
    /// Entry retaining its identity and group.
    pub keep: Uuid,
    /// Source entry.
    pub remove: Uuid,
    revision: u64,
}

/// A display-safe choice. Protected values are never included.
#[derive(Debug)]
pub struct MergeConflict {
    /// Field or attribute name.
    pub field: String,
    /// Destination preview.
    pub first: String,
    /// Source preview.
    pub second: String,
}

/// Manual merge review, in deterministic choice order.
#[derive(Debug)]
pub struct MergePreview {
    /// Submit this with one choice per conflict.
    pub pair: EntryMerge,
    /// Entry retaining its identity.
    pub first: String,
    /// Entry being removed.
    pub second: String,
    /// Whether removal goes to the recycle bin.
    pub recycle: bool,
    /// Required decisions.
    pub conflicts: Vec<MergeConflict>,
}

impl VaultService {
    /// Previews an ordered pair without modifying either entry.
    ///
    /// # Errors
    /// Rejects locked, missing, recycled or identical entries.
    pub fn preview_merge(&self, keep: Uuid, remove: Uuid) -> Result<MergePreview, VaultError> {
        let pair = EntryMerge {
            keep,
            remove,
            revision: self.revision().ok_or(VaultError::Locked)?,
        };
        let (first, second) = self.merge_inputs(pair)?;
        let mut review = Review::default();
        review.combine(&mut first.to_history_snapshot(), second);
        Ok(MergePreview {
            pair,
            first: label(first),
            second: label(second),
            recycle: self.database()?.meta.recycle_bin_enabled,
            conflicts: review.conflicts,
        })
    }

    fn merge_inputs(&self, pair: EntryMerge) -> Result<(&Entry, &Entry), VaultError> {
        let db = self.database()?;
        if self.revision() != Some(pair.revision) {
            return Err(VaultError::InvalidEntryMerge(
                "Vault changed. Review the merge again.",
            ));
        }
        if pair.keep == pair.remove
            || [pair.keep, pair.remove]
                .into_iter()
                .any(|id| is_entry_in_recycle_bin(db, id))
        {
            return Err(VaultError::InvalidEntryMerge(
                "Select two different entries outside the Recycle Bin.",
            ));
        }
        let get = |id| db.find_entry(id).ok_or(VaultError::EntryNotFound(id));
        Ok((get(pair.keep)?, get(pair.remove)?))
    }

    /// Applies a reviewed merge atomically. Each true choice selects the second entry.
    ///
    /// # Errors
    /// Rejects stale reviews, incomplete choices and persistence errors.
    pub fn merge_entries(
        &mut self,
        pair: EntryMerge,
        use_second: &[bool],
    ) -> Result<(), VaultError> {
        let (_, source) = self.merge_inputs(pair)?;
        let mut db = self.database()?.clone();
        let (count, size) = (db.meta.history_max_items, db.meta.history_max_size);
        let target = db
            .find_entry_mut(pair.keep)
            .ok_or(VaultError::EntryNotFound(pair.keep))?;
        target.push_history_snapshot(count, size);
        let mut review = Review {
            choices: use_second,
            ..Review::default()
        };
        review.combine(target, source);
        if review.conflicts.len() != use_second.len() {
            return Err(VaultError::InvalidEntryMerge(
                "Choose a value for every conflict.",
            ));
        }
        target.times.touch_modified(VaultTime::now());
        delete_from_database(&mut db, pair.remove, false)?;
        self.commit_merged_database(db, None, None)?;
        Ok(())
    }
}

fn label(e: &Entry) -> String {
    let plain = |k| {
        e.get_field(k)
            .filter(|v| !v.is_protected())
            .map(mykeepass_kdbx::EntryValue::expose)
            .filter(|s| !s.is_empty())
    };
    format!(
        "{} · {} · {:.8}",
        plain(FIELD_TITLE).unwrap_or("Untitled"),
        plain(FIELD_USERNAME).unwrap_or("No username"),
        e.uuid.to_string()
    )
}

#[derive(Default)]
struct Review<'a> {
    choices: &'a [bool],
    conflicts: Vec<MergeConflict>,
}

fn display(s: &EntryString) -> &str {
    if !s.value.is_protected() && matches!(s.key.as_str(), FIELD_TITLE | FIELD_USERNAME | FIELD_URL)
    {
        s.value.expose()
    } else {
        "••••••••"
    }
}

impl Review<'_> {
    fn choose(&mut self, field: impl Into<String>, first: &str, second: &str) -> bool {
        let index = self.conflicts.len();
        self.conflicts.push(MergeConflict {
            field: field.into(),
            first: first.into(),
            second: second.into(),
        });
        self.choices.get(index).copied().unwrap_or(false)
    }

    // Preview and commit deliberately walk the same immutable source in the same order.
    fn combine(&mut self, a: &mut Entry, b: &Entry) {
        self.combine_fields(a, b);
        self.combine_metadata(a, b);
    }

    fn combine_fields(&mut self, a: &mut Entry, b: &Entry) {
        let passkey = |s: &&EntryString| s.key.starts_with(KPEX_PASSKEY_PREFIX);
        let mut occurrences = HashMap::new();
        for right in b.strings.iter().filter(|s| !passkey(s)) {
            let occurrence = occurrences.entry(right.key.as_str()).or_insert(0);
            let left = a
                .strings
                .iter_mut()
                .filter(|s| s.key == right.key)
                .nth(*occurrence);
            *occurrence += 1;
            let Some(left) = left else {
                a.strings.push(right.clone());
                continue;
            };
            if left.value.expose() == right.value.expose() {
                if right.value.is_protected() {
                    left.value = right.value.clone();
                }
                for (name, value) in &right.extra_attributes {
                    if let Some((_, previous)) = left
                        .extra_attributes
                        .iter_mut()
                        .find(|(key, _)| key == name)
                    {
                        if previous != value
                            && self.choose(
                                format!("{} · {name}", right.key),
                                "First attribute",
                                "Second attribute",
                            )
                        {
                            previous.clone_from(value);
                        }
                    } else {
                        left.extra_attributes.push((name.clone(), value.clone()));
                    }
                }
            } else if left.value.expose().is_empty()
                || (!right.value.expose().is_empty()
                    && self.choose(&right.key, display(left), display(right)))
            {
                left.clone_from(right);
            }
        }
        // A credential's private key, ID, user handle and metadata must stay together.
        let existing = a.strings.iter().filter(passkey);
        let incoming = b.strings.iter().filter(passkey);
        if incoming.clone().next().is_some()
            && (existing.clone().next().is_none()
                || (existing.ne(incoming.clone())
                    && self.choose("Passkey", "Entire credential", "Entire credential")))
        {
            a.strings
                .retain(|s| !s.key.starts_with(KPEX_PASSKEY_PREFIX));
            a.strings.extend(incoming.cloned());
        }
    }

    fn combine_metadata(&mut self, a: &mut Entry, b: &Entry) {
        for item in &b.binaries {
            if let Some(old) = a.binaries.iter_mut().find(|x| x.key == item.key) {
                if old != item
                    && self.choose(
                        format!("Attachment · {}", item.key),
                        "First file",
                        "Second file",
                    )
                {
                    old.clone_from(item);
                }
            } else {
                a.binaries.push(item.clone());
            }
        }
        for item in &b.custom_data.items {
            if let Some(old) = a.custom_data.items.iter_mut().find(|x| x.key == item.key) {
                if old.value != item.value
                    && (old.value.is_empty()
                        || (!item.value.is_empty()
                            && self.choose(
                                format!("Custom data · {}", item.key),
                                "First value",
                                "Second value",
                            )))
                {
                    old.clone_from(item);
                }
            } else {
                a.custom_data.items.push(item.clone());
            }
        }
        for (name, x, y) in [
            ("Tags", &mut a.tags, &b.tags),
            ("Override URL", &mut a.override_url, &b.override_url),
            ("Foreground", &mut a.foreground_color, &b.foreground_color),
            ("Background", &mut a.background_color, &b.background_color),
        ] {
            if !y.is_empty() && x != y && (x.is_empty() || self.choose(name, x, y)) {
                x.clone_from(y);
            }
        }
        if (a.icon_id, a.custom_icon_uuid) != (b.icon_id, b.custom_icon_uuid)
            && self.choose("Icon", "First icon", "Second icon")
        {
            a.icon_id = b.icon_id;
            a.custom_icon_uuid = b.custom_icon_uuid;
        }
        if b.quality_check.is_some()
            && b.quality_check != a.quality_check
            && (a.quality_check.is_none()
                || self.choose("Password quality check", "First setting", "Second setting"))
        {
            a.quality_check = b.quality_check;
        }
        if b.auto_type.is_some()
            && a.auto_type != b.auto_type
            && (a.auto_type.is_none()
                || self.choose("Auto-Type", "First configuration", "Second configuration"))
        {
            a.auto_type.clone_from(&b.auto_type);
        }
        if (a.times.expires != b.times.expires
            || (a.times.expires && a.times.expiry_time != b.times.expiry_time))
            && self.choose("Expiry", "First setting", "Second setting")
        {
            a.times.expires = b.times.expires;
            a.times.expiry_time = b.times.expiry_time;
        }
        for (left, right) in [
            (&mut a.unknown_elements, &b.unknown_elements),
            (&mut a.times.unknown_elements, &b.times.unknown_elements),
            (
                &mut a.custom_data.unknown_elements,
                &b.custom_data.unknown_elements,
            ),
        ] {
            for xml in right {
                if !left.contains(xml) {
                    left.push(xml.clone());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MasterCredentials;
    use mykeepass_kdbx::{DatabaseConfig, FIELD_PASSWORD};
    use secrecy::SecretString;

    fn vault() -> VaultService {
        let mut service = VaultService::new();
        service.create_with_config(
            "Demo",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::from_password("demo"),
        );
        service
    }

    #[test]
    fn combine_login_and_passkey_preserves_history_and_rejects_stale_reviews()
    -> Result<(), VaultError> {
        let mut svc = vault();
        let root = svc.database()?.root.uuid;
        let mut a = Entry::new();
        a.set_plain_field(FIELD_TITLE, "Login");
        a.set_plain_field(FIELD_USERNAME, "");
        a.set_protected_field(FIELD_PASSWORD, SecretString::from("first secret"));
        let mut b = Entry::new();
        b.set_plain_field(FIELD_TITLE, "Passkey");
        b.set_plain_field(FIELD_USERNAME, "alex");
        b.set_protected_field(FIELD_PASSWORD, SecretString::from("second secret"));
        b.set_plain_field("KPEX_PASSKEY_CREDENTIAL_ID", "demo");
        b.custom_data.set("plugin", "data");
        let keep = svc.add_entry(root, a)?;
        let remove = svc.add_entry(root, b)?;
        assert!(svc.preview_merge(keep, keep).is_err());
        let stale = svc.preview_merge(keep, remove)?;
        svc.attach_file(remove, "demo.txt", vec![1], false)?;
        assert!(svc.merge_entries(stale.pair, &[false, true]).is_err());
        let review = svc.preview_merge(keep, remove)?;
        assert_eq!(review.conflicts.len(), 2);
        assert!(!format!("{review:?}").contains("secret"));
        assert!(svc.merge_entries(review.pair, &[true]).is_err());
        assert_eq!(svc.database()?.root.entries.len(), 2);
        svc.merge_entries(review.pair, &[false, true])?;
        assert!(svc.is_dirty(), "A pathless merge has not been persisted");
        let db = svc.database()?;
        assert_eq!(db.root.entries.len(), 1);
        let merged = &db.root.entries[0];
        assert_eq!(merged.uuid, keep);
        assert_eq!(merged.title(), Some("Login"));
        assert_eq!(merged.username(), Some("alex"));
        assert_eq!(merged.password(), Some("second secret"));
        assert_eq!(merged.history[0].password(), Some("first secret"));
        assert!(merged.get_field("KPEX_PASSKEY_CREDENTIAL_ID").is_some());
        assert_eq!(merged.binaries[0].key, "demo.txt");
        assert_eq!(merged.custom_data.get("plugin"), Some("data"));
        assert!(is_entry_in_recycle_bin(db, remove));
        assert!(svc.preview_merge(keep, remove).is_err());
        Ok(())
    }

    #[test]
    fn two_passkeys_are_one_indivisible_choice() -> Result<(), VaultError> {
        let mut svc = vault();
        let root = svc.database()?.root.uuid;
        let mut a = Entry::new();
        a.set_plain_field("KPEX_PASSKEY_CREDENTIAL_ID", "original");
        a.set_plain_field("KPEX_PASSKEY_FLAG_BE", "1");
        let mut b = Entry::new();
        b.set_plain_field("KPEX_PASSKEY_CREDENTIAL_ID", "incoming");
        b.set_protected_field("KPEX_PASSKEY_PRIVATE_KEY_PEM", SecretString::from("test"));
        let keep = svc.add_entry(root, a)?;
        let remove = svc.add_entry(root, b.clone())?;
        let review = svc.preview_merge(keep, remove)?;
        assert_eq!(review.conflicts.len(), 1);
        svc.merge_entries(review.pair, &[true])?;
        assert_eq!(svc.database()?.root.entries[0].strings, b.strings);
        Ok(())
    }
}
