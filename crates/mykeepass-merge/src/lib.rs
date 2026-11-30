//! Deterministic entry-level KDBX database merger.
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).
//!
//! # Merge semantics
//! - **Identity:** Entries, groups, and custom icons are matched by UUID.
//! - **Conflicting edits:** The version with the newer `LastModificationTime`
//!   (deterministic canonical SHA-256 tie-break when timestamps are equal) becomes
//!   active, and the losing version is preserved losslessly in `Entry.History`
//!   (deduplicated, sorted chronologically, and trimmed to database history limits).
//! - **Moves:** Parent group placement is resolved by latest `LocationChanged`,
//!   with ancestor fallback if a parent group was deleted and deterministic
//!   cycle-breaking for simultaneous inverse group moves.
//! - **Deletions:** `DeletedObjects` tombstones are unioned by latest
//!   `DeletionTime`. A tombstone deletes an object when
//!   `DeletionTime > LastModificationTime`; a newer edit resurrects the object
//!   and clears the stale tombstone.
//! - **Attachments:** Binary pools are unified by SHA-256 content digest with
//!   collision-free `BinaryRef` remapping across active entries and history
//!   snapshots, followed by unreferenced-blob GC.
//! - **Lossless metadata:** Unrecognized XML elements, `CustomData` (including
//!   `KeePassXC-Browser Settings`), `KPEX_PASSKEY_*` attributes, custom icons,
//!   and header extensions are preserved.

mod canonical;
mod engine;

use mykeepass_kdbx::{Database, FormatVersion};
use thiserror::Error;

/// Errors returned when merging two KDBX vaults cannot proceed safely.
#[derive(Debug, Error)]
pub enum MergeError {
    /// The remote vault cannot be merged with the local vault.
    #[error("incompatible vault merge: {0}")]
    Incompatible(String),
}

/// Configuration options controlling [`merge_databases_with_options`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MergeOptions {
    /// When `true`, reject merges where `local.root.uuid != remote.root.uuid`
    /// with [`MergeError::Incompatible`]. When `false` (default), `remote.root`
    /// is merged directly into `local.root` (matching `KeePass` `MergeIn`).
    pub require_matching_root_uuid: bool,
}

/// Summary of changes produced by merging two KDBX vaults.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MergeReport {
    /// Number of entries added from the remote vault.
    pub entries_added: usize,
    /// Number of entries updated (content, history, or location changed relative to local).
    pub entries_updated: usize,
    /// Number of entries removed from local due to newer tombstones.
    pub entries_deleted: usize,
    /// Number of conflicting entry versions preserved in `Entry.History`.
    pub conflicts_preserved: usize,
    /// Number of subgroups added from the remote vault.
    pub groups_added: usize,
    /// Number of subgroups updated relative to local.
    pub groups_updated: usize,
    /// Number of subgroups removed from local due to newer tombstones.
    pub groups_deleted: usize,
}

impl MergeReport {
    /// Returns `true` if any entries or groups changed relative to the local vault.
    #[must_use]
    pub const fn has_local_changes(&self) -> bool {
        self.entries_added > 0
            || self.entries_updated > 0
            || self.entries_deleted > 0
            || self.groups_added > 0
            || self.groups_updated > 0
            || self.groups_deleted > 0
    }
}

/// Output of a completed database merge.
#[derive(Debug, Clone)]
pub struct MergeResult {
    /// The merged KDBX 4.1 database.
    pub database: Database,
    /// Summary counts of changes applied relative to `local`.
    pub report: MergeReport,
}

/// Returns the target KDBX format version emitted after a merge.
#[must_use]
pub const fn merged_format_version() -> FormatVersion {
    FormatVersion::V4_1
}

/// Pure, deterministic entry-level merge of `local` and `remote` using default [`MergeOptions`].
///
/// # Errors
/// Returns [`MergeError::Incompatible`] if either database contains duplicate
/// group or entry UUIDs.
pub fn merge_databases(local: &Database, remote: &Database) -> Result<MergeResult, MergeError> {
    merge_databases_with_options(local, remote, MergeOptions::default())
}

/// Pure, deterministic entry-level merge of `local` and `remote` with explicit [`MergeOptions`].
///
/// # Errors
/// Returns [`MergeError::Incompatible`] if options forbid differing root UUIDs
/// or if either database contains duplicate group or entry UUIDs.
pub fn merge_databases_with_options(
    local: &Database,
    remote: &Database,
    options: MergeOptions,
) -> Result<MergeResult, MergeError> {
    engine::execute_merge(local, remote, options)
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use mykeepass_kdbx::{
        BinaryRef, CustomIcon, Database, DatabaseConfig, DeletedObject, Entry, FIELD_PASSWORD,
        FIELD_TITLE, Group, XmlElement, XmlNode,
    };
    use secrecy::SecretString;
    use uuid::Uuid;

    use super::*;

    fn ts(secs: i64) -> chrono::DateTime<Utc> {
        Utc.timestamp_opt(secs, 0)
            .single()
            .unwrap_or(chrono::DateTime::<Utc>::UNIX_EPOCH)
    }

    fn make_base_db() -> Database {
        let mut db = Database::with_config("Vault", DatabaseConfig::fast_test_v4_1());
        db.root.times = mykeepass_kdbx::Times::now_at(ts(1_000));
        db.meta.database_name_changed = Some(ts(1_000));
        db.meta.database_description_changed = Some(ts(1_000));
        db.meta.default_user_name_changed = Some(ts(1_000));
        db.meta.recycle_bin_changed = Some(ts(1_000));
        db.meta.entry_templates_group_changed = Some(ts(1_000));
        db.meta.settings_changed = Some(ts(1_000));
        db.meta.master_key_changed = Some(ts(1_000));
        db
    }

    #[test]
    fn merge_targets_kdbx_4_1() {
        assert_eq!(merged_format_version(), FormatVersion::V4_1);
    }

    #[test]
    fn conflicting_entry_edits_keep_newer_and_preserve_older_in_history() -> Result<(), MergeError>
    {
        let mut base = make_base_db();
        let mut entry = Entry::new();
        entry.times = mykeepass_kdbx::Times::now_at(ts(1_000));
        entry.set_plain_field(FIELD_TITLE, "Email");
        entry.set_protected_field(FIELD_PASSWORD, SecretString::from("v1-password"));
        let entry_uuid = entry.uuid;
        base.root.entries.push(entry);

        let mut local = base.clone();
        let mut remote = base;

        if let Some(e) = local.find_entry_mut(entry_uuid) {
            e.set_protected_field(FIELD_PASSWORD, SecretString::from("local-v2"));
            e.times.touch_modified(ts(2_000));
        }
        if let Some(e) = remote.find_entry_mut(entry_uuid) {
            e.set_protected_field(FIELD_PASSWORD, SecretString::from("remote-v3"));
            e.times.touch_modified(ts(3_000));
        }

        let res = merge_databases(&local, &remote)?;
        assert_eq!(res.report.entries_updated, 1);
        assert_eq!(res.report.conflicts_preserved, 1);

        let merged_entry = res
            .database
            .find_entry(entry_uuid)
            .ok_or_else(|| MergeError::Incompatible("missing entry".into()))?;
        assert_eq!(merged_entry.password(), Some("remote-v3"));
        assert_eq!(merged_entry.history.len(), 1);
        assert_eq!(merged_entry.history[0].password(), Some("local-v2"));

        // Merging again with remote must be strictly idempotent with 0 changes.
        let res2 = merge_databases(&res.database, &remote)?;
        assert_eq!(res2.report, MergeReport::default());
        assert_eq!(res2.database.root, res.database.root);
        Ok(())
    }

    #[test]
    fn location_changed_move_and_cycle_breaking() -> Result<(), MergeError> {
        let mut base = make_base_db();
        let mut g_a = Group::new("A");
        g_a.times = mykeepass_kdbx::Times::now_at(ts(1_000));
        let a_uuid = g_a.uuid;

        let mut g_b = Group::new("B");
        g_b.times = mykeepass_kdbx::Times::now_at(ts(1_000));
        let b_uuid = g_b.uuid;

        base.root.groups.push(g_a);
        base.root.groups.push(g_b);

        // Local moves A under B at t=2000; Remote moves B under A at t=3000 -> cycle!
        let mut local = base.clone();
        let mut a_local = local.root.groups.remove(0);
        a_local.times.touch_moved(ts(2_000));
        local.root.groups[0].groups.push(a_local);

        let mut remote = base;
        let mut b_remote = remote.root.groups.remove(1);
        b_remote.times.touch_moved(ts(3_000));
        remote.root.groups[0].groups.push(b_remote);

        let res_lr = merge_databases(&local, &remote)?;
        let res_rl = merge_databases(&remote, &local)?;

        // Newer move (B under A at t=3000) is preserved; older move (A under B at t=2000) broken to root.
        assert!(res_lr.database.root.groups.iter().any(|g| g.uuid == a_uuid));
        let merged_a = res_lr
            .database
            .find_group(a_uuid)
            .ok_or_else(|| MergeError::Incompatible("missing A".into()))?;
        assert!(merged_a.groups.iter().any(|g| g.uuid == b_uuid));

        // Commutative cycle resolution: both orders produce the same parent hierarchy!
        let merged_a_rl = res_rl
            .database
            .find_group(a_uuid)
            .ok_or_else(|| MergeError::Incompatible("missing A in rl".into()))?;
        assert!(merged_a_rl.groups.iter().any(|g| g.uuid == b_uuid));
        Ok(())
    }

    #[test]
    fn tombstone_dominates_older_and_resurrects_on_newer_edit() -> Result<(), MergeError> {
        let mut base = make_base_db();
        let mut e_del = Entry::new();
        e_del.times = mykeepass_kdbx::Times::now_at(ts(1_000));
        e_del.set_plain_field(FIELD_TITLE, "WillDelete");
        let del_uuid = e_del.uuid;

        let mut e_res = Entry::new();
        e_res.times = mykeepass_kdbx::Times::now_at(ts(1_000));
        e_res.set_plain_field(FIELD_TITLE, "WillResurrect");
        let res_uuid = e_res.uuid;

        base.root.entries.push(e_del);
        base.root.entries.push(e_res);

        let mut local = base.clone();
        // Local edits e_res at t=3000 (newer than tombstone).
        if let Some(e) = local.find_entry_mut(res_uuid) {
            e.set_plain_field(FIELD_TITLE, "EditedAfterDelete");
            e.times.touch_modified(ts(3_000));
        }

        let mut remote = base;
        // Remote permanently deletes both entries at t=2000.
        remote.root.entries.clear();
        remote.deleted_objects.push(DeletedObject {
            uuid: del_uuid,
            deletion_time: ts(2_000),
            unknown_elements: Vec::new(),
        });
        remote.deleted_objects.push(DeletedObject {
            uuid: res_uuid,
            deletion_time: ts(2_000),
            unknown_elements: Vec::new(),
        });

        let res = merge_databases(&local, &remote)?;
        assert_eq!(res.report.entries_deleted, 1);
        assert!(res.database.find_entry(del_uuid).is_none());
        assert!(
            res.database
                .deleted_objects
                .iter()
                .any(|d| d.uuid == del_uuid)
        );

        // e_res survived and its stale tombstone was cleared!
        let resurrected = res
            .database
            .find_entry(res_uuid)
            .ok_or_else(|| MergeError::Incompatible("expected resurrected entry".into()))?;
        assert_eq!(resurrected.title(), Some("EditedAfterDelete"));
        assert!(
            !res.database
                .deleted_objects
                .iter()
                .any(|d| d.uuid == res_uuid)
        );
        Ok(())
    }

    #[test]
    fn binary_ref_collision_remapping_preserves_distinct_attachments() -> Result<(), MergeError> {
        let base = make_base_db();
        let mut local = base.clone();
        let mut remote = base;

        // Both sides independently insert different blobs at ref_id = 0!
        let l_ref = local.binaries.add(b"local-secret-key".to_vec(), true);
        let r_ref = remote.binaries.add(b"remote-cert-pem".to_vec(), false);
        assert_eq!(l_ref, 0);
        assert_eq!(r_ref, 0);

        let mut le = Entry::new();
        le.times = mykeepass_kdbx::Times::now_at(ts(2_000));
        le.set_plain_field(FIELD_TITLE, "LocalAttachment");
        le.binaries.push(BinaryRef {
            key: "id_rsa".into(),
            ref_id: l_ref,
        });
        let le_uuid = le.uuid;
        local.root.entries.push(le);

        let mut re = Entry::new();
        re.times = mykeepass_kdbx::Times::now_at(ts(2_000));
        re.set_plain_field(FIELD_TITLE, "RemoteAttachment");
        re.binaries.push(BinaryRef {
            key: "ca.pem".into(),
            ref_id: r_ref,
        });
        let re_uuid = re.uuid;
        remote.root.entries.push(re);

        let res = merge_databases(&local, &remote)?;
        assert_eq!(res.database.binaries.len(), 2);

        let merged_local_entry = res
            .database
            .find_entry(le_uuid)
            .ok_or_else(|| MergeError::Incompatible("missing le".into()))?;
        let merged_remote_entry = res
            .database
            .find_entry(re_uuid)
            .ok_or_else(|| MergeError::Incompatible("missing re".into()))?;

        let local_blob = res
            .database
            .binaries
            .get(merged_local_entry.binaries[0].ref_id)
            .ok_or_else(|| MergeError::Incompatible("missing local_blob".into()))?;
        let remote_blob = res
            .database
            .binaries
            .get(merged_remote_entry.binaries[0].ref_id)
            .ok_or_else(|| MergeError::Incompatible("missing remote_blob".into()))?;

        assert_eq!(local_blob.data.as_slice(), b"local-secret-key");
        assert!(local_blob.protected);
        assert_eq!(remote_blob.data.as_slice(), b"remote-cert-pem");
        assert!(!remote_blob.protected);
        Ok(())
    }

    #[test]
    fn preserves_custom_data_custom_icons_and_unknown_xml() -> Result<(), MergeError> {
        let base = make_base_db();
        let mut local = base.clone();
        let mut remote = base;

        local
            .root
            .custom_data
            .items
            .push(mykeepass_kdbx::CustomDataItem {
                key: "KeePassXC-Browser Settings".into(),
                value: r#"{"v":1}"#.into(),
                last_modification_time: Some(ts(1_500)),
                unknown_elements: Vec::new(),
            });
        remote
            .root
            .custom_data
            .items
            .push(mykeepass_kdbx::CustomDataItem {
                key: "KeePassXC-Browser Settings".into(),
                value: r#"{"v":2}"#.into(),
                last_modification_time: Some(ts(2_500)),
                unknown_elements: Vec::new(),
            });
        remote.meta.custom_icons.push(CustomIcon {
            uuid: Uuid::new_v4(),
            data: vec![1, 2, 3, 4],
            name: Some("remote-icon".into()),
            last_modification_time: Some(ts(2_000)),
            unknown_elements: Vec::new(),
        });
        remote.root_unknown_elements.push(XmlElement {
            name: "VendorExtension".into(),
            attributes: Vec::new(),
            children: vec![XmlNode::Text("keep".into())],
            protected_value: None,
        });

        let res = merge_databases(&local, &remote)?;
        assert_eq!(
            res.database
                .root
                .custom_data
                .get("KeePassXC-Browser Settings"),
            Some(r#"{"v":2}"#)
        );
        assert_eq!(res.database.meta.custom_icons.len(), 1);
        assert_eq!(res.database.root_unknown_elements.len(), 1);
        Ok(())
    }

    #[test]
    fn require_matching_root_uuid_rejects_different_roots() {
        let local = make_base_db();
        let remote = make_base_db();
        assert_ne!(local.root.uuid, remote.root.uuid);

        let err = merge_databases_with_options(
            &local,
            &remote,
            MergeOptions {
                require_matching_root_uuid: true,
            },
        );
        assert!(matches!(err, Err(MergeError::Incompatible(_))));
    }
}
