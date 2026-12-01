//! Property-based tests verifying determinism, idempotency, commutativity,
//! lossless history preservation, `LocationChanged` moves, tombstone dominance,
//! and collision-free binary `Ref` remapping in `mykeepass-merge`.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeZone, Utc};
use mykeepass_kdbx::{
    BinaryPool, BinaryRef, Database, DatabaseConfig, DeletedObject, Entry, FIELD_NOTES,
    FIELD_PASSWORD, FIELD_TITLE, FIELD_USERNAME, Group, Times,
};
use mykeepass_merge::{MergeError, MergeReport, merge_databases};
use proptest::prelude::*;
use secrecy::SecretString;
use uuid::Uuid;

fn fixed_uuid(idx: u8) -> Uuid {
    Uuid::from_bytes([
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x47, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0,
        idx,
    ])
}

fn ts(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_700_000_000 + secs, 0)
        .single()
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

#[derive(Debug, Clone)]
struct GenAttachment {
    name: String,
    payload: Vec<u8>,
    protected: bool,
}

#[derive(Debug, Clone)]
struct GenEntry {
    uuid_idx: u8,
    parent_group_slot: u8, // 0 = root, 1..=3 = subgroup slot
    title: String,
    username: String,
    password: String,
    notes: String,
    mtime: i64,
    loc_time: i64,
    attachments: Vec<GenAttachment>,
    history_passwords: Vec<(i64, String)>,
}

#[derive(Debug, Clone)]
struct GenGroup {
    uuid_idx: u8,
    parent_slot: u8, // 0 = root, or another group slot
    name: String,
    mtime: i64,
    loc_time: i64,
}

#[derive(Debug, Clone)]
struct GenTombstone {
    uuid_idx: u8,
    del_time: i64,
}

#[derive(Debug, Clone)]
struct GenDbSpec {
    db_name: String,
    db_name_time: i64,
    groups: Vec<GenGroup>,
    entries: Vec<GenEntry>,
    tombstones: Vec<GenTombstone>,
    /// Extra unreferenced orphan blob to test GC + `ref_id` offsets.
    orphan_prefix_blob: Option<Vec<u8>>,
}

fn arb_attachment() -> impl Strategy<Value = GenAttachment> {
    (
        prop_oneof![
            Just("key.pem".to_owned()),
            Just("cert.crt".to_owned()),
            Just("notes.txt".to_owned()),
        ],
        prop::collection::vec(any::<u8>(), 1..24),
        any::<bool>(),
    )
        .prop_map(|(name, payload, protected)| GenAttachment {
            name,
            payload,
            protected,
        })
}

fn arb_entry() -> impl Strategy<Value = GenEntry> {
    (
        10u8..18u8, // shared entry UUID space so local & remote frequently overlap!
        0u8..4u8,   // parent group slot (0=root, 1..=3=subgroups)
        prop_oneof![
            Just("GitHub".to_owned()),
            Just("Bank".to_owned()),
            Just("Mail".to_owned()),
            Just("Server".to_owned()),
        ],
        prop_oneof![
            Just("alice".to_owned()),
            Just("bob".to_owned()),
            Just("admin".to_owned()),
        ],
        "[a-zA-Z0-9]{4,12}",
        prop_oneof![
            Just(String::new()),
            Just("note-a".to_owned()),
            Just("note-b".to_owned()),
        ],
        1i64..50i64,
        1i64..50i64,
        prop::collection::vec(arb_attachment(), 0..2),
        prop::collection::vec((1i64..20i64, "[a-z0-9]{4,8}"), 0..2),
    )
        .prop_map(
            |(
                uuid_idx,
                parent_group_slot,
                title,
                username,
                password,
                notes,
                mtime,
                loc_time,
                attachments,
                history_passwords,
            )| GenEntry {
                uuid_idx,
                parent_group_slot,
                title,
                username,
                password,
                notes,
                mtime,
                loc_time,
                attachments,
                history_passwords,
            },
        )
}

fn arb_group() -> impl Strategy<Value = GenGroup> {
    (
        1u8..4u8, // shared subgroup UUID space (slots 1, 2, 3)
        0u8..4u8, // parent slot (0 = root, 1..=3 = another subgroup)
        prop_oneof![
            Just("Work".to_owned()),
            Just("Personal".to_owned()),
            Just("Finance".to_owned()),
            Just("Archive".to_owned()),
        ],
        1i64..50i64,
        1i64..50i64,
    )
        .prop_map(|(uuid_idx, parent_slot, name, mtime, loc_time)| GenGroup {
            uuid_idx,
            parent_slot,
            name,
            mtime,
            loc_time,
        })
}

fn arb_tombstone() -> impl Strategy<Value = GenTombstone> {
    (prop_oneof![1u8..4u8, 10u8..18u8], 1i64..60i64)
        .prop_map(|(uuid_idx, del_time)| GenTombstone { uuid_idx, del_time })
}

fn arb_db_spec() -> impl Strategy<Value = GenDbSpec> {
    (
        prop_oneof![Just("Vault-A".to_owned()), Just("Vault-B".to_owned())],
        1i64..50i64,
        prop::collection::vec(arb_group(), 0..4),
        prop::collection::vec(arb_entry(), 0..8),
        prop::collection::vec(arb_tombstone(), 0..4),
        prop::option::of(prop::collection::vec(any::<u8>(), 1..16)),
    )
        .prop_map(
            |(db_name, db_name_time, groups, entries, tombstones, orphan_prefix_blob)| GenDbSpec {
                db_name,
                db_name_time,
                groups,
                entries,
                tombstones,
                orphan_prefix_blob,
            },
        )
}

/// Materializes a valid, acyclic KDBX `Database` from a generated `GenDbSpec`.
fn build_database(spec: &GenDbSpec, unlimited_history: bool) -> Database {
    let mut db = Database::with_config(&spec.db_name, DatabaseConfig::fast_test_v4_1());
    let root_uuid = fixed_uuid(0);
    db.root.uuid = root_uuid;
    db.root.name = "Root".into();
    db.root.times = Times::now_at(ts(1));
    db.meta.database_name_changed = Some(ts(spec.db_name_time));
    db.meta.database_description_changed = Some(ts(1));
    db.meta.default_user_name_changed = Some(ts(1));
    db.meta.recycle_bin_changed = Some(ts(1));
    db.meta.entry_templates_group_changed = Some(ts(1));
    db.meta.settings_changed = Some(ts(1));
    db.meta.master_key_changed = Some(ts(1));
    if unlimited_history {
        db.meta.history_max_items = -1;
        db.meta.history_max_size = -1;
    }

    // Optionally push an orphan blob first so ref_id numbering differs between local and remote.
    if let Some(orphan) = &spec.orphan_prefix_blob {
        db.binaries.push_raw(orphan.clone(), false);
    }

    // Deduplicate subgroups by uuid_idx and construct an acyclic hierarchy.
    let mut unique_groups: BTreeMap<u8, &GenGroup> = BTreeMap::new();
    for g in &spec.groups {
        unique_groups.entry(g.uuid_idx).or_insert(g);
    }

    // Insert groups in ascending uuid_idx so parent_slot < uuid_idx is always acyclic.
    for (&slot, gspec) in &unique_groups {
        let mut group = Group::new(&gspec.name);
        group.uuid = fixed_uuid(slot);
        group.times = Times::now_at(ts(gspec.mtime));
        group.times.location_changed = Some(ts(gspec.loc_time));

        let parent_uuid = if gspec.parent_slot > 0
            && gspec.parent_slot < slot
            && unique_groups.contains_key(&gspec.parent_slot)
        {
            fixed_uuid(gspec.parent_slot)
        } else {
            root_uuid
        };
        if let Some(parent) = db.find_group_mut(parent_uuid) {
            parent.groups.push(group);
        }
    }

    // Deduplicate entries by uuid_idx.
    let mut seen_entries: BTreeSet<u8> = BTreeSet::new();
    for espec in &spec.entries {
        if !seen_entries.insert(espec.uuid_idx) {
            continue;
        }
        let mut entry = Entry::new();
        entry.uuid = fixed_uuid(espec.uuid_idx);
        entry.times = Times::now_at(ts(espec.mtime));
        entry.times.location_changed = Some(ts(espec.loc_time));
        entry.set_plain_field(FIELD_TITLE, &espec.title);
        entry.set_plain_field(FIELD_USERNAME, &espec.username);
        entry.set_protected_field(FIELD_PASSWORD, SecretString::from(espec.password.clone()));
        entry.set_plain_field(FIELD_NOTES, &espec.notes);

        let mut seen_att_names = BTreeSet::new();
        for att in &espec.attachments {
            if !seen_att_names.insert(att.name.clone()) {
                continue;
            }
            let ref_id = db.binaries.push_raw(att.payload.clone(), att.protected);
            entry.binaries.push(BinaryRef {
                key: att.name.clone(),
                ref_id,
            });
        }

        for (h_mtime, h_pw) in &espec.history_passwords {
            let mut snap = entry.to_history_snapshot();
            snap.times.last_modification_time = Some(ts(*h_mtime));
            snap.set_protected_field(FIELD_PASSWORD, SecretString::from(h_pw.clone()));
            entry.history.push(snap);
        }

        let target_parent = if espec.parent_group_slot > 0
            && unique_groups.contains_key(&espec.parent_group_slot)
        {
            fixed_uuid(espec.parent_group_slot)
        } else {
            root_uuid
        };
        if let Some(parent) = db.find_group_mut(target_parent) {
            parent.entries.push(entry);
        }
    }

    for t in &spec.tombstones {
        db.deleted_objects.push(DeletedObject {
            uuid: fixed_uuid(t.uuid_idx),
            deletion_time: ts(t.del_time),
            unknown_elements: Vec::new(),
        });
    }

    db
}

/// Resolved semantic view of an entry (independent of `BinaryPool` numbering).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SemanticEntrySnapshot {
    mtime: Option<DateTime<Utc>>,
    title: Option<String>,
    username: Option<String>,
    password: Option<String>,
    notes: Option<String>,
    attachments: Vec<(String, Vec<u8>)>,
}

fn snapshot_of(entry: &Entry, pool: &BinaryPool) -> SemanticEntrySnapshot {
    let mut attachments: Vec<(String, Vec<u8>)> = entry
        .binaries
        .iter()
        .filter_map(|br| {
            pool.get(br.ref_id)
                .map(|blob| (br.key.clone(), blob.data.to_vec()))
        })
        .collect();
    attachments.sort();
    SemanticEntrySnapshot {
        mtime: entry.times.last_modification_time,
        title: entry.title().map(str::to_owned),
        username: entry.username().map(str::to_owned),
        password: entry.password().map(str::to_owned),
        notes: entry.notes().map(str::to_owned),
        attachments,
    }
}

fn collect_all_entries<'a>(
    group: &'a Group,
    out: &mut BTreeMap<Uuid, (Uuid, &'a Entry)>,
) -> Result<(), String> {
    for entry in &group.entries {
        if out.insert(entry.uuid, (group.uuid, entry)).is_some() {
            return Err(format!(
                "duplicate entry UUID {} in merged tree",
                entry.uuid
            ));
        }
    }
    for sub in &group.groups {
        collect_all_entries(sub, out)?;
    }
    Ok(())
}

fn collect_all_groups<'a>(
    group: &'a Group,
    parent: Option<Uuid>,
    out: &mut BTreeMap<Uuid, (Option<Uuid>, &'a Group)>,
) -> Result<(), String> {
    if out.insert(group.uuid, (parent, group)).is_some() {
        return Err(format!(
            "duplicate group UUID {} in merged tree",
            group.uuid
        ));
    }
    for sub in &group.groups {
        collect_all_groups(sub, Some(group.uuid), out)?;
    }
    Ok(())
}

fn assert_binary_pool_invariants(db: &Database) -> Result<(), TestCaseError> {
    let mut referenced = BTreeSet::new();
    let mut entries = BTreeMap::new();
    collect_all_entries(&db.root, &mut entries).map_err(TestCaseError::fail)?;

    for (_, entry) in entries.values() {
        for br in &entry.binaries {
            prop_assert!(
                db.binaries.get(br.ref_id).is_some(),
                "active entry {} has dangling binary ref {}",
                entry.uuid,
                br.ref_id
            );
            referenced.insert(br.ref_id);
        }
        for hist in &entry.history {
            for br in &hist.binaries {
                prop_assert!(
                    db.binaries.get(br.ref_id).is_some(),
                    "history snapshot of {} has dangling binary ref {}",
                    entry.uuid,
                    br.ref_id
                );
                referenced.insert(br.ref_id);
            }
        }
    }

    // Every blob in BinaryPool must be referenced (no orphans) and have unique SHA-256.
    prop_assert_eq!(referenced.len(), db.binaries.len());
    let mut digests = BTreeSet::new();
    for blob in db.binaries.as_slice() {
        prop_assert!(
            digests.insert(blob.sha256),
            "duplicate SHA-256 blob left in BinaryPool after merge"
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_merge_is_idempotent_and_preserves_invariants(
        spec_a in arb_db_spec(),
        spec_b in arb_db_spec(),
    ) {
        let a = build_database(&spec_a, true);
        let b = build_database(&spec_b, true);

        // 1. Self-merge idempotency: merge(merge(A, A), A) == merge(A, A)
        let aa1 = merge_databases(&a, &a).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let aa2 = merge_databases(&aa1.database, &a).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(aa2.report, MergeReport::default());
        prop_assert_eq!(&aa2.database.root, &aa1.database.root);
        prop_assert_eq!(&aa2.database.deleted_objects, &aa1.database.deleted_objects);
        prop_assert_eq!(&aa2.database.binaries, &aa1.database.binaries);

        // 2. Repeated merge idempotency: merge(merge(A, B), B) == merge(A, B)
        let ab = merge_databases(&a, &b).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let abb = merge_databases(&ab.database, &b).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(abb.report, MergeReport::default());
        prop_assert_eq!(&abb.database.root, &ab.database.root);
        prop_assert_eq!(&abb.database.meta, &ab.database.meta);
        prop_assert_eq!(&abb.database.deleted_objects, &ab.database.deleted_objects);
        prop_assert_eq!(&abb.database.binaries, &ab.database.binaries);

        // Also merging back with A must not mutate AB!
        let aba = merge_databases(&ab.database, &a).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(aba.report, MergeReport::default());
        prop_assert_eq!(&aba.database.root, &ab.database.root);
        prop_assert_eq!(&aba.database.deleted_objects, &ab.database.deleted_objects);
        prop_assert_eq!(&aba.database.binaries, &ab.database.binaries);

        // 3. Binary pool integrity (no dangling refs, no orphans, no duplicate SHA-256).
        assert_binary_pool_invariants(&ab.database)?;

        // 4. Tree integrity (unique group & entry UUIDs, no cycles).
        let mut ab_groups = BTreeMap::new();
        collect_all_groups(&ab.database.root, None, &mut ab_groups)
            .map_err(TestCaseError::fail)?;
        let mut ab_entries = BTreeMap::new();
        collect_all_entries(&ab.database.root, &mut ab_entries)
            .map_err(TestCaseError::fail)?;

        // 5. Semantic commutativity: merge(A, B) vs merge(B, A).
        let ba = merge_databases(&b, &a).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut ba_groups = BTreeMap::new();
        collect_all_groups(&ba.database.root, None, &mut ba_groups)
            .map_err(TestCaseError::fail)?;
        let mut ba_entries = BTreeMap::new();
        collect_all_entries(&ba.database.root, &mut ba_entries)
            .map_err(TestCaseError::fail)?;

        // Same surviving groups, names, and parent relationships.
        prop_assert_eq!(ab_groups.len(), ba_groups.len());
        for (&gid, &(ab_parent, ab_g)) in &ab_groups {
            let (ba_parent, ba_g) = ba_groups
                .get(&gid)
                .ok_or_else(|| TestCaseError::fail("missing group in BA"))?;
            prop_assert_eq!(ab_parent, *ba_parent);
            prop_assert_eq!(&ab_g.name, &ba_g.name);
        }

        // Same surviving entries, parents, active content, attachments, and history snapshots!
        prop_assert_eq!(ab_entries.len(), ba_entries.len());
        for (&eid, &(ab_parent, ab_e)) in &ab_entries {
            let (ba_parent, ba_e) = ba_entries
                .get(&eid)
                .ok_or_else(|| TestCaseError::fail("missing entry in BA"))?;
            prop_assert_eq!(ab_parent, *ba_parent);
            prop_assert_eq!(
                snapshot_of(ab_e, &ab.database.binaries),
                snapshot_of(ba_e, &ba.database.binaries),
            );
            let ab_hist: BTreeSet<_> = ab_e
                .history
                .iter()
                .map(|h| snapshot_of(h, &ab.database.binaries))
                .collect();
            let ba_hist: BTreeSet<_> = ba_e
                .history
                .iter()
                .map(|h| snapshot_of(h, &ba.database.binaries))
                .collect();
            prop_assert_eq!(ab_hist, ba_hist);
        }

        // Same tombstones.
        let ab_tombs: BTreeMap<Uuid, DateTime<Utc>> = ab
            .database
            .deleted_objects
            .iter()
            .map(|d| (d.uuid, d.deletion_time))
            .collect();
        let ba_tombs: BTreeMap<Uuid, DateTime<Utc>> = ba
            .database
            .deleted_objects
            .iter()
            .map(|d| (d.uuid, d.deletion_time))
            .collect();
        prop_assert_eq!(ab_tombs, ba_tombs);
    }

    #[test]
    fn prop_lossless_history_tombstones_and_moves(
        spec_a in arb_db_spec(),
        spec_b in arb_db_spec(),
    ) {
        let a = build_database(&spec_a, true);
        let b = build_database(&spec_b, true);
        let merged = merge_databases(&a, &b).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let mut a_entries = BTreeMap::new();
        collect_all_entries(&a.root, &mut a_entries).map_err(TestCaseError::fail)?;
        let mut b_entries = BTreeMap::new();
        collect_all_entries(&b.root, &mut b_entries).map_err(TestCaseError::fail)?;
        let mut m_entries = BTreeMap::new();
        collect_all_entries(&merged.database.root, &mut m_entries).map_err(TestCaseError::fail)?;
        let mut m_groups = BTreeMap::new();
        collect_all_groups(&merged.database.root, None, &mut m_groups)
            .map_err(TestCaseError::fail)?;

        // Compute max tombstone time per UUID from inputs.
        let mut max_tomb: BTreeMap<Uuid, DateTime<Utc>> = BTreeMap::new();
        for t in a.deleted_objects.iter().chain(b.deleted_objects.iter()) {
            max_tomb
                .entry(t.uuid)
                .and_modify(|dt| *dt = (*dt).max(t.deletion_time))
                .or_insert(t.deletion_time);
        }
        let merged_tombs: BTreeMap<Uuid, DateTime<Utc>> = merged
            .database
            .deleted_objects
            .iter()
            .map(|d| (d.uuid, d.deletion_time))
            .collect();

        // Check every entry UUID in A U B:
        let mut all_entry_uuids = BTreeSet::new();
        all_entry_uuids.extend(a_entries.keys().copied());
        all_entry_uuids.extend(b_entries.keys().copied());

        for eid in all_entry_uuids {
            let ea = a_entries.get(&eid).copied();
            let eb = b_entries.get(&eid).copied();
            let latest_mtime = match (
                ea.and_then(|(_, e)| e.times.last_modification_time),
                eb.and_then(|(_, e)| e.times.last_modification_time),
            ) {
                (Some(t1), Some(t2)) => Some(t1.max(t2)),
                (Some(t), None) | (None, Some(t)) => Some(t),
                (None, None) => None,
            };

            let should_be_deleted = max_tomb.get(&eid).is_some_and(|&del_t| {
                latest_mtime.is_none_or(|mtime| del_t > mtime)
            });

            if should_be_deleted {
                prop_assert!(!m_entries.contains_key(&eid));
                prop_assert!(merged_tombs.contains_key(&eid));
            } else {
                // Must survive AND have no stale tombstone!
                let (m_parent, me) = m_entries
                    .get(&eid)
                    .ok_or_else(|| TestCaseError::fail("expected surviving entry"))?;
                prop_assert!(!merged_tombs.contains_key(&eid));

                // Every input version's content (active + attachments) must be preserved
                // either as the active version or in History (zero data loss!).
                let active_snap = snapshot_of(me, &merged.database.binaries);
                let hist_snaps: Vec<_> = me
                    .history
                    .iter()
                    .map(|h| snapshot_of(h, &merged.database.binaries))
                    .collect();

                if let Some((_, a_entry)) = ea {
                    let a_snap = snapshot_of(a_entry, &a.binaries);
                    prop_assert!(
                        active_snap == a_snap || hist_snaps.contains(&a_snap),
                        "local snapshot of entry {} was lost during merge",
                        eid
                    );
                }
                if let Some((_, b_entry)) = eb {
                    let b_snap = snapshot_of(b_entry, &b.binaries);
                    prop_assert!(
                        active_snap == b_snap || hist_snaps.contains(&b_snap),
                        "remote snapshot of entry {} was lost during merge",
                        eid
                    );
                }

                // LocationChanged move resolution when both sides exist and preferred parent survives:
                if let (Some((pa, a_entry)), Some((pb, b_entry))) = (ea, eb)
                    && m_groups.contains_key(&pa)
                    && m_groups.contains_key(&pb)
                {
                    match (a_entry.times.location_changed, b_entry.times.location_changed) {
                        (Some(la), Some(lb)) if la > lb => prop_assert_eq!(*m_parent, pa),
                        (Some(la), Some(lb)) if lb > la => prop_assert_eq!(*m_parent, pb),
                        _ => {}
                    }
                }
            }
        }
    }
}

#[test]
fn duplicate_uuid_in_input_returns_incompatible_error() {
    let mut a = Database::with_config("Bad", DatabaseConfig::fast_test_v4_1());
    let dup_uuid = fixed_uuid(99);
    let mut e1 = Entry::new();
    e1.uuid = dup_uuid;
    let mut e2 = Entry::new();
    e2.uuid = dup_uuid;
    a.root.entries.push(e1);
    a.root.entries.push(e2);

    let b = Database::with_config("Good", DatabaseConfig::fast_test_v4_1());
    let err = merge_databases(&a, &b);
    assert!(matches!(err, Err(MergeError::Incompatible(_))));
}

#[test]
fn repeated_merge_after_deleted_parent_fallback_is_idempotent() -> Result<(), MergeError> {
    let group = |uuid_idx, parent_slot, mtime| GenGroup {
        uuid_idx,
        parent_slot,
        name: "Work".into(),
        mtime,
        loc_time: 1,
    };
    let entry = |password: &str| GenEntry {
        uuid_idx: 12,
        parent_group_slot: 2,
        title: "GitHub".into(),
        username: "alice".into(),
        password: password.into(),
        notes: String::new(),
        mtime: 1,
        loc_time: 17,
        attachments: Vec::new(),
        history_passwords: Vec::new(),
    };
    let a = GenDbSpec {
        db_name: "Vault-A".into(),
        db_name_time: 1,
        groups: vec![group(2, 0, 1)],
        entries: vec![entry("AaA0")],
        tombstones: Vec::new(),
        orphan_prefix_blob: None,
    };
    let b = GenDbSpec {
        groups: vec![group(2, 1, 1), group(1, 0, 28)],
        entries: vec![entry("aAAA")],
        tombstones: vec![GenTombstone {
            uuid_idx: 2,
            del_time: 2,
        }],
        ..a.clone()
    };
    let a = build_database(&a, true);
    let b = build_database(&b, true);
    let ab = merge_databases(&a, &b)?;
    let ba = merge_databases(&b, &a)?;
    assert_eq!(ba.database.root, ab.database.root);
    assert_eq!(
        ab.database
            .find_entry(fixed_uuid(12))
            .map(|entry| entry.history.len()),
        Some(1)
    );
    let abb = merge_databases(&ab.database, &b)?;
    assert_eq!(abb.report, MergeReport::default());
    assert_eq!(abb.database.root, ab.database.root);
    let aba = merge_databases(&ab.database, &a)?;
    assert_eq!(aba.report, MergeReport::default());
    assert_eq!(aba.database.root, ab.database.root);
    Ok(())
}

#[test]
fn shared_group_with_deleted_parent_keeps_the_same_surviving_ancestor() -> Result<(), MergeError> {
    let group = |uuid_idx, parent_slot| GenGroup {
        uuid_idx,
        parent_slot,
        name: "Work".into(),
        mtime: 1,
        loc_time: 17,
    };
    let a = GenDbSpec {
        db_name: "Vault-A".into(),
        db_name_time: 1,
        groups: vec![group(2, 0), group(3, 2)],
        entries: Vec::new(),
        tombstones: Vec::new(),
        orphan_prefix_blob: None,
    };
    let b = GenDbSpec {
        groups: vec![group(1, 0), group(2, 1), group(3, 2)],
        tombstones: vec![GenTombstone {
            uuid_idx: 2,
            del_time: 2,
        }],
        ..a.clone()
    };
    let a = build_database(&a, true);
    let b = build_database(&b, true);
    let ab = merge_databases(&a, &b)?;
    let ba = merge_databases(&b, &a)?;
    let abb = merge_databases(&ab.database, &b)?;
    assert_eq!(ab.database.root, ba.database.root);
    assert_eq!(abb.report, MergeReport::default());
    assert_eq!(abb.database.root, ab.database.root);
    Ok(())
}
