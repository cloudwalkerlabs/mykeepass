//! Core deterministic entry/group/metadata/attachment merge engine.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use mykeepass_kdbx::{
    BinaryPool, CustomData, CustomDataItem, CustomIcon, Database, DatabaseConfig, DeletedObject,
    Entry, FormatVersion, Group, Meta, Times, UnknownHeaderField, VariantDictionary, XmlElement,
};
use uuid::Uuid;

use crate::canonical::{
    custom_data_item_digest, custom_icon_digest, entry_content_digest, entry_content_eq,
    group_meta_digest,
};
use crate::{MergeError, MergeOptions, MergeReport, MergeResult};

/// Flattened snapshot of a single side's group tree and entries.
struct FlattenedTree {
    /// Root group UUID of this side (mapped to `effective_root` if re-rooted).
    root_uuid: Uuid,
    /// Map of `group_uuid -> (group_without_children, parent_uuid)`.
    groups: BTreeMap<Uuid, (Group, Option<Uuid>)>,
    /// Map of `entry_uuid -> (entry_with_remapped_binaries, parent_group_uuid)`.
    entries: BTreeMap<Uuid, (Entry, Uuid)>,
    /// Child group order per parent group UUID.
    group_order: BTreeMap<Uuid, Vec<Uuid>>,
    /// Child entry order per parent group UUID.
    entry_order: BTreeMap<Uuid, Vec<Uuid>>,
}

impl FlattenedTree {
    fn from_database(
        db: &Database,
        effective_root: Uuid,
        bin_map: &HashMap<usize, usize>,
        side_name: &str,
    ) -> Result<Self, MergeError> {
        let mut out = Self {
            root_uuid: effective_root,
            groups: BTreeMap::new(),
            entries: BTreeMap::new(),
            group_order: BTreeMap::new(),
            entry_order: BTreeMap::new(),
        };
        out.visit_group(&db.root, None, Some(effective_root), bin_map, side_name)?;
        Ok(out)
    }

    fn visit_group(
        &mut self,
        group: &Group,
        parent_uuid: Option<Uuid>,
        override_uuid: Option<Uuid>,
        bin_map: &HashMap<usize, usize>,
        side_name: &str,
    ) -> Result<(), MergeError> {
        let my_uuid = override_uuid.unwrap_or(group.uuid);
        if self.groups.contains_key(&my_uuid) {
            return Err(MergeError::Incompatible(format!(
                "duplicate group UUID {my_uuid} in {side_name} database"
            )));
        }

        let mut shell = group.clone();
        shell.uuid = my_uuid;
        shell.entries.clear();
        shell.groups.clear();
        self.groups.insert(my_uuid, (shell, parent_uuid));

        let mut child_entry_uuids = Vec::with_capacity(group.entries.len());
        for entry in &group.entries {
            if self.entries.contains_key(&entry.uuid) {
                return Err(MergeError::Incompatible(format!(
                    "duplicate entry UUID {} in {side_name} database",
                    entry.uuid
                )));
            }
            let mut remapped = entry.clone();
            remap_entry_binaries(&mut remapped, bin_map);
            child_entry_uuids.push(remapped.uuid);
            self.entries.insert(remapped.uuid, (remapped, my_uuid));
        }
        self.entry_order.insert(my_uuid, child_entry_uuids);

        let mut child_group_uuids = Vec::with_capacity(group.groups.len());
        for sub in &group.groups {
            child_group_uuids.push(sub.uuid);
            self.visit_group(sub, Some(my_uuid), None, bin_map, side_name)?;
        }
        self.group_order.insert(my_uuid, child_group_uuids);
        Ok(())
    }

    /// Walks up `self`'s parent chain from `start` until finding a UUID present
    /// in `surviving`, falling back to `self.root_uuid`.
    fn nearest_surviving_ancestor(&self, start: Uuid, surviving: &BTreeSet<Uuid>) -> Uuid {
        let mut cursor = start;
        let mut visited = BTreeSet::new();
        while !surviving.contains(&cursor) {
            if !visited.insert(cursor) {
                return self.root_uuid;
            }
            match self.groups.get(&cursor).and_then(|(_, parent)| *parent) {
                Some(parent) => cursor = parent,
                None => return self.root_uuid,
            }
        }
        cursor
    }
}

/// Remaps all `BinaryRef` indices in an entry and recursively in its history.
/// Drops any dangling references whose original ID did not exist in the pool.
fn remap_entry_binaries(entry: &mut Entry, bin_map: &HashMap<usize, usize>) {
    entry.binaries.retain_mut(|br| {
        if let Some(&new_id) = bin_map.get(&br.ref_id) {
            br.ref_id = new_id;
            true
        } else {
            false
        }
    });
    for hist in &mut entry.history {
        remap_entry_binaries(hist, bin_map);
    }
}

/// Builds a unified [`BinaryPool`] containing all blobs from `local` and `remote`,
/// returning `(merged_pool, local_id_map, remote_id_map)`.
fn build_unified_binary_pool(
    local: &BinaryPool,
    remote: &BinaryPool,
) -> (BinaryPool, HashMap<usize, usize>, HashMap<usize, usize>) {
    let mut merged = BinaryPool::new();
    let mut local_map = HashMap::with_capacity(local.len());
    for (old_id, att) in local.as_slice().iter().enumerate() {
        let new_id = merged.add(att.data.to_vec(), att.protected);
        local_map.insert(old_id, new_id);
    }
    let mut remote_map = HashMap::with_capacity(remote.len());
    for (old_id, att) in remote.as_slice().iter().enumerate() {
        let new_id = merged.add(att.data.to_vec(), att.protected);
        remote_map.insert(old_id, new_id);
    }
    (merged, local_map, remote_map)
}

/// Executes the pure deterministic merge of `local` and `remote`.
pub fn execute_merge(
    local: &Database,
    remote: &Database,
    options: MergeOptions,
) -> Result<MergeResult, MergeError> {
    if options.require_matching_root_uuid && local.root.uuid != remote.root.uuid {
        return Err(MergeError::Incompatible(format!(
            "root group UUID mismatch: local {} != remote {}",
            local.root.uuid, remote.root.uuid
        )));
    }

    let root_uuid = local.root.uuid;
    let (mut merged_binaries, local_bin_map, remote_bin_map) =
        build_unified_binary_pool(&local.binaries, &remote.binaries);

    let local_tree = FlattenedTree::from_database(local, root_uuid, &local_bin_map, "local")?;
    let remote_tree = FlattenedTree::from_database(remote, root_uuid, &remote_bin_map, "remote")?;

    // 1. Union DeletedObjects tombstones (latest deletion_time wins per UUID).
    let mut tombstones = merge_tombstones(&local.deleted_objects, &remote.deleted_objects);
    // Root group can never be deleted.
    tombstones.remove(&root_uuid);

    // 2. Resolve surviving groups (metadata + preferred parent + tombstone check).
    let mut report = MergeReport::default();
    let (mut surviving_groups, mut group_parents, surviving_group_set) = resolve_groups(
        root_uuid,
        &local_tree,
        &remote_tree,
        &mut tombstones,
        &mut report,
    );

    // 3. Ensure every surviving group parent is alive and acyclic.
    normalize_group_parents(
        root_uuid,
        &mut surviving_groups,
        &mut group_parents,
        &surviving_group_set,
        &local_tree,
        &remote_tree,
    );

    // Record accurate `groups_updated` count after deleted-parent fallback and cycle-breaking.
    for (&uuid, merged_group) in &surviving_groups {
        if let Some((local_group, local_parent)) = local_tree.groups.get(&uuid) {
            let final_parent = group_parents.get(&uuid).map(|p| p.parent_uuid);
            if merged_group != local_group || final_parent != *local_parent {
                report.groups_updated += 1;
            }
        }
    }

    // 4. Merge `<Meta>` (including custom icons with tombstone checks and
    //    validation of RecycleBin / EntryTemplates / LastSelected group refs).
    let merged_meta = merge_meta(
        &local.meta,
        &remote.meta,
        &surviving_group_set,
        &mut tombstones,
    );

    // 5. Resolve surviving entries (history preservation, move resolution, tombstones).
    let resolved_entries = resolve_entries(
        &local_tree,
        &remote_tree,
        &surviving_group_set,
        &merged_binaries,
        merged_meta.history_max_items,
        merged_meta.history_max_size,
        &mut tombstones,
        &mut report,
    );

    // 6. Reconstruct the merged Group tree in deterministic order.
    let merged_root = assemble_tree(
        root_uuid,
        &mut surviving_groups,
        &group_parents,
        resolved_entries,
        &local_tree,
        &remote_tree,
    )?;

    // 7. Merge DatabaseConfig and top-level/root unknown XML elements.
    let merged_config = merge_config(&local.config, &remote.config);
    let root_unknown_elements =
        merge_xml_elements(&local.root_unknown_elements, &remote.root_unknown_elements);
    let file_unknown_elements =
        merge_xml_elements(&local.file_unknown_elements, &remote.file_unknown_elements);

    let deleted_objects: Vec<DeletedObject> = tombstones.into_values().collect();

    let mut database = Database {
        config: merged_config,
        meta: merged_meta,
        root: merged_root,
        deleted_objects,
        binaries: BinaryPool::new(),
        root_unknown_elements,
        file_unknown_elements,
    };
    std::mem::swap(&mut database.binaries, &mut merged_binaries);

    // 8. Garbage-collect unreferenced blobs and compact BinaryPool IDs 0..N.
    let _ = database.gc_and_deduplicate_binaries();

    Ok(MergeResult { database, report })
}

// -----------------------------------------------------------------------------
// Tombstones
// -----------------------------------------------------------------------------

fn merge_tombstones(
    local: &[DeletedObject],
    remote: &[DeletedObject],
) -> BTreeMap<Uuid, DeletedObject> {
    let mut map: BTreeMap<Uuid, DeletedObject> = BTreeMap::new();
    for obj in local.iter().chain(remote.iter()) {
        map.entry(obj.uuid)
            .and_modify(|existing| {
                if obj.deletion_time > existing.deletion_time {
                    let merged_unknown =
                        merge_xml_elements(&obj.unknown_elements, &existing.unknown_elements);
                    existing.deletion_time = obj.deletion_time;
                    existing.unknown_elements = merged_unknown;
                } else {
                    existing.unknown_elements =
                        merge_xml_elements(&existing.unknown_elements, &obj.unknown_elements);
                }
            })
            .or_insert_with(|| obj.clone());
    }
    map
}

/// Returns `true` if a tombstone strictly dominates an object's modification time
/// (`DeletionTime > LastModificationTime`).
fn tombstone_dominates(
    tombstone: &DeletedObject,
    last_modification_time: Option<DateTime<Utc>>,
) -> bool {
    match last_modification_time {
        Some(mtime) => tombstone.deletion_time > mtime,
        None => true,
    }
}

// -----------------------------------------------------------------------------
// Group resolution & cycle breaking
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParentSource {
    Local,
    Remote,
}

#[derive(Debug, Clone, Copy)]
struct PreferredParent {
    parent_uuid: Uuid,
    source: ParentSource,
    location_changed: Option<DateTime<Utc>>,
}

fn resolve_groups(
    root_uuid: Uuid,
    local: &FlattenedTree,
    remote: &FlattenedTree,
    tombstones: &mut BTreeMap<Uuid, DeletedObject>,
    report: &mut MergeReport,
) -> (
    BTreeMap<Uuid, Group>,
    BTreeMap<Uuid, PreferredParent>,
    BTreeSet<Uuid>,
) {
    let mut all_uuids: BTreeSet<Uuid> = BTreeSet::new();
    all_uuids.extend(local.groups.keys().copied());
    all_uuids.extend(remote.groups.keys().copied());

    let mut surviving_groups: BTreeMap<Uuid, Group> = BTreeMap::new();
    let mut group_parents: BTreeMap<Uuid, PreferredParent> = BTreeMap::new();
    let mut surviving_set: BTreeSet<Uuid> = BTreeSet::new();

    for uuid in all_uuids {
        let local_g = local.groups.get(&uuid);
        let remote_g = remote.groups.get(&uuid);

        if uuid != root_uuid {
            let latest_mtime = max_opt_time(
                local_g.and_then(|(g, _)| g.times.last_modification_time),
                remote_g.and_then(|(g, _)| g.times.last_modification_time),
            );
            if let Some(tomb) = tombstones.get(&uuid) {
                if tombstone_dominates(tomb, latest_mtime) {
                    if local_g.is_some() {
                        report.groups_deleted += 1;
                    }
                    continue;
                }
                // Object was modified at or after deletion -> resurrect & clear stale tombstone.
                tombstones.remove(&uuid);
            }
        }

        surviving_set.insert(uuid);

        match (local_g, remote_g) {
            (Some((lg, lp)), None) => {
                surviving_groups.insert(uuid, lg.clone());
                if let Some(parent_uuid) = *lp {
                    group_parents.insert(
                        uuid,
                        PreferredParent {
                            parent_uuid,
                            source: ParentSource::Local,
                            location_changed: lg.times.location_changed,
                        },
                    );
                }
            }
            (None, Some((rg, rp))) => {
                report.groups_added += 1;
                surviving_groups.insert(uuid, rg.clone());
                if let Some(parent_uuid) = *rp {
                    group_parents.insert(
                        uuid,
                        PreferredParent {
                            parent_uuid,
                            source: ParentSource::Remote,
                            location_changed: rg.times.location_changed,
                        },
                    );
                }
            }
            (Some((lg, lp)), Some((rg, rp))) => {
                let mut merged = merge_group_shells(lg, rg);
                if uuid != root_uuid
                    && let (Some(lp_id), Some(rp_id)) = (*lp, *rp)
                {
                    let (chosen_parent, source, chosen_loc_time, chosen_prev) = resolve_parent_move(
                        lp_id,
                        lg.times.location_changed,
                        lg.times.last_modification_time,
                        lg.previous_parent_group,
                        rp_id,
                        rg.times.location_changed,
                        rg.times.last_modification_time,
                        rg.previous_parent_group,
                    );
                    merged.times.location_changed = chosen_loc_time;
                    merged.previous_parent_group = chosen_prev;
                    group_parents.insert(
                        uuid,
                        PreferredParent {
                            parent_uuid: chosen_parent,
                            source,
                            location_changed: chosen_loc_time,
                        },
                    );
                }
                surviving_groups.insert(uuid, merged);
            }
            (None, None) => {}
        }
    }

    (surviving_groups, group_parents, surviving_set)
}

fn merge_group_shells(local: &Group, remote: &Group) -> Group {
    let pick_remote = match cmp_opt_time(
        local.times.last_modification_time,
        remote.times.last_modification_time,
    ) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => {
            if group_meta_digest(local) == group_meta_digest(remote) {
                false
            } else {
                group_meta_digest(remote) > group_meta_digest(local)
            }
        }
    };

    let mut merged = if pick_remote {
        remote.clone()
    } else {
        local.clone()
    };

    merged.times = merge_times(&local.times, &remote.times, pick_remote);
    merged.custom_data = merge_custom_data(&local.custom_data, &remote.custom_data);
    merged.unknown_elements = merge_xml_elements(&local.unknown_elements, &remote.unknown_elements);

    merged
}

/// Resolves deleted parents (ancestor fallback) and deterministically breaks any
/// parent cycles caused by concurrent opposite moves (e.g. A->B on local and B->A on remote).
fn normalize_group_parents(
    root_uuid: Uuid,
    surviving_groups: &mut BTreeMap<Uuid, Group>,
    group_parents: &mut BTreeMap<Uuid, PreferredParent>,
    surviving_set: &BTreeSet<Uuid>,
    local: &FlattenedTree,
    remote: &FlattenedTree,
) {
    // Pass 1: compare surviving ancestors, rather than choosing between
    // deleted parent UUIDs whose ancestry may differ between the input trees.
    for (&uuid, pref) in group_parents.iter_mut() {
        if let (Some((lg, Some(lp))), Some((rg, Some(rp)))) =
            (local.groups.get(&uuid), remote.groups.get(&uuid))
        {
            let lp = local.nearest_surviving_ancestor(*lp, surviving_set);
            let rp = remote.nearest_surviving_ancestor(*rp, surviving_set);
            let (parent_uuid, source, location_changed, previous_parent_group) =
                resolve_parent_move(
                    lp,
                    lg.times.location_changed,
                    lg.times.last_modification_time,
                    lg.previous_parent_group,
                    rp,
                    rg.times.location_changed,
                    rg.times.last_modification_time,
                    rg.previous_parent_group,
                );
            *pref = PreferredParent {
                parent_uuid,
                source,
                location_changed,
            };
            if let Some(group) = surviving_groups.get_mut(&uuid) {
                group.times.location_changed = location_changed;
                group.previous_parent_group = previous_parent_group;
            }
        } else if !surviving_set.contains(&pref.parent_uuid) {
            let tree = match pref.source {
                ParentSource::Local => local,
                ParentSource::Remote => remote,
            };
            pref.parent_uuid = tree.nearest_surviving_ancestor(pref.parent_uuid, surviving_set);
        }
    }

    // Pass 2: detect and break cycles deterministically.
    // Repeat until every surviving non-root group reaches `root_uuid`.
    let group_uuids: Vec<Uuid> = surviving_groups
        .keys()
        .copied()
        .filter(|&id| id != root_uuid)
        .collect();

    loop {
        let mut found_cycle: Option<Vec<Uuid>> = None;
        for &start in &group_uuids {
            let mut path: Vec<Uuid> = Vec::new();
            let mut seen: BTreeMap<Uuid, usize> = BTreeMap::new();
            let mut cursor = start;

            while cursor != root_uuid {
                if let Some(&cycle_start) = seen.get(&cursor) {
                    found_cycle = Some(path[cycle_start..].to_vec());
                    break;
                }
                seen.insert(cursor, path.len());
                path.push(cursor);
                match group_parents.get(&cursor) {
                    Some(pref) => cursor = pref.parent_uuid,
                    None => break,
                }
            }
            if found_cycle.is_some() {
                break;
            }
        }

        let Some(cycle) = found_cycle else {
            break;
        };

        // Deterministically choose the node in the cycle with the OLDEST
        // `location_changed` (tie-break: smallest UUID) and re-parent it to `root_uuid`.
        // This respects the newer move while remaining commutative and idempotent.
        if let Some(&node_to_break) = cycle.iter().min_by(|&&a, &&b| {
            let ta = group_parents.get(&a).and_then(|p| p.location_changed);
            let tb = group_parents.get(&b).and_then(|p| p.location_changed);
            cmp_opt_time(ta, tb).then_with(|| a.as_bytes().cmp(b.as_bytes()))
        }) && let Some(pref) = group_parents.get_mut(&node_to_break)
        {
            pref.parent_uuid = root_uuid;
        }
    }
}

// -----------------------------------------------------------------------------
// Entry resolution & lossless history merging
// -----------------------------------------------------------------------------

struct ResolvedEntry {
    entry: Entry,
    parent_uuid: Uuid,
}

#[allow(clippy::too_many_arguments)]
fn resolve_entries(
    local: &FlattenedTree,
    remote: &FlattenedTree,
    surviving_groups: &BTreeSet<Uuid>,
    unified_pool: &BinaryPool,
    history_max_items: i32,
    history_max_size: i64,
    tombstones: &mut BTreeMap<Uuid, DeletedObject>,
    report: &mut MergeReport,
) -> BTreeMap<Uuid, ResolvedEntry> {
    let mut all_uuids: BTreeSet<Uuid> = BTreeSet::new();
    all_uuids.extend(local.entries.keys().copied());
    all_uuids.extend(remote.entries.keys().copied());

    let mut resolved = BTreeMap::new();

    for uuid in all_uuids {
        let local_e = local.entries.get(&uuid);
        let remote_e = remote.entries.get(&uuid);

        let latest_mtime = max_opt_time(
            local_e.and_then(|(e, _)| e.times.last_modification_time),
            remote_e.and_then(|(e, _)| e.times.last_modification_time),
        );

        if let Some(tomb) = tombstones.get(&uuid) {
            if tombstone_dominates(tomb, latest_mtime) {
                if local_e.is_some() {
                    report.entries_deleted += 1;
                }
                continue;
            }
            // Entry was edited at or after deletion -> resurrect & clear stale tombstone.
            tombstones.remove(&uuid);
        }

        match (local_e, remote_e) {
            (Some((le, lp)), None) => {
                let parent_uuid = local.nearest_surviving_ancestor(*lp, surviving_groups);
                resolved.insert(
                    uuid,
                    ResolvedEntry {
                        entry: le.clone(),
                        parent_uuid,
                    },
                );
            }
            (None, Some((re, rp))) => {
                report.entries_added += 1;
                let parent_uuid = remote.nearest_surviving_ancestor(*rp, surviving_groups);
                resolved.insert(
                    uuid,
                    ResolvedEntry {
                        entry: re.clone(),
                        parent_uuid,
                    },
                );
            }
            (Some((le, lp)), Some((re, rp))) => {
                let (mut merged_entry, had_conflict) =
                    merge_two_entries(le, re, unified_pool, history_max_items, history_max_size);
                // Resolve deleted ancestry on both sides before comparing move
                // candidates. Choosing a side for an identical deleted UUID
                // first can pick different surviving ancestors on the next sync,
                // breaking both commutativity and repeated-merge idempotency.
                let local_parent = local.nearest_surviving_ancestor(*lp, surviving_groups);
                let remote_parent = remote.nearest_surviving_ancestor(*rp, surviving_groups);
                let (parent_uuid, _, chosen_loc_time, chosen_prev) = resolve_parent_move(
                    local_parent,
                    le.times.location_changed,
                    le.times.last_modification_time,
                    le.previous_parent_group,
                    remote_parent,
                    re.times.location_changed,
                    re.times.last_modification_time,
                    re.previous_parent_group,
                );
                merged_entry.times.location_changed = chosen_loc_time;
                merged_entry.previous_parent_group = chosen_prev;

                if merged_entry != *le || parent_uuid != *lp {
                    report.entries_updated += 1;
                }
                if had_conflict {
                    report.conflicts_preserved += 1;
                }

                resolved.insert(
                    uuid,
                    ResolvedEntry {
                        entry: merged_entry,
                        parent_uuid,
                    },
                );
            }
            (None, None) => {}
        }
    }

    resolved
}

/// Merges two versions of the same entry (whose `BinaryRef`s already point into
/// `unified_pool`). Returns `(merged_entry, conflict_preserved_in_history)`.
fn merge_two_entries(
    local: &Entry,
    remote: &Entry,
    unified_pool: &BinaryPool,
    history_max_items: i32,
    history_max_size: i64,
) -> (Entry, bool) {
    let same_content = entry_content_eq(local, remote);

    let (pick_remote, conflict_snapshot) = if same_content {
        let remote_newer = matches!(
            cmp_opt_time(
                local.times.last_modification_time,
                remote.times.last_modification_time,
            ),
            Ordering::Less
        );
        (remote_newer, None)
    } else {
        let local_digest = entry_content_digest(local, unified_pool);
        let remote_digest = entry_content_digest(remote, unified_pool);
        let remote_wins = match cmp_opt_time(
            local.times.last_modification_time,
            remote.times.last_modification_time,
        ) {
            Ordering::Less => true,
            Ordering::Greater => false,
            Ordering::Equal => remote_digest > local_digest,
        };
        if remote_wins {
            (true, Some(local.to_history_snapshot()))
        } else {
            (false, Some(remote.to_history_snapshot()))
        }
    };

    let mut active = if pick_remote {
        remote.clone()
    } else {
        local.clone()
    };
    active.times = merge_times(&local.times, &remote.times, pick_remote);

    let active_mtime = active.times.last_modification_time;
    let active_digest = entry_content_digest(&active, unified_pool);

    // Check if the conflict snapshot is genuinely new (not already in local's history).
    let conflict_preserved = conflict_snapshot.as_ref().is_some_and(|snap| {
        let snap_key = (
            snap.times.last_modification_time,
            entry_content_digest(snap, unified_pool),
        );
        !local.history.iter().any(|h| {
            (
                h.times.last_modification_time,
                entry_content_digest(h, unified_pool),
            ) == snap_key
        })
    });

    // Combine all history snapshots from local, remote, and the losing conflict version.
    let mut candidates: Vec<Entry> =
        Vec::with_capacity(local.history.len() + remote.history.len() + 1);
    for h in &local.history {
        candidates.push(h.to_history_snapshot());
    }
    for h in &remote.history {
        candidates.push(h.to_history_snapshot());
    }
    if let Some(loser_snap) = conflict_snapshot {
        candidates.push(loser_snap);
    }

    // Deduplicate by (last_modification_time, content_digest), also excluding
    // any snapshot identical to the active winning entry.
    let mut deduped: BTreeMap<(Option<DateTime<Utc>>, [u8; 32]), Entry> = BTreeMap::new();
    for snap in candidates {
        let key = (
            snap.times.last_modification_time,
            entry_content_digest(&snap, unified_pool),
        );
        if key == (active_mtime, active_digest) {
            continue;
        }
        deduped.entry(key).or_insert(snap);
    }

    // BTreeMap iteration is sorted ascending by (last_modification_time, content_digest):
    // oldest first, deterministic tie-breaker on equal timestamps!
    active.history = deduped.into_values().collect();
    active.trim_history(history_max_items, history_max_size);

    (active, conflict_preserved)
}

// -----------------------------------------------------------------------------
// Tree assembly
// -----------------------------------------------------------------------------

fn assemble_tree(
    root_uuid: Uuid,
    surviving_groups: &mut BTreeMap<Uuid, Group>,
    group_parents: &BTreeMap<Uuid, PreferredParent>,
    resolved_entries: BTreeMap<Uuid, ResolvedEntry>,
    local: &FlattenedTree,
    remote: &FlattenedTree,
) -> Result<Group, MergeError> {
    // Group children by parent UUID.
    let mut child_groups_by_parent: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
    for (&child_uuid, pref) in group_parents {
        child_groups_by_parent
            .entry(pref.parent_uuid)
            .or_default()
            .push(child_uuid);
    }

    let mut entries_by_parent: BTreeMap<Uuid, Vec<Entry>> = BTreeMap::new();
    for resolved in resolved_entries.into_values() {
        entries_by_parent
            .entry(resolved.parent_uuid)
            .or_default()
            .push(resolved.entry);
    }

    build_group_node(
        root_uuid,
        surviving_groups,
        &child_groups_by_parent,
        &mut entries_by_parent,
        local,
        remote,
    )
}

fn build_group_node(
    group_uuid: Uuid,
    surviving_groups: &mut BTreeMap<Uuid, Group>,
    child_groups_by_parent: &BTreeMap<Uuid, Vec<Uuid>>,
    entries_by_parent: &mut BTreeMap<Uuid, Vec<Entry>>,
    local: &FlattenedTree,
    remote: &FlattenedTree,
) -> Result<Group, MergeError> {
    let mut node = surviving_groups.remove(&group_uuid).ok_or_else(|| {
        MergeError::Incompatible(format!(
            "missing surviving group {group_uuid} during assembly"
        ))
    })?;

    // Order direct child entries deterministically: local order first, then remote order, then UUID.
    if let Some(mut entries) = entries_by_parent.remove(&group_uuid) {
        let local_ord = order_index_map(local.entry_order.get(&group_uuid));
        let remote_ord = order_index_map(remote.entry_order.get(&group_uuid));
        entries.sort_by(|a, b| {
            order_key(a.uuid, &local_ord, &remote_ord).cmp(&order_key(
                b.uuid,
                &local_ord,
                &remote_ord,
            ))
        });
        node.entries = entries;
    }

    // Order direct child subgroups deterministically: local order first, then remote order, then UUID.
    if let Some(child_uuids) = child_groups_by_parent.get(&group_uuid) {
        let local_ord = order_index_map(local.group_order.get(&group_uuid));
        let remote_ord = order_index_map(remote.group_order.get(&group_uuid));
        let mut sorted_children = child_uuids.clone();
        sorted_children.sort_by(|a, b| {
            order_key(*a, &local_ord, &remote_ord).cmp(&order_key(*b, &local_ord, &remote_ord))
        });

        for child_uuid in sorted_children {
            let child_node = build_group_node(
                child_uuid,
                surviving_groups,
                child_groups_by_parent,
                entries_by_parent,
                local,
                remote,
            )?;
            node.groups.push(child_node);
        }
    }

    Ok(node)
}

fn order_index_map(order: Option<&Vec<Uuid>>) -> HashMap<Uuid, usize> {
    let mut map = HashMap::new();
    if let Some(list) = order {
        for (idx, &uuid) in list.iter().enumerate() {
            map.insert(uuid, idx);
        }
    }
    map
}

fn order_key(
    uuid: Uuid,
    local_ord: &HashMap<Uuid, usize>,
    remote_ord: &HashMap<Uuid, usize>,
) -> (u8, usize, [u8; 16]) {
    if let Some(&idx) = local_ord.get(&uuid) {
        (0, idx, *uuid.as_bytes())
    } else if let Some(&idx) = remote_ord.get(&uuid) {
        (1, idx, *uuid.as_bytes())
    } else {
        (2, 0, *uuid.as_bytes())
    }
}

// -----------------------------------------------------------------------------
// Meta, CustomIcons, CustomData, Config, Times, and Move helpers
// -----------------------------------------------------------------------------

fn merge_meta(
    local: &Meta,
    remote: &Meta,
    surviving_groups: &BTreeSet<Uuid>,
    tombstones: &mut BTreeMap<Uuid, DeletedObject>,
) -> Meta {
    let (database_name, database_name_changed) = pick_timestamped_string(
        &local.database_name,
        local.database_name_changed,
        &remote.database_name,
        remote.database_name_changed,
    );
    let (database_description, database_description_changed) = pick_timestamped_string(
        &local.database_description,
        local.database_description_changed,
        &remote.database_description,
        remote.database_description_changed,
    );
    let (default_user_name, default_user_name_changed) = pick_timestamped_string(
        &local.default_user_name,
        local.default_user_name_changed,
        &remote.default_user_name,
        remote.default_user_name_changed,
    );

    let (recycle_bin_enabled, recycle_bin_uuid, recycle_bin_changed) =
        merge_recycle_bin(local, remote, surviving_groups);
    let (entry_templates_group, entry_templates_group_changed) =
        merge_templates_group(local, remote, surviving_groups);

    let pick_remote_settings = match cmp_opt_time(local.settings_changed, remote.settings_changed) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => meta_settings_tiebreak(remote) > meta_settings_tiebreak(local),
    };
    let settings_src = if pick_remote_settings { remote } else { local };

    let last_selected_group = valid_group_or_nil(local.last_selected_group, surviving_groups);
    let last_top_visible_group = valid_group_or_nil(local.last_top_visible_group, surviving_groups);

    let custom_icons = merge_custom_icons(&local.custom_icons, &remote.custom_icons, tombstones);
    let custom_data = merge_custom_data(&local.custom_data, &remote.custom_data);
    let unknown_elements = merge_xml_elements(&local.unknown_elements, &remote.unknown_elements);

    Meta {
        generator: local.generator.clone(),
        database_name,
        database_name_changed,
        database_description,
        database_description_changed,
        default_user_name,
        default_user_name_changed,
        maintenance_history_days: settings_src.maintenance_history_days,
        color: settings_src.color.clone(),
        master_key_changed: max_opt_time(local.master_key_changed, remote.master_key_changed),
        master_key_change_rec: settings_src.master_key_change_rec,
        master_key_change_force: settings_src.master_key_change_force,
        master_key_change_force_once: settings_src.master_key_change_force_once,
        memory_protection: settings_src.memory_protection.clone(),
        custom_icons,
        recycle_bin_enabled,
        recycle_bin_uuid,
        recycle_bin_changed,
        entry_templates_group,
        entry_templates_group_changed,
        history_max_items: settings_src.history_max_items,
        history_max_size: settings_src.history_max_size,
        last_selected_group,
        last_top_visible_group,
        settings_changed: max_opt_time(local.settings_changed, remote.settings_changed),
        custom_data,
        unknown_elements,
    }
}

fn valid_group_or_nil(uuid: Uuid, surviving_groups: &BTreeSet<Uuid>) -> Uuid {
    if !uuid.is_nil() && surviving_groups.contains(&uuid) {
        uuid
    } else {
        Uuid::nil()
    }
}

fn merge_recycle_bin(
    local: &Meta,
    remote: &Meta,
    surviving_groups: &BTreeSet<Uuid>,
) -> (bool, Uuid, Option<DateTime<Utc>>) {
    let pick_remote = match cmp_opt_time(local.recycle_bin_changed, remote.recycle_bin_changed) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => {
            (
                remote.recycle_bin_uuid.as_bytes(),
                remote.recycle_bin_enabled,
            ) > (local.recycle_bin_uuid.as_bytes(), local.recycle_bin_enabled)
        }
    };
    let (enabled, primary_uuid, changed, fallback_uuid) = if pick_remote {
        (
            remote.recycle_bin_enabled,
            remote.recycle_bin_uuid,
            remote.recycle_bin_changed,
            local.recycle_bin_uuid,
        )
    } else {
        (
            local.recycle_bin_enabled,
            local.recycle_bin_uuid,
            local.recycle_bin_changed,
            remote.recycle_bin_uuid,
        )
    };
    let uuid = if !primary_uuid.is_nil() && surviving_groups.contains(&primary_uuid) {
        primary_uuid
    } else {
        valid_group_or_nil(fallback_uuid, surviving_groups)
    };
    (enabled, uuid, changed)
}

fn merge_templates_group(
    local: &Meta,
    remote: &Meta,
    surviving_groups: &BTreeSet<Uuid>,
) -> (Uuid, Option<DateTime<Utc>>) {
    let pick_remote = match cmp_opt_time(
        local.entry_templates_group_changed,
        remote.entry_templates_group_changed,
    ) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => {
            remote.entry_templates_group.as_bytes() > local.entry_templates_group.as_bytes()
        }
    };
    let (primary_uuid, changed, fallback_uuid) = if pick_remote {
        (
            remote.entry_templates_group,
            remote.entry_templates_group_changed,
            local.entry_templates_group,
        )
    } else {
        (
            local.entry_templates_group,
            local.entry_templates_group_changed,
            remote.entry_templates_group,
        )
    };
    let uuid = if !primary_uuid.is_nil() && surviving_groups.contains(&primary_uuid) {
        primary_uuid
    } else {
        valid_group_or_nil(fallback_uuid, surviving_groups)
    };
    (uuid, changed)
}

fn meta_settings_tiebreak(meta: &Meta) -> (i32, i64, u32, &str, i64, i64) {
    (
        meta.history_max_items,
        meta.history_max_size,
        meta.maintenance_history_days,
        meta.color.as_str(),
        meta.master_key_change_rec,
        meta.master_key_change_force,
    )
}

fn pick_timestamped_string(
    local_val: &str,
    local_time: Option<DateTime<Utc>>,
    remote_val: &str,
    remote_time: Option<DateTime<Utc>>,
) -> (String, Option<DateTime<Utc>>) {
    match cmp_opt_time(local_time, remote_time) {
        Ordering::Less => (remote_val.to_owned(), remote_time),
        Ordering::Greater => (local_val.to_owned(), local_time),
        Ordering::Equal => {
            if remote_val > local_val {
                (remote_val.to_owned(), remote_time)
            } else {
                (local_val.to_owned(), local_time)
            }
        }
    }
}

fn merge_custom_icons(
    local: &[CustomIcon],
    remote: &[CustomIcon],
    tombstones: &mut BTreeMap<Uuid, DeletedObject>,
) -> Vec<CustomIcon> {
    let mut local_map: BTreeMap<Uuid, &CustomIcon> = BTreeMap::new();
    let mut order: Vec<Uuid> = Vec::new();
    for icon in local {
        if local_map.insert(icon.uuid, icon).is_none() {
            order.push(icon.uuid);
        }
    }

    let mut remote_map: BTreeMap<Uuid, &CustomIcon> = BTreeMap::new();
    for icon in remote {
        if remote_map.insert(icon.uuid, icon).is_none() && !local_map.contains_key(&icon.uuid) {
            order.push(icon.uuid);
        }
    }

    let mut out = Vec::new();
    for uuid in order {
        let li = local_map.get(&uuid).copied();
        let ri = remote_map.get(&uuid).copied();
        let latest_mtime = max_opt_time(
            li.and_then(|i| i.last_modification_time),
            ri.and_then(|i| i.last_modification_time),
        );

        if let Some(tomb) = tombstones.get(&uuid) {
            if tombstone_dominates(tomb, latest_mtime) {
                continue;
            }
            tombstones.remove(&uuid);
        }

        match (li, ri) {
            (Some(a), None) => out.push(a.clone()),
            (None, Some(b)) => out.push(b.clone()),
            (Some(a), Some(b)) => {
                let pick_b = match cmp_opt_time(a.last_modification_time, b.last_modification_time)
                {
                    Ordering::Less => true,
                    Ordering::Greater => false,
                    Ordering::Equal => custom_icon_digest(b) > custom_icon_digest(a),
                };
                let mut merged = if pick_b { b.clone() } else { a.clone() };
                merged.unknown_elements =
                    merge_xml_elements(&a.unknown_elements, &b.unknown_elements);
                out.push(merged);
            }
            (None, None) => {}
        }
    }
    out
}

fn merge_custom_data(local: &CustomData, remote: &CustomData) -> CustomData {
    let mut local_map: BTreeMap<&str, &CustomDataItem> = BTreeMap::new();
    let mut order: Vec<&str> = Vec::new();
    for item in &local.items {
        if local_map.insert(item.key.as_str(), item).is_none() {
            order.push(item.key.as_str());
        }
    }

    let mut remote_map: BTreeMap<&str, &CustomDataItem> = BTreeMap::new();
    for item in &remote.items {
        if remote_map.insert(item.key.as_str(), item).is_none()
            && !local_map.contains_key(item.key.as_str())
        {
            order.push(item.key.as_str());
        }
    }

    let mut items = Vec::with_capacity(order.len());
    for key in order {
        match (local_map.get(key).copied(), remote_map.get(key).copied()) {
            (Some(a), None) => items.push(a.clone()),
            (None, Some(b)) => items.push(b.clone()),
            (Some(a), Some(b)) => {
                let pick_b = match cmp_opt_time(a.last_modification_time, b.last_modification_time)
                {
                    Ordering::Less => true,
                    Ordering::Greater => false,
                    Ordering::Equal => custom_data_item_digest(b) > custom_data_item_digest(a),
                };
                let mut merged = if pick_b { b.clone() } else { a.clone() };
                merged.unknown_elements =
                    merge_xml_elements(&a.unknown_elements, &b.unknown_elements);
                items.push(merged);
            }
            (None, None) => {}
        }
    }

    CustomData {
        items,
        unknown_elements: merge_xml_elements(&local.unknown_elements, &remote.unknown_elements),
    }
}

fn merge_config(local: &DatabaseConfig, remote: &DatabaseConfig) -> DatabaseConfig {
    let mut config = local.clone();
    // Always target KDBX 4.1 on merged output (matching `merged_format_version()`).
    config.version = FormatVersion::V4_1;

    config.public_custom_data = match (&local.public_custom_data, &remote.public_custom_data) {
        (Some(l), Some(r)) => {
            let mut merged = VariantDictionary::new();
            for (k, v) in l.entries() {
                merged.set(k.clone(), v.clone());
            }
            for (k, v) in r.entries() {
                if merged.get(k).is_none() {
                    merged.set(k.clone(), v.clone());
                }
            }
            Some(merged)
        }
        (Some(l), None) => Some(l.clone()),
        (None, Some(r)) => Some(r.clone()),
        (None, None) => None,
    };

    config.unknown_outer_fields =
        merge_unknown_header_fields(&local.unknown_outer_fields, &remote.unknown_outer_fields);
    config.unknown_inner_fields =
        merge_unknown_header_fields(&local.unknown_inner_fields, &remote.unknown_inner_fields);
    config
}

fn merge_unknown_header_fields(
    local: &[UnknownHeaderField],
    remote: &[UnknownHeaderField],
) -> Vec<UnknownHeaderField> {
    let mut out = local.to_vec();
    for field in remote {
        if !out.contains(field) {
            out.push(field.clone());
        }
    }
    out
}

fn merge_xml_elements(local: &[XmlElement], remote: &[XmlElement]) -> Vec<XmlElement> {
    let mut out = local.to_vec();
    for elem in remote {
        if !out.contains(elem) {
            out.push(elem.clone());
        }
    }
    out
}

fn merge_times(local: &Times, remote: &Times, pick_remote: bool) -> Times {
    let primary = if pick_remote { remote } else { local };
    Times {
        creation_time: min_opt_time(local.creation_time, remote.creation_time),
        last_modification_time: primary.last_modification_time,
        last_access_time: max_opt_time(local.last_access_time, remote.last_access_time),
        expiry_time: primary.expiry_time,
        expires: primary.expires,
        usage_count: local.usage_count.max(remote.usage_count),
        location_changed: max_opt_time(local.location_changed, remote.location_changed),
        unknown_elements: merge_xml_elements(&local.unknown_elements, &remote.unknown_elements),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_parent_move(
    local_parent: Uuid,
    local_loc_time: Option<DateTime<Utc>>,
    local_mtime: Option<DateTime<Utc>>,
    local_prev_parent: Option<Uuid>,
    remote_parent: Uuid,
    remote_loc_time: Option<DateTime<Utc>>,
    remote_mtime: Option<DateTime<Utc>>,
    remote_prev_parent: Option<Uuid>,
) -> (Uuid, ParentSource, Option<DateTime<Utc>>, Option<Uuid>) {
    let pick_remote = match cmp_opt_time(local_loc_time, remote_loc_time) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => {
            if local_parent == remote_parent {
                false
            } else {
                match cmp_opt_time(local_mtime, remote_mtime) {
                    Ordering::Less => true,
                    Ordering::Greater => false,
                    Ordering::Equal => remote_parent.as_bytes() > local_parent.as_bytes(),
                }
            }
        }
    };

    if pick_remote {
        (
            remote_parent,
            ParentSource::Remote,
            remote_loc_time,
            remote_prev_parent,
        )
    } else {
        (
            local_parent,
            ParentSource::Local,
            local_loc_time,
            local_prev_parent,
        )
    }
}

fn cmp_opt_time(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Ordering {
    match (a, b) {
        (Some(ta), Some(tb)) => ta.cmp(&tb),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
    }
}

fn max_opt_time(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(ta), Some(tb)) => Some(ta.max(tb)),
        (Some(t), None) | (None, Some(t)) => Some(t),
        (None, None) => None,
    }
}

fn min_opt_time(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(ta), Some(tb)) => Some(ta.min(tb)),
        (Some(t), None) | (None, Some(t)) => Some(t),
        (None, None) => None,
    }
}
