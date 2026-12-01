//! Revision-cached projections built only on a vault worker.
use crate::state::{EntryFilter, UiVaultSnapshot, build_entry_detail, flatten_groups};
use mykeepass_core::{SearchOptions, VaultError, VaultService};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Default)]
pub(crate) struct ProjectionCache {
    snapshot: Option<UiVaultSnapshot>,
    key: Option<ProjectionRequest>,
}
#[derive(Clone)]
pub(crate) struct ProjectionRequest {
    pub group: Option<Uuid>,
    pub selected: Option<Uuid>,
    pub query: String,
    pub filter: EntryFilter,
    pub initial: bool,
}
impl ProjectionRequest {
    pub(crate) fn initial() -> Self {
        Self {
            group: None,
            selected: None,
            query: String::new(),
            filter: EntryFilter::All,
            initial: true,
        }
    }
    fn search_options(&self, recycle_bin_uuid: Option<Uuid>) -> SearchOptions {
        let is_selected_recycle_bin = recycle_bin_uuid.is_some() && self.group == recycle_bin_uuid;

        match self.filter {
            EntryFilter::All => {
                if !self.query.trim().is_empty() {
                    SearchOptions {
                        scope_group: None,
                        include_recycle_bin: false,
                        ..SearchOptions::default()
                    }
                } else if is_selected_recycle_bin {
                    SearchOptions {
                        scope_group: recycle_bin_uuid,
                        include_recycle_bin: true,
                        include_unsearchable_groups: true,
                        ..SearchOptions::default()
                    }
                } else {
                    SearchOptions {
                        scope_group: self.group,
                        include_recycle_bin: false,
                        ..SearchOptions::default()
                    }
                }
            }
            EntryFilter::Passkeys => SearchOptions {
                only_passkeys: true,
                ..SearchOptions::default()
            },
            EntryFilter::Attachments => SearchOptions {
                only_with_attachments: true,
                ..SearchOptions::default()
            },
            EntryFilter::RecycleBin => SearchOptions {
                scope_group: recycle_bin_uuid,
                include_recycle_bin: true,
                include_unsearchable_groups: true,
                ..SearchOptions::default()
            },
        }
    }
    pub(crate) fn build(
        &self,
        guard: &VaultService,
        cache: &mut ProjectionCache,
    ) -> Result<UiVaultSnapshot, VaultError> {
        let db = guard.database()?;
        let revision = guard.revision().ok_or(mykeepass_core::VaultError::Locked)?;
        let cached = cache
            .snapshot
            .as_ref()
            .filter(|snapshot| snapshot.revision == revision);

        let recycle_bin_uuid = if db.meta.recycle_bin_enabled && !db.meta.recycle_bin_uuid.is_nil()
        {
            Some(db.meta.recycle_bin_uuid)
        } else {
            None
        };

        let groups = if let Some(cached) = cached {
            cached.groups.clone()
        } else {
            let mut groups = Vec::new();
            flatten_groups(&db.root, 0, true, recycle_bin_uuid, &mut groups);
            Arc::new(groups)
        };

        let search_options = self.search_options(recycle_bin_uuid);

        let entries = if cache.key.as_ref().is_some_and(|key| {
            key.query == self.query && key.group == self.group && key.filter == self.filter
        }) && let Some(cached) = cached
        {
            cached.entries.clone()
        } else {
            Arc::new(
                if self.filter == EntryFilter::RecycleBin && recycle_bin_uuid.is_none() {
                    Vec::new()
                } else {
                    guard.search(&self.query, &search_options)?
                },
            )
        };
        let selected = if self.initial {
            entries.first().map(|hit| hit.entry_uuid)
        } else {
            self.selected
        };
        let selected_entry = selected.and_then(|uuid| {
            cached
                .and_then(|cached| cached.selected_entry.as_ref())
                .filter(|entry| entry.uuid == uuid)
                .cloned()
                .or_else(|| build_entry_detail(db, uuid).map(Arc::new))
        });
        let (total_entry_count, passkey_count, attachment_count) = if let Some(cached) = cached {
            (
                cached.total_entry_count,
                cached.passkey_count,
                cached.attachment_count,
            )
        } else {
            let all = guard.search("", &SearchOptions::default())?;
            (
                all.len(),
                all.iter().filter(|hit| hit.has_passkey).count(),
                all.iter().filter(|hit| hit.attachment_count > 0).count(),
            )
        };

        let name = if db.meta.database_name.trim().is_empty() {
            db.root.name.clone()
        } else {
            db.meta.database_name.clone()
        };

        let group_index = cached.map_or_else(
            || {
                Arc::new(
                    groups
                        .iter()
                        .enumerate()
                        .map(|(index, group)| (group.uuid, index))
                        .collect(),
                )
            },
            |snapshot| snapshot.group_index.clone(),
        );
        let snapshot = UiVaultSnapshot {
            group_index,
            name,
            path: guard.path().map(Path::to_path_buf),
            format_version: db.config.version,
            dirty: guard.is_dirty(),
            revision: guard.revision().unwrap_or(0),
            database_hash_hex: guard.database_hash_hex().unwrap_or_default(),
            root_uuid: db.root.uuid,
            recycle_bin_uuid,
            recycle_bin_count: recycle_bin_uuid
                .and_then(|uuid| groups.iter().find(|group| group.uuid == uuid))
                .map_or(0, |group| group.total_entries),
            groups,
            entries,
            selected_entry,
            total_entry_count,
            passkey_count,
            attachment_count,
        };
        cache.snapshot = Some(snapshot.clone());
        cache.key = Some(self.clone());
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mykeepass_core::MasterCredentials;
    use mykeepass_kdbx::{DatabaseConfig, Entry, FIELD_TITLE};
    #[test]
    fn large_vault_projections_reuse_revision_data_and_invalidate_on_mutation()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut vault = VaultService::new();
        vault.create_with_config(
            "Synthetic",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::new(),
        );
        let root = vault.database()?.root.uuid;
        for index in 0..10_000 {
            let mut entry = Entry::new();
            entry.set_plain_field(FIELD_TITLE, format!("Item {index:05}"));
            vault.add_entry(root, entry)?;
        }
        let mut cache = ProjectionCache::default();
        let request = ProjectionRequest::initial();
        let start = std::time::Instant::now();
        let first = request.build(&vault, &mut cache)?;
        let cold = start.elapsed();
        let start = std::time::Instant::now();
        let second = request.build(&vault, &mut cache)?;
        let cached = start.elapsed();
        assert_eq!(first.total_entry_count, 10_000);
        assert_eq!(first.groups[0].total_entries, 10_000);
        assert!(Arc::ptr_eq(&first.entries, &second.entries));
        assert!(Arc::ptr_eq(&first.groups, &second.groups));
        assert!(Arc::ptr_eq(
            first
                .selected_entry
                .as_ref()
                .ok_or("missing selected entry")?,
            second
                .selected_entry
                .as_ref()
                .ok_or("missing selected entry")?
        ));
        let mut search = request;
        search.query = "Item 09999".into();
        let filtered = search.build(&vault, &mut cache)?;
        assert_eq!(filtered.entries.len(), 1);
        assert!(Arc::ptr_eq(&first.groups, &filtered.groups));
        vault.create_group(root, "New group")?;
        let changed = search.build(&vault, &mut cache)?;
        assert!(!Arc::ptr_eq(&first.groups, &changed.groups));
        assert!(changed.groups.iter().any(|group| group.name == "New group"));
        let window =
            crate::view::workspace::entry_window(first.entries.len(), 68.0 * 9_995.0, 800.0);
        assert!(window.contains(&9_999));
        assert!(window.len() <= 20);
        eprintln!(
            "10,000-entry projection: cold={cold:?}, cached={cached:?}; bottom viewport rows={}",
            window.len()
        );
        Ok(())
    }
}
