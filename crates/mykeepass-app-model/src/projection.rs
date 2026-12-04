//! Revision-cached vault projections built only on worker threads.
//!
//! List rows contain non-secret metadata only; passwords and passkey private
//! keys never enter list or search models. Passkey private keys are also
//! excluded from detail/custom-field views even when imported XML omits
//! `Protected="True"`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use mykeepass_core::{
    PASSKEY_ATTRIBUTE_PREFIX, SearchHit, SearchOptions, VaultError, VaultService,
};
use mykeepass_kdbx::{
    Database, Entry, EntryValue, FIELD_NOTES, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL,
    FIELD_USERNAME, FormatVersion, Group,
};
use secrecy::SecretString;
use uuid::Uuid;

/// Maximum entry rows returned per bounded page update to the UI.
pub const ENTRY_PAGE_SIZE: usize = 200;

/// Active quick filter for the entry list pane.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum EntryFilter {
    /// Show entries matching the selected group (or global search query).
    #[default]
    All,
    /// Show only entries storing WebAuthn passkeys (`KPEX_PASSKEY_*`).
    Passkeys,
    /// Show only entries with `<Binaries>` file attachments.
    Attachments,
    /// Include / view Recycle Bin entries.
    RecycleBin,
}

impl EntryFilter {
    /// Converts a UI filter index (`0..=3`) into an [`EntryFilter`].
    #[must_use]
    pub const fn from_index(index: i32) -> Self {
        match index {
            1 => Self::Passkeys,
            2 => Self::Attachments,
            3 => Self::RecycleBin,
            _ => Self::All,
        }
    }

    /// Converts this filter into a stable UI index (`0..=3`).
    #[must_use]
    pub const fn to_index(self) -> i32 {
        match self {
            Self::All => 0,
            Self::Passkeys => 1,
            Self::Attachments => 2,
            Self::RecycleBin => 3,
        }
    }
}

/// Flattened group tree row for the sidebar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupNodeView {
    /// Group UUID.
    pub uuid: Uuid,
    /// Display name.
    pub name: String,
    /// Nesting depth (`0` for root).
    pub depth: usize,
    /// Number of direct entries in this group.
    pub direct_entries: usize,
    /// Total entries in this group and its non-recycle-bin subgroups.
    pub total_entries: usize,
    /// `true` if this is the Recycle Bin group.
    pub is_recycle_bin: bool,
    /// Whether this group is the Recycle Bin or inside it.
    pub in_recycle_bin: bool,
    /// `true` if this is the database root group.
    pub is_root: bool,
}

/// Non-secret summary row for the virtualized entry list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRowView {
    /// Entry UUID.
    pub uuid: Uuid,
    /// Entry title.
    pub title: String,
    /// Entry username.
    pub username: String,
    /// Entry URL.
    pub url: String,
    /// Human-readable group path.
    pub group_path: String,
    /// Whether this entry stores a WebAuthn passkey.
    pub has_passkey: bool,
    /// Number of attached binaries.
    pub attachment_count: usize,
}

impl From<&SearchHit> for EntryRowView {
    fn from(hit: &SearchHit) -> Self {
        Self {
            uuid: hit.entry_uuid,
            title: hit.title.clone(),
            username: hit.username.clone(),
            url: hit.url.clone(),
            group_path: hit.group_path.clone(),
            has_passkey: hit.has_passkey,
            attachment_count: hit.attachment_count,
        }
    }
}

/// Summary row for a `<Binaries>` attachment on the selected entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentView {
    /// Attachment filename / key.
    pub name: String,
    /// Size in bytes.
    pub size_bytes: usize,
    /// Whether the blob is marked protected.
    pub protected: bool,
}

/// Non-secret summary of `KPEX_PASSKEY_*` attributes when present on an entry.
/// Never includes `KPEX_PASSKEY_PRIVATE_KEY_PEM`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeySummary {
    /// Relying party ID (e.g. `github.com`).
    pub relying_party: String,
    /// Passkey username / display name.
    pub username: String,
    /// Shortened credential ID preview.
    pub credential_id_preview: String,
}

/// Custom (non-standard, non-passkey) string field displayed in the inspector.
#[derive(Debug, Clone)]
pub struct CustomFieldView {
    /// Field name.
    pub key: String,
    /// Field value (wrapped in [`SecretString`] so logs redact it).
    pub value: SecretString,
    /// Whether the field is marked `Protected="True"`.
    pub protected: bool,
}

/// Summary of an `<Entry><History>` snapshot for history inspection & restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryItemView {
    /// Index in `entry.history`.
    pub index: usize,
    /// Timestamp of the snapshot's last modification.
    pub modified_at: Option<DateTime<Utc>>,
    /// Snapshot title.
    pub title: String,
    /// Snapshot username.
    pub username: String,
    /// Snapshot URL.
    pub url: String,
    /// Whether the password in this snapshot differs from the active entry password.
    pub password_differs: bool,
    /// Number of attachments in this snapshot.
    pub attachment_count: usize,
}

/// Detailed view model of the currently selected entry for the inspector pane.
#[derive(Debug, Clone)]
pub struct EntryDetailView {
    /// Entry UUID.
    pub uuid: Uuid,
    /// Parent group UUID.
    pub group_uuid: Uuid,
    /// Human-readable group path.
    pub group_path: String,
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
    /// Password (kept in [`SecretString`]; revealed only on explicit user action).
    pub password: SecretString,
    /// URL.
    pub url: String,
    /// Notes.
    pub notes: String,
    /// Tags.
    pub tags: String,
    /// Created timestamp.
    pub created_at: Option<DateTime<Utc>>,
    /// Modified timestamp.
    pub modified_at: Option<DateTime<Utc>>,
    /// Optional WebAuthn passkey summary (never includes private key material).
    pub passkey: Option<PasskeySummary>,
    /// Custom string fields (excluding standard and `KPEX_PASSKEY_*` fields).
    pub custom_fields: Vec<CustomFieldView>,
    /// Attached binary files.
    pub attachments: Vec<AttachmentView>,
    /// Entry history snapshots.
    pub history: Vec<HistoryItemView>,
}

/// Full cached projection for an unlocked vault revision.
#[derive(Debug, Clone)]
pub struct VaultSnapshot {
    /// Vault database name.
    pub name: String,
    /// Private working path (never displayed directly in the UI).
    pub path: Option<PathBuf>,
    /// KDBX format version.
    pub format_version: FormatVersion,
    /// Unsaved changes indicator.
    pub dirty: bool,
    /// Monotonic local revision counter.
    pub revision: u64,
    /// Canonical database hash hex.
    pub database_hash_hex: String,
    /// Root group UUID.
    pub root_uuid: Uuid,
    /// Optional Recycle Bin UUID.
    pub recycle_bin_uuid: Option<Uuid>,
    /// Flattened group tree for the sidebar.
    pub groups: Arc<Vec<GroupNodeView>>,
    /// Group lookup index built with the revision projection.
    pub group_index: Arc<HashMap<Uuid, usize>>,
    /// Filtered & ranked entry hits (cached in Rust; only one bounded page is sent to the view).
    pub entries: Arc<Vec<SearchHit>>,
    /// Detailed view model for the selected entry.
    pub selected_entry: Option<Arc<EntryDetailView>>,
    /// Total non-recycle-bin entry count.
    pub total_entry_count: usize,
    /// Total passkey entry count.
    pub passkey_count: usize,
    /// Total entries with attachments.
    pub attachment_count: usize,
    /// Cached recycle-bin subtree entry count.
    pub recycle_bin_count: usize,
}

/// Bounded page of workspace state delivered to the UI event loop.
#[derive(Debug, Clone)]
pub struct WorkspacePage {
    /// Vault display name.
    pub vault_name: String,
    /// KDBX format version label (e.g. `KDBX 4.1`).
    pub format_label: String,
    /// Whether the vault is legacy KDBX 3.1.
    pub is_legacy_v3: bool,
    /// Whether there are unsaved changes.
    pub dirty: bool,
    /// Monotonic vault revision.
    pub revision: u64,
    /// Active group filter.
    pub active_group: Option<Uuid>,
    /// Active quick filter.
    pub filter: EntryFilter,
    /// Active search query.
    pub query: String,
    /// Flattened group tree.
    pub groups: Arc<Vec<GroupNodeView>>,
    /// Group UUID to flattened row index, built and cached on the worker.
    pub group_index: Arc<HashMap<Uuid, usize>>,
    /// Total matching entries for the current query/filter.
    pub total_matching: usize,
    /// Zero-based page index.
    pub page: usize,
    /// Total pages (at least 1).
    pub pages: usize,
    /// Bounded slice (at most [`ENTRY_PAGE_SIZE`]) of non-secret entry rows.
    pub entries: Vec<EntryRowView>,
    /// Shared non-secret ranked search hits for virtualized continuous list scrolling.
    pub all_hits: Arc<Vec<SearchHit>>,
    /// Selected entry detail, if any.
    pub selected_entry: Option<Arc<EntryDetailView>>,
    /// Total non-recycle-bin entry count.
    pub total_entry_count: usize,
    /// Total passkey entry count.
    pub passkey_count: usize,
    /// Total attachment entry count.
    pub attachment_count: usize,
    /// Total recycle bin entry count.
    pub recycle_bin_count: usize,
}

/// Revision-keyed projection cache owned by the controller's worker.
#[derive(Default)]
pub struct ProjectionCache {
    snapshot: Option<VaultSnapshot>,
    key: Option<ProjectionRequest>,
}

/// Parameters for building a vault projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionRequest {
    /// Optional group scope.
    pub group: Option<Uuid>,
    /// Currently selected entry UUID.
    pub selected: Option<Uuid>,
    /// Search query string.
    pub query: String,
    /// Quick filter.
    pub filter: EntryFilter,
    /// Zero-based entry page.
    pub page: usize,
    /// Whether to auto-select the first matching entry.
    pub initial: bool,
}

impl ProjectionRequest {
    /// Default initial projection on vault open.
    #[must_use]
    pub const fn initial() -> Self {
        Self {
            group: None,
            selected: None,
            query: String::new(),
            filter: EntryFilter::All,
            page: 0,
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

    /// Builds or reuses the revision-cached [`VaultSnapshot`] and returns a
    /// bounded [`WorkspacePage`] containing at most [`ENTRY_PAGE_SIZE`] rows.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked.
    pub fn build_page(
        &self,
        guard: &VaultService,
        cache: &mut ProjectionCache,
    ) -> Result<WorkspacePage, VaultError> {
        let snapshot = self.build_snapshot(guard, cache)?;
        let total_matching = snapshot.entries.len();
        let pages = total_matching.div_ceil(ENTRY_PAGE_SIZE).max(1);
        let page = self.page.min(pages - 1);
        let entries = snapshot
            .entries
            .iter()
            .skip(page * ENTRY_PAGE_SIZE)
            .take(ENTRY_PAGE_SIZE)
            .map(EntryRowView::from)
            .collect();

        let (format_label, is_legacy_v3) = match snapshot.format_version {
            FormatVersion::V3_1 => ("KDBX 3.1".into(), true),
            FormatVersion::V4_0 => ("KDBX 4.0".into(), false),
            FormatVersion::V4_1 => ("KDBX 4.1".into(), false),
        };

        Ok(WorkspacePage {
            vault_name: snapshot.name,
            format_label,
            is_legacy_v3,
            dirty: snapshot.dirty,
            revision: snapshot.revision,
            active_group: self.group,
            filter: self.filter,
            query: self.query.clone(),
            groups: snapshot.groups,
            group_index: snapshot.group_index,
            total_matching,
            page,
            pages,
            entries,
            all_hits: snapshot.entries,
            selected_entry: snapshot.selected_entry,
            total_entry_count: snapshot.total_entry_count,
            passkey_count: snapshot.passkey_count,
            attachment_count: snapshot.attachment_count,
            recycle_bin_count: snapshot.recycle_bin_count,
        })
    }

    /// Builds or reuses the full revision-cached [`VaultSnapshot`].
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked.
    pub fn build_snapshot(
        &self,
        guard: &VaultService,
        cache: &mut ProjectionCache,
    ) -> Result<VaultSnapshot, VaultError> {
        let db = guard.database()?;
        let revision = guard.revision().ok_or(VaultError::Locked)?;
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
            Arc::clone(&cached.groups)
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
            Arc::clone(&cached.entries)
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
            |snapshot| Arc::clone(&snapshot.group_index),
        );

        let snapshot = VaultSnapshot {
            group_index,
            name,
            path: guard.path().map(Path::to_path_buf),
            format_version: db.config.version,
            dirty: guard.is_dirty(),
            revision,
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

/// Flattens a group subtree into sidebar display order in one traversal.
pub fn flatten_groups(
    group: &Group,
    depth: usize,
    is_root: bool,
    recycle_bin_uuid: Option<Uuid>,
    out: &mut Vec<GroupNodeView>,
) {
    flatten_group_subtree(group, depth, is_root, recycle_bin_uuid, false, out);
}

fn flatten_group_subtree(
    group: &Group,
    depth: usize,
    is_root: bool,
    recycle_bin_uuid: Option<Uuid>,
    parent_in_bin: bool,
    out: &mut Vec<GroupNodeView>,
) {
    let index = out.len();
    let is_recycle_bin = recycle_bin_uuid == Some(group.uuid);
    let inside_bin = parent_in_bin || is_recycle_bin;
    out.push(GroupNodeView {
        uuid: group.uuid,
        name: group.name.clone(),
        depth,
        direct_entries: group.entries.len(),
        total_entries: group.entries.len(),
        is_recycle_bin,
        in_recycle_bin: inside_bin,
        is_root,
    });
    let mut total = group.entries.len();
    for sub in &group.groups {
        let child_index = out.len();
        flatten_group_subtree(sub, depth + 1, false, recycle_bin_uuid, inside_bin, out);
        if !out[child_index].is_recycle_bin {
            total += out[child_index].total_entries;
        }
    }
    out[index].total_entries = total;
}

fn find_entry_with_path<'a>(
    group: &'a Group,
    entry_uuid: Uuid,
    segments: &mut Vec<String>,
) -> Option<(&'a Entry, Uuid, String)> {
    segments.push(group.name.clone());
    if let Some(entry) = group.entries.iter().find(|e| e.uuid == entry_uuid) {
        let path = segments.join(" / ");
        segments.pop();
        return Some((entry, group.uuid, path));
    }
    for sub in &group.groups {
        if let Some(found) = find_entry_with_path(sub, entry_uuid, segments) {
            segments.pop();
            return Some(found);
        }
    }
    segments.pop();
    None
}

/// Builds a detailed inspector view for `entry_uuid`, keeping passkey private
/// keys out of all presentation/custom-field surfaces even when imported XML
/// marks them plain.
#[must_use]
pub fn build_entry_detail(db: &Database, entry_uuid: Uuid) -> Option<EntryDetailView> {
    let mut segments = Vec::new();
    let (entry, group_uuid, group_path) =
        find_entry_with_path(&db.root, entry_uuid, &mut segments)?;

    let active_password = entry.password().unwrap_or_default();

    let passkey = if entry.has_passkey() {
        let rp = entry
            .get_field("KPEX_PASSKEY_RELYING_PARTY")
            .map_or("Unknown RP", EntryValue::expose)
            .to_owned();
        let user = entry
            .get_field("KPEX_PASSKEY_USERNAME")
            .map_or_else(|| entry.username().unwrap_or_default(), EntryValue::expose)
            .to_owned();
        let cred_raw = entry
            .get_field("KPEX_PASSKEY_CREDENTIAL_ID")
            .map_or("", EntryValue::expose);
        let preview = if cred_raw.chars().count() > 24 {
            let short: String = cred_raw.chars().take(24).collect();
            format!("{short}...")
        } else {
            cred_raw.to_owned()
        };
        Some(PasskeySummary {
            relying_party: rp,
            username: user,
            credential_id_preview: preview,
        })
    } else {
        None
    };

    // Exclude standard fields and ALL `KPEX_PASSKEY_*` fields (including
    // `KPEX_PASSKEY_PRIVATE_KEY_PEM` even if imported XML marked it plain).
    let custom_fields = entry
        .strings
        .iter()
        .filter(|f| {
            !matches!(
                f.key.as_str(),
                FIELD_TITLE | FIELD_USERNAME | FIELD_PASSWORD | FIELD_URL | FIELD_NOTES
            ) && !f.key.starts_with(PASSKEY_ATTRIBUTE_PREFIX)
        })
        .map(|f| CustomFieldView {
            key: f.key.clone(),
            value: SecretString::from(f.value.expose().to_owned()),
            protected: f.value.is_protected(),
        })
        .collect();

    let attachments = entry
        .binaries
        .iter()
        .map(|b| {
            let (size_bytes, protected) = db
                .binaries
                .get(b.ref_id)
                .map_or((0, false), |blob| (blob.data.len(), blob.protected));
            AttachmentView {
                name: b.key.clone(),
                size_bytes,
                protected,
            }
        })
        .collect();

    let history = entry
        .history
        .iter()
        .enumerate()
        .map(|(index, snap)| HistoryItemView {
            index,
            modified_at: snap.times.last_modification_time,
            title: snap.title().unwrap_or_default().to_owned(),
            username: snap.username().unwrap_or_default().to_owned(),
            url: snap.url().unwrap_or_default().to_owned(),
            password_differs: snap.password().unwrap_or_default() != active_password,
            attachment_count: snap.binaries.len(),
        })
        .collect();

    Some(EntryDetailView {
        uuid: entry.uuid,
        group_uuid,
        group_path,
        title: entry.title().unwrap_or_default().to_owned(),
        username: entry.username().unwrap_or_default().to_owned(),
        password: SecretString::from(active_password.to_owned()),
        url: entry.url().unwrap_or_default().to_owned(),
        notes: entry.notes().unwrap_or_default().to_owned(),
        tags: entry.tags.clone(),
        created_at: entry.times.creation_time,
        modified_at: entry.times.last_modification_time,
        passkey,
        custom_fields,
        attachments,
        history,
    })
}
