//! Fast, relevance-ranked vault search honoring KDBX `EnableSearching` inheritance.

use chrono::Utc;
use mykeepass_kdbx::{
    Database, Entry, FIELD_NOTES, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL, FIELD_USERNAME, Group,
};
use uuid::Uuid;

/// Filtering options for [`search_database`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchOptions {
    /// Optional group UUID to restrict search to (includes nested subgroups).
    pub scope_group: Option<Uuid>,
    /// Whether to include entries inside the Recycle Bin (default `false`).
    pub include_recycle_bin: bool,
    /// Whether to include groups whose effective `EnableSearching` is `false` (default `false`).
    pub include_unsearchable_groups: bool,
    /// Whether to include expired entries (default `true`).
    pub include_expired: bool,
    /// Whether to also match against `Protected="True"` string fields (default `false`).
    pub search_protected_fields: bool,
    /// When `true`, return only entries containing `KPEX_PASSKEY_*` attributes.
    pub only_passkeys: bool,
    /// When `true`, return only entries with at least one binary attachment.
    pub only_with_attachments: bool,
    /// Optional tag filter (case-insensitive exact tag match).
    pub required_tag: Option<String>,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            scope_group: None,
            include_recycle_bin: false,
            include_unsearchable_groups: false,
            include_expired: true,
            search_protected_fields: false,
            only_passkeys: false,
            only_with_attachments: false,
            required_tag: None,
        }
    }
}

/// A matched entry returned by [`search_database`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    /// UUID of the matching entry.
    pub entry_uuid: Uuid,
    /// UUID of the parent group containing this entry.
    pub group_uuid: Uuid,
    /// Human-readable group path (e.g. `Root / Work`).
    pub group_path: String,
    /// Entry title (empty string if absent).
    pub title: String,
    /// Entry username (empty string if absent).
    pub username: String,
    /// Entry URL (empty string if absent).
    pub url: String,
    /// Whether the entry stores a passkey (`KPEX_PASSKEY_*`).
    pub has_passkey: bool,
    /// Number of binary attachments on this entry.
    pub attachment_count: usize,
    /// Higher score indicates a stronger relevance match.
    pub score: u32,
}

/// Searches `db` for entries matching all whitespace-separated tokens in `query`.
///
/// Results are sorted by descending relevance score, then alphabetically by title.
#[must_use]
pub fn search_database(db: &Database, query: &str, options: &SearchOptions) -> Vec<SearchHit> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(str::to_lowercase)
        .filter(|t| !t.is_empty())
        .collect();

    let recycle_bin_uuid = if db.meta.recycle_bin_enabled && !db.meta.recycle_bin_uuid.is_nil() {
        Some(db.meta.recycle_bin_uuid)
    } else {
        None
    };

    let now = Utc::now();
    let mut hits = Vec::new();
    let mut path_segments = Vec::new();

    if let Some(scope_uuid) = options.scope_group {
        if let Some(group) = db.find_group(scope_uuid) {
            visit_group(
                group,
                true,
                recycle_bin_uuid,
                &tokens,
                options,
                now,
                &mut path_segments,
                &mut hits,
            );
        }
    } else {
        visit_group(
            &db.root,
            true,
            recycle_bin_uuid,
            &tokens,
            options,
            now,
            &mut path_segments,
            &mut hits,
        );
    }

    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            .then_with(|| a.entry_uuid.cmp(&b.entry_uuid))
    });
    hits
}

#[allow(clippy::too_many_arguments)]
fn visit_group(
    group: &Group,
    inherited_searchable: bool,
    recycle_bin_uuid: Option<Uuid>,
    tokens: &[String],
    options: &SearchOptions,
    now: chrono::DateTime<Utc>,
    path_segments: &mut Vec<String>,
    hits: &mut Vec<SearchHit>,
) {
    let is_recycle_bin = recycle_bin_uuid == Some(group.uuid);
    if is_recycle_bin && !options.include_recycle_bin {
        return;
    }

    let effective_searchable = if is_recycle_bin && options.include_recycle_bin {
        true
    } else {
        group.enable_searching.unwrap_or(inherited_searchable)
    };
    if !options.include_unsearchable_groups && !effective_searchable {
        return;
    }

    path_segments.push(group.name.clone());
    let group_path = path_segments.join(" / ");
    let group_name_lower = group.name.to_lowercase();

    for entry in &group.entries {
        if let Some(score) = score_entry(entry, &group_name_lower, tokens, options, now) {
            hits.push(SearchHit {
                entry_uuid: entry.uuid,
                group_uuid: group.uuid,
                group_path: group_path.clone(),
                title: entry.title().unwrap_or_default().to_owned(),
                username: entry.username().unwrap_or_default().to_owned(),
                url: entry.url().unwrap_or_default().to_owned(),
                has_passkey: entry.has_passkey(),
                attachment_count: entry.binaries.len(),
                score,
            });
        }
    }

    for sub in &group.groups {
        visit_group(
            sub,
            effective_searchable,
            recycle_bin_uuid,
            tokens,
            options,
            now,
            path_segments,
            hits,
        );
    }

    path_segments.pop();
}

fn score_entry(
    entry: &Entry,
    group_name_lower: &str,
    tokens: &[String],
    options: &SearchOptions,
    now: chrono::DateTime<Utc>,
) -> Option<u32> {
    if !options.include_expired
        && entry.times.expires
        && entry.times.expiry_time.is_some_and(|exp| exp <= now)
    {
        return None;
    }

    if options.only_passkeys && !entry.has_passkey() {
        return None;
    }

    if options.only_with_attachments && entry.binaries.is_empty() {
        return None;
    }

    if let Some(req_tag) = &options.required_tag {
        let req_lower = req_tag.trim().to_lowercase();
        let has_tag = entry
            .tags
            .split([',', ';'])
            .any(|t| t.trim().to_lowercase() == req_lower);
        if !has_tag {
            return None;
        }
    }

    if tokens.is_empty() {
        return Some(1);
    }

    let searchable = |key| {
        entry
            .get_field(key)
            .filter(|value| options.search_protected_fields || !value.is_protected())
            .map_or_else(String::new, |value| value.expose().to_lowercase())
    };
    let title = searchable(FIELD_TITLE);
    let username = searchable(FIELD_USERNAME);
    let url = searchable(FIELD_URL);
    let notes = searchable(FIELD_NOTES);
    let tags = entry.tags.to_lowercase();

    let mut total_score = 0u32;

    for token in tokens {
        let mut token_score = 0u32;

        if title == *token {
            token_score = token_score.max(100);
        } else if title.starts_with(token.as_str()) {
            token_score = token_score.max(80);
        } else if title.contains(token.as_str()) {
            token_score = token_score.max(60);
        }

        if username.contains(token.as_str()) {
            token_score = token_score.max(45);
        }
        if url.contains(token.as_str()) {
            token_score = token_score.max(45);
        }
        if tags.contains(token.as_str()) {
            token_score = token_score.max(35);
        }
        if notes.contains(token.as_str()) {
            token_score = token_score.max(20);
        }
        if group_name_lower.contains(token.as_str()) {
            token_score = token_score.max(15);
        }

        // Check custom string fields and attachment names.
        if token_score == 0 {
            for field in &entry.strings {
                if matches!(
                    field.key.as_str(),
                    FIELD_TITLE | FIELD_USERNAME | FIELD_URL | FIELD_NOTES
                ) {
                    continue;
                }
                // Password/private-key values remain sensitive even if an
                // imported vault did not mark their XML value protected.
                if !options.search_protected_fields
                    && (field.value.is_protected()
                        || field.key == FIELD_PASSWORD
                        || field.key.starts_with("KPEX_PASSKEY_PRIVATE_"))
                {
                    continue;
                }
                if field.key.to_lowercase().contains(token.as_str())
                    || field.value.expose().to_lowercase().contains(token.as_str())
                {
                    token_score = token_score.max(25);
                    break;
                }
            }
        }

        if token_score == 0
            && entry
                .binaries
                .iter()
                .any(|b| b.key.to_lowercase().contains(token.as_str()))
        {
            token_score = 15;
        }

        if token_score == 0 {
            return None;
        }
        total_score = total_score.saturating_add(token_score);
    }

    Some(total_score)
}
