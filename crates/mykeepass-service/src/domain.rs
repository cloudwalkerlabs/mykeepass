//! Serialized vault jobs. KDFs, codecs, persistence and projections only run on
//! `VaultWorker`. Controls and native replies never wait inside this module.
use crate::{
    model::{
        Command, Credentials, EngineStatus, EntriesSearch, EntriesSearchFilter, EntryDetails,
        EntryReveal,
    },
    platform::{ScopedFile, WriteMode},
    response::{Body, Json},
};
use mykeepass_core::{MasterCredentials, SearchOptions, VaultError, VaultService};
use mykeepass_kdbx::{
    Entry, EntryValue, FIELD_NOTES, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL, FIELD_USERNAME, KeyFile,
};
use serde_json::{Value, json};
use std::sync::Arc;
use zeroize::Zeroizing;

pub(crate) struct Work {
    pub command: Command,
    pub session: String,
    pub file: Option<Arc<dyn ScopedFile>>,
    pub keyfile: Option<Zeroizing<Vec<u8>>>,
    pub persisted: Option<u64>,
    pub config: mykeepass_kdbx::DatabaseConfig,
    pub offset: usize,
    pub search_revision: Option<u64>,
}
pub(crate) struct Done {
    pub body: Body,
    pub revision: Option<u64>,
    pub persisted: Option<u64>,
    pub dirty: bool,
    pub root: Option<String>,
    pub changed: bool,
    pub opened: bool,
    pub next_offset: Option<usize>,
}

pub(crate) fn receipt(session: &str, revision: u64, persisted: Option<u64>, dirty: bool) -> Value {
    json!({"session":session,"committedRevision":revision.to_string(),"persistedRevision":persisted.map(|r|r.to_string()),"dirty":dirty})
}
pub(crate) fn context(session: &str, revision: u64) -> Value {
    json!({"session":session,"revision":revision.to_string()})
}

impl Work {
    pub fn execute(mut self, vault: &mut VaultService) -> Done {
        let mut changed = false;
        let mut opened = false;
        let mut next_offset = None;
        let body = match self.apply(vault, &mut changed, &mut opened, &mut next_offset) {
            Ok(body) => body,
            Err(_) => Body::failure(-32603, "internal"),
        };
        Done {
            body,
            revision: vault.revision(),
            persisted: self.persisted,
            dirty: vault.is_dirty(),
            root: vault.database().ok().map(|d| d.root.uuid.to_string()),
            changed,
            opened,
            next_offset,
        }
    }
    fn credentials(&mut self, credentials: &Credentials) -> Result<MasterCredentials, VaultError> {
        let mut key = MasterCredentials::from_password(credentials.password.0.clone());
        if let Some(bytes) = self.keyfile.take() {
            key = key.with_key_file(KeyFile::parse(&bytes)?);
        }
        Ok(key)
    }
    fn persist(&mut self, vault: &mut VaultService, mode: WriteMode) -> Result<(), VaultError> {
        let file = self.file.as_ref().ok_or(VaultError::NoPath)?;
        let revision = vault.persist_with(|bytes| {
            file.write_atomic(bytes, mode)
                .map_err(|_| std::io::Error::other("scoped storage failed").into())
        })?;
        self.persisted = Some(revision);
        Ok(())
    }
    fn saved(&mut self, vault: &mut VaultService, mode: WriteMode) -> Body {
        let success = self.persist(vault, mode).is_ok();
        let r = receipt(
            &self.session,
            vault.revision().unwrap_or_default(),
            self.persisted,
            vault.is_dirty(),
        );
        if success {
            Body::result(r)
        } else {
            Body::failure_receipt(-32007, "saveFailed", Some(r))
        }
    }
    fn apply(
        &mut self,
        vault: &mut VaultService,
        changed: &mut bool,
        opened: &mut bool,
        next_offset: &mut Option<usize>,
    ) -> Result<Body, VaultError> {
        // Take the typed command without retaining a second plaintext copy.
        let command = std::mem::replace(&mut self.command, Command::EngineStatus(EngineStatus {}));
        match command {
            Command::VaultCreate(p) => {
                let credentials = self.credentials(&p.credentials)?;
                vault.create_with_config(p.name.0.clone(), self.config.clone(), credentials);
                // A failed first save publishes no session and leaves no
                // inaccessible dirty create behind. CreateNew never overwrites.
                if self.persist(vault, WriteMode::CreateNew).is_err() {
                    vault.lock();
                    return Ok(Body::failure(-32603, "internal"));
                }
                *opened = true;
                Ok(Body::result(receipt(
                    &self.session,
                    1,
                    self.persisted,
                    false,
                )))
            }
            Command::VaultUnlock(p) => {
                let credentials = self.credentials(&p.credentials)?;
                let bytes = self
                    .file
                    .as_ref()
                    .ok_or(VaultError::NoPath)?
                    .read()
                    .map_err(|_| std::io::Error::other("scoped storage failed"))?;
                vault.open_bytes(&bytes, credentials)?;
                self.persisted = vault.revision();
                *opened = true;
                Ok(Body::result(receipt(
                    &self.session,
                    vault.revision().unwrap_or_default(),
                    self.persisted,
                    false,
                )))
            }
            Command::EntryUpdate(p) => {
                if vault.revision() != Some(p.mutation.expected_revision.0) {
                    return Ok(Body::failure(-32004, "revisionConflict"));
                }
                let id =
                    uuid::Uuid::parse_str(&p.entry_id.0.0).map_err(|_| VaultError::WorkerFailed)?;
                if vault.database()?.find_entry(id).is_none() {
                    return Ok(Body::failure(-32602, "invalidParams"));
                }
                let patch = p.patch;
                vault.update_entry(id, move |entry| {
                    patch_field(entry, FIELD_TITLE, patch.title);
                    patch_field(entry, FIELD_USERNAME, patch.username);
                    patch_field(entry, FIELD_URL, patch.url);
                    patch_field(entry, FIELD_NOTES, patch.notes);
                    patch_field(entry, FIELD_PASSWORD, patch.password);
                })?;
                *changed = true;
                Ok(self.saved(vault, WriteMode::Replace))
            }
            Command::VaultSave(p) => {
                if vault.revision() != Some(p.mutation.expected_revision.0) {
                    return Ok(Body::failure(-32004, "revisionConflict"));
                }
                Ok(self.saved(vault, WriteMode::Replace))
            }
            Command::VaultSnapshot(_) => Ok(Body::result(json!({}))),
            Command::EntriesSearch(p) => self.search(vault, &p, next_offset),
            Command::EntryDetails(p) => self.details(vault, &p),
            Command::EntryReveal(p) => self.reveal(vault, &p),
            _ => Ok(Body::failure(-32601, "unknownMethod")),
        }
    }
    fn search(
        &self,
        vault: &VaultService,
        p: &EntriesSearch,
        next_offset: &mut Option<usize>,
    ) -> Result<Body, VaultError> {
        if self
            .search_revision
            .is_some_and(|r| Some(r) != vault.revision())
        {
            return Ok(Body::failure(-32602, "invalidParams"));
        }
        let options = SearchOptions {
            scope_group: if p.filter == EntriesSearchFilter::RecycleBin {
                Some(vault.database()?.meta.recycle_bin_uuid)
            } else {
                p.group_id
                    .as_ref()
                    .and_then(|g| uuid::Uuid::parse_str(&g.0.0).ok())
            },
            include_recycle_bin: p.filter == EntriesSearchFilter::RecycleBin,
            only_passkeys: p.filter == EntriesSearchFilter::Passkeys,
            only_with_attachments: p.filter == EntriesSearchFilter::Attachments,
            ..SearchOptions::default()
        };
        if let Some(group) = options.scope_group
            && vault.database()?.find_group(group).is_none()
        {
            return Ok(Body::failure(-32602, "invalidParams"));
        }
        let hits = Hits(vault.search(&p.query.0, &options)?);
        if self.offset > hits.0.len() {
            return Ok(Body::failure(-32602, "invalidParams"));
        }
        let end = (self.offset + usize::try_from(p.limit.0).unwrap_or_default()).min(hits.0.len());
        let mut rows = Json(json!([]));
        let mut bytes = 0;
        for hit in &hits.0[self.offset..end] {
            let entry = vault
                .database()?
                .find_entry(hit.entry_uuid)
                .ok_or(VaultError::WorkerFailed)?;
            let mut row = Json(summary(entry, hit.group_uuid)?);
            let size = crate::response::encoded_len(&row.0) + 1;
            if bytes + size > 262_144 - 4096 {
                break;
            }
            bytes += size;
            if let Some(rows) = rows.0.as_array_mut() {
                rows.push(std::mem::take(&mut row.0));
            }
        }
        let end = self.offset + rows.0.as_array().map_or(0, Vec::len);
        if end < hits.0.len() {
            *next_offset = Some(end);
        }
        let mut result = Json(
            json!({"context":context(&self.session,vault.revision().unwrap_or_default()),"nextCursor":null}),
        );
        result.0["entries"] = std::mem::take(&mut rows.0);
        Ok(Body::result(std::mem::take(&mut result.0)))
    }

    fn details(&self, vault: &VaultService, p: &EntryDetails) -> Result<Body, VaultError> {
        let id = uuid::Uuid::parse_str(&p.entry_id.0.0).map_err(|_| VaultError::WorkerFailed)?;
        let db = vault.database()?;
        let Some((entry, group)) = find_entry(&db.root, id) else {
            return Ok(Body::failure(-32602, "invalidParams"));
        };
        let mut detail = Json(json!({"summary":summary(entry,group)?,"fields":[]}));
        if let Some(notes) = plain(entry, FIELD_NOTES) {
            check(notes, 65_536)?;
            detail.0["notes"] = json!(notes);
        }
        if entry.strings.len() > 200 {
            return Ok(Body::failure(-32603, "internal"));
        }
        let mut fields = Json(json!([]));
        for field in &entry.strings {
            if [FIELD_TITLE, FIELD_USERNAME, FIELD_URL, FIELD_NOTES].contains(&field.key.as_str())
                && !field.value.is_protected()
            {
                continue;
            }
            check(&field.key, 128)?;
            if field.key.is_empty() {
                return Err(VaultError::WorkerFailed);
            }
            let protected = field.value.is_protected()
                || field.key == FIELD_PASSWORD
                || field.key.starts_with("KPEX_PASSKEY_");
            let mut item = json!({"name":field.key,"protected":protected});
            if !protected {
                check(field.value.expose(), 4096)?;
                item["value"] = json!(field.value.expose());
            }
            if let Some(fields) = fields.0.as_array_mut() {
                fields.push(item);
            }
        }
        detail.0["fields"] = std::mem::take(&mut fields.0);
        let mut result =
            Json(json!({"context":context(&self.session,vault.revision().unwrap_or_default())}));
        result.0["entry"] = std::mem::take(&mut detail.0);
        Ok(Body::result(std::mem::take(&mut result.0)))
    }

    fn reveal(&self, vault: &VaultService, p: &EntryReveal) -> Result<Body, VaultError> {
        if p.field.0.starts_with("KPEX_PASSKEY_") {
            return Ok(Body::failure(-32010, "capabilityMissing"));
        }
        let id = uuid::Uuid::parse_str(&p.entry_id.0.0).map_err(|_| VaultError::WorkerFailed)?;
        let Some(value) = vault
            .database()?
            .find_entry(id)
            .and_then(|e| e.get_field(&p.field.0))
        else {
            return Ok(Body::failure(-32602, "invalidParams"));
        };
        check(value.expose(), 65_536)?;
        Ok(Body::result(
            json!({"context":context(&self.session,vault.revision().unwrap_or_default()),"value":value.expose()}),
        ))
    }
}
fn check(value: &str, max: usize) -> Result<(), VaultError> {
    if value.chars().count() > max {
        Err(VaultError::WorkerFailed)
    } else {
        Ok(())
    }
}
fn plain<'a>(entry: &'a Entry, key: &str) -> Option<&'a str> {
    entry
        .get_field(key)
        .filter(|v| !v.is_protected())
        .map(EntryValue::expose)
}
fn summary(entry: &Entry, group: uuid::Uuid) -> Result<Value, VaultError> {
    let title = plain(entry, FIELD_TITLE).unwrap_or_default();
    let username = plain(entry, FIELD_USERNAME).unwrap_or_default();
    let url = plain(entry, FIELD_URL).unwrap_or_default();
    for v in [title, username, url] {
        check(v, 4096)?;
    }
    Ok(
        json!({"id":entry.uuid.to_string(),"groupId":group.to_string(),"title":title,"username":username,"url":url,"hasPassword":entry.get_field(FIELD_PASSWORD).is_some_and(|v|!v.expose().is_empty()),"hasPasskey":entry.has_passkey(),"attachmentCount":entry.binaries.len()}),
    )
}
fn find_entry(group: &mykeepass_kdbx::Group, id: uuid::Uuid) -> Option<(&Entry, uuid::Uuid)> {
    if let Some(e) = group.entries.iter().find(|e| e.uuid == id) {
        return Some((e, group.uuid));
    }
    group.groups.iter().find_map(|g| find_entry(g, id))
}

fn patch_field<const MIN: usize, const MAX: usize>(
    entry: &mut Entry,
    field: &str,
    value: Option<crate::wire::Text<MIN, MAX>>,
) {
    if let Some(value) = value {
        if field == FIELD_PASSWORD || entry.get_field(field).is_some_and(EntryValue::is_protected) {
            entry.set_protected_field(field, value.0.clone());
        } else {
            entry.set_plain_field(field, value.0.clone());
        }
    }
}

struct Hits(Vec<mykeepass_core::SearchHit>);
impl Drop for Hits {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for hit in &mut self.0 {
            hit.title.zeroize();
            hit.username.zeroize();
            hit.url.zeroize();
            hit.group_path.zeroize();
        }
    }
}
