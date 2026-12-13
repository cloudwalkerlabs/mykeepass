//! Portable headless vault service: lifecycle (create/open/lock), group & entry
//! CRUD with automatic history & recycle bin / tombstone management, binary
//! attachments, and atomic local persistence.

mod consolidate;
pub use consolidate::{EntryMerge, MergeConflict, MergePreview};

use std::path::{Path, PathBuf};
use std::sync::Arc;

use mykeepass_kdbx::key::CompositeKeyMaterial;
use mykeepass_kdbx::{
    BinaryAttachment, BinaryRef, CompositeKey, Database, DatabaseConfig, DeletedObject, Entry,
    FormatVersion, Group, KeyFile, VaultTime,
};
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::platform::{BackupStore, ChallengeResponseAdapter, ChallengeResponseProvider};
use crate::search::{SearchHit, SearchOptions, search_database};

/// Owned master credentials held only while a vault is unlocked (zeroized on drop).
#[derive(Default, Clone)]
pub struct MasterCredentials {
    password: Option<SecretString>,
    key_file: Option<KeyFile>,
    challenge_response_slot: Option<u8>,
    composite_material: Option<CompositeKeyMaterial>,
}

impl std::fmt::Debug for MasterCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterCredentials")
            .field("has_password", &self.password.is_some())
            .field("has_key_file", &self.key_file.is_some())
            .field("challenge_response_slot", &self.challenge_response_slot)
            .field("has_composite_material", &self.composite_material.is_some())
            .finish()
    }
}

impl MasterCredentials {
    /// Creates master credentials from a password alone.
    #[must_use]
    pub fn from_password(password: impl Into<SecretString>) -> Self {
        Self {
            password: Some(password.into()),
            ..Self::default()
        }
    }

    /// Creates an empty credentials builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restores the seed-independent composite key for a password/keyfile vault.
    #[must_use]
    pub fn from_composite_material(material: CompositeKeyMaterial) -> Self {
        Self {
            composite_material: Some(material),
            ..Self::default()
        }
    }

    /// Sets the master password component.
    #[must_use]
    pub fn with_password(mut self, password: impl Into<SecretString>) -> Self {
        self.composite_material = None;
        self.password = Some(password.into());
        self
    }

    /// Sets the keyfile component.
    #[must_use]
    pub fn with_key_file(mut self, key_file: KeyFile) -> Self {
        self.composite_material = None;
        self.key_file = Some(key_file);
        self
    }

    /// Enables hardware HMAC-SHA1 challenge-response on `slot` (typically `1` or `2`).
    #[must_use]
    pub const fn with_challenge_response_slot(mut self, slot: u8) -> Self {
        self.challenge_response_slot = Some(slot);
        self
    }

    fn build_composite<'a>(
        &self,
        adapter: Option<&'a ChallengeResponseAdapter>,
    ) -> CompositeKey<'a> {
        if self.challenge_response_slot.is_none()
            && let Some(material) = &self.composite_material
        {
            return CompositeKey::from_material(material.clone());
        }
        let mut key = CompositeKey::new();
        if let Some(pw) = &self.password {
            key = key.with_password(pw.clone());
        }
        if let Some(kf) = &self.key_file {
            key = key.with_key_file(kf.clone());
        }
        if let Some(cr) = adapter {
            key = key.with_challenge_response(cr);
        }
        key
    }
}

/// Detached snapshot of an unlocked vault's credentials and optional
/// challenge-response provider, allowing off-lock KDF/decrypt/encrypt
/// without holding the authoritative [`VaultService`] mutex.
///
/// Drops and zeroizes all cloned secret material when the detached operation finishes.
pub struct VaultCryptoContext {
    credentials: MasterCredentials,
    challenge_response: Option<Arc<dyn ChallengeResponseProvider>>,
}

impl std::fmt::Debug for VaultCryptoContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultCryptoContext")
            .field("credentials", &self.credentials)
            .field("has_challenge_response", &self.challenge_response.is_some())
            .finish()
    }
}

impl VaultCryptoContext {
    /// Decrypts raw KDBX bytes using the snapshotted master credentials.
    ///
    /// # Errors
    /// Returns [`VaultError::Kdbx`] (including `KdbxError::InvalidCredentials`)
    /// or a challenge-response platform error.
    pub fn decrypt_bytes(&self, bytes: &[u8]) -> Result<Database, VaultError> {
        let adapter = build_cr_adapter(self.challenge_response.as_ref(), &self.credentials)?;
        let composite = self.credentials.build_composite(adapter.as_ref());
        Ok(Database::open_bytes(bytes, &composite)?)
    }

    /// Encrypts `database` to KDBX 4.x bytes using the snapshotted master credentials.
    ///
    /// # Errors
    /// Returns [`VaultError::Kdbx`] or a challenge-response platform error.
    pub fn encrypt_database(&self, database: &mut Database) -> Result<Vec<u8>, VaultError> {
        let adapter = build_cr_adapter(self.challenge_response.as_ref(), &self.credentials)?;
        let composite = self.credentials.build_composite(adapter.as_ref());
        Ok(database.to_bytes(&composite)?)
    }
}

struct UnlockedVault {
    database: Database,
    credentials: MasterCredentials,
    path: Option<PathBuf>,
    dirty: bool,
    revision: u64,
}

impl UnlockedVault {
    const fn mark_dirty(&mut self) {
        self.dirty = true;
        self.revision = self.revision.wrapping_add(1);
    }
}

/// Stateful portable vault service managing an unlocked KDBX vault session.
///
/// These are synchronous engine primitives. Async callers should use
/// [`crate::VaultWorker`] for persistence and other potentially blocking work;
/// its async contract and worker scheduling keep callers responsive.
///
/// Locking via [`VaultService::lock`] drops the decrypted database and master
/// credentials immediately so all `SecretString` / `SecretBox` / `Zeroizing`
/// allocations are zeroized.
pub struct VaultService {
    state: Option<UnlockedVault>,
    #[cfg(target_os = "android")]
    managed_lease: Option<std::fs::File>,
    challenge_response: Option<Arc<dyn ChallengeResponseProvider>>,
    backup_store: Option<Arc<dyn BackupStore>>,
}

impl Default for VaultService {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultService {
    /// Creates a new locked [`VaultService`] without optional platform hooks.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: None,
            #[cfg(target_os = "android")]
            managed_lease: None,
            challenge_response: None,
            backup_store: None,
        }
    }

    /// Attaches a hardware [`ChallengeResponseProvider`] for opening/saving vaults.
    #[must_use]
    pub fn with_challenge_response(mut self, provider: Arc<dyn ChallengeResponseProvider>) -> Self {
        self.challenge_response = Some(provider);
        self
    }

    /// Attaches a [`BackupStore`] used to snapshot existing vault files before overwriting.
    #[must_use]
    pub fn with_backup_store(mut self, store: Arc<dyn BackupStore>) -> Self {
        self.backup_store = Some(store);
        self
    }

    /// Returns `true` if a vault is currently unlocked in memory.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        self.state.is_some()
    }

    /// Returns `true` if the unlocked vault has unsaved changes.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.state.as_ref().is_some_and(|s| s.dirty)
    }

    /// Returns the currently associated local file path, if any.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.state.as_ref().and_then(|s| s.path.as_deref())
    }

    /// Returns the monotonic local revision counter for the unlocked session,
    /// incremented on every local mutation and merge commit.
    #[must_use]
    pub fn revision(&self) -> Option<u64> {
        self.state.as_ref().map(|s| s.revision)
    }

    /// Returns the attached [`BackupStore`], if configured.
    #[must_use]
    pub fn backup_store(&self) -> Option<&Arc<dyn BackupStore>> {
        self.backup_store.as_ref()
    }

    /// Locks the vault and immediately drops (zeroizing) the decrypted database
    /// and master credentials from memory.
    pub fn lock(&mut self) {
        self.state = None;
        #[cfg(target_os = "android")]
        {
            self.managed_lease = None;
        }
    }

    /// Keeps Android's managed vault lease alive while this vault is unlocked.
    #[cfg(target_os = "android")]
    pub fn hold_managed_lease(&mut self, lease: std::fs::File) {
        self.managed_lease = Some(lease);
    }

    /// Creates a new unlocked KDBX 4.1 vault in memory with default cryptographic settings.
    pub fn create(&mut self, name: impl Into<String>, credentials: MasterCredentials) {
        self.create_with_config(name, DatabaseConfig::default_v4_1(), credentials);
    }

    /// Creates a new unlocked vault with an explicit [`DatabaseConfig`].
    pub fn create_with_config(
        &mut self,
        name: impl Into<String>,
        config: DatabaseConfig,
        credentials: MasterCredentials,
    ) {
        let database = Database::with_config(name, config);
        self.state = Some(UnlockedVault {
            database,
            credentials,
            path: None,
            dirty: true,
            revision: 1,
        });
    }

    /// Opens and unlocks a KDBX database from raw bytes.
    ///
    /// # Errors
    /// Returns [`VaultError`] if credentials are invalid, hardware challenge fails,
    /// or the KDBX payload is malformed.
    pub fn open_bytes(
        &mut self,
        bytes: &[u8],
        credentials: MasterCredentials,
    ) -> Result<(), VaultError> {
        let adapter = self.make_cr_adapter(&credentials)?;
        let composite = credentials.build_composite(adapter.as_ref());
        let database = Database::open_bytes(bytes, &composite)?;
        self.state = Some(UnlockedVault {
            database,
            credentials,
            path: None,
            dirty: false,
            revision: 1,
        });
        Ok(())
    }

    /// Opens and unlocks a KDBX database from disk.
    ///
    /// # Errors
    /// Returns [`VaultError`] on I/O, credential, or KDBX decode failure.
    pub fn open_file(
        &mut self,
        path: impl Into<PathBuf>,
        credentials: MasterCredentials,
    ) -> Result<(), VaultError> {
        let path = path.into();
        let bytes = mykeepass_kdbx::read_vault_file(&path)?;
        self.open_bytes(&bytes, credentials)?;
        if let Some(unlocked) = &mut self.state {
            unlocked.path = Some(path);
        }
        Ok(())
    }

    /// Validates encrypted staging before promoting it to a private working copy.
    /// Existing private bytes remain untouched on decryption/validation failure.
    /// Call only on a vault worker, with app-owned staging and destination paths.
    /// # Errors
    /// Returns filesystem, credentials, or codec errors without registering a path.
    pub fn open_staged_file(
        &mut self,
        staging: &std::path::Path,
        working: PathBuf,
        credentials: MasterCredentials,
    ) -> Result<(), VaultError> {
        let bytes = mykeepass_kdbx::read_vault_file(staging)?;
        self.open_bytes(&bytes, credentials)?;
        mykeepass_kdbx::atomic_write(&working, &bytes)?;
        if let Some(unlocked) = &mut self.state {
            unlocked.path = Some(working);
        }
        Ok(())
    }

    /// Returns a read-only reference to the unlocked [`Database`].
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked.
    pub fn database(&self) -> Result<&Database, VaultError> {
        self.state
            .as_ref()
            .map(|s| &s.database)
            .ok_or(VaultError::Locked)
    }

    /// Computes the canonical 32-byte database hash (`SHA256(root_group.uuid)`),
    /// compatible with the `keepassxc-browser` `get-databasehash` identifier.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked.
    pub fn database_hash(&self) -> Result<[u8; 32], VaultError> {
        let db = self.database()?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&Sha256::digest(db.root.uuid.as_bytes()));
        Ok(out)
    }

    /// Returns [`VaultService::database_hash`] formatted as lowercase hex.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked.
    pub fn database_hash_hex(&self) -> Result<String, VaultError> {
        let hash = self.database_hash()?;
        let mut s = String::with_capacity(64);
        for b in hash {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        Ok(s)
    }

    /// Upgrades a loaded KDBX 3.1 (or 4.0) vault to KDBX 4.1 in memory.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked.
    pub fn upgrade_to_v4_1(&mut self) -> Result<(), VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        unlocked.database.upgrade_to_v4_1();
        unlocked.mark_dirty();
        Ok(())
    }

    /// Mutates the root group's `<CustomData>` (e.g. `KeePassXC-Browser Settings`)
    /// and marks the vault dirty for persistence.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked, or the updater's error.
    pub fn update_root_custom_data<F>(&mut self, updater: F) -> Result<(), VaultError>
    where
        F: FnOnce(&mut mykeepass_kdbx::CustomData) -> Result<(), VaultError>,
    {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        updater(&mut unlocked.database.root.custom_data)?;
        unlocked.mark_dirty();
        Ok(())
    }

    /// Replaces the master credentials used for subsequent saves.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked.
    pub fn change_master_credentials(
        &mut self,
        new_credentials: MasterCredentials,
    ) -> Result<(), VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        unlocked.credentials = new_credentials;
        unlocked.database.meta.master_key_changed = Some(VaultTime::now());
        unlocked.mark_dirty();
        Ok(())
    }

    /// Returns the verified password for password-only quick-unlock enrollment.
    #[must_use]
    pub fn password_for_quick_unlock(&self) -> Option<SecretString> {
        let credentials = &self.state.as_ref()?.credentials;
        if credentials.key_file.is_some() || credentials.challenge_response_slot.is_some() {
            return None;
        }
        credentials.password.clone()
    }

    /// Returns key material suitable for a session cache. Hardware challenge-response
    /// vaults need a new token response when the KDF seed changes.
    #[must_use]
    pub fn cacheable_composite_material(&self) -> Option<CompositeKeyMaterial> {
        let credentials = &self.state.as_ref()?.credentials;
        if credentials.challenge_response_slot.is_some() {
            return None;
        }
        credentials.build_composite(None).derive(&[]).ok()
    }

    /// Snapshots the active unlocked master credentials into a detached
    /// [`VaultCryptoContext`] so callers (such as background sync) can run
    /// Argon2id KDF and KDBX decryption/encryption without holding the
    /// authoritative vault mutex.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked.
    pub fn crypto_context(&self) -> Result<VaultCryptoContext, VaultError> {
        let unlocked = self.state.as_ref().ok_or(VaultError::Locked)?;
        Ok(VaultCryptoContext {
            credentials: unlocked.credentials.clone(),
            challenge_response: self.challenge_response.clone(),
        })
    }

    /// Decrypts raw KDBX bytes (e.g., downloaded from a remote sync backend)
    /// using the currently unlocked vault's master credentials.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if locked, or [`VaultError::Kdbx`]
    /// (including `KdbxError::InvalidCredentials` on master key mismatch).
    pub fn decrypt_with_active_credentials(&self, bytes: &[u8]) -> Result<Database, VaultError> {
        let unlocked = self.state.as_ref().ok_or(VaultError::Locked)?;
        let adapter = build_cr_adapter(self.challenge_response.as_ref(), &unlocked.credentials)?;
        let composite = unlocked.credentials.build_composite(adapter.as_ref());
        Ok(Database::open_bytes(bytes, &composite)?)
    }

    /// Encrypts `database` to KDBX 4.x bytes using the currently unlocked
    /// vault's master credentials without mutating the in-memory vault.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if locked or [`VaultError::Kdbx`] on
    /// serialization/encryption failure.
    pub fn encrypt_with_active_credentials(
        &self,
        database: &mut Database,
    ) -> Result<Vec<u8>, VaultError> {
        let unlocked = self.state.as_ref().ok_or(VaultError::Locked)?;
        let adapter = build_cr_adapter(self.challenge_response.as_ref(), &unlocked.credentials)?;
        let composite = unlocked.credentials.build_composite(adapter.as_ref());
        Ok(database.to_bytes(&composite)?)
    }

    /// Replaces the unlocked in-memory database with a merged [`Database`],
    /// writes a rolling pre-merge backup snapshot (when a [`BackupStore`] is
    /// configured on either the call or the service), and atomically persists
    /// to disk if a local file path is associated. Pathless commits remain dirty.
    ///
    /// Returns the updated local revision counter.
    ///
    /// # Errors
    /// Returns [`VaultError`] if locked, backup fails, encryption fails, or
    /// atomic local write fails.
    pub fn commit_merged_database(
        &mut self,
        mut database: Database,
        pre_serialized: Option<&[u8]>,
        extra_backup_store: Option<&dyn BackupStore>,
    ) -> Result<u64, VaultError> {
        let vault_id = self.database_hash_hex()?;
        let path_opt = self.state.as_ref().ok_or(VaultError::Locked)?.path.clone();

        // Snapshot pre-merge local state to backup store(s) before mutating or overwriting.
        let own_backup = self.backup_store.clone();
        let backup_target: Option<&dyn BackupStore> = extra_backup_store.or(own_backup.as_deref());
        if let Some(store) = backup_target {
            let pre_merge_bytes = if let Some(path) = &path_opt
                && path.exists()
            {
                mykeepass_kdbx::read_vault_file(path)?
            } else {
                self.export_bytes()?
            };
            store.save_backup(&vault_id, &pre_merge_bytes)?;
        }

        // Write merged vault atomically to disk if associated with a local path.
        if let Some(path) = &path_opt {
            let owned_bytes;
            let to_write = if let Some(bytes) = pre_serialized {
                bytes
            } else {
                owned_bytes = self.encrypt_with_active_credentials(&mut database)?;
                &owned_bytes
            };
            mykeepass_kdbx::atomic_write(path, to_write)?;
        }

        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        unlocked.database = database;
        unlocked.dirty = path_opt.is_none();
        unlocked.revision = unlocked.revision.wrapping_add(1);
        Ok(unlocked.revision)
    }

    /// Serializes the unlocked vault to encrypted KDBX 4.0/4.1 bytes.
    ///
    /// # Errors
    /// Returns [`VaultError`] if locked, still on KDBX 3.1, or serialization fails.
    pub fn export_bytes(&mut self) -> Result<Vec<u8>, VaultError> {
        let cr_provider = self.challenge_response.clone();
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        let adapter = build_cr_adapter(cr_provider.as_ref(), &unlocked.credentials)?;
        let composite = unlocked.credentials.build_composite(adapter.as_ref());
        let bytes = unlocked.database.to_bytes(&composite)?;
        Ok(bytes)
    }

    /// Atomically saves the vault to its associated file path.
    ///
    /// If a [`BackupStore`] is configured and the target file already exists on
    /// disk, a rolling pre-save backup of the previous file bytes is written first.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`], [`VaultError::NoPath`], or an I/O / codec error.
    pub fn save(&mut self) -> Result<(), VaultError> {
        let path = self
            .state
            .as_ref()
            .ok_or(VaultError::Locked)?
            .path
            .clone()
            .ok_or(VaultError::NoPath)?;
        self.save_as(path)
    }

    /// Persists through a host-owned scoped storage capability without assuming
    /// it has a filesystem path. The callback must atomically replace/create the
    /// encrypted file and implement its required backup policy. Invoke this on
    /// the shared [`crate::VaultWorker`], just like local saves and sync commits.
    /// Dirty state clears only after the callback succeeds; failure retains the
    /// exact in-memory revision for an explicit retry.
    ///
    /// # Errors
    /// Returns a codec, locked, or callback storage error.
    pub fn persist_with<F>(&mut self, persist: F) -> Result<u64, VaultError>
    where
        F: FnOnce(&[u8]) -> Result<(), VaultError>,
    {
        let bytes = Zeroizing::new(self.export_bytes()?);
        persist(&bytes)?;
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        unlocked.dirty = false;
        Ok(unlocked.revision)
    }

    /// Commits a merged database through scoped storage on the authoritative
    /// writer. A failed atomic write leaves the original local database and
    /// revision intact. The capability implements pre-merge backup policy.
    ///
    /// # Errors
    /// Returns a codec/storage error, or `WorkerFailed` at counter exhaustion.
    pub fn commit_merged_with<F>(
        &mut self,
        mut database: Database,
        persist: F,
    ) -> Result<u64, VaultError>
    where
        F: FnOnce(&[u8]) -> Result<(), VaultError>,
    {
        let revision = self
            .revision()
            .ok_or(VaultError::Locked)?
            .checked_add(1)
            .ok_or(VaultError::WorkerFailed)?;
        let bytes = Zeroizing::new(self.encrypt_with_active_credentials(&mut database)?);
        persist(&bytes)?;
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        unlocked.database = database;
        unlocked.revision = revision;
        unlocked.dirty = false;
        Ok(revision)
    }

    /// Atomically saves the vault to `path` and associates `path` with the vault.
    ///
    /// # Errors
    /// Returns [`VaultError`] if locked, version is KDBX 3.1 (call
    /// [`VaultService::upgrade_to_v4_1`] first), or writing fails.
    pub fn save_as(&mut self, path: impl Into<PathBuf>) -> Result<(), VaultError> {
        let path = path.into();
        let vault_id = self.database_hash_hex()?;

        if let Some(backup_store) = &self.backup_store
            && path.exists()
        {
            let existing = mykeepass_kdbx::read_vault_file(&path)?;
            backup_store.save_backup(&vault_id, &existing)?;
        }

        let bytes = self.export_bytes()?;
        mykeepass_kdbx::atomic_write(&path, &bytes)?;

        if let Some(unlocked) = &mut self.state {
            unlocked.path = Some(path);
            unlocked.dirty = false;
        }
        Ok(())
    }

    /// Searches entries in the unlocked database.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked.
    pub fn search(
        &self,
        query: &str,
        options: &SearchOptions,
    ) -> Result<Vec<SearchHit>, VaultError> {
        let db = self.database()?;
        Ok(search_database(db, query, options))
    }

    // -------------------------------------------------------------------------
    // Group CRUD
    // -------------------------------------------------------------------------

    /// Creates a new subgroup under `parent_uuid` and returns its UUID.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] or [`VaultError::GroupNotFound`].
    pub fn create_group(
        &mut self,
        parent_uuid: Uuid,
        name: impl Into<String>,
    ) -> Result<Uuid, VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        let parent = unlocked
            .database
            .find_group_mut(parent_uuid)
            .ok_or(VaultError::GroupNotFound(parent_uuid))?;
        let group = Group::new(name);
        let uuid = group.uuid;
        parent.groups.push(group);
        unlocked.mark_dirty();
        Ok(uuid)
    }

    /// Renames an existing group and updates its `LastModificationTime`.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] or [`VaultError::GroupNotFound`].
    pub fn rename_group(
        &mut self,
        group_uuid: Uuid,
        new_name: impl Into<String>,
    ) -> Result<(), VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        let group = unlocked
            .database
            .find_group_mut(group_uuid)
            .ok_or(VaultError::GroupNotFound(group_uuid))?;
        group.name = new_name.into();
        group.times.touch_modified(VaultTime::now());
        unlocked.mark_dirty();
        Ok(())
    }

    /// Moves `group_uuid` under `target_parent_uuid`, updating `LocationChanged`
    /// and `PreviousParentGroup`.
    ///
    /// # Errors
    /// Returns [`VaultError`] if locked, either group does not exist, or moving
    /// would create a cycle (moving root or moving a group into its own subtree).
    pub fn move_group(
        &mut self,
        group_uuid: Uuid,
        target_parent_uuid: Uuid,
    ) -> Result<(), VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        if unlocked.database.root.uuid == group_uuid {
            return Err(VaultError::InvalidGroupOperation(
                "cannot move the root group".into(),
            ));
        }
        if group_uuid == target_parent_uuid {
            return Err(VaultError::InvalidGroupOperation(
                "cannot move a group into itself".into(),
            ));
        }
        if unlocked
            .database
            .find_group(group_uuid)
            .ok_or(VaultError::GroupNotFound(group_uuid))?
            .find_group(target_parent_uuid)
            .is_some()
        {
            return Err(VaultError::InvalidGroupOperation(
                "cannot move a group into one of its descendants".into(),
            ));
        }
        if unlocked.database.find_group(target_parent_uuid).is_none() {
            return Err(VaultError::GroupNotFound(target_parent_uuid));
        }

        let (mut group, old_parent_uuid) =
            remove_group_recursive(&mut unlocked.database.root, group_uuid)
                .ok_or(VaultError::GroupNotFound(group_uuid))?;
        group.previous_parent_group = Some(old_parent_uuid);
        group.times.touch_moved(VaultTime::now());

        let dest = unlocked
            .database
            .find_group_mut(target_parent_uuid)
            .ok_or(VaultError::GroupNotFound(target_parent_uuid))?;
        dest.groups.push(group);
        unlocked.mark_dirty();
        Ok(())
    }

    /// Deletes a group: moves it into the Recycle Bin when enabled (unless
    /// `permanent` is `true` or the group is already in the Recycle Bin), or
    /// permanently deletes it and records `<DeletedObjects>` tombstones for the
    /// group and all descendants.
    ///
    /// # Errors
    /// Returns [`VaultError`] if locked, group is not found, or attempting to delete root.
    pub fn delete_group(&mut self, group_uuid: Uuid, permanent: bool) -> Result<(), VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        if unlocked.database.root.uuid == group_uuid {
            return Err(VaultError::InvalidGroupOperation(
                "cannot delete the root group".into(),
            ));
        }

        let already_in_bin = is_in_recycle_bin(&unlocked.database, group_uuid);
        let use_recycle_bin = !permanent
            && unlocked.database.meta.recycle_bin_enabled
            && !already_in_bin
            && unlocked.database.meta.recycle_bin_uuid != group_uuid;

        let (mut group, old_parent_uuid) =
            remove_group_recursive(&mut unlocked.database.root, group_uuid)
                .ok_or(VaultError::GroupNotFound(group_uuid))?;

        let now = VaultTime::now();
        if use_recycle_bin {
            let bin_uuid = ensure_recycle_bin(&mut unlocked.database, now);
            group.previous_parent_group = Some(old_parent_uuid);
            group.times.touch_moved(now);
            if let Some(bin) = unlocked.database.find_group_mut(bin_uuid) {
                bin.groups.push(group);
            }
        } else {
            if unlocked.database.meta.recycle_bin_uuid == group_uuid {
                unlocked.database.meta.recycle_bin_uuid = Uuid::nil();
                unlocked.database.meta.recycle_bin_changed = Some(now);
            }
            record_group_tombstones(&group, now, &mut unlocked.database.deleted_objects);
        }

        unlocked.mark_dirty();
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Entry CRUD, History & Attachments
    // -------------------------------------------------------------------------

    /// Permanently removes every item in the Recycle Bin and records tombstones.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if there is no active vault.
    pub fn empty_recycle_bin(&mut self) -> Result<(), VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        let bin_uuid = unlocked.database.meta.recycle_bin_uuid;
        if !unlocked.database.meta.recycle_bin_enabled
            || bin_uuid.is_nil()
            || bin_uuid == unlocked.database.root.uuid
        {
            return Ok(());
        }
        let Some(bin) = unlocked.database.find_group_mut(bin_uuid) else {
            return Ok(());
        };
        if bin.entries.is_empty() && bin.groups.is_empty() {
            return Ok(());
        }
        let entries = std::mem::take(&mut bin.entries);
        let groups = std::mem::take(&mut bin.groups);
        let now = VaultTime::now();
        bin.times.touch_modified(now);
        let tombstones = &mut unlocked.database.deleted_objects;
        tombstones.extend(entries.into_iter().map(|entry| DeletedObject {
            uuid: entry.uuid,
            deletion_time: now,
            unknown_elements: Vec::new(),
        }));
        for group in groups {
            record_group_tombstones(&group, now, tombstones);
        }
        unlocked.mark_dirty();
        Ok(())
    }

    /// Inserts a new [`Entry`] into `group_uuid` and returns its UUID.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] or [`VaultError::GroupNotFound`].
    pub fn add_entry(&mut self, group_uuid: Uuid, entry: Entry) -> Result<Uuid, VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        let group = unlocked
            .database
            .find_group_mut(group_uuid)
            .ok_or(VaultError::GroupNotFound(group_uuid))?;
        let uuid = entry.uuid;
        group.entries.push(entry);
        unlocked.mark_dirty();
        Ok(uuid)
    }

    /// Updates an entry in place, automatically preserving a `<History>` snapshot
    /// of its pre-edit state (trimmed to database history limits) and updating
    /// `LastModificationTime`.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] or [`VaultError::EntryNotFound`].
    pub fn update_entry<F>(&mut self, entry_uuid: Uuid, updater: F) -> Result<(), VaultError>
    where
        F: FnOnce(&mut Entry),
    {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        let max_items = unlocked.database.meta.history_max_items;
        let max_size = unlocked.database.meta.history_max_size;
        let entry = unlocked
            .database
            .find_entry_mut(entry_uuid)
            .ok_or(VaultError::EntryNotFound(entry_uuid))?;

        entry.push_history_snapshot(max_items, max_size);
        updater(entry);
        entry.times.touch_modified(VaultTime::now());
        unlocked.mark_dirty();
        Ok(())
    }

    /// Restores an entry's fields and attachments from `entry.history[history_index]`,
    /// pushing the current state into history first so restoration is non-destructive.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`], [`VaultError::EntryNotFound`], or
    /// [`VaultError::HistoryIndexOutOfBounds`].
    pub fn restore_entry_history(
        &mut self,
        entry_uuid: Uuid,
        history_index: usize,
    ) -> Result<(), VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        let max_items = unlocked.database.meta.history_max_items;
        let max_size = unlocked.database.meta.history_max_size;
        let entry = unlocked
            .database
            .find_entry_mut(entry_uuid)
            .ok_or(VaultError::EntryNotFound(entry_uuid))?;

        let snapshot = entry.history.get(history_index).cloned().ok_or(
            VaultError::HistoryIndexOutOfBounds {
                index: history_index,
                len: entry.history.len(),
            },
        )?;

        entry.push_history_snapshot(max_items, max_size);
        let original_uuid = entry.uuid;
        let original_creation = entry.times.creation_time;
        let preserved_history = std::mem::take(&mut entry.history);

        *entry = snapshot;
        entry.uuid = original_uuid;
        entry.times.creation_time = original_creation;
        entry.times.touch_modified(VaultTime::now());
        entry.history = preserved_history;
        entry.trim_history(max_items, max_size);
        unlocked.mark_dirty();
        Ok(())
    }

    /// Moves `entry_uuid` into `target_group_uuid`, updating `LocationChanged`
    /// and `PreviousParentGroup`.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`], [`VaultError::EntryNotFound`], or [`VaultError::GroupNotFound`].
    pub fn move_entry(
        &mut self,
        entry_uuid: Uuid,
        target_group_uuid: Uuid,
    ) -> Result<(), VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        if unlocked.database.find_group(target_group_uuid).is_none() {
            return Err(VaultError::GroupNotFound(target_group_uuid));
        }
        let (mut entry, old_parent_uuid) =
            remove_entry_recursive(&mut unlocked.database.root, entry_uuid)
                .ok_or(VaultError::EntryNotFound(entry_uuid))?;
        entry.previous_parent_group = Some(old_parent_uuid);
        entry.times.touch_moved(VaultTime::now());

        let dest = unlocked
            .database
            .find_group_mut(target_group_uuid)
            .ok_or(VaultError::GroupNotFound(target_group_uuid))?;
        dest.entries.push(entry);
        unlocked.mark_dirty();
        Ok(())
    }

    /// Deletes an entry: moves it to the Recycle Bin when enabled (unless
    /// `permanent` is `true` or already inside the Recycle Bin), or permanently
    /// deletes it and appends a `<DeletedObject>` tombstone.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] or [`VaultError::EntryNotFound`].
    pub fn delete_entry(&mut self, entry_uuid: Uuid, permanent: bool) -> Result<(), VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        delete_from_database(&mut unlocked.database, entry_uuid, permanent)?;
        unlocked.mark_dirty();
        Ok(())
    }

    /// Attaches a binary file to `entry_uuid` using SHA-256 deduplication in
    /// [`mykeepass_kdbx::BinaryPool`], recording a history snapshot first.
    ///
    /// Returns the assigned binary pool `Ref` ID.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] or [`VaultError::EntryNotFound`].
    pub fn attach_file(
        &mut self,
        entry_uuid: Uuid,
        attachment_name: impl Into<String>,
        data: Vec<u8>,
        protected: bool,
    ) -> Result<usize, VaultError> {
        let mut data = Zeroizing::new(data);
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        if unlocked.database.find_entry(entry_uuid).is_none() {
            return Err(VaultError::EntryNotFound(entry_uuid));
        }

        let ref_id = unlocked
            .database
            .binaries
            .add(std::mem::take(&mut *data), protected);
        let max_items = unlocked.database.meta.history_max_items;
        let max_size = unlocked.database.meta.history_max_size;
        let name = attachment_name.into();

        let entry = unlocked
            .database
            .find_entry_mut(entry_uuid)
            .ok_or(VaultError::EntryNotFound(entry_uuid))?;
        entry.push_history_snapshot(max_items, max_size);

        if let Some(existing) = entry.binaries.iter_mut().find(|b| b.key == name) {
            existing.ref_id = ref_id;
        } else {
            entry.binaries.push(BinaryRef { key: name, ref_id });
        }
        entry.times.touch_modified(VaultTime::now());
        unlocked.mark_dirty();
        Ok(ref_id)
    }

    /// Reads a binary attachment from `entry_uuid` by attachment name.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`], [`VaultError::EntryNotFound`], or
    /// [`VaultError::AttachmentNotFound`].
    pub fn read_attachment(
        &self,
        entry_uuid: Uuid,
        attachment_name: &str,
    ) -> Result<&BinaryAttachment, VaultError> {
        let db = self.database()?;
        let entry = db
            .find_entry(entry_uuid)
            .ok_or(VaultError::EntryNotFound(entry_uuid))?;
        let bin_ref = entry
            .binaries
            .iter()
            .find(|b| b.key == attachment_name)
            .ok_or_else(|| VaultError::AttachmentNotFound(attachment_name.to_owned()))?;
        db.binaries
            .get(bin_ref.ref_id)
            .ok_or_else(|| VaultError::AttachmentNotFound(attachment_name.to_owned()))
    }

    /// Removes a named binary attachment reference from `entry_uuid`.
    ///
    /// Any unreferenced blobs are automatically garbage-collected on save.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`], [`VaultError::EntryNotFound`], or
    /// [`VaultError::AttachmentNotFound`].
    pub fn remove_attachment(
        &mut self,
        entry_uuid: Uuid,
        attachment_name: &str,
    ) -> Result<(), VaultError> {
        let unlocked = self.state.as_mut().ok_or(VaultError::Locked)?;
        let max_items = unlocked.database.meta.history_max_items;
        let max_size = unlocked.database.meta.history_max_size;
        let entry = unlocked
            .database
            .find_entry_mut(entry_uuid)
            .ok_or(VaultError::EntryNotFound(entry_uuid))?;
        let idx = entry
            .binaries
            .iter()
            .position(|b| b.key == attachment_name)
            .ok_or_else(|| VaultError::AttachmentNotFound(attachment_name.to_owned()))?;

        entry.push_history_snapshot(max_items, max_size);
        entry.binaries.remove(idx);
        entry.times.touch_modified(VaultTime::now());
        unlocked.mark_dirty();
        Ok(())
    }

    /// Returns the format version of the currently unlocked database.
    ///
    /// # Errors
    /// Returns [`VaultError::Locked`] if the vault is locked.
    pub fn format_version(&self) -> Result<FormatVersion, VaultError> {
        Ok(self.database()?.config.version)
    }

    fn make_cr_adapter(
        &self,
        credentials: &MasterCredentials,
    ) -> Result<Option<ChallengeResponseAdapter>, VaultError> {
        build_cr_adapter(self.challenge_response.as_ref(), credentials)
    }
}

fn build_cr_adapter(
    provider: Option<&Arc<dyn ChallengeResponseProvider>>,
    credentials: &MasterCredentials,
) -> Result<Option<ChallengeResponseAdapter>, VaultError> {
    match credentials.challenge_response_slot {
        Some(slot) => {
            let prov = provider.ok_or_else(|| {
                VaultError::Platform(crate::error::PlatformError::Unavailable(
                    "challenge-response provider is not configured".into(),
                ))
            })?;
            Ok(Some(ChallengeResponseAdapter::new(Arc::clone(prov), slot)))
        }
        None => Ok(None),
    }
}

fn ensure_recycle_bin(db: &mut Database, now: VaultTime) -> Uuid {
    if !db.meta.recycle_bin_uuid.is_nil() && db.find_group(db.meta.recycle_bin_uuid).is_some() {
        return db.meta.recycle_bin_uuid;
    }
    let mut bin = Group::new("Recycle Bin");
    bin.icon_id = 43; // Standard KeePass trash icon
    bin.enable_searching = Some(false);
    bin.enable_auto_type = Some(false);
    let bin_uuid = bin.uuid;
    db.root.groups.push(bin);
    db.meta.recycle_bin_uuid = bin_uuid;
    db.meta.recycle_bin_changed = Some(now);
    bin_uuid
}

fn is_in_recycle_bin(db: &Database, group_uuid: Uuid) -> bool {
    if db.meta.recycle_bin_uuid.is_nil() {
        return false;
    }
    db.find_group(db.meta.recycle_bin_uuid)
        .is_some_and(|bin| bin.find_group(group_uuid).is_some())
}

fn is_entry_in_recycle_bin(db: &Database, entry_uuid: Uuid) -> bool {
    if db.meta.recycle_bin_uuid.is_nil() {
        return false;
    }
    db.find_group(db.meta.recycle_bin_uuid)
        .is_some_and(|bin| bin.find_entry(entry_uuid).is_some())
}

fn remove_group_recursive(parent: &mut Group, target: Uuid) -> Option<(Group, Uuid)> {
    if let Some(pos) = parent.groups.iter().position(|g| g.uuid == target) {
        return Some((parent.groups.remove(pos), parent.uuid));
    }
    for sub in &mut parent.groups {
        if let Some(found) = remove_group_recursive(sub, target) {
            return Some(found);
        }
    }
    None
}

fn remove_entry_recursive(parent: &mut Group, target: Uuid) -> Option<(Entry, Uuid)> {
    if let Some(pos) = parent.entries.iter().position(|e| e.uuid == target) {
        return Some((parent.entries.remove(pos), parent.uuid));
    }
    for sub in &mut parent.groups {
        if let Some(found) = remove_entry_recursive(sub, target) {
            return Some(found);
        }
    }
    None
}

fn record_group_tombstones(group: &Group, now: VaultTime, out: &mut Vec<DeletedObject>) {
    for entry in &group.entries {
        out.push(DeletedObject {
            uuid: entry.uuid,
            deletion_time: now,
            unknown_elements: Vec::new(),
        });
    }
    for sub in &group.groups {
        record_group_tombstones(sub, now, out);
    }
    out.push(DeletedObject {
        uuid: group.uuid,
        deletion_time: now,
        unknown_elements: Vec::new(),
    });
}

fn delete_from_database(
    db: &mut Database,
    entry_uuid: Uuid,
    permanent: bool,
) -> Result<(), VaultError> {
    let already_in_bin = is_entry_in_recycle_bin(db, entry_uuid);
    let use_recycle_bin = !permanent && db.meta.recycle_bin_enabled && !already_in_bin;

    let (mut entry, old_parent_uuid) = remove_entry_recursive(&mut db.root, entry_uuid)
        .ok_or(VaultError::EntryNotFound(entry_uuid))?;

    let now = VaultTime::now();
    if use_recycle_bin {
        let bin_uuid = ensure_recycle_bin(db, now);
        entry.previous_parent_group = Some(old_parent_uuid);
        entry.times.touch_moved(now);
        if let Some(bin) = db.find_group_mut(bin_uuid) {
            bin.entries.push(entry);
        }
    } else {
        db.deleted_objects.push(DeletedObject {
            uuid: entry.uuid,
            deletion_time: now,
            unknown_elements: Vec::new(),
        });
    }

    Ok(())
}
