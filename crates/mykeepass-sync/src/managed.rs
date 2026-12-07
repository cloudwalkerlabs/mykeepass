//! Durable sync acknowledgements, serialized with the private vault writer.
use crate::{
    StorageProvider, SyncCycleOptions, SyncError, SyncOutcome, SyncSessionState, sync_once,
};
use mykeepass_core::managed::{ManagedVault, ManagedVaultStore};
use mykeepass_core::{BackupStore, VaultService, VaultWorker};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Managed persistence context. Contains no decrypted material or credentials.
#[derive(Debug, Clone)]
pub struct ManagedSync {
    /// Registry owner.
    pub store: ManagedVaultStore,
    /// Registration loaded before unlock.
    pub record: ManagedVault,
}

impl ManagedSync {
    /// Reconciles and acknowledges only the exact private revision published.
    /// # Errors
    /// Preserves pending state on provider or registry failure.
    pub async fn reconcile(
        &self,
        vault: &Arc<Mutex<VaultService>>,
        provider: &dyn StorageProvider,
        path: &str,
        session: &mut SyncSessionState,
        backup: Option<Arc<dyn BackupStore>>,
        options: SyncCycleOptions,
    ) -> Result<SyncOutcome, SyncError> {
        self.reconcile_record(vault, provider, path, session, backup, options)
            .await
            .map(|(outcome, _)| outcome)
    }

    /// Reconciles and returns the registration written by the acknowledgement worker.
    /// # Errors
    /// Preserves pending state on provider or registry failure.
    pub async fn reconcile_record(
        &self,
        vault: &Arc<Mutex<VaultService>>,
        provider: &dyn StorageProvider,
        path: &str,
        session: &mut SyncSessionState,
        backup: Option<Arc<dyn BackupStore>>,
        mut options: SyncCycleOptions,
    ) -> Result<(SyncOutcome, Option<ManagedVault>), SyncError> {
        // A pending first publication may be an ambiguous earlier upload. Only
        // reconcile the same vault identity; never merge an unrelated create
        // collision automatically, even if it happens to use the same password.
        if self.record.initial_publication {
            options.merge_options.require_matching_root_uuid = true;
        }
        session.target_registered |= !self.record.initial_publication;
        let result = sync_once(vault, provider, path, session, backup, options).await?;
        session.target_registered = true;
        let expected_revision = session.last_synced_local_revision;
        let context = self.clone();
        let revision = result.remote.etag.clone();
        let time = session
            .last_synced_at
            .map(|time| time.display_with_offset(jiff::tz::Offset::UTC).to_string());
        let record = if session.pending_upload {
            None
        } else {
            session.pending_upload = true;
            let acknowledged = VaultWorker::new(vault.clone())
                .run(move |vault| {
                    if !vault.is_unlocked()
                        || vault.is_dirty()
                        || vault.revision() != expected_revision
                    {
                        return Ok(None);
                    }
                    let bytes = mykeepass_kdbx::read_vault_file(
                        &context.store.working_path(&context.record.id)?,
                    )?;
                    let mut record = context.record;
                    record.acknowledged_digest = Some(ManagedVaultStore::digest(&bytes));
                    record.storage_revision = revision;
                    record.last_success = time;
                    record.initial_publication = false;
                    context.store.save(&record)?;
                    Ok(Some(record))
                })
                .await?;
            session.pending_upload = acknowledged.is_none();
            acknowledged
        };
        Ok((result, record))
    }
}
