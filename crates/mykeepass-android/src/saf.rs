//! Scoped Android document reads and best-effort conditional writes for managed sync.

use std::sync::Arc;

use async_trait::async_trait;
use mykeepass_app_model::provider::DocumentStorageFactory;
use mykeepass_sync::{
    RemoteBlob, RemoteMetadata, ServerCapabilities, StorageProvider, SyncError, UploadCondition,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::android_services::{AndroidServices, DocumentRead};

pub(crate) fn vault_limit() -> i32 {
    i32::try_from(mykeepass_kdbx::MAX_VAULT_BYTES).unwrap_or(i32::MAX - 1)
}

pub(crate) struct AndroidSafFactory(pub Arc<AndroidServices>);

impl DocumentStorageFactory for AndroidSafFactory {
    fn open_document(
        &self,
        id: &str,
        _display_name: &str,
        _provider_hint: &str,
    ) -> Result<(Arc<dyn StorageProvider>, String), String> {
        if !id.starts_with("content://") {
            return Err("Expected an Android document URI".into());
        }
        if !self
            .0
            .has_read_grant(id)
            .map_err(|error| error.to_string())?
        {
            return Err("Android document permission expired. Re-select the vault file.".into());
        }
        Ok((
            Arc::new(AndroidSafStorageProvider {
                services: self.0.clone(),
                id: id.into(),
            }),
            id.into(),
        ))
    }
}

struct AndroidSafStorageProvider {
    services: Arc<AndroidServices>,
    id: String,
}

impl AndroidSafStorageProvider {
    async fn read(
        &self,
        path: &str,
        mode: DocumentRead,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SyncError> {
        if self.id != path {
            return Err(SyncError::InvalidConfig(
                "Android document URI does not match its binding".into(),
            ));
        }
        let services = self.services.clone();
        let id = self.id.clone();
        tokio::task::spawn_blocking(move || {
            if !services.has_read_grant(&id)? {
                return Err(SyncError::Unauthorized(
                    "Re-select the Android vault document".into(),
                ));
            }
            services
                .read_document(&id, vault_limit(), mode)
                .map_err(SyncError::from)
        })
        .await
        .map_err(|_| SyncError::Transport("Android document worker stopped".into()))?
    }
}

#[async_trait]
impl StorageProvider for AndroidSafStorageProvider {
    async fn test_connection(&self) -> Result<ServerCapabilities, SyncError> {
        self.stat(&self.id)
            .await?
            .ok_or_else(|| SyncError::NotFound("Android vault document".into()))?;
        Ok(ServerCapabilities::default())
    }

    async fn stat(&self, path: &str) -> Result<Option<RemoteMetadata>, SyncError> {
        let Some(bytes) = self.read(path, DocumentRead::Digest).await? else {
            return Ok(None);
        };
        let (size, digest) = bytes
            .as_slice()
            .split_first_chunk::<8>()
            .filter(|(_, digest)| digest.len() == 32)
            .ok_or_else(|| SyncError::Protocol("Invalid Android document digest".into()))?;
        Ok(Some(metadata(u64::from_be_bytes(*size), digest)))
    }

    async fn download(&self, path: &str) -> Result<RemoteBlob, SyncError> {
        let mut bytes = self
            .read(path, DocumentRead::Vault)
            .await?
            .ok_or_else(|| SyncError::NotFound("Android vault document".into()))?;
        let updated = metadata(bytes.len() as u64, &Sha256::digest(&bytes));
        Ok(RemoteBlob {
            bytes: std::mem::take(&mut *bytes),
            metadata: updated,
        })
    }

    fn is_initial_upload_placeholder(&self, metadata: &RemoteMetadata) -> bool {
        // ACTION_CREATE_DOCUMENT reserves an empty document at its newly selected URI.
        metadata.content_length == Some(0)
    }

    async fn upload_atomic(
        &self,
        path: &str,
        bytes: Vec<u8>,
        condition: UploadCondition,
    ) -> Result<RemoteMetadata, SyncError> {
        if self.id != path {
            return Err(SyncError::InvalidConfig(
                "Android document URI does not match its binding".into(),
            ));
        }
        if bytes.len() > mykeepass_kdbx::MAX_VAULT_BYTES {
            return Err(SyncError::Protocol(
                "Android vault exceeds the size limit".into(),
            ));
        }

        let expected = match condition {
            UploadCondition::IfMatch(etag) => {
                let mut digest = [0; 32];
                hex::decode_to_slice(etag, &mut digest).map_err(|_| {
                    SyncError::InvalidConfig("Invalid Android document revision".into())
                })?;
                digest
            }
            UploadCondition::IfNoneMatchAny => Sha256::digest([]).into(),
            UploadCondition::Unconditional => {
                return Err(SyncError::Capability(
                    "Android vault writes require a revision".into(),
                ));
            }
        };
        let services = self.services.clone();
        let id = self.id.clone();
        tokio::task::spawn_blocking(move || {
            let updated = metadata(bytes.len() as u64, &Sha256::digest(&bytes));
            match services.publish_document(&id, vault_limit(), &expected, &bytes) {
                Ok(0) => Ok(updated),
                Ok(1) => Err(SyncError::Conflict),
                Ok(2) => Err(SyncError::Unauthorized(
                    "Re-select an Android vault document with write access".into(),
                )),
                Ok(_) => Err(SyncError::Protocol(
                    "Invalid Android publication result".into(),
                )),
                Err(error) => Err(SyncError::Transport(error.to_string())),
            }
        })
        .await
        .map_err(|_| SyncError::Transport("Android document worker stopped".into()))?
    }
}

fn metadata(size: u64, digest: &[u8]) -> RemoteMetadata {
    RemoteMetadata {
        etag: Some(hex::encode(digest)),
        content_length: Some(size),
        ..RemoteMetadata::default()
    }
}
