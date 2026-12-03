//! Portable headless vault service, platform capability traits, search, and
//! password/passphrase generator.
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).
//! Desktop and future mobile shells implement the traits defined here.

pub mod error;
pub mod generator;
pub mod managed;
pub mod platform;
pub mod search;
pub mod vault;
pub mod worker;

use mykeepass_kdbx::FormatVersion;
use mykeepass_passkey::KPEX_PASSKEY_PREFIX;

pub use crate::error::{PlatformError, VaultError};
pub use crate::generator::{
    Capitalization, GeneratedSecret, PassphraseConfig, PasswordConfig, generate_passphrase,
    generate_password,
};
pub use crate::platform::{
    BackupStore, BiometricGate, ChallengeResponseAdapter, ChallengeResponseProvider,
    DEFAULT_MAX_BACKUPS, LocalBackupStore, SecretStore,
};
pub use crate::search::{SearchHit, SearchOptions, search_database};
pub use crate::vault::{MasterCredentials, VaultCryptoContext, VaultService};
pub use crate::worker::{SavedRevision, VaultWorker};

/// Canonical application identifier shared across desktop and packaging layers.
pub const APP_ID: &str = "dev.fanchao.MyKeePass";

/// Default KDBX format version created for new vaults.
pub const DEFAULT_VAULT_FORMAT: FormatVersion = FormatVersion::V4_1;

/// Attribute prefix recognized as WebAuthn passkey metadata.
pub const PASSKEY_ATTRIBUTE_PREFIX: &str = KPEX_PASSKEY_PREFIX;

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use mykeepass_kdbx::{
        DatabaseConfig, Entry, FIELD_NOTES, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL, FIELD_USERNAME,
    };
    use rand::RngCore;
    use secrecy::SecretString;

    use super::*;

    struct MockChallengeResponse;

    impl ChallengeResponseProvider for MockChallengeResponse {
        fn challenge_response(
            &self,
            slot: u8,
            challenge: &[u8],
        ) -> Result<[u8; 20], PlatformError> {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update([slot]);
            hasher.update(challenge);
            let digest = hasher.finalize();
            let mut out = [0u8; 20];
            out.copy_from_slice(&digest[..20]);
            Ok(out)
        }
    }

    #[test]
    fn app_id_matches_reverse_dns() {
        assert_eq!(APP_ID, "dev.fanchao.MyKeePass");
        assert_eq!(DEFAULT_VAULT_FORMAT, FormatVersion::V4_1);
        assert_eq!(PASSKEY_ATTRIBUTE_PREFIX, "KPEX_PASSKEY_");
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn vault_service_end_to_end_crud_history_attachments_search_and_backups()
    -> Result<(), VaultError> {
        let mut suffix = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let temp_dir = std::env::temp_dir().join(format!(
            "mykeepass-core-e2e-{:02x}{:02x}{:02x}{:02x}",
            suffix[0], suffix[1], suffix[2], suffix[3]
        ));
        let vault_path = temp_dir.join("vault.kdbx");
        let backup_store = Arc::new(LocalBackupStore::new(temp_dir.join("backups"), 5));
        let cr = Arc::new(MockChallengeResponse);

        let mut svc = VaultService::new()
            .with_backup_store(Arc::clone(&backup_store) as Arc<dyn BackupStore>)
            .with_challenge_response(Arc::clone(&cr) as Arc<dyn ChallengeResponseProvider>);
        assert!(!svc.is_unlocked());

        let creds =
            MasterCredentials::from_password("core-master-pass").with_challenge_response_slot(2);
        svc.create_with_config("Core E2E Vault", DatabaseConfig::fast_test_v4_1(), creds);
        assert!(svc.is_unlocked());
        assert!(svc.is_dirty());

        let root_uuid = svc.database()?.root.uuid;
        let work_uuid = svc.create_group(root_uuid, "Work")?;
        let personal_uuid = svc.create_group(root_uuid, "Personal")?;

        let mut e1 = Entry::new();
        e1.tags = "cloud;prod".into();
        e1.set_plain_field(FIELD_TITLE, "Cloudflare Dashboard");
        e1.set_plain_field(FIELD_USERNAME, "admin@example.com");
        e1.set_protected_field(FIELD_PASSWORD, SecretString::from("pw-v1"));
        e1.set_plain_field(FIELD_URL, "https://dash.cloudflare.com");
        e1.set_plain_field(FIELD_NOTES, "DNS management");
        let e1_uuid = svc.add_entry(work_uuid, e1)?;

        // Update creates history snapshot
        svc.update_entry(e1_uuid, |entry| {
            entry.set_protected_field(FIELD_PASSWORD, SecretString::from("pw-v2"));
        })?;
        assert_eq!(
            svc.database()?.find_entry(e1_uuid).map(|e| e.history.len()),
            Some(1)
        );

        // Attach file with deduplication
        let ref_a = svc.attach_file(e1_uuid, "cert.pem", b"CERT-BYTES".to_vec(), true)?;
        let mut e2 = Entry::new();
        e2.set_plain_field(FIELD_TITLE, "Backup Cert");
        let e2_uuid = svc.add_entry(personal_uuid, e2)?;
        let ref_b = svc.attach_file(e2_uuid, "cert-copy.pem", b"CERT-BYTES".to_vec(), false)?;
        assert_eq!(ref_a, ref_b);
        assert_eq!(
            svc.read_attachment(e1_uuid, "cert.pem")?.data.as_slice(),
            b"CERT-BYTES"
        );

        // Restore history snapshot 0 (pw-v1)
        svc.restore_entry_history(e1_uuid, 0)?;
        assert_eq!(
            svc.database()?
                .find_entry(e1_uuid)
                .and_then(Entry::password),
            Some("pw-v1")
        );

        // Search finds Cloudflare under Work, respects Recycle Bin exclusion
        let hits = svc.search("cloudflare", &SearchOptions::default())?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].entry_uuid, e1_uuid);
        assert_eq!(hits[0].group_path, "Core E2E Vault / Work");

        // Move e2 to Recycle Bin (soft delete), verify excluded from default search
        svc.delete_entry(e2_uuid, false)?;
        assert_eq!(
            svc.search("Backup Cert", &SearchOptions::default())?.len(),
            0
        );
        assert_eq!(
            svc.search(
                "Backup Cert",
                &SearchOptions {
                    include_recycle_bin: true,
                    ..SearchOptions::default()
                }
            )?
            .len(),
            1
        );

        // Permanent delete from Recycle Bin records a tombstone
        svc.delete_entry(e2_uuid, false)?;
        assert!(
            svc.database()?
                .deleted_objects
                .iter()
                .any(|d| d.uuid == e2_uuid)
        );

        // Save twice to verify atomic save + rolling backup creation
        svc.save_as(&vault_path)?;
        assert!(!svc.is_dirty());
        let vault_id = svc.database_hash_hex()?;
        assert_eq!(backup_store.list_backups(&vault_id)?.len(), 0);

        svc.rename_group(work_uuid, "Engineering")?;
        svc.save()?;
        assert_eq!(backup_store.list_backups(&vault_id)?.len(), 1);

        // Lock and re-open from disk with password + challenge-response
        svc.lock();
        assert!(!svc.is_unlocked());
        assert!(matches!(svc.database(), Err(VaultError::Locked)));

        let reopen_creds =
            MasterCredentials::from_password("core-master-pass").with_challenge_response_slot(2);
        svc.open_file(&vault_path, reopen_creds)?;
        assert_eq!(
            svc.database()?
                .find_group(work_uuid)
                .map(|g| g.name.as_str()),
            Some("Engineering")
        );
        assert_eq!(
            svc.database()?
                .find_entry(e1_uuid)
                .and_then(Entry::password),
            Some("pw-v1")
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn vault_service_opens_real_keepassxc_v41_fixture_and_searches() -> Result<(), VaultError> {
        let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/keepassxc-v41-full.kdbx");
        let mut svc = VaultService::new();
        svc.open_file(
            &fixture_path,
            MasterCredentials::from_password("test-master-password"),
        )?;

        let passkey_hits = svc.search(
            "",
            &SearchOptions {
                only_passkeys: true,
                ..SearchOptions::default()
            },
        )?;
        assert_eq!(passkey_hits.len(), 1);
        assert_eq!(passkey_hits[0].title, "GitHub Passkey Login");
        assert!(passkey_hits[0].has_passkey);
        assert_eq!(passkey_hits[0].attachment_count, 1);

        let ssh_hits = svc.search("bastion", &SearchOptions::default())?;
        assert_eq!(ssh_hits.len(), 1);
        assert_eq!(ssh_hits[0].title, "Production Bastion");
        Ok(())
    }
}
