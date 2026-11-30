//! Integration tests verifying lossless parsing, round-tripping, and safe
//! KDBX 3.1 -> 4.1 upgrading against real KeePassXC 2.8.0 fixture databases.

use std::path::{Path, PathBuf};

use mykeepass_kdbx::{
    Cipher, CompositeKey, Database, EntryValue, FormatVersion, KdbxError, KdfConfig, KeyFile,
    KeyFileFormat, XmlElement, XmlNode,
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

#[allow(clippy::too_many_lines)]
#[test]
fn real_keepassxc_v41_full_fixture_lossless_round_trip() -> Result<(), KdbxError> {
    let path = fixtures_dir().join("keepassxc-v41-full.kdbx");
    let key = CompositeKey::from_password("test-master-password");

    let mut db = Database::open_file(&path, &key)?;
    assert_eq!(db.config.version, FormatVersion::V4_1);
    assert_eq!(db.config.cipher, Cipher::Aes256Cbc);
    assert_eq!(db.meta.database_name, "KeePassXC Fixture Vault");
    assert_eq!(
        db.meta.database_description,
        "Real KeePassXC 2.8.0 KDBX 4.1 fixture database"
    );
    assert_eq!(db.meta.default_user_name, "fixture-user");
    assert_eq!(db.meta.color, "#1E88E5");
    assert_eq!(
        db.meta.custom_data.get("MyKeePassFixtureMeta"),
        Some("preserved-meta-value")
    );

    // Custom icon (including KDBX 4.1 <Name>)
    assert_eq!(db.meta.custom_icons.len(), 1);
    assert_eq!(db.meta.custom_icons[0].name.as_deref(), Some("PixelIcon"));
    assert!(
        db.meta.custom_icons[0]
            .data
            .starts_with(&[0x89, 0x50, 0x4E, 0x47])
    );

    // Browser associations in Root group CustomData
    let browser_settings = db
        .root
        .custom_data
        .get("KeePassXC-Browser Settings")
        .ok_or_else(|| KdbxError::Xml("missing KeePassXC-Browser Settings".into()))?;
    assert!(browser_settings.contains("firefox-dev"));

    // GitHub Passkey entry + history + attachment
    let gh_uuid = Uuid::from_bytes([0x11; 16]);
    let gh = db
        .find_entry(gh_uuid)
        .ok_or_else(|| KdbxError::Xml("missing GitHub entry".into()))?;
    assert_eq!(gh.title(), Some("GitHub Passkey Login"));
    assert_eq!(gh.username(), Some("octocat"));
    assert_eq!(gh.password(), Some("rotated-password-v2"));
    assert_eq!(gh.url(), Some("https://github.com"));
    assert_eq!(gh.notes(), Some("Primary developer account"));
    assert!(gh.has_passkey());
    assert_eq!(
        gh.get_field("KPEX_PASSKEY_RELYING_PARTY")
            .map(EntryValue::expose),
        Some("github.com")
    );
    assert_eq!(
        gh.get_field("KPEX_PASSKEY_CREDENTIAL_ID")
            .map(EntryValue::expose),
        Some("dGVzdC1jcmVkZW50aWFsLWlk")
    );
    let pem = gh
        .get_field("KPEX_PASSKEY_PRIVATE_KEY_PEM")
        .ok_or_else(|| KdbxError::Xml("missing KPEX_PASSKEY_PRIVATE_KEY_PEM".into()))?;
    assert!(pem.is_protected());
    assert!(pem.expose().contains("BEGIN PRIVATE KEY"));
    assert_eq!(
        gh.custom_data.get("KeePassXC-CustomEntryTag"),
        Some("entry-meta-ok")
    );

    // Real KeePassXC history snapshot from password rotation + attachment import
    assert_ne!(gh.history.len(), 0);
    assert!(
        gh.history
            .iter()
            .any(|h| h.password() == Some("initial-password-v1"))
    );

    // Real KeePassXC binary attachment on GitHub entry
    let gh_att = gh
        .binaries
        .iter()
        .find(|b| b.key == "recovery-codes.txt")
        .ok_or_else(|| KdbxError::Xml("missing recovery-codes.txt attachment".into()))?;
    let gh_blob = db
        .binaries
        .get(gh_att.ref_id)
        .ok_or_else(|| KdbxError::Xml("missing binary blob for recovery-codes.txt".into()))?;
    assert_eq!(
        gh_blob.data.as_slice(),
        b"MyKeePass binary attachment payload v1\n"
    );

    // Nested Work group + Production Bastion entry + attachment
    let bastion_uuid = Uuid::from_bytes([0x33; 16]);
    let bastion = db
        .find_entry(bastion_uuid)
        .ok_or_else(|| KdbxError::Xml("missing Production Bastion entry".into()))?;
    assert_eq!(bastion.title(), Some("Production Bastion"));
    assert_eq!(bastion.password(), Some("bastion-secret-99"));
    let ssh_att = bastion
        .binaries
        .iter()
        .find(|b| b.key == "id_ed25519.pub")
        .ok_or_else(|| KdbxError::Xml("missing id_ed25519.pub attachment".into()))?;
    let ssh_blob = db
        .binaries
        .get(ssh_att.ref_id)
        .ok_or_else(|| KdbxError::Xml("missing binary blob for id_ed25519.pub".into()))?;
    assert_eq!(ssh_blob.data.as_slice(), b"SSH public key payload\n");

    // DeletedObjects tombstone
    assert!(
        db.deleted_objects
            .iter()
            .any(|d| d.uuid == Uuid::from_bytes([0xEE; 16]))
    );

    // Add unknown plain + protected XML elements to prove lossless round-tripping
    db.meta.unknown_elements.push(XmlElement {
        name: "ThirdPartyMetaExtension".into(),
        attributes: vec![("schema".into(), "v1".into())],
        children: vec![XmlNode::Text("do-not-drop".into())],
        protected_value: None,
    });
    if let Some(entry_mut) = db.find_entry_mut(gh_uuid) {
        entry_mut.unknown_elements.push(XmlElement {
            name: "PluginProtectedBlob".into(),
            attributes: vec![("Protected".into(), "True".into())],
            children: Vec::new(),
            protected_value: Some(SecretString::from("plugin-secret-payload")),
        });
    }

    // Round-trip save -> reopen
    let saved_bytes = db.to_bytes(&key)?;
    let reopened = Database::open_bytes(&saved_bytes, &key)?;

    assert_eq!(reopened.meta, db.meta);
    assert_eq!(reopened.root, db.root);
    assert_eq!(reopened.deleted_objects, db.deleted_objects);
    assert_eq!(reopened.binaries.len(), db.binaries.len());
    assert_eq!(
        reopened
            .find_entry(gh_uuid)
            .and_then(|e| e.unknown_elements.first())
            .and_then(|u| u.protected_value.as_ref())
            .map(ExposeSecret::expose_secret),
        Some("plugin-secret-payload")
    );

    Ok(())
}

#[test]
fn real_keepassxc_v40_keyfile_fixture_round_trip() -> Result<(), KdbxError> {
    let db_path = fixtures_dir().join("keepassxc-v41-keyfile.kdbx");
    let kf_path = fixtures_dir().join("keepassxc-v41.keyx");

    let keyfile = KeyFile::from_file(&kf_path)?;
    assert_eq!(keyfile.format(), KeyFileFormat::XmlV2);

    // Password alone must fail
    let pw_only = CompositeKey::from_password("keyfile-pass-42");
    assert!(matches!(
        Database::open_file(&db_path, &pw_only),
        Err(KdbxError::InvalidCredentials)
    ));

    // Password + XML v2.0 keyfile succeeds
    let key = CompositeKey::from_password("keyfile-pass-42").with_key_file(keyfile);
    let mut db = Database::open_file(&db_path, &key)?;
    assert_eq!(db.config.version, FormatVersion::V4_0);
    assert_eq!(db.config.cipher, Cipher::ChaCha20);
    assert_eq!(db.meta.database_name, "Keyfile Vault");
    assert_eq!(db.root.entries.len(), 1);
    assert_eq!(db.root.entries[0].title(), Some("Keyfile Entry"));
    assert_eq!(db.root.entries[0].username(), Some("alice"));
    assert_eq!(
        db.root.entries[0].password(),
        Some("entry-secret-with-keyfile")
    );
    assert_eq!(db.root.entries[0].url(), Some("https://vault.example.org"));

    let saved = db.to_bytes(&key)?;
    let reopened = Database::open_bytes(&saved, &key)?;
    assert_eq!(reopened.root, db.root);
    Ok(())
}

#[test]
fn real_keepassxc_v31_legacy_fixture_read_and_upgrade_to_v41() -> Result<(), KdbxError> {
    let db_path = fixtures_dir().join("keepassxc-v31-legacy.kdbx");
    let key = CompositeKey::from_password("legacy-v31-pass");

    // Wrong password must fail cleanly
    let bad_key = CompositeKey::from_password("not-the-password");
    assert!(matches!(
        Database::open_file(&db_path, &bad_key),
        Err(KdbxError::InvalidCredentials)
    ));

    let mut db = Database::open_file(&db_path, &key)?;
    assert_eq!(db.config.version, FormatVersion::V3_1);
    assert_eq!(db.config.cipher, Cipher::Aes256Cbc);
    assert_eq!(db.root.entries.len(), 1);

    let entry = &db.root.entries[0];
    assert_eq!(entry.title(), Some("Legacy Account"));
    assert_eq!(entry.username(), Some("legacyuser"));
    assert_eq!(entry.password(), Some("legacy-secret-2"));
    assert_eq!(entry.url(), Some("https://legacy.example.com"));
    assert_ne!(entry.history.len(), 0);
    assert!(
        entry
            .history
            .iter()
            .any(|h| h.password() == Some("legacy-secret-1"))
    );

    // KDBX 3.1 <Meta><Binaries> attachment was extracted into BinaryPool
    let att = entry
        .binaries
        .iter()
        .find(|b| b.key == "note.txt")
        .ok_or_else(|| KdbxError::Xml("missing KDBX 3.1 note.txt attachment".into()))?;
    let blob = db
        .binaries
        .get(att.ref_id)
        .ok_or_else(|| KdbxError::Xml("missing KDBX 3.1 binary payload".into()))?;
    assert_eq!(blob.data.as_slice(), b"KDBX 3.1 attachment content\n");

    // Writing KDBX 3.1 directly is disallowed until explicitly upgraded
    assert!(matches!(
        db.to_bytes(&key),
        Err(KdbxError::UnsupportedVersion(3, 1))
    ));

    // Safe upgrade to KDBX 4.1 (use lightweight Argon2id params in test)
    db.upgrade_to_v4_1();
    db.config.kdf = KdfConfig::fast_test_argon2id([0x44u8; 32]);
    let upgraded_bytes = db.to_bytes(&key)?;

    let reopened = Database::open_bytes(&upgraded_bytes, &key)?;
    assert_eq!(reopened.config.version, FormatVersion::V4_1);
    assert_eq!(reopened.root.entries.len(), 1);
    assert_eq!(reopened.root.entries[0].title(), Some("Legacy Account"));
    assert_eq!(reopened.root.entries[0].password(), Some("legacy-secret-2"));
    assert!(
        reopened.root.entries[0]
            .history
            .iter()
            .any(|h| h.password() == Some("legacy-secret-1"))
    );
    let upgraded_att_id = reopened.root.entries[0].binaries[0].ref_id;
    assert_eq!(
        reopened
            .binaries
            .get(upgraded_att_id)
            .map(|b| b.data.as_slice()),
        Some(b"KDBX 3.1 attachment content\n".as_slice())
    );

    Ok(())
}
