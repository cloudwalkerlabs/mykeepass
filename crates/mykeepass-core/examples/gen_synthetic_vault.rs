//! Generates a disposable synthetic KDBX 4.1 vault for M3 responsiveness tests
//! and paired Iced/Compose performance benchmarks.
//!
//! Usage:
//!   `cargo run --release -p mykeepass-core --example gen_synthetic_vault -- <output.kdbx> [count] [password]`

use std::path::PathBuf;

use mykeepass_core::{MasterCredentials, VaultService};
use mykeepass_kdbx::{
    DatabaseConfig, Entry, FIELD_NOTES, FIELD_PASSWORD, FIELD_TITLE, FIELD_URL, FIELD_USERNAME,
};
use secrecy::SecretString;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let Some(out_path) = args.get(1).map(PathBuf::from) else {
        return Err(
            "usage: gen_synthetic_vault <output.kdbx> [entry_count=10000] [password=synthetic-m0-only] [--fast-kdf]"
                .into(),
        );
    };
    let count: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10_000);
    let password = args
        .get(3)
        .cloned()
        .unwrap_or_else(|| "synthetic-m0-only".to_owned());
    let fast_kdf = args.iter().any(|a| a == "--fast-kdf");

    let mut vault = VaultService::new();
    if fast_kdf {
        vault.create_with_config(
            "Synthetic M3",
            DatabaseConfig::fast_test_v4_1(),
            MasterCredentials::from_password(password.as_str()),
        );
    } else {
        vault.create(
            "Synthetic M0",
            MasterCredentials::from_password(password.as_str()),
        );
    }

    let root = vault.database()?.root.uuid;
    for index in 0..count {
        let mut entry = Entry::new();
        entry.set_plain_field(FIELD_TITLE, format!("Item {index:05}"));
        entry.set_plain_field(FIELD_USERNAME, format!("user{index:05}@example.test"));
        entry.set_plain_field(
            FIELD_URL,
            format!("https://service-{index:05}.example.test"),
        );
        if index % 250 == 0 {
            entry.set_plain_field(
                FIELD_NOTES,
                format!("Synthetic entry #{index:05} for M3 validation."),
            );
        }
        entry.set_protected_field(
            FIELD_PASSWORD,
            SecretString::from(format!("synthetic-pass-{index:05}")),
        );
        vault.add_entry(root, entry)?;
    }

    vault.save_as(&out_path)?;
    let bytes = std::fs::metadata(&out_path)?.len();
    println!("generated count={count} bytes={bytes} fast_kdf={fast_kdf}");
    Ok(())
}
