//! Native async desktop file dialogs powered by `rfd` (pure-Rust XDG Desktop
//! Portal on Linux, native `NSOpenPanel`/`NSSavePanel` on macOS, Common Item
//! Dialog on Windows).

use std::path::{Path, PathBuf};

use rfd::AsyncFileDialog;

/// Native async file picker helpers for vaults, keyfiles, attachments, and TLS certificates.
pub struct DesktopFileDialog;

impl DesktopFileDialog {
    /// Opens a file picker filtered to `KeePass` `.kdbx` vaults.
    pub async fn pick_vault_open(start_dir: Option<&Path>) -> Option<PathBuf> {
        let mut dialog = AsyncFileDialog::new()
            .set_title("Open KeePass Vault")
            .add_filter("KeePass Database (*.kdbx)", &["kdbx"]);
        if let Some(dir) = existing_directory(start_dir).await {
            dialog = dialog.set_directory(dir);
        }
        dialog.pick_file().await.map(|h| h.path().to_path_buf())
    }

    /// Opens a save-file dialog for creating or exporting a `.kdbx` vault.
    pub async fn pick_vault_save(start_dir: Option<&Path>, default_name: &str) -> Option<PathBuf> {
        let mut dialog = AsyncFileDialog::new()
            .set_title("Create KeePass Vault")
            .set_file_name(default_name)
            .add_filter("KeePass Database (*.kdbx)", &["kdbx"]);
        if let Some(dir) = existing_directory(start_dir).await {
            dialog = dialog.set_directory(dir);
        }
        dialog.save_file().await.map(|h| h.path().to_path_buf())
    }

    /// Opens a file picker for selecting an existing keyfile.
    pub async fn pick_keyfile_open(start_dir: Option<&Path>) -> Option<PathBuf> {
        let mut dialog = AsyncFileDialog::new()
            .set_title("Select Keyfile")
            .add_filter("Keyfiles (*.keyx, *.key)", &["keyx", "key"])
            .add_filter("All Files", &["*"]);
        if let Some(dir) = existing_directory(start_dir).await {
            dialog = dialog.set_directory(dir);
        }
        dialog.pick_file().await.map(|h| h.path().to_path_buf())
    }

    /// Opens a save-file dialog for generating a new XML v2.0 `.keyx` keyfile.
    pub async fn pick_keyfile_save(
        start_dir: Option<&Path>,
        default_name: &str,
    ) -> Option<PathBuf> {
        let mut dialog = AsyncFileDialog::new()
            .set_title("Save Generated Keyfile")
            .set_file_name(default_name)
            .add_filter("KeePass Keyfile (*.keyx)", &["keyx"]);
        if let Some(dir) = existing_directory(start_dir).await {
            dialog = dialog.set_directory(dir);
        }
        dialog.save_file().await.map(|h| h.path().to_path_buf())
    }

    /// Opens a file picker for attaching an arbitrary binary file to an entry.
    pub async fn pick_attachment_open(start_dir: Option<&Path>) -> Option<PathBuf> {
        let mut dialog = AsyncFileDialog::new().set_title("Attach File to Entry");
        if let Some(dir) = existing_directory(start_dir).await {
            dialog = dialog.set_directory(dir);
        }
        dialog.pick_file().await.map(|h| h.path().to_path_buf())
    }

    /// Opens a save-file dialog for exporting an entry attachment.
    pub async fn pick_attachment_save(
        start_dir: Option<&Path>,
        default_name: &str,
    ) -> Option<PathBuf> {
        let mut dialog = AsyncFileDialog::new()
            .set_title("Export Attachment")
            .set_file_name(default_name);
        if let Some(dir) = existing_directory(start_dir).await {
            dialog = dialog.set_directory(dir);
        }
        dialog.save_file().await.map(|h| h.path().to_path_buf())
    }

    /// Opens a file picker for selecting a custom PEM root CA certificate for WebDAV.
    pub async fn pick_pem_open(start_dir: Option<&Path>) -> Option<PathBuf> {
        let mut dialog = AsyncFileDialog::new()
            .set_title("Select Custom Root CA Certificate (PEM)")
            .add_filter(
                "PEM Certificates (*.pem, *.crt, *.cer)",
                &["pem", "crt", "cer"],
            )
            .add_filter("All Files", &["*"]);
        if let Some(dir) = existing_directory(start_dir).await {
            dialog = dialog.set_directory(dir);
        }
        dialog.pick_file().await.map(|h| h.path().to_path_buf())
    }
}

// Metadata checks belong on workers too, even when the picker itself is async.
async fn existing_directory(start_dir: Option<&Path>) -> Option<PathBuf> {
    let path = start_dir?.to_path_buf();
    tokio::task::spawn_blocking(move || path.exists().then_some(path))
        .await
        .ok()
        .flatten()
}
