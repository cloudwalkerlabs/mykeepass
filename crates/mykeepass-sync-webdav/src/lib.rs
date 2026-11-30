//! Pure-Rust WebDAV provider for [`mykeepass_sync`].
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).
//!
//! # Capabilities
//! - Built on `reqwest` (`rustls-tls-webpki-roots`) and `quick-xml`.
//! - `PROPFIND` (`Depth: 0`) `207 Multi-Status` metadata queries (`ETag`,
//!   `Last-Modified`, `Content-Length`) with `HEAD` fallback.
//! - Conditional optimistic concurrency via `If-Match` / `If-None-Match: *`
//!   (and optional temp-`PUT` + `MOVE` strategy) mapping HTTP `412 Precondition
//!   Failed` to [`SyncError::Conflict`].
//! - HTTP Basic, Digest (RFC 7616/2617 MD5 & SHA-256), Auto, and Bearer auth
//!   with `SecretStore` credential persistence and redacted `Debug`.
//! - Optional custom root CA certificate pinning for self-hosted WebDAV servers
//!   (Nextcloud, `OwnCloud`, Synology, Caddy, rclone).

pub mod auth;
pub mod client;
pub mod propfind;

use mykeepass_sync::SyncError;

pub use crate::auth::{DigestAlgorithm, DigestChallenge, WebDavAuth};
pub use crate::client::{UploadStrategy, WebDavClient, WebDavConfig};

/// Configuration summary for a WebDAV vault endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavEndpoint {
    /// Base URL of the WebDAV collection or target `.kdbx` resource.
    pub url: String,
    /// Optional username (passwords/tokens live in the platform `SecretStore`).
    pub username: Option<String>,
}

impl WebDavEndpoint {
    /// Validates that the endpoint uses an explicit HTTP(S) scheme.
    ///
    /// # Errors
    /// Returns [`SyncError::Transport`] when the URL does not start with `https://` or `http://`.
    pub fn validate(&self) -> Result<(), SyncError> {
        if self.url.starts_with("https://") || self.url.starts_with("http://") {
            Ok(())
        } else {
            Err(SyncError::Transport(
                "WebDAV URL must start with https:// or http://".to_owned(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_http_schemes() {
        let ep = WebDavEndpoint {
            url: "ftp://example.invalid/vault.kdbx".to_owned(),
            username: None,
        };
        assert!(ep.validate().is_err());
    }

    #[test]
    fn accepts_https_endpoint() {
        let ep = WebDavEndpoint {
            url: "https://cloud.example.invalid/remote.php/dav/files/alice/vault.kdbx".to_owned(),
            username: Some("alice".to_owned()),
        };
        assert!(ep.validate().is_ok());
    }

    #[test]
    fn resolves_relative_paths_and_rejects_traversal() -> Result<(), SyncError> {
        let client = WebDavClient::new(WebDavConfig::new(
            "https://cloud.example.invalid/remote.php/dav/files/alice/",
        ))?;
        let url = client.resolve_url("My Vaults/primary.kdbx")?;
        assert_eq!(
            url.as_str(),
            "https://cloud.example.invalid/remote.php/dav/files/alice/My%20Vaults/primary.kdbx"
        );
        assert!(matches!(
            client.resolve_url("../etc/passwd"),
            Err(SyncError::InvalidConfig(_))
        ));
        Ok(())
    }
}
