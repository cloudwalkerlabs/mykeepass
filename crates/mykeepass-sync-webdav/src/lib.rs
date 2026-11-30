//! Pure-Rust WebDAV provider for [`mykeepass_sync`].
//!
//! Part of the Portable Headless Core tier (zero C FFI, zero desktop dependencies).

use mykeepass_sync::SyncError;

/// Configuration for a WebDAV vault endpoint.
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
}
