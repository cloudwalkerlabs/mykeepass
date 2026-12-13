//! Non-blocking user approval gate for browser pairing, login access, and WebAuthn passkeys.

use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot};
use url::Url;
use uuid::Uuid;

/// Non-secret summary of a matching login entry shown during `get-logins` approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginApprovalSummary {
    /// Entry title.
    pub title: String,
    /// Account username.
    pub username: String,
}

fn host_and_port(url: &Url) -> Option<String> {
    let host = url.host_str().filter(|h| !h.is_empty())?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

/// Formats a browser URL into a concise, human-readable site label (host and optional
/// non-default port) without leaking query strings, paths, fragments, or credentials.
///
/// Returns a fixed neutral label (`"this site"`) whenever no host can be parsed.
#[must_use]
pub fn display_site_for_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return "this site".to_owned();
    }
    if let Some(site) = Url::parse(trimmed).ok().and_then(|u| host_and_port(&u)) {
        return site;
    }
    if !trimmed.contains("://")
        && let Some(site) = Url::parse(&format!("https://{trimmed}"))
            .ok()
            .filter(|u| u.username().is_empty() && u.password().is_none())
            .and_then(|u| host_and_port(&u))
    {
        return site;
    }
    "this site".to_owned()
}

/// A candidate passkey offered to the user during `passkeys-get` approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCandidate {
    /// Entry UUID storing the passkey.
    pub entry_uuid: Uuid,
    /// Entry title.
    pub title: String,
    /// Relying Party ID (`rpId`).
    pub relying_party: String,
    /// Account username.
    pub username: String,
}

/// Non-secret destination for a newly registered credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyDestination {
    /// Stable vault identity.
    pub entry_uuid: Uuid,
    /// Entry title.
    pub title: String,
    /// Group path and account.
    pub detail: String,
}

/// Action requiring explicit user confirmation in the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRequest {
    /// Browser extension requests pairing with the active vault.
    Associate {
        /// Ephemeral `clientID` sent by the browser extension.
        client_id: String,
        /// Suggested human-readable association name.
        suggested_name: String,
    },
    /// Browser extension requests matching credentials for a URL.
    GetLogins {
        /// Target page URL.
        url: String,
        /// Form submission destination URL when it contributed additional matches.
        submit_url: Option<String>,
        /// Number of matching entries found.
        match_count: usize,
        /// Non-secret summaries of the matching login entries.
        entries: Vec<LoginApprovalSummary>,
    },
    /// Browser extension requests saving or updating a login entry.
    SetLogin {
        /// Target URL.
        url: String,
        /// Account username.
        username: String,
        /// `true` if updating an existing entry, `false` if creating a new one.
        is_update: bool,
    },
    /// Browser extension requests creating a new WebAuthn passkey.
    PasskeyRegister {
        /// Eligible entries in the pinned vault, site matches first.
        destinations: std::sync::Arc<Vec<PasskeyDestination>>,
        /// Browser origin (e.g. `https://github.com`).
        origin: String,
        /// Relying Party ID (e.g. `github.com`).
        rp_id: String,
        /// Account username.
        username: String,
    },
    /// Browser extension requests signing a WebAuthn passkey assertion.
    PasskeyGet {
        /// Browser origin (e.g. `https://github.com`).
        origin: String,
        /// Relying Party ID (e.g. `github.com`).
        rp_id: String,
        /// Matching passkey candidates available in the vault.
        candidates: Vec<PasskeyCandidate>,
    },
}

/// User decision returned for an [`ApprovalRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// Approved with an optional association name (used by `Associate`).
    Approved {
        /// Confirmed association name for `Associate` requests.
        association_name: Option<String>,
    },
    /// Approved a specific passkey entry UUID for registration or assertion.
    ApprovedPasskey {
        /// Selected entry UUID to save to or sign with.
        entry_uuid: Uuid,
    },
    /// Explicitly denied or timed out / cancelled by lock.
    Denied,
}

/// Async user-consent interface injected into the browser protocol handler.
#[async_trait]
pub trait ApprovalGate: Send + Sync {
    /// Prompts the user (asynchronously, never blocking the UI thread) for consent.
    async fn request_approval(&self, request: ApprovalRequest) -> ApprovalDecision;
}

/// Pending approval envelope delivered over a channel to the UI controller.
pub struct PendingApprovalEnvelope {
    /// The request details to display in the Slint approval modal.
    pub request: ApprovalRequest,
    /// One-shot channel to send the user's decision back to the waiting browser task.
    pub respond: oneshot::Sender<ApprovalDecision>,
}

/// Channel-backed [`ApprovalGate`] that forwards requests to a UI controller (e.g. Slint)
/// without blocking the browser IPC worker or UI thread.
pub struct ChannelApprovalGate {
    tx: mpsc::Sender<PendingApprovalEnvelope>,
}

impl ChannelApprovalGate {
    /// Creates a new gate and its receiving end for the UI controller.
    #[must_use]
    pub fn channel(buffer: usize) -> (Self, mpsc::Receiver<PendingApprovalEnvelope>) {
        let (tx, rx) = mpsc::channel(buffer.max(1));
        (Self { tx }, rx)
    }
}

#[async_trait]
impl ApprovalGate for ChannelApprovalGate {
    async fn request_approval(&self, request: ApprovalRequest) -> ApprovalDecision {
        let (respond, rx) = oneshot::channel();
        if self
            .tx
            .try_send(PendingApprovalEnvelope { request, respond })
            .is_err()
        {
            return ApprovalDecision::Denied;
        }
        tokio::time::timeout(std::time::Duration::from_secs(60), rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(ApprovalDecision::Denied)
    }
}

/// Test-only gate that automatically approves requests (selecting the first passkey candidate).
#[derive(Debug, Default)]
pub struct AutoApproveGate;

#[async_trait]
impl ApprovalGate for AutoApproveGate {
    async fn request_approval(&self, request: ApprovalRequest) -> ApprovalDecision {
        match request {
            ApprovalRequest::Associate { suggested_name, .. } => ApprovalDecision::Approved {
                association_name: Some(suggested_name),
            },
            ApprovalRequest::PasskeyGet { candidates, .. } => {
                candidates.first().map_or(ApprovalDecision::Denied, |c| {
                    ApprovalDecision::ApprovedPasskey {
                        entry_uuid: c.entry_uuid,
                    }
                })
            }
            ApprovalRequest::GetLogins { .. }
            | ApprovalRequest::SetLogin { .. }
            | ApprovalRequest::PasskeyRegister { .. } => ApprovalDecision::Approved {
                association_name: None,
            },
        }
    }
}

/// Test-only gate that denies every request.
#[derive(Debug, Default)]
pub struct AutoDenyGate;

#[async_trait]
impl ApprovalGate for AutoDenyGate {
    async fn request_approval(&self, _request: ApprovalRequest) -> ApprovalDecision {
        ApprovalDecision::Denied
    }
}
