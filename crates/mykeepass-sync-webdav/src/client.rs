//! Pure-Rust WebDAV [`RemoteStorage`] client built on `reqwest` (`rustls-tls`)
//! and `quick-xml`.

use std::time::Duration;

use async_trait::async_trait;
use http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH, LAST_MODIFIED,
    WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use mykeepass_sync::{
    RemoteBlob, RemoteMetadata, RemoteStorage, ServerCapabilities, SyncError, UploadCondition,
};
use rand::RngCore;
use reqwest::{Certificate, Client};
use secrecy::ExposeSecret;
use tokio::sync::Mutex;
use url::Url;

use crate::auth::{DigestChallenge, WebDavAuth};
use crate::propfind::{PROPFIND_STAT_BODY, parse_http_date, parse_propfind_stat};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_USER_AGENT: &str = concat!("MyKeePass/", env!("CARGO_PKG_VERSION"));
const MAX_PROPFIND_BYTES: usize = 1024 * 1024;

/// Strategy used by [`WebDavClient::upload_atomic`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum UploadStrategy {
    /// Direct conditional `PUT` with `If-Match` / `If-None-Match: *` (default).
    #[default]
    DirectPut,
    /// Write to a sibling temporary file via `PUT`, then atomically replace target via WebDAV `MOVE`.
    TempPutThenMove,
}

/// Configuration for [`WebDavClient`].
#[derive(Clone)]
pub struct WebDavConfig {
    /// Base URL of the WebDAV collection or target `.kdbx` resource (`https://` or `http://`).
    pub base_url: String,
    /// Authentication configuration (secrets held in `SecretString`).
    pub auth: WebDavAuth,
    /// Optional PEM-encoded custom root CA certificate(s) for self-hosted WebDAV servers.
    pub custom_root_cas_pem: Vec<Vec<u8>>,
    /// When `true` (and `custom_root_cas_pem` is non-empty), disable built-in root CAs and
    /// trust ONLY the pinned custom root CA(s).
    pub pin_custom_root_cas_only: bool,
    /// When `true`, accept self-signed or otherwise invalid HTTPS certificates.
    pub accept_invalid_certs: bool,
    /// Upload strategy (`DirectPut` or `TempPutThenMove`).
    pub upload_strategy: UploadStrategy,
    /// TCP/TLS connection timeout (default: 15s).
    pub connect_timeout: Duration,
    /// Total HTTP request timeout (default: 60s).
    pub request_timeout: Duration,
    /// Custom `User-Agent` header value.
    pub user_agent: String,
}

impl std::fmt::Debug for WebDavConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavConfig")
            .field("upload_strategy", &self.upload_strategy)
            .finish_non_exhaustive()
    }
}

impl WebDavConfig {
    /// Creates a [`WebDavConfig`] with standard defaults and no authentication.
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            auth: WebDavAuth::None,
            custom_root_cas_pem: Vec::new(),
            pin_custom_root_cas_only: false,
            accept_invalid_certs: false,
            upload_strategy: UploadStrategy::DirectPut,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
        }
    }

    /// Sets the authentication credentials.
    #[must_use]
    pub fn with_auth(mut self, auth: WebDavAuth) -> Self {
        self.auth = auth;
        self
    }

    /// Adds a PEM-encoded custom root CA certificate.
    #[must_use]
    pub fn with_custom_root_ca_pem(mut self, pem: Vec<u8>) -> Self {
        self.custom_root_cas_pem.push(pem);
        self
    }

    /// Pins TLS trust strictly to configured custom root CA certificates (disables built-in roots).
    #[must_use]
    pub const fn pin_custom_root_cas_only(mut self, pin_only: bool) -> Self {
        self.pin_custom_root_cas_only = pin_only;
        self
    }

    /// Configures whether to accept self-signed or otherwise unverified HTTPS certificates.
    #[must_use]
    pub const fn with_accept_invalid_certs(mut self, accept: bool) -> Self {
        self.accept_invalid_certs = accept;
        self
    }

    /// Configures the atomic upload strategy.
    #[must_use]
    pub const fn with_upload_strategy(mut self, strategy: UploadStrategy) -> Self {
        self.upload_strategy = strategy;
        self
    }
}

/// Pure-Rust WebDAV implementation of [`RemoteStorage`].
pub struct WebDavClient {
    base_url: Url,
    auth: WebDavAuth,
    upload_strategy: UploadStrategy,
    http: Client,
    digest_state: Mutex<Option<DigestChallenge>>,
}

impl std::fmt::Debug for WebDavClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavClient")
            .field("upload_strategy", &self.upload_strategy)
            .finish_non_exhaustive()
    }
}

impl WebDavClient {
    /// Constructs a new [`WebDavClient`] with `rustls` TLS and optional custom root CA pinning.
    ///
    /// # Errors
    /// Returns [`SyncError::InvalidConfig`] if the URL scheme is invalid or custom CA PEM cannot
    /// be parsed, or [`SyncError::Transport`] if the HTTP client cannot be initialized.
    pub fn new(config: WebDavConfig) -> Result<Self, SyncError> {
        let base_url = Url::parse(&config.base_url)
            .map_err(|e| SyncError::InvalidConfig(format!("invalid WebDAV URL: {e}")))?;
        if base_url.scheme() != "https" && base_url.scheme() != "http" {
            return Err(SyncError::InvalidConfig(
                "WebDAV URL must start with https:// or http://".into(),
            ));
        }
        if !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.query().is_some()
            || base_url.fragment().is_some()
        {
            return Err(SyncError::InvalidConfig(
                "use a WebDAV endpoint URL without credentials, query or fragment. Enter credentials in the credential fields"
                    .into(),
            ));
        }
        let loopback_http = base_url.scheme() == "http";
        if loopback_http
            && !matches!(
                base_url.host(),
                Some(url::Host::Ipv4(ip)) if ip.is_loopback()
            )
            && !matches!(
                base_url.host(),
                Some(url::Host::Ipv6(ip)) if ip.is_loopback()
            )
        {
            return Err(SyncError::InvalidConfig(
                "WebDAV requires HTTPS outside loopback".into(),
            ));
        }
        if config.accept_invalid_certs {
            return Err(SyncError::InvalidConfig(
                "WebDAV requires certificate verification. Disable the legacy insecure setting and configure a trusted certificate or custom root CA".into(),
            ));
        }
        if config.pin_custom_root_cas_only && config.custom_root_cas_pem.is_empty() {
            return Err(SyncError::InvalidConfig(
                "pin_custom_root_cas_only requires at least one custom root CA certificate".into(),
            ));
        }

        let mut builder = Client::builder()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .user_agent(config.user_agent)
            .redirect(reqwest::redirect::Policy::none());

        if loopback_http {
            builder = builder.no_proxy();
        }

        if config.pin_custom_root_cas_only {
            builder = builder.tls_built_in_root_certs(false);
        }

        for pem in &config.custom_root_cas_pem {
            let certs = Certificate::from_pem_bundle(pem).map_err(|e| {
                SyncError::InvalidConfig(format!("invalid custom root CA PEM certificate: {e}"))
            })?;
            if certs.is_empty() {
                return Err(SyncError::InvalidConfig(
                    "custom root CA PEM contains no certificates".into(),
                ));
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }

        let http = builder.build().map_err(|e| {
            SyncError::Transport(format!(
                "failed to initialize HTTP client: {}",
                e.without_url()
            ))
        })?;

        Ok(Self {
            base_url,
            auth: config.auth,
            upload_strategy: config.upload_strategy,
            http,
            digest_state: Mutex::new(None),
        })
    }

    /// Resolves a relative vault path against the configured base URL.
    ///
    /// # Errors
    /// Returns [`SyncError::InvalidConfig`] if `path` contains `..` path traversal segments.
    pub fn resolve_url(&self, path: &str) -> Result<Url, SyncError> {
        let trimmed = path.trim().trim_start_matches('/');
        if trimmed.is_empty() {
            return Ok(self.base_url.clone());
        }

        let mut url = self.base_url.clone();
        {
            let mut segments = url.path_segments_mut().map_err(|()| {
                SyncError::InvalidConfig("WebDAV base URL cannot be a base path".into())
            })?;
            segments.pop_if_empty();
            for part in trimmed.split('/') {
                if part.is_empty() || part == "." {
                    continue;
                }
                if part == ".." {
                    return Err(SyncError::InvalidConfig(
                        "remote path must not contain '..' segments".into(),
                    ));
                }
                segments.push(part);
            }
        }
        Ok(url)
    }

    async fn send_request(
        &self,
        method: Method,
        url: &Url,
        extra_headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, SyncError> {
        let uri_for_digest = request_target(url);
        let auth_header = self
            .initial_auth_header(method.as_str(), &uri_for_digest)
            .await?;

        let response = self
            .execute_once(
                &method,
                url,
                &extra_headers,
                auth_header.as_deref().map(String::as_str),
                body.as_deref(),
            )
            .await?;

        if response.status() == StatusCode::UNAUTHORIZED
            && matches!(
                self.auth,
                WebDavAuth::Digest { .. } | WebDavAuth::Auto { .. }
            )
            && let Some((username, password)) = self.auth.user_pass()
        {
            let www_values: Vec<&str> = response
                .headers()
                .get_all(WWW_AUTHENTICATE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();

            if let Some(mut challenge) = DigestChallenge::parse_headers(www_values)? {
                let digest_header = challenge.build_authorization_header(
                    username,
                    password,
                    method.as_str(),
                    &uri_for_digest,
                );
                {
                    let mut guard = self.digest_state.lock().await;
                    *guard = Some(challenge);
                }
                return self
                    .execute_once(
                        &method,
                        url,
                        &extra_headers,
                        Some(digest_header.as_str()),
                        body.as_deref(),
                    )
                    .await;
            }
        }

        Ok(response)
    }

    async fn initial_auth_header(
        &self,
        method: &str,
        uri: &str,
    ) -> Result<Option<zeroize::Zeroizing<String>>, SyncError> {
        match &self.auth {
            WebDavAuth::None => Ok(None),
            WebDavAuth::Basic { username, password } => {
                Ok(Some(WebDavAuth::format_basic_header(username, password)))
            }
            WebDavAuth::Bearer(token) => Ok(Some(zeroize::Zeroizing::new(format!(
                "Bearer {}",
                token.expose_secret()
            )))),
            WebDavAuth::Digest { username, password } => {
                let mut guard = self.digest_state.lock().await;
                Ok(guard
                    .as_mut()
                    .map(|ch| ch.build_authorization_header(username, password, method, uri)))
            }
            WebDavAuth::Auto { username, password } => {
                let mut guard = self.digest_state.lock().await;
                if let Some(ch) = guard.as_mut() {
                    Ok(Some(ch.build_authorization_header(
                        username, password, method, uri,
                    )))
                } else {
                    Ok(Some(WebDavAuth::format_basic_header(username, password)))
                }
            }
        }
    }

    async fn execute_once(
        &self,
        method: &Method,
        url: &Url,
        extra_headers: &HeaderMap,
        auth_header: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<reqwest::Response, SyncError> {
        let mut req = self.http.request(method.clone(), url.clone());
        req = req.headers(extra_headers.clone());
        if let Some(auth) = auth_header {
            let mut val = HeaderValue::from_str(auth).map_err(|_| {
                SyncError::InvalidConfig("invalid Authorization header value".into())
            })?;
            val.set_sensitive(true);
            req = req.header(AUTHORIZATION, val);
        }
        if let Some(payload) = body {
            req = req.body(payload.to_vec());
        }
        let response = req.send().await.map_err(|e| {
            SyncError::Transport(format!("HTTP request failed: {}", e.without_url()))
        })?;
        if response.status().is_redirection() {
            return Err(SyncError::InvalidConfig(
                "WebDAV endpoint redirected the request. Configure the final endpoint URL".into(),
            ));
        }
        Ok(response)
    }

    async fn head_stat(&self, url: &Url) -> Result<Option<RemoteMetadata>, SyncError> {
        let resp = self
            .send_request(Method::HEAD, url, HeaderMap::new(), None)
            .await?;
        match resp.status() {
            StatusCode::OK | StatusCode::NO_CONTENT => {
                Ok(Some(metadata_from_headers(resp.headers())))
            }
            StatusCode::NOT_FOUND => Ok(None),
            status => Err(map_error_status(status, "HEAD")),
        }
    }

    async fn upload_direct_put(
        &self,
        path: &str,
        url: &Url,
        bytes: Vec<u8>,
        condition: &UploadCondition,
    ) -> Result<RemoteMetadata, SyncError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        apply_condition_headers(&mut headers, condition)?;

        let resp = self
            .send_request(Method::PUT, url, headers, Some(bytes))
            .await?;
        let status = resp.status();
        match status {
            StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT => {
                let meta = metadata_from_headers(resp.headers());
                if meta.etag.is_some() {
                    Ok(meta)
                } else {
                    // Some WebDAV servers omit ETag in 201/204 PUT responses; fetch via PROPFIND.
                    Ok(self.stat(path).await?.unwrap_or(meta))
                }
            }
            StatusCode::PRECONDITION_FAILED => Err(SyncError::Conflict),
            other => Err(map_error_status(other, "PUT")),
        }
    }

    async fn upload_temp_put_then_move(
        &self,
        path: &str,
        target_url: &Url,
        bytes: Vec<u8>,
        condition: &UploadCondition,
    ) -> Result<RemoteMetadata, SyncError> {
        // Verify precondition against target before staging.
        match condition {
            UploadCondition::IfMatch(expected) => {
                let current = self.stat(path).await?;
                if current.as_ref().and_then(|m| m.etag.as_deref()) != Some(expected.as_str()) {
                    return Err(SyncError::Conflict);
                }
            }
            UploadCondition::IfNoneMatchAny => {
                if self.stat(path).await?.is_some() {
                    return Err(SyncError::Conflict);
                }
            }
            UploadCondition::Unconditional => {
                return Err(SyncError::Capability(
                    "conditional storage writes are required".into(),
                ));
            }
        }

        let tmp_url = sibling_temp_url(target_url)?;
        let mut put_headers = HeaderMap::new();
        put_headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );

        let put_resp = self
            .send_request(Method::PUT, &tmp_url, put_headers, Some(bytes))
            .await?;
        if !put_resp.status().is_success() {
            return Err(map_error_status(put_resp.status(), "PUT (temp)"));
        }

        let move_method = Method::from_bytes(b"MOVE")
            .map_err(|_| SyncError::Protocol("invalid MOVE method".into()))?;
        let mut move_headers = HeaderMap::new();
        let dest_val = HeaderValue::from_str(target_url.as_str())
            .map_err(|_| SyncError::InvalidConfig("invalid Destination header".into()))?;
        move_headers.insert(HeaderName::from_static("destination"), dest_val);
        let overwrite = if matches!(condition, UploadCondition::IfNoneMatchAny) {
            HeaderValue::from_static("F")
        } else {
            HeaderValue::from_static("T")
        };
        move_headers.insert(HeaderName::from_static("overwrite"), overwrite);
        if let UploadCondition::IfMatch(etag) = condition {
            // If-Match on MOVE applies to the temporary source, not Destination.
            // A tagged WebDAV If condition protects the destination atomically.
            let value = format!("<{}> ([{}])", target_url.as_str(), etag);
            let val = HeaderValue::from_str(&value)
                .map_err(|_| SyncError::InvalidConfig("invalid destination condition".into()))?;
            move_headers.insert(HeaderName::from_static("if"), val);
        }

        let move_resp = self
            .send_request(move_method, &tmp_url, move_headers, None)
            .await;

        let move_resp = match move_resp {
            Ok(resp) => resp,
            Err(err) => {
                self.delete_best_effort(&tmp_url).await;
                return Err(err);
            }
        };

        let status = move_resp.status();
        match status {
            StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT => {
                let meta = metadata_from_headers(move_resp.headers());
                if meta.etag.is_some() {
                    Ok(meta)
                } else {
                    Ok(self.stat(path).await?.unwrap_or(meta))
                }
            }
            StatusCode::PRECONDITION_FAILED => {
                self.delete_best_effort(&tmp_url).await;
                Err(SyncError::Conflict)
            }
            other => {
                self.delete_best_effort(&tmp_url).await;
                Err(map_error_status(other, "MOVE"))
            }
        }
    }

    async fn delete_best_effort(&self, url: &Url) {
        let _ = self
            .send_request(Method::DELETE, url, HeaderMap::new(), None)
            .await;
    }
}

#[async_trait]
impl RemoteStorage for WebDavClient {
    async fn test_connection(&self) -> Result<ServerCapabilities, SyncError> {
        let resp = self
            .send_request(Method::OPTIONS, &self.base_url, HeaderMap::new(), None)
            .await?;

        let status = resp.status();
        if status == StatusCode::METHOD_NOT_ALLOWED {
            // Some minimal WebDAV servers disable OPTIONS; fall back to PROPFIND Depth: 0.
            let _ = self.stat("").await?;
            return Ok(ServerCapabilities {
                server_info: None,
                supports_etag_concurrency: true,
                supports_atomic_move: false,
            });
        }
        if !status.is_success() {
            return Err(map_error_status(status, "OPTIONS"));
        }

        let dav_header = resp
            .headers()
            .get("dav")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let server_header = resp
            .headers()
            .get("server")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let allow_header = resp
            .headers()
            .get("allow")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();

        let supports_atomic_move = allow_header
            .split(',')
            .any(|m| m.trim().eq_ignore_ascii_case("MOVE"));
        let server_info = match (server_header, dav_header) {
            (Some(srv), Some(dav)) => Some(format!("{srv} (DAV {dav})")),
            (Some(srv), None) => Some(srv),
            (None, Some(dav)) => Some(format!("DAV {dav}")),
            (None, None) => None,
        };

        Ok(ServerCapabilities {
            server_info,
            supports_etag_concurrency: true,
            supports_atomic_move,
        })
    }

    async fn stat(&self, path: &str) -> Result<Option<RemoteMetadata>, SyncError> {
        let url = self.resolve_url(path)?;
        let propfind = Method::from_bytes(b"PROPFIND")
            .map_err(|_| SyncError::Protocol("invalid PROPFIND method".into()))?;
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("depth"),
            HeaderValue::from_static("0"),
        );
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        );

        let resp = self
            .send_request(
                propfind,
                &url,
                headers,
                Some(PROPFIND_STAT_BODY.as_bytes().to_vec()),
            )
            .await?;

        let status = resp.status();
        match status {
            StatusCode::MULTI_STATUS => {
                let body = read_bounded_body(resp, MAX_PROPFIND_BYTES).await?;
                let meta = parse_propfind_stat(&body)?;
                Ok(Some(meta))
            }
            StatusCode::OK => Ok(Some(metadata_from_headers(resp.headers()))),
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::METHOD_NOT_ALLOWED => self.head_stat(&url).await,
            other => Err(map_error_status(other, "PROPFIND")),
        }
    }

    async fn download(&self, path: &str) -> Result<RemoteBlob, SyncError> {
        let url = self.resolve_url(path)?;
        let resp = self
            .send_request(Method::GET, &url, HeaderMap::new(), None)
            .await?;

        let status = resp.status();
        match status {
            StatusCode::OK => {
                let mut metadata = metadata_from_headers(resp.headers());
                let bytes = read_bounded_body(resp, mykeepass_kdbx::MAX_VAULT_BYTES).await?;
                if metadata.content_length.is_none() {
                    metadata.content_length = u64::try_from(bytes.len()).ok();
                }
                Ok(RemoteBlob { bytes, metadata })
            }
            StatusCode::NOT_FOUND => Err(SyncError::NotFound("GET returned HTTP 404".into())),
            other => Err(map_error_status(other, "GET")),
        }
    }

    async fn upload_atomic(
        &self,
        path: &str,
        bytes: Vec<u8>,
        condition: UploadCondition,
    ) -> Result<RemoteMetadata, SyncError> {
        if bytes.len() > mykeepass_kdbx::MAX_VAULT_BYTES {
            return Err(SyncError::Kdbx(mykeepass_kdbx::KdbxError::ResourceLimit(
                "vault file",
            )));
        }
        let url = self.resolve_url(path)?;
        match self.upload_strategy {
            UploadStrategy::DirectPut => {
                self.upload_direct_put(path, &url, bytes, &condition).await
            }
            UploadStrategy::TempPutThenMove => {
                self.upload_temp_put_then_move(path, &url, bytes, &condition)
                    .await
            }
        }
    }
}

async fn read_bounded_body(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, SyncError> {
    let oversized = || SyncError::Protocol(format!("WebDAV response exceeds {limit} bytes"));
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err(oversized());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        SyncError::Transport(format!(
            "failed to read WebDAV response: {}",
            error.without_url()
        ))
    })? {
        if chunk.len() > limit - bytes.len() {
            return Err(oversized());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn apply_condition_headers(
    headers: &mut HeaderMap,
    condition: &UploadCondition,
) -> Result<(), SyncError> {
    match condition {
        UploadCondition::IfMatch(etag) => {
            let val = HeaderValue::from_str(etag)
                .map_err(|_| SyncError::InvalidConfig("invalid ETag for If-Match".into()))?;
            headers.insert(IF_MATCH, val);
        }
        UploadCondition::IfNoneMatchAny => {
            headers.insert(IF_NONE_MATCH, HeaderValue::from_static("*"));
        }
        UploadCondition::Unconditional => {
            return Err(SyncError::Capability(
                "conditional storage writes are required".into(),
            ));
        }
    }
    Ok(())
}

fn metadata_from_headers(headers: &HeaderMap) -> RemoteMetadata {
    let etag = headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let last_modified = headers
        .get(LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_http_date);
    let content_length = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    RemoteMetadata {
        etag,
        last_modified,
        content_length,
    }
}

fn map_error_status(status: StatusCode, op: &str) -> SyncError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            SyncError::Unauthorized(format!("{op} rejected with HTTP {status}"))
        }
        StatusCode::NOT_FOUND => SyncError::NotFound(format!("{op} returned HTTP 404")),
        StatusCode::PRECONDITION_FAILED => SyncError::Conflict,
        s if s.is_server_error()
            || s == StatusCode::TOO_MANY_REQUESTS
            || s == StatusCode::REQUEST_TIMEOUT =>
        {
            SyncError::Transport(format!("{op} transient HTTP error: {status}"))
        }
        other => SyncError::Protocol(format!("{op} unexpected HTTP status: {other}")),
    }
}

fn request_target(url: &Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    }
}

fn sibling_temp_url(target: &Url) -> Result<Url, SyncError> {
    let mut url = target.clone();
    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let hex_suffix = hex::encode(suffix);

    let file_name = target
        .path_segments()
        .and_then(|mut s| s.next_back())
        .filter(|s| !s.is_empty())
        .unwrap_or("vault.kdbx");
    let temp_name = format!(".{file_name}.mykeepass.{hex_suffix}.tmp");

    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|()| SyncError::InvalidConfig("cannot construct sibling temp URL".into()))?;
        segments.pop();
        segments.push(&temp_name);
    }
    Ok(url)
}
