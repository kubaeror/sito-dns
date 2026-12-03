//! Subscription management with conditional HTTP updates, retries, and disk caching.
//!
//! Network list fetches are guarded against SSRF: only http/https URLs are
//! accepted, redirects are disabled, and the target host is resolved and
//! rejected when any address is loopback, private, link-local, CGNAT,
//! multicast, reserved or documentation space. `file://` lists are denied by
//! default and only readable from the server data directory or explicitly
//! allowed roots, never from `/proc`, `/sys`, `/dev` or non-regular files.

use crate::downloader::{
    DEFAULT_DOWNLOAD_TIMEOUT, DEFAULT_MAX_LIST_BYTES, MAX_METADATA_BYTES, cache_key_for_list,
    cache_path_for_list, metadata_url_matches, read_cache_verified, save_to_cache, write_atomic,
};
use crate::error::FilterError;
use reqwest::StatusCode;
use reqwest::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncReadExt;
use tracing::{debug, error, info, warn};

/// Cached metadata for a downloaded blocklist to support conditional HTTP updates.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ListMetadata {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub updated_at_secs: u64,
    /// Byte length of the cached list content this metadata describes.
    ///
    /// `None` for metadata written by older versions; such entries carry no
    /// integrity signal and the cache reader refuses them.
    #[serde(default)]
    pub content_len: Option<u64>,
    /// Line count of the cached list content (second integrity signal).
    #[serde(default)]
    pub line_count: Option<usize>,
    /// Source URL this cache was downloaded from.
    ///
    /// `None` for metadata written by older versions. Conditional headers and
    /// cached content are only reused when this matches the configured URL, so
    /// changing a list's URL under the same name cannot serve stale rules.
    #[serde(default)]
    pub url: Option<String>,
}

/// Generates the file path for storing subscription metadata.
pub fn meta_path_for_list(data_dir: &Path, list_name: &str) -> PathBuf {
    data_dir
        .join("lists")
        .join(format!("{}.meta.json", cache_key_for_list(list_name)))
}

/// Reads list metadata from disk cache, rejecting files larger than
/// [`MAX_METADATA_BYTES`] before parsing them.
pub async fn read_metadata(path: &Path) -> Option<ListMetadata> {
    read_metadata_capped(path, MAX_METADATA_BYTES).await
}

/// Reads list metadata from disk cache, rejecting files larger than
/// `max_bytes` before reading them into memory.
pub async fn read_metadata_capped(path: &Path, max_bytes: usize) -> Option<ListMetadata> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let mut content = String::new();
    let mut limited = file.take(max_bytes as u64 + 1);
    limited.read_to_string(&mut content).await.ok()?;
    if content.len() > max_bytes {
        warn!(
            path = %path.display(),
            limit = max_bytes,
            "Ignoring oversized blocklist metadata file"
        );
        return None;
    }
    serde_json::from_str(&content).ok()
}

/// Saves list metadata to disk cache (atomic temp file + rename).
pub async fn save_metadata(path: &Path, meta: &ListMetadata) -> Result<(), FilterError> {
    let content = serde_json::to_string(meta).unwrap_or_default();
    write_atomic(path, content.as_bytes()).await
}

/// Returns true for IPs that must never be fetched as blocklist sources.
///
/// Delegates to the shared guard in [`sito_core::ssrf`] so subscriptions, the
/// upstream probe and any future outbound integration agree on the denylist.
pub(crate) fn is_denied_target_ip(ip: IpAddr) -> bool {
    sito_core::is_denied_target_ip(ip)
}

/// Returns true when a body looks like an HTML/XML error page rather than a
/// filter list. CDNs commonly serve these with HTTP 200.
fn looks_like_html(content: &str) -> bool {
    // Only inspect the prefix; a rule list may legitimately contain the
    // literal text `<html` much later in a substring rule.
    let prefix: String = content.trim_start().chars().take(512).collect();
    looks_like_html_prefix(&prefix)
}

fn looks_like_html_prefix(prefix: &str) -> bool {
    let lower = prefix
        .chars()
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();
    lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<?xml")
        || lower.starts_with("<head")
        || lower.starts_with("<body")
}

/// Rejects empty and HTML/XML list bodies unless the operator explicitly
/// opted into empty lists.
fn reject_invalid_content(
    list_name: &str,
    content: &str,
    content_type: Option<&str>,
    allow_empty: bool,
) -> Result<(), FilterError> {
    if content.trim().is_empty() && !allow_empty {
        return Err(FilterError::EmptyList {
            list: list_name.to_string(),
        });
    }
    let declared_html = content_type.is_some_and(|value| {
        let lower = value.to_ascii_lowercase();
        lower.contains("text/html") || lower.contains("application/xhtml")
    });
    if declared_html || looks_like_html(content) {
        return Err(FilterError::HtmlResponse {
            list: list_name.to_string(),
        });
    }
    Ok(())
}

/// Returns true when `path` (canonical) is inside `root`.
fn path_is_within(path: &Path, root: &Path) -> bool {
    let absolute_root = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| root.to_path_buf(), |cwd| cwd.join(root))
    };
    let root = std::fs::canonicalize(&absolute_root).unwrap_or(absolute_root);
    path.starts_with(root)
}

fn build_client(
    timeout: Duration,
    pinned: Option<(&str, &[SocketAddr])>,
) -> Result<reqwest::Client, FilterError> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(concat!("sito-dns/", env!("CARGO_PKG_VERSION")))
        // Redirects could otherwise bounce a checked public URL to an
        // internal target (SSRF).
        .redirect(reqwest::redirect::Policy::none())
        // Environment proxies would bypass the resolved-address SSRF guard
        // (the request leaves the process for a proxy that can reach
        // private ranges), so list downloads never use a proxy.
        .no_proxy();
    if let Some((host, addrs)) = pinned {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    builder.build().map_err(|e| FilterError::ClientUnavailable {
        reason: format!("failed to build HTTP client: {e}"),
    })
}

/// Removes a cache file and its metadata after an integrity or provenance
/// failure so the bad pair is not re-read on every refresh cycle.
async fn quarantine_cache(cache_path: &Path, meta_path: &Path, list_name: &str, reason: &str) {
    warn!(
        list = %list_name,
        path = %cache_path.display(),
        reason,
        "Quarantining blocklist cache"
    );
    for path in [cache_path, meta_path] {
        if let Err(e) = tokio::fs::remove_file(path).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            warn!(
                list = %list_name,
                path = %path.display(),
                error = %e,
                "Failed to remove blocklist cache file"
            );
        }
    }
}

/// Quarantines a cache pair whose metadata does not describe `expected_url`.
///
/// The quarantine reason and warning distinguish metadata without a recorded
/// source URL (legacy) from metadata that names a different URL; both drop the
/// same pair and reset the caller's conditional state.
async fn quarantine_url_mismatch(
    cache_path: &Path,
    meta_path: &Path,
    list_name: &str,
    meta: &ListMetadata,
    expected_url: &str,
) {
    match meta.url.as_deref() {
        None => {
            quarantine_cache(
                cache_path,
                meta_path,
                list_name,
                "cached blocklist has no recorded source URL (legacy)",
            )
            .await;
            warn!(
                list = %list_name,
                expected_url = %expected_url,
                "Cached blocklist has no recorded source URL (legacy); refusing to reuse it"
            );
        }
        Some(cached_url) => {
            quarantine_cache(
                cache_path,
                meta_path,
                list_name,
                "cached URL does not match the configured list URL",
            )
            .await;
            warn!(
                list = %list_name,
                cached_url = %cached_url,
                expected_url = %expected_url,
                "Cached blocklist belongs to a different source URL; refusing to reuse it"
            );
        }
    }
}

/// Reads a verified blocklist from disk cache, returning `error` when
/// unavailable or when the cache fails its integrity check.
async fn load_cache_or(
    cache_path: &Path,
    meta_path: &Path,
    list_name: &str,
    expected_url: &str,
    max_bytes: usize,
    allow_empty: bool,
    error: FilterError,
) -> Result<String, FilterError> {
    // A cache is only a fallback for the URL it was downloaded from. Legacy
    // metadata carries no URL, so it is treated like any other mismatch. The
    // caller's fetch error is returned, never the old URL's content.
    if let Some(meta) = read_metadata(meta_path).await
        && !metadata_url_matches(&meta, expected_url)
    {
        quarantine_url_mismatch(cache_path, meta_path, list_name, &meta, expected_url).await;
        return Err(error);
    }
    match read_cache_verified(cache_path, meta_path, list_name, expected_url, max_bytes).await {
        Ok(cached) => {
            // Older versions could cache an HTML error page or an empty body
            // as a successful list. Never hand that to the engine: HTML lines
            // often parse into non-zero substring rules and would replace a
            // good list.
            if let Err(rejected) = reject_invalid_content(list_name, &cached, None, allow_empty) {
                quarantine_cache(cache_path, meta_path, list_name, &rejected.to_string()).await;
                return Err(rejected);
            }
            info!(
                list = %list_name,
                path = %cache_path.display(),
                bytes = cached.len(),
                "Loaded blocklist from disk cache fallback"
            );
            Ok(cached)
        }
        Err(cache_err) => {
            // Missing/legacy metadata and length/line-count mismatches make
            // the cache permanently unusable. Drop both files so the next
            // refresh downloads a fresh copy instead of re-reading the same
            // corrupt pair on every cycle.
            if matches!(&cache_err, FilterError::CacheCorrupted { .. }) {
                quarantine_cache(cache_path, meta_path, list_name, &cache_err.to_string()).await;
            }
            warn!(
                list = %list_name,
                cache_error = %cache_err,
                "Disk cache fallback unavailable"
            );
            Err(error)
        }
    }
}

/// Manages fetching blocklists with ETag/If-Modified-Since caching and retries.
#[derive(Clone, Debug)]
pub struct SubscriptionFetcher {
    /// Base HTTP client; `None` when the TLS backend failed to initialize.
    client: Option<reqwest::Client>,
    /// The stored reason the base client is missing, so `fetch_or_cached`
    /// reports a `ClientUnavailable` error instead of blaming the list URL.
    client_error: Option<String>,
    max_bytes: usize,
    timeout: Duration,
    max_retries: usize,
    initial_backoff: Duration,
    /// Extra directories (beyond the server data directory) from which
    /// `file://` lists may be read.
    file_allowlist: Vec<PathBuf>,
    /// When true, an empty list body is accepted instead of rejected. This is
    /// an explicit operator opt-in (`filtering.allow_empty_list`) for sources
    /// that legitimately resolve to no rules.
    allow_empty: bool,
    /// Unit-test hook enabling loopback targets for local mock servers.
    /// Always `false` in production builds.
    #[cfg(test)]
    allow_private_targets: bool,
}

impl Default for SubscriptionFetcher {
    fn default() -> Self {
        Self::new(
            DEFAULT_DOWNLOAD_TIMEOUT,
            DEFAULT_MAX_LIST_BYTES,
            3,
            Duration::from_millis(100),
        )
    }
}

impl SubscriptionFetcher {
    /// Creates a new `SubscriptionFetcher`.
    pub fn new(
        timeout: Duration,
        max_bytes: usize,
        max_retries: usize,
        initial_backoff: Duration,
    ) -> Self {
        Self::from_client_result(
            timeout,
            max_bytes,
            max_retries,
            initial_backoff,
            build_client(timeout, None),
        )
    }

    /// Stores the client (or the exact reason it could not be built) so the
    /// failure is reported once at construction and reused by every fetch.
    fn from_client_result(
        timeout: Duration,
        max_bytes: usize,
        max_retries: usize,
        initial_backoff: Duration,
        client: Result<reqwest::Client, FilterError>,
    ) -> Self {
        let (client, client_error) = match client {
            Ok(client) => (Some(client), None),
            Err(FilterError::ClientUnavailable { reason }) => {
                error!(
                    reason = %reason,
                    "Failed to build the blocklist HTTP client; network list downloads will fail until the backend is available"
                );
                (None, Some(reason))
            }
            Err(other) => {
                let reason = other.to_string();
                error!(
                    error = %other,
                    "Failed to build the blocklist HTTP client; network list downloads will fail until the backend is available"
                );
                (None, Some(reason))
            }
        };

        Self {
            client,
            client_error,
            max_bytes,
            max_retries,
            timeout,
            initial_backoff,
            file_allowlist: Vec::new(),
            allow_empty: false,
            #[cfg(test)]
            allow_private_targets: false,
        }
    }

    /// Adds a directory root from which `file://` lists may be read.
    #[must_use]
    pub fn with_file_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.file_allowlist.push(root.into());
        self
    }

    /// Accepts an empty list body instead of rejecting it.
    #[must_use]
    pub fn with_allow_empty(mut self, allow_empty: bool) -> Self {
        self.allow_empty = allow_empty;
        self
    }

    /// Adds a directory root from which `file://` lists may be read.
    pub fn add_file_root(&mut self, root: impl Into<PathBuf>) {
        self.file_allowlist.push(root.into());
    }

    /// Returns the configured download timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    #[cfg(test)]
    fn private_targets_allowed(&self) -> bool {
        self.allow_private_targets
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)] // `self` is only read by the test-only variant
    fn private_targets_allowed(&self) -> bool {
        false
    }

    /// Validates an http(s) target against the SSRF denylist.
    ///
    /// Returns the pre-resolved addresses for hostnames so the request client
    /// can pin DNS and defeat re-resolution (DNS rebinding) between the check
    /// and the actual connection.
    async fn validate_target(
        &self,
        url: &str,
    ) -> Result<Option<(String, Vec<SocketAddr>)>, FilterError> {
        let parsed = reqwest::Url::parse(url).map_err(|e| FilterError::InvalidUrl {
            url: url.to_string(),
            reason: format!("invalid URL: {e}"),
        })?;
        let host = parsed.host_str().ok_or_else(|| FilterError::InvalidUrl {
            url: url.to_string(),
            reason: "URL is missing a host".to_string(),
        })?;
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = parsed
            .port_or_known_default()
            .unwrap_or_else(|| if parsed.scheme() == "https" { 443 } else { 80 });

        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_denied_target_ip(ip) && !self.private_targets_allowed() {
                return Err(FilterError::InvalidUrl {
                    url: url.to_string(),
                    reason: format!("target address '{ip}' is not a permitted list host"),
                });
            }
            return Ok(None);
        }

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| FilterError::InvalidUrl {
                url: url.to_string(),
                reason: format!("cannot resolve list host '{host}': {e}"),
            })?
            .collect();
        if addrs.is_empty() {
            return Err(FilterError::InvalidUrl {
                url: url.to_string(),
                reason: format!("list host '{host}' did not resolve to any address"),
            });
        }
        if !self.private_targets_allowed()
            && addrs.iter().any(|addr| is_denied_target_ip(addr.ip()))
        {
            return Err(FilterError::InvalidUrl {
                url: url.to_string(),
                reason: format!(
                    "list host '{host}' resolves to a private, loopback, link-local or reserved address"
                ),
            });
        }
        Ok(Some((host, addrs)))
    }

    /// Reads a `file://` list after allowlist, pseudo-filesystem and
    /// regular-file checks, with a hard size cap.
    async fn read_file_list(
        &self,
        list_name: &str,
        url: &str,
        data_dir: &Path,
    ) -> Result<String, FilterError> {
        let raw_path = url.trim().strip_prefix("file://").unwrap_or_default();
        if raw_path.is_empty() {
            return Err(FilterError::InvalidUrl {
                url: url.to_string(),
                reason: "file:// URL is missing a path".to_string(),
            });
        }
        let path = Path::new(raw_path);
        if !path.is_absolute() {
            return Err(FilterError::InvalidUrl {
                url: url.to_string(),
                reason: "file:// URLs must use an absolute path".to_string(),
            });
        }
        let canonical = tokio::fs::canonicalize(path)
            .await
            .map_err(|e| FilterError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;

        // Never read kernel pseudo-filesystems, even if an operator adds them
        // to the allowlist.
        if ["/proc", "/sys", "/dev"]
            .iter()
            .any(|prefix| canonical.starts_with(prefix))
        {
            return Err(FilterError::InvalidUrl {
                url: url.to_string(),
                reason: format!(
                    "file:// path '{}' is not a permitted list location",
                    canonical.display()
                ),
            });
        }

        let allowed = path_is_within(&canonical, data_dir)
            || self
                .file_allowlist
                .iter()
                .any(|root| path_is_within(&canonical, root));
        if !allowed {
            return Err(FilterError::InvalidUrl {
                url: url.to_string(),
                reason:
                    "file:// lists are restricted to the server data directory or an explicitly allowed directory"
                        .to_string(),
            });
        }

        let file = tokio::fs::File::open(&canonical)
            .await
            .map_err(|e| FilterError::Io {
                path: canonical.clone(),
                source: e,
            })?;
        let metadata = file.metadata().await.map_err(|e| FilterError::Io {
            path: canonical.clone(),
            source: e,
        })?;
        // Rejects directories, character devices (/dev/zero), block devices,
        // FIFOs and sockets.
        if !metadata.is_file() {
            return Err(FilterError::InvalidUrl {
                url: url.to_string(),
                reason: "file:// path is not a regular file".to_string(),
            });
        }
        if metadata.len() > self.max_bytes as u64 {
            return Err(FilterError::ListTooLarge {
                list: list_name.to_string(),
                size: metadata.len() as usize,
                limit: self.max_bytes,
            });
        }

        let mut limited = file.take((self.max_bytes as u64).saturating_add(1));
        let mut bytes = Vec::new();
        limited
            .read_to_end(&mut bytes)
            .await
            .map_err(|e| FilterError::Io {
                path: canonical.clone(),
                source: e,
            })?;
        if bytes.len() > self.max_bytes {
            return Err(FilterError::ListTooLarge {
                list: list_name.to_string(),
                size: bytes.len(),
                limit: self.max_bytes,
            });
        }
        String::from_utf8(bytes).map_err(|_| FilterError::InvalidUrl {
            url: url.to_string(),
            reason: "Blocklist content is not valid UTF-8".to_string(),
        })
    }

    /// Fetches blocklist content, honoring HTTP conditional caching (`ETag`, `If-Modified-Since`),
    /// retrying transient failures up to `max_retries` with exponential backoff,
    /// and falling back to disk cache if available.
    pub async fn fetch_or_cached(
        &self,
        list_name: &str,
        url: &str,
        data_dir: &Path,
    ) -> Result<String, FilterError> {
        let cache_path = cache_path_for_list(data_dir, list_name);
        let meta_path = meta_path_for_list(data_dir, list_name);

        // Handle file:// URI scheme through the allowlisted local reader.
        if url.trim().to_ascii_lowercase().starts_with("file://") {
            debug!(list = %list_name, url = %url, "Reading blocklist from local file");
            return match self.read_file_list(list_name, url, data_dir).await {
                Ok(content) => {
                    match reject_invalid_content(list_name, &content, None, self.allow_empty) {
                        Ok(()) => Ok(content),
                        Err(e) => {
                            warn!(
                                list = %list_name,
                                url = %url,
                                error = %e,
                                "Rejecting empty/HTML local blocklist; attempting disk cache fallback"
                            );
                            load_cache_or(
                                &cache_path,
                                &meta_path,
                                list_name,
                                url,
                                self.max_bytes,
                                self.allow_empty,
                                e,
                            )
                            .await
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        list = %list_name,
                        url = %url,
                        error = %e,
                        "Refusing local blocklist; attempting disk cache fallback"
                    );
                    load_cache_or(
                        &cache_path,
                        &meta_path,
                        list_name,
                        url,
                        self.max_bytes,
                        self.allow_empty,
                        e,
                    )
                    .await
                }
            };
        }

        // Restrict HTTP list download schemes to http and https (SSRF protection)
        let url_lower = url.trim().to_ascii_lowercase();
        if !url_lower.starts_with("http://") && !url_lower.starts_with("https://") {
            return Err(FilterError::InvalidUrl {
                url: url.to_string(),
                reason: "unsupported scheme: only http, https, and file schemes are permitted"
                    .to_string(),
            });
        }

        // SSRF guard before any request; pinned resolution also closes the
        // check-then-resolve (DNS rebinding) time-of-check window.
        let pinned = match self.validate_target(url).await {
            Ok(pinned) => pinned,
            Err(e) => {
                warn!(
                    list = %list_name,
                    url = %url,
                    error = %e,
                    "Refusing blocklist URL target; attempting disk cache fallback"
                );
                return load_cache_or(
                    &cache_path,
                    &meta_path,
                    list_name,
                    url,
                    self.max_bytes,
                    self.allow_empty,
                    e,
                )
                .await;
            }
        };
        let client = match pinned.as_ref() {
            Some((host, addrs)) => build_client(self.timeout, Some((host.as_str(), addrs)))?,
            None => self
                .client
                .clone()
                .ok_or_else(|| FilterError::ClientUnavailable {
                    reason: self.client_error.clone().unwrap_or_else(|| {
                        "HTTP client was not initialized on this build".to_string()
                    }),
                })?,
        };

        let mut conditional = read_metadata(&meta_path).await;
        // Conditional headers and cached content belong to the URL that
        // produced them. When the configured URL changed (or the metadata was
        // written before URLs were recorded), discard the old pair and start
        // from a full cache miss.
        if let Some(meta) = &conditional
            && !metadata_url_matches(meta, url)
        {
            quarantine_url_mismatch(&cache_path, &meta_path, list_name, meta, url).await;
            conditional = None;
        }
        let mut last_error = None;
        let mut backoff = self.initial_backoff;

        for attempt in 0..=self.max_retries {
            if attempt > 0 {
                debug!(list = %list_name, attempt, backoff_ms = backoff.as_millis(), "Retrying list download with backoff");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(10));
            }

            let mut req = client.get(url);
            if let Some(meta) = &conditional {
                if let Some(etag) = &meta.etag {
                    req = req.header(IF_NONE_MATCH, etag);
                }
                if let Some(lm) = &meta.last_modified {
                    req = req.header(IF_MODIFIED_SINCE, lm);
                }
            }

            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status == StatusCode::NOT_MODIFIED {
                        info!(list = %list_name, "Blocklist unchanged (HTTP 304 Not Modified), serving disk cache");
                        match read_cache_verified(
                            &cache_path,
                            &meta_path,
                            list_name,
                            url,
                            self.max_bytes,
                        )
                        .await
                        {
                            Ok(content) => {
                                match reject_invalid_content(
                                    list_name,
                                    &content,
                                    None,
                                    self.allow_empty,
                                ) {
                                    Ok(()) => return Ok(content),
                                    Err(e) => {
                                        warn!(
                                            list = %list_name,
                                            error = %e,
                                            "Cached blocklist is empty/HTML despite HTTP 304; quarantining and retrying without conditional headers"
                                        );
                                        quarantine_cache(
                                            &cache_path,
                                            &meta_path,
                                            list_name,
                                            &e.to_string(),
                                        )
                                        .await;
                                        last_error = Some(e);
                                        conditional = None;
                                        if attempt < self.max_retries {
                                            continue;
                                        }
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                // The server claims "not modified" but our
                                // cache failed its integrity check. Drop the
                                // corrupt pair and retry unconditionally so the
                                // full content is downloaded instead of
                                // re-reading it every cycle.
                                if matches!(&e, FilterError::CacheCorrupted { .. }) {
                                    quarantine_cache(
                                        &cache_path,
                                        &meta_path,
                                        list_name,
                                        &e.to_string(),
                                    )
                                    .await;
                                }
                                warn!(
                                    list = %list_name,
                                    error = %e,
                                    "Cached blocklist unusable despite HTTP 304; retrying without conditional headers"
                                );
                                last_error = Some(e);
                                conditional = None;
                                if attempt < self.max_retries {
                                    continue;
                                }
                                break;
                            }
                        }
                    }

                    if !status.is_success() {
                        let is_server_err = status.is_server_error();
                        let req_err = resp.error_for_status().unwrap_err();
                        last_error = Some(FilterError::DownloadFailed {
                            list: list_name.to_string(),
                            url: url.to_string(),
                            source: req_err,
                        });
                        if is_server_err && attempt < self.max_retries {
                            continue;
                        }
                        break;
                    }

                    if let Some(len) = resp.content_length()
                        && len as usize > self.max_bytes
                    {
                        return Err(FilterError::ListTooLarge {
                            list: list_name.to_string(),
                            size: len as usize,
                            limit: self.max_bytes,
                        });
                    }

                    // Extract ETag/Last-Modified/Content-Type headers before
                    // consuming the body.
                    let content_type = resp
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let new_etag = resp
                        .headers()
                        .get("etag")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let new_last_modified = resp
                        .headers()
                        .get("last-modified")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);

                    // Stream the body with a hard size cap so a chunked
                    // response without Content-Length cannot exhaust memory.
                    let mut resp = resp;
                    let mut body: Vec<u8> = Vec::new();
                    let mut too_large = false;
                    let mut body_error = None;
                    loop {
                        match resp.chunk().await {
                            Ok(Some(chunk)) => {
                                if body.len().saturating_add(chunk.len()) > self.max_bytes {
                                    too_large = true;
                                    break;
                                }
                                body.extend_from_slice(&chunk);
                            }
                            Ok(None) => break,
                            Err(e) => {
                                body_error = Some(FilterError::DownloadFailed {
                                    list: list_name.to_string(),
                                    url: url.to_string(),
                                    source: e,
                                });
                                break;
                            }
                        }
                    }
                    if too_large {
                        return Err(FilterError::ListTooLarge {
                            list: list_name.to_string(),
                            size: body.len(),
                            limit: self.max_bytes,
                        });
                    }
                    if let Some(e) = body_error {
                        last_error = Some(e);
                        if attempt < self.max_retries {
                            continue;
                        }
                        break;
                    }
                    let bytes = body;

                    let Ok(content) = String::from_utf8(bytes) else {
                        return Err(FilterError::InvalidUrl {
                            url: url.to_string(),
                            reason: "Blocklist content is not valid UTF-8".to_string(),
                        });
                    };

                    // A 200 response with an empty body or a CDN HTML error
                    // page must not replace a previously good list.
                    if let Err(e) = reject_invalid_content(
                        list_name,
                        &content,
                        content_type.as_deref(),
                        self.allow_empty,
                    ) {
                        warn!(
                            list = %list_name,
                            url = %url,
                            error = %e,
                            "Rejecting empty/HTML blocklist response; attempting disk cache fallback"
                        );
                        return load_cache_or(
                            &cache_path,
                            &meta_path,
                            list_name,
                            url,
                            self.max_bytes,
                            self.allow_empty,
                            e,
                        )
                        .await;
                    }

                    // Save to disk cache. Metadata is only refreshed when the
                    // cache write succeeded: pairing a new ETag/size with an
                    // old cache file would let a later 304 serve stale rules.
                    let cache_saved = match save_to_cache(&cache_path, &content).await {
                        Ok(()) => true,
                        Err(e) => {
                            warn!(list = %list_name, error = %e, "Failed to save blocklist to disk cache");
                            false
                        }
                    };

                    // Save metadata, including the integrity signals the
                    // cache reader validates before trusting the file.
                    if cache_saved {
                        let updated_secs = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map_or(0, |d| d.as_secs());
                        let meta = ListMetadata {
                            etag: new_etag,
                            last_modified: new_last_modified,
                            updated_at_secs: updated_secs,
                            content_len: Some(content.len() as u64),
                            line_count: Some(content.lines().count()),
                            url: Some(url.to_string()),
                        };
                        if let Err(e) = save_metadata(&meta_path, &meta).await {
                            warn!(list = %list_name, error = %e, "Failed to save blocklist metadata");
                        }
                    }

                    info!(list = %list_name, bytes = content.len(), "Successfully fetched blocklist");
                    return Ok(content);
                }
                Err(e) => {
                    last_error = Some(FilterError::DownloadFailed {
                        list: list_name.to_string(),
                        url: url.to_string(),
                        source: e,
                    });
                    if attempt < self.max_retries {
                        continue;
                    }
                    break;
                }
            }
        }

        // All download attempts failed: attempt disk cache fallback
        warn!(
            list = %list_name,
            url = %url,
            "Blocklist download failed; attempting disk cache fallback"
        );
        let fallback_error = last_error.unwrap_or_else(|| FilterError::InvalidUrl {
            url: url.to_string(),
            reason: "blocklist download failed".to_string(),
        });
        load_cache_or(
            &cache_path,
            &meta_path,
            list_name,
            url,
            self.max_bytes,
            self.allow_empty,
            fallback_error,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncWriteExt;

    fn temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Minimal single-threaded HTTP server returning canned responses in order
    /// while capturing the raw requests.
    async fn spawn_http_server(
        responses: Vec<String>,
    ) -> (
        SocketAddr,
        Arc<Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_for_task = captured.clone();
        let handle = tokio::spawn(async move {
            for response in responses {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    request.extend_from_slice(&buf[..n]);
                    if request.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                captured_for_task
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&request).to_string());
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        (addr, captured, handle)
    }

    #[tokio::test]
    async fn test_metadata_save_and_read() {
        let temp_dir = temp_dir("sito_meta_test");
        let meta_file = meta_path_for_list(&temp_dir, "test_list");

        let meta = ListMetadata {
            etag: Some("\"abc123etag\"".to_string()),
            last_modified: Some("Fri, 05 Sep 2026 00:00:00 GMT".to_string()),
            updated_at_secs: 123_456_789,
            content_len: Some(42),
            line_count: Some(3),
            url: Some("http://example.com/list.txt".to_string()),
        };

        save_metadata(&meta_file, &meta).await.unwrap();
        let loaded = read_metadata(&meta_file).await.unwrap();
        assert_eq!(meta, loaded);

        // Oversized metadata files are refused instead of being parsed whole
        // (the payload is valid JSON, so only the size cap can reject it).
        let oversized = format!(
            "{{\"etag\":\"{}\",\"updated_at_secs\":0}}",
            "x".repeat(MAX_METADATA_BYTES)
        );
        assert!(
            serde_json::from_str::<ListMetadata>(&oversized).is_ok(),
            "test precondition: the oversized metadata must be valid JSON"
        );
        tokio::fs::write(&meta_file, oversized).await.unwrap();
        assert!(read_metadata(&meta_file).await.is_none());

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    /// Regression (audit 6, WP-3.9): metadata from older versions carries no
    /// integrity fields, so a cache file it describes must not be trusted.
    #[tokio::test]
    async fn test_legacy_metadata_without_integrity_fields_is_rejected() {
        let temp_dir = temp_dir("sito_legacy_meta_test");
        let meta_file = meta_path_for_list(&temp_dir, "legacy");
        let cache_file = cache_path_for_list(&temp_dir, "legacy");
        let content = "0.0.0.0 legacy.example\n";
        let url = "https://example.com/legacy.txt";
        save_to_cache(&cache_file, content).await.unwrap();
        save_metadata(
            &meta_file,
            &ListMetadata {
                etag: Some("\"v1\"".to_string()),
                last_modified: None,
                updated_at_secs: 1,
                url: Some(url.to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let err = read_cache_verified(
            &cache_file,
            &meta_file,
            "legacy",
            url,
            DEFAULT_MAX_LIST_BYTES,
        )
        .await
        .expect_err("a cache without integrity fields must not be trusted");
        assert!(matches!(err, FilterError::CacheCorrupted { .. }));

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_fetch_file_uri_inside_data_dir() {
        let temp_dir = temp_dir("sito_fetcher_file");
        let list_file = temp_dir.join("hosts.txt");
        tokio::fs::write(&list_file, "||test-fetcher.com^\n")
            .await
            .unwrap();

        let fetcher = SubscriptionFetcher::default();
        let uri = format!("file://{}", list_file.display());
        let content = fetcher
            .fetch_or_cached("local", &uri, &temp_dir)
            .await
            .unwrap();

        assert_eq!(content, "||test-fetcher.com^\n");

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn test_file_uri_outside_allowlist_is_rejected() {
        let data_dir = temp_dir("sito_file_deny");
        let outside = temp_dir("sito_file_outside");
        let outside_file = outside.join("hosts.txt");
        tokio::fs::write(&outside_file, "0.0.0.0 evil.example\n")
            .await
            .unwrap();

        let fetcher = SubscriptionFetcher::default();

        // Arbitrary absolute path outside the data dir.
        let err = fetcher
            .fetch_or_cached(
                "outside",
                &format!("file://{}", outside_file.display()),
                &data_dir,
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("restricted"),
            "unexpected error: {err}"
        );

        // System credential files.
        let err = fetcher
            .fetch_or_cached("passwd", "file:///etc/passwd", &data_dir)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("restricted"), "unexpected: {err}");

        // Character devices are never regular files.
        let err = fetcher
            .fetch_or_cached("zero", "file:///dev/zero", &data_dir)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("not a permitted"),
            "unexpected: {err}"
        );

        // Traversal escaping the allowlisted root.
        let escape = std::env::temp_dir().join(format!("sito_escape_{}", std::process::id()));
        tokio::fs::write(&escape, "0.0.0.0 escape.example\n")
            .await
            .unwrap();
        let traversal = format!(
            "file://{}/../sito_escape_{}",
            data_dir.display(),
            std::process::id()
        );
        let err = fetcher
            .fetch_or_cached("traversal", &traversal, &data_dir)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("restricted"), "unexpected: {err}");

        let _ = tokio::fs::remove_file(&escape).await;
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
        let _ = tokio::fs::remove_dir_all(&outside).await;
    }

    #[tokio::test]
    async fn test_explicit_file_root_is_allowed() {
        let data_dir = temp_dir("sito_file_root_data");
        let allowed = temp_dir("sito_file_root_allowed");
        let list_file = allowed.join("hosts.txt");
        tokio::fs::write(&list_file, "0.0.0.0 allowed-root.example\n")
            .await
            .unwrap();

        let mut fetcher = SubscriptionFetcher::default();
        fetcher.add_file_root(&allowed);
        let content = fetcher
            .fetch_or_cached(
                "allowed",
                &format!("file://{}", list_file.display()),
                &data_dir,
            )
            .await
            .unwrap();
        assert!(content.contains("allowed-root.example"));

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
        let _ = tokio::fs::remove_dir_all(&allowed).await;
    }

    #[test]
    fn test_denied_target_ip_ranges() {
        for denied in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "198.18.0.1",
            "192.0.2.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "ff02::1",
            // IPv4-embedding translation prefixes.
            "64:ff9b::7f00:1",                      // NAT64 -> 127.0.0.1
            "64:ff9b::a9fe:a9fe",                   // NAT64 -> 169.254.169.254 (metadata)
            "2002:7f00:1::",                        // 6to4 -> 127.0.0.1
            "2002:a9fe:a9fe::",                     // 6to4 -> 169.254.169.254
            "2001:0:4136:e378:8000:63bf:80ff:fffe", // Teredo -> 127.0.0.1
        ] {
            let ip: IpAddr = denied.parse().unwrap();
            assert!(is_denied_target_ip(ip), "{denied} must be denied");
        }
        for allowed in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_denied_target_ip(ip), "{allowed} must be allowed");
        }
    }

    #[tokio::test]
    async fn test_private_targets_are_rejected_without_network_access() {
        let data_dir = temp_dir("sito_ssrf_deny");
        let fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            0,
            Duration::from_millis(10),
        );

        for url in [
            "http://127.0.0.1:8099/list.txt",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]:8099/list.txt",
            "http://192.168.0.1/list.txt",
        ] {
            let err = fetcher
                .fetch_or_cached("ssrf", url, &data_dir)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("not a permitted list host"),
                "{url}: unexpected error {err}"
            );
        }

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// A successful fetch must write cache metadata that the reader accepts,
    /// so a later `304 Not Modified` can serve the cached content (and not
    /// re-download because the integrity signals were recorded incorrectly).
    #[tokio::test]
    async fn test_304_serves_verified_cache() {
        let data_dir = temp_dir("sito_304_ok_test");
        let responses = vec![
            "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 16\r\nConnection: close\r\n\r\n||fresh.example^".to_string(),
            "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
        ];
        let (addr, captured, server) = spawn_http_server(responses).await;

        let mut fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            0,
            Duration::from_millis(10),
        );
        fetcher.allow_private_targets = true;
        let url = format!("http://{addr}/list.txt");

        let first = fetcher
            .fetch_or_cached("etag-list", &url, &data_dir)
            .await
            .unwrap();
        assert_eq!(first, "||fresh.example^");

        // The metadata written by the fetch must satisfy the integrity check.
        let cache_path = cache_path_for_list(&data_dir, "etag-list");
        let meta_path = meta_path_for_list(&data_dir, "etag-list");
        let verified = read_cache_verified(&cache_path, &meta_path, "etag-list", &url, 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(verified, first);

        // The conditional request is answered from the verified cache.
        let second = fetcher
            .fetch_or_cached("etag-list", &url, &data_dir)
            .await
            .unwrap();
        assert_eq!(second, first);

        server.await.unwrap();
        let requests = captured.lock().unwrap().clone();
        assert_eq!(
            requests.len(),
            2,
            "expected exactly one conditional request"
        );
        assert!(
            requests[1].to_ascii_lowercase().contains("if-none-match"),
            "second request should be conditional: {}",
            requests[1]
        );

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// WP-2.3: a cache written for URL A must never supply conditional headers
    /// or content when the configured URL changes to B.
    #[tokio::test]
    async fn test_url_change_does_not_reuse_cached_etag_or_content() {
        let data_dir = temp_dir("sito_url_change_304");
        let old_body = "||old.example^";
        let new_body = "||new.example^";
        let responses = vec![
            format!(
                "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nLast-Modified: Fri, 05 Sep 2026 00:00:00 GMT\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{old_body}",
                old_body.len()
            ),
            "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
            format!(
                "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{new_body}",
                new_body.len()
            ),
        ];
        let (addr, captured, server) = spawn_http_server(responses).await;

        let mut fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            1,
            Duration::from_millis(10),
        );
        fetcher.allow_private_targets = true;

        let url_a = format!("http://{addr}/a.txt");
        let url_b = format!("http://{addr}/b.txt");
        let first = fetcher
            .fetch_or_cached("url-change", &url_a, &data_dir)
            .await
            .unwrap();
        assert_eq!(first, old_body);

        let second = fetcher
            .fetch_or_cached("url-change", &url_b, &data_dir)
            .await
            .unwrap();
        assert_eq!(
            second, new_body,
            "URL B must not be served URL A's cached content"
        );

        server.await.unwrap();
        let requests = captured.lock().unwrap().clone();
        assert_eq!(
            requests.len(),
            3,
            "expected the initial fetch, an unconditional URL B fetch, and a retry"
        );
        let lowered = requests[1].to_ascii_lowercase();
        assert!(
            !lowered.contains("if-none-match"),
            "URL B must not inherit URL A's ETag: {}",
            requests[1]
        );
        assert!(
            !lowered.contains("if-modified-since"),
            "URL B must not inherit URL A's Last-Modified: {}",
            requests[1]
        );

        let meta = read_metadata(&meta_path_for_list(&data_dir, "url-change"))
            .await
            .unwrap();
        assert_eq!(meta.url.as_deref(), Some(url_b.as_str()));

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// WP-2.3: a failed fetch for a new URL must return the error, never the
    /// previous URL's cached rules.
    #[tokio::test]
    async fn test_url_change_failed_fetch_does_not_fall_back_to_old_cache() {
        let data_dir = temp_dir("sito_url_change_fail");
        let old_body = "||old.example^";
        let responses = vec![
            format!(
                "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{old_body}",
                old_body.len()
            ),
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        ];
        let (addr, captured, server) = spawn_http_server(responses).await;

        let mut fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            0,
            Duration::from_millis(10),
        );
        fetcher.allow_private_targets = true;

        let url_a = format!("http://{addr}/a.txt");
        let url_b = format!("http://{addr}/b.txt");
        let first = fetcher
            .fetch_or_cached("url-change-fail", &url_a, &data_dir)
            .await
            .unwrap();
        assert_eq!(first, old_body);

        let err = fetcher
            .fetch_or_cached("url-change-fail", &url_b, &data_dir)
            .await
            .expect_err("a failed URL B fetch must not fall back to URL A's cache");
        assert!(
            matches!(err, FilterError::DownloadFailed { .. }),
            "unexpected error: {err}"
        );

        server.await.unwrap();
        let requests = captured.lock().unwrap().clone();
        assert_eq!(requests.len(), 2);
        assert!(
            !requests[1].to_ascii_lowercase().contains("if-none-match"),
            "URL B must not inherit URL A's ETag: {}",
            requests[1]
        );
        assert!(
            !cache_path_for_list(&data_dir, "url-change-fail").exists(),
            "the old URL's cache must be quarantined"
        );
        assert!(
            !meta_path_for_list(&data_dir, "url-change-fail").exists(),
            "the old URL's metadata must be quarantined"
        );

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// WP-2.3: metadata written before URLs were recorded is a cache miss:
    /// no conditional headers and no old content.
    #[tokio::test]
    async fn test_legacy_metadata_without_url_forces_full_refetch() {
        let data_dir = temp_dir("sito_legacy_url");
        let list_name = "legacy-url";
        let old_body = "||legacy.example^";
        let new_body = "||fresh.example^";
        let cache_path = cache_path_for_list(&data_dir, list_name);
        let meta_path = meta_path_for_list(&data_dir, list_name);
        save_to_cache(&cache_path, old_body).await.unwrap();
        save_metadata(
            &meta_path,
            &ListMetadata {
                etag: Some("\"legacy\"".to_string()),
                last_modified: Some("Fri, 05 Sep 2026 00:00:00 GMT".to_string()),
                updated_at_secs: 1,
                content_len: Some(old_body.len() as u64),
                line_count: Some(old_body.lines().count()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let responses = vec![
            "HTTP/1.1 304 Not Modified\r\nETag: \"legacy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
            format!(
                "HTTP/1.1 200 OK\r\nETag: \"new\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{new_body}",
                new_body.len()
            ),
        ];
        let (addr, captured, server) = spawn_http_server(responses).await;

        let mut fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            1,
            Duration::from_millis(10),
        );
        fetcher.allow_private_targets = true;

        let url = format!("http://{addr}/list.txt");
        let content = fetcher
            .fetch_or_cached(list_name, &url, &data_dir)
            .await
            .unwrap();
        assert_eq!(
            content, new_body,
            "legacy metadata must not reuse the previously cached content"
        );

        server.await.unwrap();
        let requests = captured.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "expected a full refetch after the 304");
        let lowered = requests[0].to_ascii_lowercase();
        assert!(
            !lowered.contains("if-none-match"),
            "legacy metadata must not supply an ETag: {}",
            requests[0]
        );
        assert!(
            !lowered.contains("if-modified-since"),
            "legacy metadata must not supply Last-Modified: {}",
            requests[0]
        );

        let meta = read_metadata(&meta_path).await.unwrap();
        assert_eq!(meta.url.as_deref(), Some(url.as_str()));

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    #[tokio::test]
    async fn test_304_with_missing_cache_retries_unconditionally() {
        let data_dir = temp_dir("sito_304_test");
        let meta_path = meta_path_for_list(&data_dir, "etag-list");
        let cache_path = cache_path_for_list(&data_dir, "etag-list");
        assert!(!cache_path.exists());

        let responses = vec![
            "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n||fresh.example^".to_string(),
        ];
        let (addr, captured, server) = spawn_http_server(responses).await;
        let url = format!("http://{addr}/list.txt");

        save_metadata(
            &meta_path,
            &ListMetadata {
                etag: Some("\"v1\"".to_string()),
                last_modified: None,
                updated_at_secs: 1,
                url: Some(url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let mut fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            1,
            Duration::from_millis(10),
        );
        fetcher.allow_private_targets = true;

        let content = fetcher
            .fetch_or_cached("etag-list", &url, &data_dir)
            .await
            .unwrap();
        assert_eq!(content, "||fresh.example^");

        server.await.unwrap();
        let requests = captured.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "expected a conditional retry");
        assert!(
            requests[0].to_ascii_lowercase().contains("if-none-match"),
            "first request should be conditional: {}",
            requests[0]
        );
        assert!(
            !requests[1].to_ascii_lowercase().contains("if-none-match"),
            "retry must drop conditional headers: {}",
            requests[1]
        );

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// A 304 that serves an empty/HTML cache must quarantine that cache too,
    /// otherwise the rejected pair is re-read on every refresh cycle.
    #[tokio::test]
    async fn test_304_empty_or_html_cache_is_quarantined() {
        let data_dir = temp_dir("sito_304_html_cache");
        let list_name = "etag-list";
        let cache_path = cache_path_for_list(&data_dir, list_name);
        let meta_path = meta_path_for_list(&data_dir, list_name);

        let responses = vec![
            "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        ];
        let (addr, _captured, server) = spawn_http_server(responses).await;
        let url = format!("http://{addr}/list.txt");

        let cached_html = "<html><body>CDN error</body></html>\n";
        save_to_cache(&cache_path, cached_html).await.unwrap();
        save_metadata(
            &meta_path,
            &ListMetadata {
                etag: Some("\"v1\"".to_string()),
                content_len: Some(cached_html.len() as u64),
                line_count: Some(cached_html.lines().count()),
                url: Some(url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let mut fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            0,
            Duration::from_millis(10),
        );
        fetcher.allow_private_targets = true;

        let err = fetcher
            .fetch_or_cached(list_name, &url, &data_dir)
            .await
            .expect_err("an HTML cache served under HTTP 304 must be rejected");
        assert!(
            matches!(err, FilterError::HtmlResponse { .. }),
            "unexpected error: {err}"
        );
        assert!(
            !cache_path.exists(),
            "the rejected 304 cache must be quarantined"
        );
        assert!(
            !meta_path.exists(),
            "the rejected 304 cache metadata must be quarantined"
        );

        server.await.unwrap();
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// P1-8: an empty HTTP 200 body must not be accepted as a successful list.
    #[tokio::test]
    async fn test_empty_200_body_is_rejected() {
        let data_dir = temp_dir("sito_empty_200");
        let response =
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string();
        let (addr, _captured, server) = spawn_http_server(vec![response]).await;

        let mut fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            0,
            Duration::from_millis(10),
        );
        fetcher.allow_private_targets = true;

        let err = fetcher
            .fetch_or_cached("empty", &format!("http://{addr}/list.txt"), &data_dir)
            .await
            .expect_err("an empty 200 response must be rejected");
        assert!(
            matches!(err, FilterError::EmptyList { .. }),
            "unexpected error: {err}"
        );

        server.await.unwrap();
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// P1-8: a CDN HTML error page served with HTTP 200 must be rejected.
    #[tokio::test]
    async fn test_html_200_body_is_rejected() {
        let data_dir = temp_dir("sito_html_200");
        let body = "<!DOCTYPE html><html><body>error</body></html>";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (addr, _captured, server) = spawn_http_server(vec![response]).await;

        let mut fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            0,
            Duration::from_millis(10),
        );
        fetcher.allow_private_targets = true;

        let err = fetcher
            .fetch_or_cached("html", &format!("http://{addr}/list.txt"), &data_dir)
            .await
            .expect_err("an HTML 200 response must be rejected");
        assert!(
            matches!(err, FilterError::HtmlResponse { .. }),
            "unexpected error: {err}"
        );

        server.await.unwrap();
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// A legacy disk cache containing an HTML error page must not be served as
    /// a fallback after the fresh response is rejected; it is quarantined.
    #[tokio::test]
    async fn test_html_cache_fallback_is_rejected_and_quarantined() {
        let data_dir = temp_dir("sito_html_cache");
        let list_name = "html-cache";
        let cache_path = cache_path_for_list(&data_dir, list_name);
        let meta_path = meta_path_for_list(&data_dir, list_name);

        let body = "<!DOCTYPE html><html><body>fresh error</body></html>";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (addr, _captured, server) = spawn_http_server(vec![response]).await;
        let url = format!("http://{addr}/list.txt");

        let cached_html = "<html><body>CDN error</body></html>\n";
        save_to_cache(&cache_path, cached_html).await.unwrap();
        save_metadata(
            &meta_path,
            &ListMetadata {
                content_len: Some(cached_html.len() as u64),
                line_count: Some(cached_html.lines().count()),
                url: Some(url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let mut fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            0,
            Duration::from_millis(10),
        );
        fetcher.allow_private_targets = true;

        let err = fetcher
            .fetch_or_cached(list_name, &url, &data_dir)
            .await
            .expect_err("the HTML cache fallback must be rejected");
        assert!(
            matches!(err, FilterError::HtmlResponse { .. }),
            "unexpected error: {err}"
        );
        assert!(
            !cache_path.exists(),
            "the rejected HTML cache must be quarantined"
        );
        assert!(
            !meta_path.exists(),
            "the rejected cache metadata must be quarantined"
        );

        server.await.unwrap();
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// URL provenance is enforced by `load_cache_or` itself, not only by the
    /// pre-fetch gate: a cache written for URL A must never be served when the
    /// configured URL changed to B, and the caller's fetch error must survive.
    #[tokio::test]
    async fn test_load_cache_or_rejects_url_mismatch_directly() {
        let data_dir = temp_dir("sito_load_cache_url_mismatch");
        let list_name = "url-mismatch";
        let cache_path = cache_path_for_list(&data_dir, list_name);
        let meta_path = meta_path_for_list(&data_dir, list_name);
        let content = "0.0.0.0 stale.example\n";
        save_to_cache(&cache_path, content).await.unwrap();
        save_metadata(
            &meta_path,
            &ListMetadata {
                content_len: Some(content.len() as u64),
                line_count: Some(content.lines().count()),
                url: Some("http://example.invalid/list-a".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let err = load_cache_or(
            &cache_path,
            &meta_path,
            list_name,
            "http://example.invalid/list-b",
            DEFAULT_MAX_LIST_BYTES,
            false,
            FilterError::InvalidUrl {
                url: "http://example.invalid/list-b".to_string(),
                reason: "sentinel fetch failure".to_string(),
            },
        )
        .await
        .expect_err("a cache from another URL must not be served");

        match err {
            FilterError::InvalidUrl { reason, .. } => assert_eq!(
                reason, "sentinel fetch failure",
                "the caller-supplied fetch error must be preserved"
            ),
            other => panic!("unexpected error: {other}"),
        }
        assert!(
            !cache_path.exists(),
            "the mismatched cache must be quarantined"
        );
        assert!(
            !meta_path.exists(),
            "the mismatched cache metadata must be quarantined"
        );

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// A failed HTTP client build must surface as `client_unavailable`, not as
    /// a misleading `invalid_url` for the list URL. The stored build error is
    /// what the operator needs to fix (usually the TLS backend).
    #[tokio::test]
    async fn test_subscription_fetcher_surfaces_client_build_failure() {
        let data_dir = temp_dir("sito_client_build_failure");
        let mut fetcher = SubscriptionFetcher::from_client_result(
            Duration::from_secs(5),
            1024 * 1024,
            0,
            Duration::from_millis(10),
            Err(FilterError::ClientUnavailable {
                reason: "TLS backend unavailable in test".to_string(),
            }),
        );
        // An IP literal target skips DNS resolution, so the test reaches the
        // stored-client check without any network I/O.
        fetcher.allow_private_targets = true;

        let err = fetcher
            .fetch_or_cached("client-failure", "http://127.0.0.1:9/list.txt", &data_dir)
            .await
            .expect_err("a build without an HTTP client must not report a URL error");
        match err {
            FilterError::ClientUnavailable { reason } => assert!(
                reason.contains("TLS backend unavailable in test"),
                "the original client build error must survive: {reason}"
            ),
            other => panic!("expected ClientUnavailable, got: {other}"),
        }

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// Regression (deferred D2): a cache that fails its integrity check
    /// (length/line-count mismatch, missing or legacy metadata) used to be
    /// logged and retried on every refresh cycle. It must be quarantined so
    /// the next refresh downloads a fresh copy.
    #[tokio::test]
    async fn test_corrupt_cache_integrity_failure_is_quarantined() {
        let data_dir = temp_dir("sito_corrupt_cache");
        let list_name = "corrupt-cache";
        let cache_path = cache_path_for_list(&data_dir, list_name);
        let meta_path = meta_path_for_list(&data_dir, list_name);
        let content = "0.0.0.0 one.example\n0.0.0.0 two.example\n";
        save_to_cache(&cache_path, content).await.unwrap();
        save_metadata(
            &meta_path,
            &ListMetadata {
                // Record a longer body than the file actually contains.
                content_len: Some(content.len() as u64 + 10),
                line_count: Some(content.lines().count()),
                url: Some("http://example.invalid/list".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let err = load_cache_or(
            &cache_path,
            &meta_path,
            list_name,
            "http://example.invalid/list",
            DEFAULT_MAX_LIST_BYTES,
            false,
            FilterError::InvalidUrl {
                url: "http://example.invalid/list".to_string(),
                reason: "simulated download failure".to_string(),
            },
        )
        .await
        .expect_err("a corrupt cache must not be served");
        assert!(
            matches!(err, FilterError::InvalidUrl { .. }),
            "the original download error must be preserved: {err}"
        );
        assert!(
            !cache_path.exists(),
            "the corrupt cache file must be quarantined"
        );
        assert!(
            !meta_path.exists(),
            "the corrupt cache metadata must be quarantined"
        );

        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }

    /// The explicit `allow_empty_list` opt-in permits an empty body.
    #[tokio::test]
    async fn test_empty_body_is_accepted_when_explicitly_allowed() {
        let data_dir = temp_dir("sito_empty_allowed");
        let response =
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string();
        let (addr, _captured, server) = spawn_http_server(vec![response]).await;

        let mut fetcher = SubscriptionFetcher::new(
            Duration::from_secs(5),
            1024 * 1024,
            0,
            Duration::from_millis(10),
        )
        .with_allow_empty(true);
        fetcher.allow_private_targets = true;

        let content = fetcher
            .fetch_or_cached("empty", &format!("http://{addr}/list.txt"), &data_dir)
            .await
            .unwrap();
        assert_eq!(content, "");

        server.await.unwrap();
        let _ = tokio::fs::remove_dir_all(&data_dir).await;
    }
}
