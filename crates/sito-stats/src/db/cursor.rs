//! Opaque, tamper-evident keyset cursor for query-log pagination.
//!
//! # Wire format
//!
//! A cursor is the base64url encoding (no padding) of a fixed 41-byte payload:
//!
//! ```text
//! offset  size  field
//! 0       1     cursor format version (currently 2)
//! 1       8     ts, signed 64-bit big-endian
//! 9       8     id, signed 64-bit big-endian
//! 17      8     first 8 bytes of BLAKE3(filter key)
//! 25      16    HMAC-SHA256(payload[0..25]) truncated to 16 bytes
//! ```
//!
//! The MAC is keyed by the per-install 32-byte secret in
//! `<data_dir>/querylog_cursor.key`. It covers the full version/position/filter
//! payload, so a client cannot forge a position or re-bind a cursor to a
//! different filter set. The payload is deliberately **not** a stable public
//! format. Callers must treat the string as opaque and only replay it
//! unchanged.
//!
//! Version 1 cursors (unkeyed, 25 bytes) are rejected: they were not
//! tamper-evident. Cursors are ephemeral, so a client that presents one simply
//! restarts from the first page.
//!
//! # Key rotation
//!
//! Replacing `<data_dir>/querylog_cursor.key` invalidates every outstanding
//! cursor. Subsequent replays are rejected with [`StatsError::InvalidCursor`]
//! and the client restarts from the first page. There is deliberately no
//! unsigned fallback and no previous-key window in 2.0.
//!
//! # Filter binding
//!
//! The hash covers the filter parameters that affect the result set:
//! `client`, `domain`, `status`, `qtype`, `from`, `to`, in that fixed order.
//! Each field is length-prefixed and tagged as present/absent, so different
//! field combinations cannot collide by concatenation. `limit` and the cursor
//! itself are excluded: changing the page size while paging is allowed. A
//! cursor replayed against a different filter set is rejected with
//! [`StatsError::InvalidCursor`] instead of silently returning a wrong page.
//!
//! # Keyset semantics
//!
//! Pages are ordered by `(ts, id)` descending and the next page starts strictly
//! below the last returned `(ts, id)`. This is keyset (not snapshot) pagination:
//! rows inserted with a newer `(ts, id)` than the cursor are not seen by later
//! pages, and rows deleted between pages simply disappear. Rows that remain do
//! not duplicate or skip. Ties on `ts` are broken deterministically by `id`.

use base64::Engine as _;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use ring::hmac;
use subtle::ConstantTimeEq as _;

use super::QueryLogFilter;
use crate::error::StatsError;

/// Version byte written into every v2 cursor payload.
const CURSOR_VERSION: u8 = 2;

/// The unkeyed v1 format. Rejected rather than accepted without a MAC.
const LEGACY_CURSOR_VERSION: u8 = 1;

/// Domain separator for the filter hash, so the digest cannot be confused with
/// an unrelated BLAKE3 use.
const FILTER_HASH_DOMAIN: &[u8] = b"sito-querylog-cursor-filter-v1";

/// Offset of the MAC within the v2 payload.
const MAC_OFFSET: usize = 1 + 8 + 8 + 8;

/// Truncated HMAC-SHA256 length. 128 bits is ample for an ephemeral cursor and
/// keeps the encoded value short.
const MAC_LEN: usize = 16;

/// Total payload length for version 2.
const PAYLOAD_LEN: usize = MAC_OFFSET + MAC_LEN;

/// The legacy v1 payload length (`version + ts + id + filter_hash`).
#[cfg(test)]
const LEGACY_PAYLOAD_LEN: usize = MAC_OFFSET;

/// Per-install HMAC key for query-log cursors.
///
/// The raw bytes are never exposed: [`Debug`] is redacted, and the only
/// operations are signing and constant-time verification. [`StatsDb`] keeps
/// this behind an `Arc`, so the key never reaches the API layer.
///
/// [`StatsDb`]: super::StatsDb
pub(super) struct CursorKey {
    key: hmac::Key,
}

impl CursorKey {
    /// Wraps the 32-byte key loaded from (or generated for) the data directory.
    pub(super) fn new(bytes: &[u8; 32]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, bytes),
        }
    }

    /// Computes the truncated MAC over a v2 payload prefix.
    fn mac(&self, payload: &[u8]) -> [u8; MAC_LEN] {
        let tag = hmac::sign(&self.key, payload);
        let mut mac = [0u8; MAC_LEN];
        mac.copy_from_slice(&tag.as_ref()[..MAC_LEN]);
        mac
    }

    /// Constant-time comparison of the truncated MAC.
    fn verify(&self, payload: &[u8], mac: &[u8]) -> bool {
        self.mac(payload).as_slice().ct_eq(mac).into()
    }
}

impl std::fmt::Debug for CursorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CursorKey")
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Builds an opaque cursor pointing at the last row of a page.
pub(super) fn encode_cursor(key: &CursorKey, filter: &QueryLogFilter, ts: i64, id: i64) -> String {
    let mut payload = [0u8; PAYLOAD_LEN];
    payload[0] = CURSOR_VERSION;
    payload[1..9].copy_from_slice(&ts.to_be_bytes());
    payload[9..17].copy_from_slice(&id.to_be_bytes());
    payload[17..MAC_OFFSET].copy_from_slice(&filter_hash(filter));
    let mac = key.mac(&payload[..MAC_OFFSET]);
    payload[MAC_OFFSET..].copy_from_slice(&mac);
    BASE64_URL_SAFE_NO_PAD.encode(payload)
}

/// Decodes and verifies a cursor against the active filter set.
///
/// Returns the `(ts, id)` keyset position. Every failure (bad base64, wrong
/// length, legacy/unknown version, bad MAC, filter mismatch) is
/// [`StatsError::InvalidCursor`], which the API maps to a `400 Bad Request`.
pub(super) fn decode_cursor(
    key: &CursorKey,
    filter: &QueryLogFilter,
    raw: &str,
) -> Result<(i64, i64), StatsError> {
    let payload = BASE64_URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| invalid("cursor is not valid base64url"))?;

    // Reject the unkeyed v1 format explicitly, with the upgrade action. Check
    // the version byte first so a truncated v1 prefix cannot fall through to a
    // generic length error.
    if payload.first() == Some(&LEGACY_CURSOR_VERSION) {
        return Err(invalid(
            "cursor format version 1 is no longer supported; restart from the first page",
        ));
    }

    if payload.len() != PAYLOAD_LEN {
        return Err(invalid(format!(
            "cursor payload must be {PAYLOAD_LEN} bytes, got {}",
            payload.len()
        )));
    }

    if payload[0] != CURSOR_VERSION {
        return Err(invalid(format!(
            "unsupported cursor version {}",
            payload[0]
        )));
    }

    // Verify the MAC before trusting any field, including the filter hash.
    if !key.verify(&payload[..MAC_OFFSET], &payload[MAC_OFFSET..]) {
        return Err(invalid(
            "cursor signature is invalid; restart from the first page",
        ));
    }

    let ts = i64::from_be_bytes(
        payload[1..9]
            .try_into()
            .map_err(|_| invalid("cursor timestamp is malformed"))?,
    );
    let id = i64::from_be_bytes(
        payload[9..17]
            .try_into()
            .map_err(|_| invalid("cursor id is malformed"))?,
    );
    let expected = filter_hash(filter);
    if payload[17..MAC_OFFSET] != expected {
        return Err(invalid(
            "cursor does not belong to the current filter set; restart from the first page",
        ));
    }

    Ok((ts, id))
}

/// Computes the 8-byte filter binding embedded in a cursor.
fn filter_hash(filter: &QueryLogFilter) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(FILTER_HASH_DOMAIN);

    // Fixed canonical order. Each option is tagged and length-prefixed so
    // `("ab", "c")` and `("a", "bc")` cannot hash the same.
    update_optional_bytes(&mut hasher, filter.client.as_deref());
    update_optional_bytes(&mut hasher, filter.domain.as_deref());
    update_optional_bytes(&mut hasher, filter.status.as_deref());
    update_optional_i64(&mut hasher, filter.qtype.map(i64::from));
    update_optional_i64(&mut hasher, filter.from);
    update_optional_i64(&mut hasher, filter.to);

    let digest = hasher.finalize();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest.as_bytes()[..8]);
    prefix
}

fn update_optional_bytes(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(value) => {
            hasher.update(&[1]);
            hasher.update(&(value.len() as u64).to_be_bytes());
            hasher.update(value.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn update_optional_i64(hasher: &mut blake3::Hasher, value: Option<i64>) {
    match value {
        Some(value) => {
            hasher.update(&[1]);
            hasher.update(&value.to_be_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn invalid(detail: impl Into<String>) -> StatsError {
    StatsError::InvalidCursor(detail.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> CursorKey {
        CursorKey::new(&[7u8; 32])
    }

    fn filter() -> QueryLogFilter {
        QueryLogFilter {
            client: Some("192.0.2.10".into()),
            domain: Some("example.com".into()),
            status: Some("blocked".into()),
            qtype: Some(1),
            from: Some(1_700_000_000_000),
            to: Some(1_700_000_086_400),
            ..Default::default()
        }
    }

    fn decode_payload(cursor: &str) -> Vec<u8> {
        BASE64_URL_SAFE_NO_PAD.decode(cursor).unwrap()
    }

    #[test]
    fn test_cursor_round_trip_with_correct_key() {
        let key = key();
        let filter = filter();
        let encoded = encode_cursor(&key, &filter, 1_700_000_000_123, 42);
        assert_eq!(
            decode_cursor(&key, &filter, &encoded).unwrap(),
            (1_700_000_000_123, 42)
        );
    }

    #[test]
    fn test_cursor_is_base64url_without_padding() {
        let key = key();
        let encoded = encode_cursor(&key, &filter(), 1, 2);
        assert!(
            !encoded.contains('='),
            "cursor must not be padded: {encoded}"
        );
        assert!(
            encoded
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "cursor must use the URL-safe alphabet: {encoded}"
        );
        let decoded = decode_payload(&encoded);
        assert_eq!(decoded.len(), PAYLOAD_LEN);
        assert_eq!(decoded[0], CURSOR_VERSION);
    }

    #[test]
    fn test_cursor_version_mismatch_is_rejected() {
        let key = key();
        let filter = filter();
        let mut decoded = decode_payload(&encode_cursor(&key, &filter, 10, 20));
        decoded[0] = 3;
        let cursor = BASE64_URL_SAFE_NO_PAD.encode(decoded);
        let err = decode_cursor(&key, &filter, &cursor).unwrap_err();
        assert!(
            matches!(err, StatsError::InvalidCursor(ref message) if message.contains("version")),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_v1_cursor_is_rejected_and_asks_for_restart() {
        let key = key();
        let filter = filter();
        // The exact unkeyed v1 payload: version + ts + id + filter hash.
        let mut payload = [0u8; LEGACY_PAYLOAD_LEN];
        payload[0] = LEGACY_CURSOR_VERSION;
        payload[1..9].copy_from_slice(&10i64.to_be_bytes());
        payload[9..17].copy_from_slice(&20i64.to_be_bytes());
        payload[17..25].copy_from_slice(&filter_hash(&filter));
        let cursor = BASE64_URL_SAFE_NO_PAD.encode(payload);

        let err = decode_cursor(&key, &filter, &cursor).unwrap_err();
        assert!(
            matches!(
                err,
                StatsError::InvalidCursor(ref message)
                    if message.contains("version 1") && message.contains("first page")
            ),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_cursor_rejects_bad_base64_and_short_payload() {
        let key = key();
        let filter = filter();
        assert!(matches!(
            decode_cursor(&key, &filter, "not a cursor!!").unwrap_err(),
            StatsError::InvalidCursor(message) if message.contains("base64url")
        ));

        let short = BASE64_URL_SAFE_NO_PAD.encode([CURSOR_VERSION, 0, 0]);
        assert!(matches!(
            decode_cursor(&key, &filter, &short).unwrap_err(),
            StatsError::InvalidCursor(message) if message.contains("payload")
        ));
    }

    #[test]
    fn test_cursor_rejects_tampered_position_and_filter_hash() {
        let key = key();
        let filter = filter();
        let encoded = encode_cursor(&key, &filter, 1_700_000_000_123, 42);

        // Flip a byte in each MAC-covered field. The signature must fail before
        // the value is trusted.
        for offset in [1usize, 8, 9, 16, 17, 24] {
            let mut payload = decode_payload(&encoded);
            payload[offset] ^= 0x01;
            let cursor = BASE64_URL_SAFE_NO_PAD.encode(payload);
            let err = decode_cursor(&key, &filter, &cursor).unwrap_err();
            assert!(
                matches!(
                    err,
                    StatsError::InvalidCursor(ref message) if message.contains("signature")
                ),
                "tampering at offset {offset} must fail the MAC, got: {err}"
            );
        }
    }

    #[test]
    fn test_cursor_rejects_tampered_mac() {
        let key = key();
        let filter = filter();
        let mut payload = decode_payload(&encode_cursor(&key, &filter, 10, 20));
        for offset in [MAC_OFFSET, MAC_OFFSET + 7, PAYLOAD_LEN - 1] {
            payload[offset] ^= 0x80;
        }
        let cursor = BASE64_URL_SAFE_NO_PAD.encode(payload);
        let err = decode_cursor(&key, &filter, &cursor).unwrap_err();
        assert!(
            matches!(err, StatsError::InvalidCursor(ref message) if message.contains("signature")),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_cursor_with_wrong_key_is_rejected() {
        let signing_key = key();
        let other_key = CursorKey::new(&[8u8; 32]);
        let filter = filter();
        let cursor = encode_cursor(&signing_key, &filter, 10, 20);

        let err = decode_cursor(&other_key, &filter, &cursor).unwrap_err();
        assert!(
            matches!(err, StatsError::InvalidCursor(ref message) if message.contains("signature")),
            "a cursor signed by another key must be rejected: {err}"
        );
    }

    #[test]
    fn test_cursor_filter_mismatch_is_rejected() {
        let key = key();
        let cursor = encode_cursor(&key, &filter(), 10, 20);

        let mut different_client = filter();
        different_client.client = Some("192.0.2.11".into());
        assert!(matches!(
            decode_cursor(&key, &different_client, &cursor).unwrap_err(),
            StatsError::InvalidCursor(message) if message.contains("filter set")
        ));

        // A field that changes the result set must invalidate the cursor even
        // when the cursor is otherwise well formed.
        let mut different_status = filter();
        different_status.status = Some("allowed".into());
        assert!(decode_cursor(&key, &different_status, &cursor).is_err());
    }

    #[test]
    fn test_cursor_filter_hash_ignores_limit_and_cursor() {
        let key = key();
        let first = filter();
        let mut second = first.clone();
        second.limit = Some(1);
        second.cursor = Some("ignored".into());

        assert_eq!(filter_hash(&first), filter_hash(&second));
        let cursor = encode_cursor(&key, &first, 5, 6);
        assert_eq!(decode_cursor(&key, &second, &cursor).unwrap(), (5, 6));
    }

    #[test]
    fn test_cursor_filter_hash_separates_absent_and_empty_fields() {
        let absent = QueryLogFilter::default();
        let empty = QueryLogFilter {
            client: Some(String::new()),
            ..Default::default()
        };
        assert_ne!(filter_hash(&absent), filter_hash(&empty));
    }

    #[test]
    fn test_cursor_filter_hash_is_order_and_boundary_safe() {
        let split_a = QueryLogFilter {
            client: Some("ab".into()),
            domain: Some("c".into()),
            ..Default::default()
        };
        let split_b = QueryLogFilter {
            client: Some("a".into()),
            domain: Some("bc".into()),
            ..Default::default()
        };
        assert_ne!(filter_hash(&split_a), filter_hash(&split_b));

        let qtype_only = QueryLogFilter {
            qtype: Some(1),
            ..Default::default()
        };
        let from_only = QueryLogFilter {
            from: Some(1),
            ..Default::default()
        };
        assert_ne!(filter_hash(&qtype_only), filter_hash(&from_only));
    }

    #[test]
    fn test_cursor_key_debug_is_redacted() {
        let rendered = format!("{:?}", CursorKey::new(&[0xAB; 32]));
        assert!(rendered.contains("redacted"), "{rendered}");
        assert!(!rendered.contains("171"), "{rendered}");
        assert!(!rendered.contains("abab"), "{rendered}");
    }
}
