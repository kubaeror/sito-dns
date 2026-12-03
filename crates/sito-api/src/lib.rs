//! `sito-api`
//!
//! Administrative REST API, OpenAPI documentation, and administration server for sito:
//! - Fast async HTTP endpoints built on `axum`
//! - Auto-generated OpenAPI 3.0 schema and Swagger UI via `utoipa`
//! - Authentication, session tokens, Argon2 password hashing, and TOTP 2FA
//! - Role-Based Access Control (RBAC) with Axum extractors
//! - Real-time query log streaming over WebSockets

pub mod auth;
pub mod config_apply;
pub mod config_validation;
pub mod config_writer;
pub mod error;
pub mod handlers;
pub mod idempotency;
pub mod models;
pub mod openapi;
pub mod probe;
pub mod readiness;
pub mod router;
pub mod security;
pub mod state;
pub mod updater;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

/// Test-only helper for asserting creation-time file modes.
///
/// The umask is process-global, so the lock serialises the few tests that make
/// it permissive; the guard restores the previous value even on panic.
#[cfg(all(test, unix))]
pub(crate) mod test_umask {
    use std::sync::{Mutex, MutexGuard};

    static UMASK_LOCK: Mutex<()> = Mutex::new(());

    struct UmaskGuard(libc::mode_t);

    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            // SAFETY: restoring the process-global umask saved on entry.
            unsafe {
                libc::umask(self.0);
            }
        }
    }

    /// Runs `f` with the process umask set to `0o000`.
    ///
    /// Under this umask an ordinary create yields `0o666`, so a file that is
    /// still `0o600` was opened with an explicit creation mode rather than
    /// narrowed afterwards.
    pub(crate) fn with_permissive_umask<T>(f: impl FnOnce() -> T) -> T {
        with_umask(0o000, f)
    }

    /// Runs `f` with an arbitrary process umask, restoring the previous value
    /// on return or panic. Serialised with the other umask-mutating tests.
    pub(crate) fn with_umask<T>(mask: libc::mode_t, f: impl FnOnce() -> T) -> T {
        let _lock: MutexGuard<'_, ()> = UMASK_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: umask is process-global; the lock serialises these tests.
        let previous = unsafe { libc::umask(mask) };
        let _guard = UmaskGuard(previous);
        f()
    }
}

#[cfg(feature = "embed-ui")]
pub mod ui;

pub use auth::*;
pub use error::ProblemDetails;
pub use openapi::ApiDoc;
pub use readiness::{
    ComponentReadiness, ReadinessInputs, ReadinessReason, ReadinessReport, ReadinessState,
};
pub use router::{create_router, create_router_with_hooks};
pub use state::{
    PromotionStatusHandle, ServerContext, publish_bundle, refresh_tls_certificate_readiness,
    tls_certificate_readiness,
};

#[cfg(test)]
mod tests {
    use super::*;
    use utoipa::OpenApi;

    #[test]
    fn test_api_initialization() {
        let auth = AuthManager::new();
        let tokens = auth.list_tokens();
        assert_eq!(tokens.len(), 0);
    }

    /// Verifies the generated OpenAPI spec and its committed snapshot.
    ///
    /// A plain `cargo test` must never modify the working tree: the snapshot
    /// is only written when `SITO_UPDATE_OPENAPI=1` is explicitly set (CI
    /// does this before running the tests and then gates on
    /// `git diff --exit-code docs/openapi.json`). Without the variable the
    /// test still guards drift by comparing the generated specification with
    /// the committed file.
    #[cfg(feature = "ha")]
    #[test]
    fn test_export_openapi_json() {
        let openapi = ApiDoc::openapi();
        let json_str = openapi.to_pretty_json().expect("valid JSON");
        assert!(
            !json_str.is_empty(),
            "OpenAPI document must not serialize to an empty string"
        );
        // Keep the exposed spec version in lockstep with the crate version.
        assert_eq!(
            openapi.info.version,
            env!("CARGO_PKG_VERSION"),
            "OpenAPI info.version must match the crate version"
        );
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("docs")
            .join("openapi.json");

        if std::env::var("SITO_UPDATE_OPENAPI").as_deref() == Ok("1") {
            // Explicit refresh path, used by CI; drift is then reported by
            // `git diff --exit-code docs/openapi.json`.
            std::fs::write(&path, json_str).expect("write openapi.json");
            assert!(path.exists());
        } else {
            // Default path: verify the committed snapshot without touching it.
            let committed = std::fs::read_to_string(&path).expect(
                "docs/openapi.json is missing; regenerate with \
                 `SITO_UPDATE_OPENAPI=1 cargo test -p sito-api --features ha`",
            );
            assert_eq!(
                committed, json_str,
                "docs/openapi.json is stale; regenerate with \
                 `SITO_UPDATE_OPENAPI=1 cargo test -p sito-api --features ha`"
            );
        }
    }

    /// The no-HA build advertises the same API minus the HA paths: the 501
    /// stubs are intentional runtime behavior, not documented operations.
    #[cfg(not(feature = "ha"))]
    #[test]
    fn test_openapi_omits_ha_paths_without_feature() {
        let openapi = serde_json::to_value(ApiDoc::openapi()).expect("valid OpenAPI JSON");
        for path in [
            "/api/v2/ha/status",
            "/api/v2/ha/slaves",
            "/api/v2/ha/resync",
        ] {
            assert!(
                openapi["paths"].get(path).is_none(),
                "{path} must not be documented when the ha feature is off"
            );
        }
        assert!(
            openapi["paths"].get("/api/v2/status").is_some(),
            "non-HA paths must remain documented"
        );
    }

    #[test]
    fn test_openapi_querylog_cursor_contract() {
        let openapi = serde_json::to_value(ApiDoc::openapi()).expect("valid OpenAPI JSON");
        let params = openapi["paths"]["/api/v2/querylog"]["get"]["parameters"]
            .as_array()
            .expect("querylog parameters");
        let names: Vec<&str> = params
            .iter()
            .filter_map(|param| param["name"].as_str())
            .collect();
        assert!(names.contains(&"cursor"), "cursor must stay documented");
        assert!(names.contains(&"limit"), "limit must stay documented");
        assert!(
            !names.contains(&"include_total"),
            "include_total must be removed from the query-log API: {names:?}"
        );

        assert!(
            openapi["paths"]["/api/v2/querylog"]["get"]["responses"]["400"].is_object(),
            "a rejected cursor must be documented as a 400"
        );

        let properties = &openapi["components"]["schemas"]["QueryLogPage"]["properties"];
        assert!(properties.get("items").is_some());
        assert!(properties.get("next_cursor").is_some());
        assert!(
            properties.get("entries").is_none() && properties.get("total_count").is_none(),
            "the old page shape must not be documented"
        );
    }

    #[test]
    fn test_openapi_documents_total_count_header() {
        let openapi = serde_json::to_value(ApiDoc::openapi()).expect("valid OpenAPI JSON");
        for path in ["/api/v2/stats/clients", "/api/v2/stats/upstreams"] {
            let headers = &openapi["paths"][path]["get"]["responses"]["200"]["headers"];
            assert_eq!(
                headers["X-Total-Count"]["description"],
                "Number of distinct matching rows before the response limit",
                "{path} must document the X-Total-Count response header"
            );
            assert_eq!(
                headers["X-Total-Count"]["schema"]["type"], "string",
                "{path} X-Total-Count header must be a string"
            );
        }
    }
}
