//! Beszel monitoring agent (Rust rewrite).
//!
//! Protocol-compatible with the Go agent:
//! - SSH server (session shell carries CBOR requests/responses)
//! - Outbound WebSocket client with CBOR binary frames
//! - System, container, SMART, systemd, ZFS/Btrfs, package-update and network
//!   monitor collection.

pub mod agent;
pub mod config;
pub mod fingerprint;
pub mod health;
pub mod monitoring;
pub mod protocol;
pub mod update;
pub mod wire;

pub const VERSION: &str = "0.22.0";
pub const APP_NAME: &str = "beszel";
pub const MIN_VERSION_CBOR: (u64, u64, u64) = (0, 12, 0);
pub const MIN_VERSION_AGENT_RESPONSE: (u64, u64, u64) = (0, 13, 0);
pub const DEFAULT_DATA_CACHE_TIME_MS: u16 = 60_000;

#[allow(deprecated)]
pub fn tls_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub fn install_tls_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tls_provider().install_default();
    });
}

pub fn http_client() -> reqwest::Client {
    config::http_client()
}

pub fn http_client_builder() -> reqwest::ClientBuilder {
    config::http_client_builder()
}
