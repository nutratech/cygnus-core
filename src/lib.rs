//! I/O-free core for MSC00FC ("Cygnus") self-certifying identities.
//!
//! Servers and users are identified by the BLAKE3 digest of the first link of
//! a pre-rotated Ed25519 key chain. This crate implements the link format and
//! its verification rules (spec §2). Later layers (device certificates, event
//! envelopes, tip bundles) build on these primitives.

pub mod auth;
pub mod binding;
pub mod bootstrap;
pub mod bundle;
pub mod cert;
pub mod envelope;
pub mod error;
pub mod link;
pub mod principal;
#[cfg(feature = "state-res")]
pub mod rezzy_integration;
pub mod seal;

pub use cert::DeviceCertificate;
pub use error::Error;
pub use link::{Body, Kind, Link, Payload};
pub use principal::Principal;

/// Domain tag for rotation-key commitments (§2.1), including trailing NUL.
pub const ROT_TAG: &[u8] = b"matrix-cygnus-rot-v2\0";
/// Domain tag for link signatures (§2.4), including trailing NUL.
pub const LINK_TAG: &[u8] = b"matrix-cygnus-link-v2\0";
/// `sig_alg` value for Ed25519 (§2.7). The registry is closed: every other
/// value is invalid in this room version.
pub const ALG_ED25519: u8 = 0x01;
/// Event key ID prefix for [`ALG_ED25519`] (§2.7).
pub const ALG_ED25519_NAME: &str = "ed25519";
/// Ed25519 public key length in bytes.
pub const ED25519_KEY_LEN: usize = 32;
/// Ed25519 signature length in bytes.
pub const ED25519_SIG_LEN: usize = 64;
/// Domain tag for user-device certificates (§5.2.1), including trailing NUL.
pub const DEVICE_CERT_TAG: &[u8] = b"matrix-cygnus-device-cert-v1\0";
/// Domain tag for `m.room.device_root` master signatures, including trailing NUL.
pub const DEVICE_ROOT_TAG: &[u8] = b"matrix-cygnus-device-root-v1\0";

/// `BLAKE3(ROT_TAG ‖ sig_alg ‖ key)`: the commitment to a future rotation key
/// of algorithm `sig_alg` (§2.1).
#[must_use]
pub fn commitment_with_alg(sig_alg: u8, rotation_key: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(ROT_TAG);
    h.update(&[sig_alg]);
    h.update(rotation_key);
    *h.finalize().as_bytes()
}

/// [`commitment_with_alg`] for an Ed25519 rotation key, the only registered
/// algorithm.
#[must_use]
pub fn commitment(rotation_key: &[u8; 32]) -> [u8; 32] {
    commitment_with_alg(ALG_ED25519, rotation_key)
}

/// Event signature key ID for a server's online key at chain `height`:
/// `<alg-name>:<height>` (§5.2). Informative only; verification uses the key.
#[must_use]
pub fn server_key_id(height: u64) -> String {
    format!("{ALG_ED25519_NAME}:{height}")
}
