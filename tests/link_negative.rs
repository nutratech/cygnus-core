//! Link-layer negative checks from `pid_vectors.json` / `pid_ref.py`:
//! "user rotation cannot replace its committed master key",
//! "online key cannot sign a rotation" and
//! "tampered body fails rotation signature".
//!
//! Fixtures are read from the vendored vectors, not retyped.

use cygnus_core::{link::Payload, Error, Link};
use ed25519_zebra::SigningKey;
use rezzy_json::Value;

/// Load a named link from the P1 vector fixture.
fn link(name: &str) -> Link {
    let text = std::fs::read_to_string("tests/vectors/pid_vectors.json").unwrap();
    let vectors = Value::parse(&text).unwrap();
    let b64 = vectors
        .get("links")
        .and_then(|links| links.get(name))
        .and_then(|link| link.get("link_b64u"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing link {name}"))
        .to_owned();
    Link::from_b64(&b64).unwrap()
}

fn key(byte: u8) -> SigningKey {
    SigningKey::from([byte; 32])
}

#[test]
fn user_rotation_cannot_replace_its_committed_master_key() {
    let genesis = link("U0_user_genesis");
    let migration = link("U1_user_migration");
    genesis.verify_genesis().unwrap();
    migration.verify_successor(&genesis).unwrap();

    // Same successor, but with a different master key, signed by the key the
    // genesis committed to (Appendix A seed 0x21), so only the master-key
    // rule can reject it.
    let mut body = migration.body.clone();
    let Payload::User { master_key, .. } = &mut body.payload else {
        panic!("user link expected");
    };
    *master_key = Some([0x77; 32]);
    let forged = Link::sign_successor(body, &key(0x21)).unwrap();
    assert_eq!(
        forged.verify_successor(&genesis),
        Err(Error::Successor("master_key"))
    );
}

#[test]
fn online_key_cannot_sign_a_rotation() {
    let genesis = link("A0_server_genesis");
    let rotation = link("A1_server_rotation");
    rotation.verify_successor(&genesis).unwrap();

    // The server's online key (seed 0x01) signs the rotation instead of the
    // pre-committed rotation key. Its hash is not the genesis commitment.
    let stolen = Link::sign_successor(rotation.body.clone(), &key(0x01)).unwrap();
    assert_eq!(stolen.verify_successor(&genesis), Err(Error::Commitment));
}

#[test]
fn tampered_body_fails_rotation_signature() {
    let genesis = link("A0_server_genesis");
    let rotation = link("A1_server_rotation");

    let mut body = rotation.body_bytes.clone();
    *body.last_mut().unwrap() = b'x';
    let tampered = Link::parse(&[body, rotation.trailer.clone()].concat()).unwrap();
    assert_eq!(tampered.verify_successor(&genesis), Err(Error::Signature));
}

#[test]
fn unregistered_rotation_key_algorithm_is_rejected_before_length_is_derived() {
    let rotation = link("A1_server_rotation");
    for alg in [0x00u8, 0x02, 0xff] {
        let mut bytes = rotation.to_bytes();
        let at = rotation.body_bytes.len();
        bytes[at] = alg;
        assert_eq!(Link::parse(&bytes), Err(Error::Algorithm(alg)));
    }
}

#[test]
fn unregistered_online_algorithm_is_rejected() {
    let genesis = link("A0_server_genesis");
    let mut bytes = genesis.to_bytes();
    bytes[106] = 0x02;
    assert_eq!(Link::parse(&bytes), Err(Error::Algorithm(0x02)));
}

#[test]
fn commitment_binds_the_algorithm_byte() {
    use cygnus_core::commitment_with_alg;
    let key = [7u8; 32];
    assert_ne!(
        commitment_with_alg(0x01, &key),
        commitment_with_alg(0x02, &key)
    );
}

#[test]
fn vectors_expose_the_algorithm_fields() {
    let text = std::fs::read_to_string("tests/vectors/pid_vectors.json").unwrap();
    let v = Value::parse(&text).unwrap();
    let rot = v
        .get("links")
        .and_then(|l| l.get("A1_server_rotation"))
        .unwrap();
    assert_eq!(rot.get("sig_alg").and_then(Value::as_u64), Some(1));
    assert_eq!(rot.get("online_alg").and_then(Value::as_u64), Some(1));
    assert_eq!(rot.get("trailer_len").and_then(Value::as_u64), Some(97));
}
