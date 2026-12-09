//! MSC00FC Appendix A vectors: keys from repeated-byte seeds.

use cygnus_core::{commitment, link::verify_slice, Link, Principal};
use ed25519_zebra::SigningKey;

fn key(b: u8) -> SigningKey {
    SigningKey::from([b; 32])
}
fn pubkey(b: u8) -> [u8; 32] {
    <[u8; 32]>::from(key(b).verification_key())
}

const A0: &str = "AQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD50NcyC-3xiqnF0jM3qE0HX0AdnvjZ6uxpNO_VLjFH7wGKiOPddAnxlf1S2y08ul1yymcJvx2UEhvzdIgBtA9vXAAQY2hhdC5leGFtcGxlLm9yZ2sR23kqp7ItV_uS4QGLRMS-Jk3QODOX7Mmt8Brn17Ax0tCXhw-IYUACSA0EOG0aIjX-2mga9YhGUiniEQNigQQ";
const A1: &str = "AQHnrAqt_Ws16AzaKZQlYc8yWQtjTnE2EOmjNuRs5DUcqAAAAAAAAAAB56wKrf1rNegM2imUJWHPMlkLY05xNhDpozbkbOQ1HKiILdf22CKZgJflzlmn0UGDnoPGnztN_d8-Wguq6tozQwHtSSjGKNHCxurpAziQWZVhKVknOlxj-TY2wUYUrIc30QAQY2hhdC5leGFtcGxlLm9yZwGBOXcOqH0XX1ajVGbDTH7My42KkbTuN6Jd9g9bj8mzlAvuDCOF7qEZ4gM-7aijwKdCBbSizxqThIQ6Ulv6dQnjJfFDDtqzzN0l0Pq7RAJqIpCI3hXxdGFy50p3_HWECgg";
const ALICE0: &str = "AQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABsZIWr6ErVmGaRKKfZRt3_zKIN8x9p6JK6_-2hf6kaI-esCq39azXoDNoplCVhzzJZC2NOcTYQ6aM25GzkNRyoAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABdAYWxpY2U6Y2hhdC5leGFtcGxlLm9yZw";
const ALICE1: &str = "AQLKJ7kgRIsxqR3GXABreURdFHr1SVySyeeefD5rOZ_YCQAAAAAAAAAByie5IESLMakdxlwAa3lEXRR69Ulcksnnnnw-azmf2AnxqdYuuM_WIFpcCNeezDQjBno52aPxZKJmp3zKGwjCaQtRVl34qVaeOY8uzcCWi5PIrID6lg7bkJyW6PeKOLVhAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABlAYWxpY2U6c2Vjb25kLmV4YW1wbGUubmV0AYhLiFf06qFhPGFQTbNNS-rzRlF6DjHePN3U2bQgHZ0L3B_YCweuKbjU71I-C0DUUjzmU_NR-3O8GWA_fytVNddsILmFMLN0BNUbbYtlEzWoPbxTtf0npSb3yeyeOYQOBg";

#[test]
fn commitments() {
    assert_eq!(
        hex::encode(commitment(&pubkey(0x02))),
        "f9d0d7320bedf18aa9c5d23337a84d075f401d9ef8d9eaec6934efd52e3147ef"
    );
    assert_eq!(
        hex::encode(commitment(&pubkey(0x21))),
        "6c6485abe84ad598669128a7d946ddffcca20df31f69e892baffeda17fa91a23"
    );
}

#[test]
fn server_a_chain() {
    let (g, r) = (Link::from_b64(A0).unwrap(), Link::from_b64(A1).unwrap());
    g.verify_genesis().unwrap();
    assert_eq!(
        hex::encode(g.digest()),
        "e7ac0aadfd6b35e80cda29942561cf32590b634e713610e9a336e46ce4351ca8"
    );
    assert_eq!(
        g.principal().to_id(),
        "~56wKrf1rNegM2imUJWHPMlkLY05xNhDpozbkbOQ1HKg"
    );
    r.verify_successor(&g).unwrap();
    assert_eq!(r.principal(), g.principal());
    assert_eq!(g.to_b64(), A0);
    assert_eq!(r.to_b64(), A1);
}

#[test]
fn alice_move_and_principal_roundtrip() {
    let (g, m) = (
        Link::from_b64(ALICE0).unwrap(),
        Link::from_b64(ALICE1).unwrap(),
    );
    g.verify_genesis().unwrap();
    verify_slice(&g, std::slice::from_ref(&m)).unwrap();
    let id = g.principal().to_id();
    assert_eq!(id, "@yie5IESLMakdxlwAa3lEXRR69Ulcksnnnnw-azmf2Ak");
    assert_eq!(Principal::parse(&id).unwrap(), g.principal());
}

#[test]
fn rebuilding_reproduces_vectors() {
    // Ed25519 is deterministic, so signing with the seeds must match exactly.
    let g = Link::from_b64(ALICE0).unwrap();
    let m = Link::from_b64(ALICE1).unwrap();
    let rebuilt = Link::sign_successor(m.body.clone(), &key(0x21)).unwrap();
    assert_eq!(rebuilt, m);
    let a0 = Link::from_b64(A0).unwrap();
    assert_eq!(
        Link::sign_server_genesis(a0.body.clone(), &key(0x01)).unwrap(),
        a0
    );
    assert_eq!(Link::user_genesis(g.body.clone()).unwrap(), g);
}

#[test]
fn tampering_is_rejected() {
    let g = Link::from_b64(ALICE0).unwrap();
    let mut m = Link::from_b64(ALICE1).unwrap();
    // Wrong parent.
    let other = Link::from_b64(A0).unwrap();
    assert!(m.verify_successor(&other).is_err());
    // Flip a signature byte.
    let n = m.trailer.len();
    m.trailer[n - 1] ^= 1;
    assert!(m.verify_successor(&g).is_err());
}
