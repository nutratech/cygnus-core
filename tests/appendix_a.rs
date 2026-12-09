//! MSC00FC Appendix A vectors: keys from repeated-byte seeds.

use cygnus_core::{commitment, link::verify_slice, Link, Principal};
use ed25519_zebra::SigningKey;

fn key(b: u8) -> SigningKey {
    SigningKey::from([b; 32])
}
fn pubkey(b: u8) -> [u8; 32] {
    <[u8; 32]>::from(key(b).verification_key())
}

const A0: &str = "AQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAdVsvH5NcOZUt22d5grdb6k8_md577B5Ole2hr-nUL9gGKiOPddAnxlf1S2y08ul1yymcJvx2UEhvzdIgBtA9vXAAQY2hhdC5leGFtcGxlLm9yZzUcNn2Mfs8e0w749C2rC65QIql3sGEyMw1OGthzePihV_gO8Ycx7-ppOUZXOrgSwDq5jrNRG6jl9B2K5Koy6gU";
const A1: &str = "AQHEPy89WKUPz_Vygr6lZ673w9AGJ1uuwbUtrnq4uQrS2gAAAAAAAAABxD8vPVilD8_1coK-pWeu98PQBidbrsG1La56uLkK0tr6l-fHK-lyxY4vkvl8n818zLBFxH-Erg_mAYW8DCu5PgHtSSjGKNHCxurpAziQWZVhKVknOlxj-TY2wUYUrIc30QAQY2hhdC5leGFtcGxlLm9yZwGBOXcOqH0XX1ajVGbDTH7My42KkbTuN6Jd9g9bj8mzlNt58pAtHtL_0_jCGZszP3-VEo0LrVF-MXWMH-SHzCqehIn-MnJIjZ5xKvrOoU5x4T6GT7ZVVCnUDhslBU4ROgY";
const ALICE0: &str = "AQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABs3HgVEKGwTo9SBzPV39xKw8N7s0DKGQMuhaI-ci-oG8Q_Lz1YpQ_P9XKCvqVnrvfD0AYnW67BtS2ueri5CtLaAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABdAYWxpY2U6Y2hhdC5leGFtcGxlLm9yZw";
const ALICE1: &str = "AQLX7WCs3KM_rGKijWhTCREtN-J7Mpugy5XlyMK4CiRILgAAAAAAAAAB1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC5hU2rq0_w8J64NY8m7rU_HWSyJTMFxGDUF-5dINHoL-QleOMGo_zueCqciwSbM9XEJp1bxCnaO-2nOpAUEXMOzAW4ywZdB8K-CYGEq6Z_RPYo4lEci4Ilk3SOXOPVSphU7ABlAYWxpY2U6c2Vjb25kLmV4YW1wbGUubmV0AYhLiFf06qFhPGFQTbNNS-rzRlF6DjHePN3U2bQgHZ0LcUOXgdHVm_zl9yczv4fLzNWJdVkLGhTZ7b3BNCmM5mnR_2aPzio-PCUF2Mcd8FcxjPmPj6LA0qx_HEQy68Z3Bw";

#[test]
fn commitments() {
    assert_eq!(
        hex::encode(commitment(&pubkey(0x02))),
        "1d56cbc7e4d70e654b76d9de60add6fa93cfe6779efb0793a57b686bfa750bf6"
    );
    assert_eq!(
        hex::encode(commitment(&pubkey(0x21))),
        "6cdc781510a1b04e8f520733d5dfdc4ac3c37bb340ca19032e85a23e722fa81b"
    );
}

#[test]
fn server_a_chain() {
    let (g, r) = (Link::from_b64(A0).unwrap(), Link::from_b64(A1).unwrap());
    g.verify_genesis().unwrap();
    assert_eq!(
        hex::encode(g.digest()),
        "c43f2f3d58a50fcff57282bea567aef7c3d006275baec1b52dae7ab8b90ad2da"
    );
    assert_eq!(
        g.principal().to_id(),
        "~xD8vPVilD8_1coK-pWeu98PQBidbrsG1La56uLkK0to"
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
    assert_eq!(id, "@1-1grNyjP6xioo1oUwkRLTfiezKboMuV5cjCuAokSC4");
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
