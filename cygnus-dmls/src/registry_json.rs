//! Strict, bounded parser for the per-merge device-root registry argument.

use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use cygnus_core::{Kind, Principal};
use ed25519_zebra::VerificationKey;
use rezzy_json::{to_canonical_string, Value};

use crate::device_root::{DeviceRoot, DeviceRootRegistry};

const MAX_BYTES: usize = 262_144;
const MAX_ENTRIES: usize = 4_096;

/// Parse the bounded registry payload and re-verify its roots and certificates.
///
/// # Errors
///
/// Returns an internal `registry_*` code for malformed, oversized, duplicate,
/// or invalid data; [`crate::api`] maps these to `bad_argument`.
pub fn parse_registry_json(input: &str) -> Result<DeviceRootRegistry, &'static str> {
    if input.len() > MAX_BYTES {
        return Err("registry_too_large");
    }
    let value = Value::parse_strict(input).map_err(|_| "registry_json")?;
    if to_canonical_string(&value).map_err(|_| "registry_json")? != input {
        return Err("registry_json_not_canonical");
    }
    let masters = array(&value, "masterKeys")?;
    let roots = array(&value, "roots")?;
    let certificates = array(&value, "certificates")?;
    let revoked = array(&value, "revoked")?;
    if [
        masters.len(),
        roots.len(),
        certificates.len(),
        revoked.len(),
    ]
    .into_iter()
    .any(|count| count > MAX_ENTRIES)
    {
        return Err("registry_entries");
    }

    let mut master_keys = Vec::with_capacity(masters.len());
    let mut previous: Option<String> = None;
    for item in masters {
        let principal = string(item, "principal")?;
        require_principal(principal)?;
        if previous.as_deref().is_some_and(|prev| prev >= principal) {
            return Err("registry_master_order");
        }
        previous = Some(principal.to_owned());
        master_keys.push((principal.to_owned(), public_key32(item, "key")?));
    }
    let mut registry = DeviceRootRegistry::new(master_keys);

    let mut last_roots = BTreeMap::<String, (u64, u64)>::new();
    let mut root_keys = BTreeSet::new();
    for item in roots {
        let principal = string(item, "principal")?;
        require_principal(principal)?;
        let height = uint(item, "userEpochHeight")?;
        let generation = uint(item, "generation")?;
        let order = (height, generation);
        if last_roots
            .get(principal)
            .is_some_and(|previous| previous >= &order)
            || !root_keys.insert((principal.to_owned(), height, generation))
        {
            return Err("registry_root_order");
        }
        last_roots.insert(principal.to_owned(), order);
        registry
            .install_root(DeviceRoot {
                principal: principal.to_owned(),
                user_epoch_height: height,
                generation,
                self_signing_key: public_key32(item, "selfSigningKey")?,
            })
            .map_err(|_| "registry_root")?;
    }

    let mut device_keys = BTreeSet::new();
    for item in certificates {
        let principal = string(item, "principal")?;
        require_principal(principal)?;
        let certificate = item.get("certificate").ok_or("registry_certificate")?;
        // Verify before recording; the signature binds principal and keys.
        let device = registry
            .certify(principal, certificate)
            .map_err(|_| "registry_certificate")?;
        if !device_keys.insert((device.device_key, device.self_signing_key)) {
            return Err("registry_duplicate_device_key");
        }
    }
    let mut revoked_keys = BTreeSet::new();
    for item in revoked {
        let key = decode_public_key32(item.as_str().ok_or("registry_revoked")?)?;
        if !revoked_keys.insert(key) {
            return Err("registry_duplicate_revocation");
        }
        registry.revoke(&key);
    }
    Ok(registry)
}

/// A stable field-error code that keeps the internal `registry_` prefix.
fn field_error(name: &'static str) -> &'static str {
    match name {
        "masterKeys" => "registry_master_keys",
        "roots" => "registry_roots",
        "certificates" => "registry_certificates",
        "principal" => "registry_principal",
        "key" => "registry_key",
        "userEpochHeight" => "registry_user_epoch_height",
        "generation" => "registry_generation",
        "selfSigningKey" => "registry_self_signing_key",
        "certificate" => "registry_certificate",
        "revoked" => "registry_revoked",
        _ => "registry_field",
    }
}

fn array<'a>(value: &'a Value, name: &'static str) -> Result<&'a [Value], &'static str> {
    value
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| field_error(name))
}

fn string<'a>(value: &'a Value, name: &'static str) -> Result<&'a str, &'static str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| field_error(name))
}

fn uint(value: &Value, name: &'static str) -> Result<u64, &'static str> {
    value
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| field_error(name))
}

fn decode32(value: &str) -> Result<[u8; 32], &'static str> {
    let decoded = B64.decode(value).map_err(|_| "registry_key")?;
    if B64.encode(&decoded) != value {
        return Err("registry_key");
    }
    decoded.try_into().map_err(|_| "registry_key")
}

fn public_key32(value: &Value, name: &'static str) -> Result<[u8; 32], &'static str> {
    decode_public_key32(string(value, name)?)
}

fn decode_public_key32(value: &str) -> Result<[u8; 32], &'static str> {
    let key = decode32(value)?;
    VerificationKey::try_from(key).map_err(|_| "registry_key")?;
    Ok(key)
}

fn require_principal(value: &str) -> Result<(), &'static str> {
    match Principal::parse(value) {
        Ok(principal) if principal.kind == Kind::User => Ok(()),
        _ => Err("registry_principal"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "@BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    const OTHER_USER: &str = "@CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg";

    fn key(seed: u8) -> [u8; 32] {
        <[u8; 32]>::from(ed25519_zebra::SigningKey::from([seed; 32]).verification_key())
    }

    fn payload(roots: &str) -> String {
        let json = format!(
            r#"{{"masterKeys":[{{"principal":"{USER}","key":"{}"}}],"roots":{roots},"certificates":[],"revoked":[]}}"#,
            B64.encode(key(7))
        );
        to_canonical_string(&Value::parse_strict(&json).unwrap()).unwrap()
    }

    #[test]
    fn accepts_ordered_root_chain_and_empty_certificates() {
        let root = |height, generation, key: [u8; 32]| {
            format!(
                r#"{{"principal":"{USER}","userEpochHeight":{height},"generation":{generation},"selfSigningKey":"{}"}}"#,
                B64.encode(key)
            )
        };
        let json = payload(&format!("[{},{}]", root(7, 1, key(8)), root(7, 2, key(9))));
        assert!(parse_registry_json(&json).is_ok());
    }

    #[test]
    fn rejects_duplicate_or_out_of_order_roots() {
        let root = format!(
            r#"{{"principal":"{USER}","userEpochHeight":7,"generation":1,"selfSigningKey":"{}"}}"#,
            B64.encode(key(8))
        );
        assert_eq!(
            parse_registry_json(&payload(&format!("[{root},{root}]"))).unwrap_err(),
            "registry_root_order"
        );
    }

    #[test]
    fn accepts_interleaved_principal_root_chains() {
        let roots = format!(
            r#"[
                {{"principal":"{USER}","userEpochHeight":7,"generation":1,"selfSigningKey":"{}"}},
                {{"principal":"{OTHER_USER}","userEpochHeight":3,"generation":1,"selfSigningKey":"{}"}},
                {{"principal":"{USER}","userEpochHeight":7,"generation":2,"selfSigningKey":"{}"}}
            ]"#,
            B64.encode(key(8)),
            B64.encode(key(9)),
            B64.encode(key(10)),
        );
        let masters = format!(
            r#"[{{"principal":"{USER}","key":"{}"}},{{"principal":"{OTHER_USER}","key":"{}"}}]"#,
            B64.encode(key(7)),
            B64.encode(key(11)),
        );
        let json =
            format!(r#"{{"masterKeys":{masters},"roots":{roots},"certificates":[],"revoked":[]}}"#);
        let canonical = to_canonical_string(&Value::parse_strict(&json).unwrap()).unwrap();
        assert!(parse_registry_json(&canonical).is_ok());
    }

    #[test]
    fn accepts_generation_restart_at_a_new_user_epoch_height() {
        let root = |height, generation, key: [u8; 32]| {
            format!(
                r#"{{"principal":"{USER}","userEpochHeight":{height},"generation":{generation},"selfSigningKey":"{}"}}"#,
                B64.encode(key)
            )
        };
        let json = payload(&format!(
            "[{},{},{}]",
            root(7, 1, key(8)),
            root(7, 2, key(9)),
            root(8, 1, key(10))
        ));
        assert!(parse_registry_json(&json).is_ok());
    }

    #[test]
    fn accepts_device_key_under_a_rotated_root_and_rejects_exact_duplicates() {
        let master = ed25519_zebra::SigningKey::from([7_u8; 32]);
        let first_root = ed25519_zebra::SigningKey::from([8_u8; 32]);
        let second_root = ed25519_zebra::SigningKey::from([9_u8; 32]);
        let device = ed25519_zebra::SigningKey::from([12_u8; 32]);
        let certificate = |self_signing: &ed25519_zebra::SigningKey| {
            to_canonical_string(
                &cygnus_core::cert::DeviceCertificate::issue(
                    USER,
                    &master,
                    self_signing,
                    "D1",
                    &device,
                )
                .unwrap(),
            )
            .unwrap()
        };
        let first = certificate(&first_root);
        let second = certificate(&second_root);
        let roots = format!(
            r#"[{{"principal":"{USER}","userEpochHeight":7,"generation":1,"selfSigningKey":"{}"}},{{"principal":"{USER}","userEpochHeight":7,"generation":2,"selfSigningKey":"{}"}}]"#,
            B64.encode(key(8)),
            B64.encode(key(9)),
        );
        let registry = |certificates: &str| {
            let json = format!(
                r#"{{"masterKeys":[{{"principal":"{USER}","key":"{}"}}],"roots":{roots},"certificates":{certificates},"revoked":[]}}"#,
                B64.encode(key(7)),
            );
            to_canonical_string(&Value::parse_strict(&json).unwrap()).unwrap()
        };
        let rotated = format!(
            r#"[{{"principal":"{USER}","certificate":{first}}},{{"principal":"{USER}","certificate":{second}}}]"#
        );
        assert!(parse_registry_json(&registry(&rotated)).is_ok());

        let duplicate = format!(
            r#"[{{"principal":"{USER}","certificate":{first}}},{{"principal":"{USER}","certificate":{first}}}]"#
        );
        assert_eq!(
            parse_registry_json(&registry(&duplicate)).unwrap_err(),
            "registry_duplicate_device_key"
        );
    }

    #[test]
    fn rejects_malformed_ed25519_master_and_root_keys() {
        let malformed_key = (0..=u8::MAX)
            .map(|byte| [byte; 32])
            .find(|candidate| VerificationKey::try_from(*candidate).is_err())
            .expect("at least one repeated byte string is not an Ed25519 point");
        let malformed = B64.encode(malformed_key);
        let bad_master = format!(
            r#"{{"masterKeys":[{{"principal":"{USER}","key":"{malformed}"}}],"roots":[],"certificates":[],"revoked":[]}}"#
        );
        assert_eq!(
            parse_registry_json(
                &to_canonical_string(&Value::parse_strict(&bad_master).unwrap()).unwrap()
            )
            .unwrap_err(),
            "registry_key"
        );
        let bad_root = format!(
            r#"[{{"principal":"{USER}","userEpochHeight":7,"generation":1,"selfSigningKey":"{malformed}"}}]"#
        );
        assert_eq!(
            parse_registry_json(&payload(&bad_root)).unwrap_err(),
            "registry_key"
        );
    }

    #[test]
    fn rejects_noncanonical_json_and_oversize_input() {
        assert!(parse_registry_json(
            r#"{"masterKeys":[],"roots":[],"certificates":[],"revoked":[],"x":1.0}"#
        )
        .is_err());
        assert_eq!(
            parse_registry_json(&" ".repeat(MAX_BYTES + 1)).unwrap_err(),
            "registry_too_large"
        );
    }
}
