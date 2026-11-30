//! Self-contained master → self-signing → device certificates (§5.2.1).

use crate::{link::verify, Error, Principal, DEVICE_CERT_TAG, DEVICE_ROOT_TAG};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_zebra::{SigningKey, VerificationKey};
use rezzy_json::Value;

/// A verified device certificate. Unknown JSON fields are ignored at version 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCertificate {
    /// ASCII device identifier.
    pub device_id: String,
    /// Device Ed25519 public key.
    pub device_key: [u8; 32],
    /// Certified self-signing Ed25519 public key.
    pub self_signing_key: [u8; 32],
}

impl DeviceCertificate {
    /// Parse and verify a certificate against the master key committed by the
    /// sender's active user epoch (or create event).
    ///
    /// The input is the JSON value of `device_certificate`. Verification uses
    /// canonical JSON for the two signed certificate statements and ZIP-215
    /// Ed25519 rules, via `ed25519-zebra`.
    ///
    /// # Errors
    /// Returns [`Error::Certificate`] for malformed fields or invalid chain
    /// signatures, [`Error::Principal`] for a non-user principal, and
    /// [`Error::Base64`] when the principal text has invalid base64url.
    pub fn parse_and_verify(
        value: &Value,
        sender: &str,
        master_key: &[u8; 32],
    ) -> Result<Self, Error> {
        let principal = Principal::parse(sender)?;
        if principal.kind != crate::link::Kind::User || principal.to_id() != sender {
            return Err(Error::Principal);
        }
        let obj = value
            .as_object()
            .ok_or(Error::Certificate("object required"))?;
        let version = obj
            .get("version")
            .and_then(Value::as_i64)
            .ok_or(Error::Certificate("version must be integer 1"))?;
        if version != 1 {
            return Err(Error::Certificate("unsupported version"));
        }

        let device_id = string(obj.get("device_id"))?.to_owned();
        check_device_id(&device_id)?;
        let device_key_text = string(obj.get("device_key"))?;
        let self_key_text = string(obj.get("self_signing_key"))?;
        let device_key = decode_key(device_key_text)?;
        let self_signing_key = decode_key(self_key_text)?;
        let self_sig = decode_signature(string(obj.get("self_signing_signature"))?)?;
        let device_sig = decode_signature(string(obj.get("device_key_signature"))?)?;

        let self_statement = canonical_self_statement(sender, self_key_text);
        verify(
            master_key,
            &[DEVICE_CERT_TAG, &self_statement].concat(),
            &self_sig,
        )?;
        let device_statement = canonical_device_statement(sender, &device_id, device_key_text);
        verify(
            &self_signing_key,
            &[DEVICE_CERT_TAG, &device_statement].concat(),
            &device_sig,
        )?;

        Ok(Self {
            device_id,
            device_key,
            self_signing_key,
        })
    }

    /// Issue a version-1 certificate for `device` under `sender`'s master key:
    /// the master key certifies `self_signing`, which certifies the device.
    ///
    /// Returns the `device_certificate` JSON value, which
    /// [`DeviceCertificate::parse_and_verify`] accepts for the master key.
    ///
    /// # Errors
    /// Returns [`Error::Principal`] or [`Error::Base64`] if `sender` is not a
    /// canonical user principal, and [`Error::Certificate`] for an invalid
    /// `device_id`.
    pub fn issue(
        sender: &str,
        master: &SigningKey,
        self_signing: &SigningKey,
        device_id: &str,
        device: &SigningKey,
    ) -> Result<Value, Error> {
        let principal = Principal::parse(sender)?;
        if principal.kind != crate::link::Kind::User || principal.to_id() != sender {
            return Err(Error::Principal);
        }
        check_device_id(device_id)?;
        let self_key = B64.encode(<[u8; 32]>::from(self_signing.verification_key()));
        let device_key = B64.encode(<[u8; 32]>::from(device.verification_key()));
        let self_signature = master.sign(
            &[
                DEVICE_CERT_TAG,
                &canonical_self_statement(sender, &self_key),
            ]
            .concat(),
        );
        let device_signature = self_signing.sign(
            &[
                DEVICE_CERT_TAG,
                &canonical_device_statement(sender, device_id, &device_key),
            ]
            .concat(),
        );
        let mut object = rezzy_json::Object::new();
        object.insert("version".into(), 1u64.into());
        object.insert("device_id".into(), device_id.into());
        object.insert("device_key".into(), device_key.into());
        object.insert("self_signing_key".into(), self_key.into());
        object.insert(
            "self_signing_signature".into(),
            B64.encode(self_signature.to_bytes()).into(),
        );
        object.insert(
            "device_key_signature".into(),
            B64.encode(device_signature.to_bytes()).into(),
        );
        Ok(Value::Object(object))
    }
}

/// Sign an `m.room.device_root` tuple with the principal's master key.
///
/// The signature covers `matrix-cygnus-device-root-v1\0` followed by the
/// canonical JSON object
/// `{"generation":…,"previous_root":…,"principal":…,"self_signing_key":…,"user_epoch_height":…}`.
/// `previous_root` may be `null` at generation 1 when there is no earlier root
/// to re-anchor from, including the first root at a higher epoch height;
/// otherwise it is the event ID being replaced. Generation 2 and later MUST
/// name a previous root.
///
/// # Errors
/// Returns [`Error::Principal`] for a non-canonical user principal,
/// [`Error::DeviceRoot`] for a zero generation, a missing `previous_root` after
/// generation 1, a malformed `previous_root`, or an integer outside Matrix
/// Canonical JSON's range, and certificate errors for an invalid
/// `self_signing_key`.
pub fn sign_device_root(
    principal: &str,
    user_epoch_height: u64,
    generation: u64,
    self_signing_key: &str,
    previous_root: Option<&str>,
    master: &SigningKey,
) -> Result<String, Error> {
    let statement = device_root_statement(
        principal,
        user_epoch_height,
        generation,
        self_signing_key,
        previous_root,
    )?;
    let signature = master.sign(&[DEVICE_ROOT_TAG, &statement].concat());
    Ok(B64.encode(signature.to_bytes()))
}

/// Verify an `m.room.device_root` tuple against the master key from the
/// principal's active user epoch.
///
/// # Errors
/// Returns [`Error::DeviceRoot`] when the tuple is malformed or the signature
/// does not verify under `master_key`.
pub fn verify_device_root(
    principal: &str,
    user_epoch_height: u64,
    generation: u64,
    self_signing_key: &str,
    previous_root: Option<&str>,
    master_key: &[u8; 32],
    signature: &str,
) -> Result<(), Error> {
    let statement = device_root_statement(
        principal,
        user_epoch_height,
        generation,
        self_signing_key,
        previous_root,
    )?;
    let signature = decode_signature(signature)?;
    verify(
        master_key,
        &[DEVICE_ROOT_TAG, &statement].concat(),
        &signature,
    )
    .map_err(|_| Error::DeviceRoot("master signature does not verify"))
}

/// Build the canonical signed statement for a device root.
fn device_root_statement(
    principal: &str,
    user_epoch_height: u64,
    generation: u64,
    self_signing_key: &str,
    previous_root: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let parsed = Principal::parse(principal)?;
    if parsed.kind != crate::link::Kind::User || parsed.to_id() != principal {
        return Err(Error::Principal);
    }
    if generation == 0 {
        return Err(Error::DeviceRoot("generation must be at least 1"));
    }
    // Generation 1 may re-anchor from a lower epoch's last root (00FC Open
    // Problem 3), so only later generations require a previous root.
    if generation > 1 && previous_root.is_none() {
        return Err(Error::DeviceRoot(
            "previous_root required after generation 1",
        ));
    }
    decode_key(self_signing_key)?;
    if let Some(root) = previous_root {
        let body = root.strip_prefix('$').unwrap_or("");
        if body.is_empty()
            || body.len() > 254
            || !body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::DeviceRoot("invalid previous_root"));
        }
    }
    let mut object = rezzy_json::Object::new();
    object.insert("generation".into(), generation.into());
    object.insert(
        "previous_root".into(),
        previous_root.map_or(Value::Null, |root| Value::String(root.into())),
    );
    object.insert("principal".into(), principal.into());
    object.insert("self_signing_key".into(), self_signing_key.into());
    object.insert("user_epoch_height".into(), user_epoch_height.into());
    rezzy_json::to_canonical_string(&Value::Object(object))
        .map(String::into_bytes)
        .map_err(|_| Error::DeviceRoot("integer exceeds canonical JSON range"))
}

/// Validate a device ID's length and permitted ASCII characters.
fn check_device_id(device_id: &str) -> Result<(), Error> {
    if device_id.is_empty()
        || device_id.len() > 255
        || !device_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(Error::Certificate("invalid device_id"));
    }
    Ok(())
}

/// Extract a required string field from certificate content.
fn string(value: Option<&Value>) -> Result<&str, Error> {
    value
        .and_then(Value::as_str)
        .ok_or(Error::Certificate("string field required"))
}

/// Decode a canonical, valid base64url Ed25519 public key.
fn decode_key(value: &str) -> Result<[u8; 32], Error> {
    let bytes = B64
        .decode(value)
        .map_err(|_| Error::Certificate("invalid base64url key"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| Error::Certificate("key must be 32 bytes"))?;
    if B64.encode(key) != value {
        return Err(Error::Certificate("non-canonical base64url key"));
    }
    VerificationKey::try_from(key.as_slice()).map_err(|_| Error::PublicKey)?;
    Ok(key)
}

/// Decode a canonical base64url Ed25519 signature.
fn decode_signature(value: &str) -> Result<[u8; 64], Error> {
    let bytes = B64
        .decode(value)
        .map_err(|_| Error::Certificate("invalid base64url signature"))?;
    let signature: [u8; 64] = bytes
        .try_into()
        .map_err(|_| Error::Certificate("signature must be 64 bytes"))?;
    if B64.encode(signature) != value {
        return Err(Error::Certificate("non-canonical base64url signature"));
    }
    Ok(signature)
}

// Certificate statements are canonical JSON objects of ASCII-only string
// fields. Building them through `rezzy-json` keeps key ordering and escaping
// in one place, and the strict writer rejects any future numeric field.
/// Encode a certificate statement as canonical JSON bytes.
fn canonical_statement(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut object = rezzy_json::Object::new();
    for (key, value) in fields {
        object.insert((*key).into(), Value::String((*value).into()));
    }
    rezzy_json::to_canonical_string(&Value::Object(object))
        .expect("certificate statements contain only strings")
        .into_bytes()
}

/// Canonical bytes for a master-key self-signing statement.
fn canonical_self_statement(sender: &str, key: &str) -> Vec<u8> {
    canonical_statement(&[
        ("key", key),
        ("principal", sender),
        ("purpose", "self_signing"),
    ])
}

/// Canonical bytes for a device-certificate statement.
fn canonical_device_statement(sender: &str, device_id: &str, key: &str) -> Vec<u8> {
    canonical_statement(&[
        ("device_id", device_id),
        ("key", key),
        ("principal", sender),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use rezzy_json::json;

    fn signed_certificate() -> (String, [u8; 32], Value) {
        let master = SigningKey::from([0x31; 32]);
        let sender = Principal {
            kind: crate::link::Kind::User,
            root: [0x44; 32],
        }
        .to_id();
        let value = DeviceCertificate::issue(
            &sender,
            &master,
            &SigningKey::from([0x32; 32]),
            "DEVICE-1",
            &SigningKey::from([0x33; 32]),
        )
        .unwrap();
        (sender, <[u8; 32]>::from(master.verification_key()), value)
    }

    #[test]
    fn issued_certificate_names_the_certified_keys() {
        let (sender, master_key, value) = signed_certificate();
        let cert = DeviceCertificate::parse_and_verify(&value, &sender, &master_key).unwrap();
        let device = SigningKey::from([0x33; 32]);
        assert_eq!(cert.device_key, <[u8; 32]>::from(device.verification_key()));
        let self_signing = SigningKey::from([0x32; 32]);
        assert_eq!(
            cert.self_signing_key,
            <[u8; 32]>::from(self_signing.verification_key())
        );
    }

    /// Rejects empty, overlong, or non-ASCII device IDs and server senders.
    #[test]
    fn issue_rejects_bad_device_ids_and_server_senders() {
        let key = SigningKey::from([0x31; 32]);
        let user = Principal {
            kind: crate::link::Kind::User,
            root: [0x44; 32],
        }
        .to_id();
        for bad in ["", "has space", "dévice", &"x".repeat(256)] {
            assert_eq!(
                DeviceCertificate::issue(&user, &key, &key, bad, &key),
                Err(Error::Certificate("invalid device_id"))
            );
        }
        let server = Principal {
            kind: crate::link::Kind::Server,
            root: [0x44; 32],
        }
        .to_id();
        assert_eq!(
            DeviceCertificate::issue(&server, &key, &key, "D", &key),
            Err(Error::Principal)
        );
    }

    #[test]
    fn verifies_certificate_chain_and_ignores_unknown_v1_fields() {
        let (sender, master_key, mut value) = signed_certificate();
        value["future_field"] = json!("ignored");
        let cert = DeviceCertificate::parse_and_verify(&value, &sender, &master_key).unwrap();
        assert_eq!(cert.device_id, "DEVICE-1");
    }

    #[test]
    fn rejects_boolean_version() {
        let (sender, master_key, mut value) = signed_certificate();
        value["version"] = json!(true);
        assert!(DeviceCertificate::parse_and_verify(&value, &sender, &master_key).is_err());
    }

    #[test]
    fn rejects_unsupported_integer_version() {
        let (sender, master_key, mut value) = signed_certificate();
        value["version"] = json!(2);
        assert!(DeviceCertificate::parse_and_verify(&value, &sender, &master_key).is_err());
    }

    #[test]
    fn rejects_non_integer_version_spellings() {
        let (sender, master_key, mut value) = signed_certificate();

        value["version"] = json!(1.0);
        assert!(DeviceCertificate::parse_and_verify(&value, &sender, &master_key).is_err());

        value["version"] = Value::parse("1e0").unwrap();
        assert!(DeviceCertificate::parse_and_verify(&value, &sender, &master_key).is_err());
    }

    #[test]
    fn rejects_modified_device_id() {
        let (sender, master_key, mut value) = signed_certificate();
        value["device_id"] = json!("DEVICE-2");
        assert!(DeviceCertificate::parse_and_verify(&value, &sender, &master_key).is_err());
    }

    fn device_root_fixture() -> (String, [u8; 32], String) {
        let master = SigningKey::from([0x51; 32]);
        let principal = Principal {
            kind: crate::link::Kind::User,
            root: [0x44; 32],
        }
        .to_id();
        let self_signing = B64.encode(<[u8; 32]>::from(
            SigningKey::from([0x52; 32]).verification_key(),
        ));
        (
            principal,
            <[u8; 32]>::from(master.verification_key()),
            self_signing,
        )
    }

    #[test]
    fn signs_and_verifies_device_root_tuples() {
        let (principal, master_key, self_signing) = device_root_fixture();
        let master = SigningKey::from([0x51; 32]);
        for (height, generation, previous) in
            [(0u64, 1u64, None), (0, 2, Some("$previous")), (7, 1, None)]
        {
            let signature = sign_device_root(
                &principal,
                height,
                generation,
                &self_signing,
                previous,
                &master,
            )
            .unwrap();
            verify_device_root(
                &principal,
                height,
                generation,
                &self_signing,
                previous,
                &master_key,
                &signature,
            )
            .unwrap();
        }
    }

    #[test]
    fn rejects_a_device_root_signed_for_another_principal_or_tuple() {
        let (principal, master_key, self_signing) = device_root_fixture();
        let master = SigningKey::from([0x51; 32]);
        let signature = sign_device_root(&principal, 0, 1, &self_signing, None, &master).unwrap();
        let other = Principal {
            kind: crate::link::Kind::User,
            root: [0x45; 32],
        }
        .to_id();
        assert_eq!(
            verify_device_root(&other, 0, 1, &self_signing, None, &master_key, &signature),
            Err(Error::DeviceRoot("master signature does not verify"))
        );
        assert_eq!(
            verify_device_root(
                &principal,
                1,
                1,
                &self_signing,
                None,
                &master_key,
                &signature
            ),
            Err(Error::DeviceRoot("master signature does not verify"))
        );
        assert_eq!(
            verify_device_root(
                &principal,
                0,
                2,
                &self_signing,
                Some("$previous"),
                &master_key,
                &signature
            ),
            Err(Error::DeviceRoot("master signature does not verify"))
        );
    }

    #[test]
    fn rejects_zero_generation_and_malformed_previous_root() {
        let (principal, _, self_signing) = device_root_fixture();
        let master = SigningKey::from([0x51; 32]);
        assert_eq!(
            sign_device_root(&principal, 0, 0, &self_signing, None, &master),
            Err(Error::DeviceRoot("generation must be at least 1"))
        );
        for bad in ["", "previous", "$$"] {
            assert_eq!(
                sign_device_root(&principal, 0, 1, &self_signing, Some(bad), &master),
                Err(Error::DeviceRoot("invalid previous_root"))
            );
        }
    }

    #[test]
    fn rejects_device_root_integers_outside_canonical_json_range() {
        let (principal, _, self_signing) = device_root_fixture();
        let master = SigningKey::from([0x51; 32]);
        assert_eq!(
            sign_device_root(&principal, 1u64 << 53, 1, &self_signing, None, &master),
            Err(Error::DeviceRoot("integer exceeds canonical JSON range"))
        );
        assert_eq!(
            sign_device_root(
                &principal,
                0,
                1u64 << 53,
                &self_signing,
                Some("$previous"),
                &master
            ),
            Err(Error::DeviceRoot("integer exceeds canonical JSON range"))
        );
    }

    #[test]
    fn requires_a_previous_root_after_generation_one() {
        let (principal, _, self_signing) = device_root_fixture();
        let master = SigningKey::from([0x51; 32]);
        assert_eq!(
            sign_device_root(&principal, 0, 2, &self_signing, None, &master),
            Err(Error::DeviceRoot(
                "previous_root required after generation 1"
            ))
        );
    }

    #[test]
    fn generation_one_may_re_anchor_from_a_lower_epoch_root() {
        let (principal, master_key, self_signing) = device_root_fixture();
        let master = SigningKey::from([0x51; 32]);
        let signature =
            sign_device_root(&principal, 3, 1, &self_signing, Some("$previous"), &master).unwrap();
        verify_device_root(
            &principal,
            3,
            1,
            &self_signing,
            Some("$previous"),
            &master_key,
            &signature,
        )
        .unwrap();
    }
}
