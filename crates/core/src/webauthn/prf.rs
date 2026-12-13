//! Imported WebAuthn PRF state. Keep both CXF HMAC keys inside the passkey's
//! existing non-exportable `private-key` field, never in generic vault fields.
//! A PKCS#8 v1 optional attribute lets existing clients keep signing with the
//! same P-256 key. They ignore the attribute; the vault syncs the DER verbatim.
use super::{Error, Result, Sha256, signing_key};
use hmac::{Hmac, KeyInit, Mac};
use p256::pkcs8::{
    EncodePrivateKey,
    der::{Decode, Encode, asn1::SequenceRef},
};
use sha2::Digest;
use zeroize::Zeroizing;

// [0] IMPLICIT SET OF { SEQUENCE { UUID OID 2.25.104605635201666762312111172154650564131,
// SET OF { OCTET STRING (SIZE(64)) } } }. Payload: credWithUV || credWithoutUV.
// This version of the attribute is exclusively for CXF hmac-sha256.
const ATTRIBUTE: &[u8] = &[
    0xa0, 0x5c, 0x30, 0x5a, 0x06, 0x14, 0x69, 0x81, 0x9d, 0xb2, 0xa8, 0x80, 0xa7, 0x8f, 0xaa, 0x91,
    0xbf, 0x94, 0x92, 0xe6, 0xf3, 0xeb, 0xf7, 0xf2, 0xac, 0x23, 0x31, 0x42, 0x04, 0x40,
];
const INVALID: Error = Error::Invalid("invalid passkey PRF data");

fn body(der: &[u8]) -> Result<&[u8]> {
    Ok(<&SequenceRef>::from_der(der)
        .map_err(|_| INVALID)?
        .as_bytes())
}

/// Canonicalize an imported signing key first, so attributes can't be stacked.
pub fn attach(der: &[u8], uv: &[u8], non_uv: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if uv.len() != 32 || non_uv.len() != 32 {
        return Err(INVALID);
    }
    let canonical = signing_key(der)?.to_pkcs8_der().map_err(|_| INVALID)?;
    let key = body(canonical.as_bytes())?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(key.len() + ATTRIBUTE.len() + 64));
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(ATTRIBUTE);
    bytes.extend_from_slice(uv);
    bytes.extend_from_slice(non_uv);
    let encoded = Zeroizing::new(
        p256::pkcs8::der::AnyRef::new(p256::pkcs8::der::Tag::Sequence, &bytes)
            .and_then(|s| s.to_der())
            .map_err(|_| INVALID)?,
    );
    // Require the ordinary (including pre-PRF) assertion path to accept this key.
    signing_key(&encoded)?;
    Ok(encoded)
}

/// The Android provider always verifies the user. Never substitute the non-UV
/// key or generate a new one for a signing-only credential.
pub fn evaluate_verified(der: &[u8], inputs: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
    if inputs.is_empty() {
        return Ok(Vec::new());
    }
    if inputs.len() > 2 || inputs.iter().any(|v| v.len() > 131_072) {
        return Err(INVALID);
    }
    let canonical = signing_key(der)?.to_pkcs8_der().map_err(|_| INVALID)?;
    let Some(pair) = body(der)?
        .strip_prefix(body(canonical.as_bytes())?)
        .and_then(|v| v.strip_prefix(ATTRIBUTE))
    else {
        return Ok(Vec::new());
    };
    if pair.len() != 64 {
        return Err(INVALID);
    }
    inputs
        .iter()
        .map(|input| {
            // WebAuthn L3 §prf: the domain separator belongs to the input hash,
            // never to the HMAC key supplied by the exporting provider.
            let salt = Sha256::new()
                .chain_update(b"WebAuthn PRF\0")
                .chain_update(input)
                .finalize();
            let mut mac =
                <Hmac<Sha256> as KeyInit>::new_from_slice(&pair[..32]).map_err(|_| INVALID)?;
            mac.update(&salt);
            Ok(mac.finalize().into_bytes().to_vec())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webauthn::{assert_hash, attest, generate};

    #[test]
    fn signing_remains_compatible_and_both_keys_round_trip() {
        let old = generate().unwrap();
        let key = attach(&old.private_key, &[1; 32], &[2; 32]).unwrap();
        let public = |k| {
            attest("example.org", &old.credential_id, k, true)
                .unwrap()
                .public_key
        };
        assert_eq!(public(&key), public(&old.private_key));
        assert!(assert_hash("example.org", &key, &[0; 32], true).is_ok());
        assert!(key.ends_with(&[[1; 32], [2; 32]].concat()));
        assert!(
            evaluate_verified(&old.private_key, &[vec![1]])
                .unwrap()
                .is_empty()
        );
        assert!(attach(&old.private_key, &[1; 31], &[2; 32]).is_err());
        let changed = attach(&key, &[1; 32], &[3; 32]).unwrap();
        assert_eq!(key.len(), changed.len());
        assert_eq!(
            evaluate_verified(&key, &[vec![1]]).unwrap(),
            evaluate_verified(&changed, &[vec![1]]).unwrap()
        );
    }
}
