#![allow(clippy::use_self)]

//! Handles cryptographic keys and their serialization in TUF metadata files.

use crate::schema::decoded::{Decoded, EcdsaFlex, Hex, MlDsaPem, RsaPem};
use crate::schema::error::{self, Result};
use aws_lc_rs::digest::{digest, SHA256, SHA512};
use aws_lc_rs::signature::VerificationAlgorithm;
use olpc_cjson::CanonicalFormatter;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use snafu::ResultExt;
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

/// Serializes signing keys as defined by the TUF specification. All keys have the format
/// ```json
///  { "keytype" : "KEYTYPE",
///     "scheme" : "SCHEME",
///     "keyval" : "KEYVAL"
///  }
/// ```
/// where:
/// KEYTYPE is a string denoting a public key signature system, such as RSA or ECDSA.
///
/// SCHEME is a string denoting a corresponding signature scheme.  For example: "rsassa-pss-sha256"
/// and "ecdsa-sha2-nistp256".
///
/// KEYVAL is a dictionary containing the public portion of the key:
/// `"keyval" : {"public" : PUBLIC}`
/// where:
///  * `Rsa`: PUBLIC is in PEM format and a string. All RSA keys must be at least 2048 bits.
///  * `Ed25519`: PUBLIC is a 64-byte hex encoded string.
///  * `Ecdsa`: PUBLIC is in PEM format and a string.
///  * `MlDsa`: PUBLIC is a PEM-encoded `SubjectPublicKeyInfo` (RFC 9881), as written by go-tuf.
#[derive(Debug, Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
#[serde(tag = "keytype")]
pub enum Key {
    /// An RSA key.
    Rsa {
        /// The RSA key.
        keyval: RsaKey,
        /// Denotes the key's signature scheme.
        scheme: RsaScheme,
        /// Any additional fields read during deserialization; will not be used.
        #[serde(flatten)]
        _extra: HashMap<String, Value>,
    },
    /// An Ed25519 key.
    Ed25519 {
        /// The Ed25519 key.
        keyval: Ed25519Key,
        /// Denotes the key's signature scheme.
        scheme: Ed25519Scheme,
        /// Any additional fields read during deserialization; will not be used.
        #[serde(flatten)]
        _extra: HashMap<String, Value>,
    },
    /// An Ecdsa key.
    Ecdsa {
        /// The Ecdsa key.
        keyval: EcdsaKey,
        /// Denotes the key's signature scheme.
        scheme: EcdsaScheme,
        /// Any additional fields read during deserialization; will not be used.
        #[serde(flatten)]
        _extra: HashMap<String, Value>,
    },
    /// An ML-DSA (FIPS 204) key, post-quantum. Signatures follow TAP 21: the signed message is
    /// `"tuf" || version || SHA-512(canonical payload)`, where the version comes from the scheme.
    MlDsa {
        /// The ML-DSA key.
        keyval: MlDsaKey,
        /// Denotes the key's signature scheme.
        scheme: MlDsaScheme,
        /// Any additional fields read during deserialization; will not be used.
        #[serde(flatten)]
        _extra: HashMap<String, Value>,
    },
    /// An Ecdsa key with the old key type.
    #[serde(rename = "ecdsa-sha2-nistp256")]
    EcdsaOld {
        /// The Ecdsa key.
        keyval: EcdsaKey,
        /// Denotes the key's signature scheme.
        scheme: EcdsaScheme,
        /// Any additional fields read during deserialization; will not be used.
        #[serde(flatten)]
        _extra: HashMap<String, Value>,
    },
}

/// Used to identify the RSA signature scheme in use.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum RsaScheme {
    /// `rsassa-pss-sha256`: RSA Probabilistic signature scheme with appendix.
    RsassaPssSha256,
}

/// Represents a deserialized (decoded) RSA public key.
#[derive(Debug, Clone, Deserialize, Serialize, Eq, PartialEq)]
pub struct RsaKey {
    /// The public key.
    pub public: Decoded<RsaPem>,

    /// Any additional fields read during deserialization; will not be used.
    #[serde(flatten)]
    pub _extra: HashMap<String, Value>,
}

/// Used to identify the `EdDSA` signature scheme in use.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Ed25519Scheme {
    /// 'ed25519': Elliptic curve digital signature algorithm based on Twisted Edwards curves.
    Ed25519,
}

/// Represents a deserialized (decoded) Ed25519 public key.
#[derive(Debug, Clone, Deserialize, Serialize, Eq, PartialEq)]
pub struct Ed25519Key {
    /// The public key.
    pub public: Decoded<Hex>,

    /// Any additional fields read during deserialization; will not be used.
    #[serde(flatten)]
    pub _extra: HashMap<String, Value>,
}

/// Used to identify the ECDSA signature scheme in use.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum EcdsaScheme {
    /// `ecdsa-sha2-nistp256`: Elliptic Curve Digital Signature Algorithm with NIST P-256 curve
    /// signing and SHA-256 hashing.
    EcdsaSha2Nistp256,
}

/// Used to identify the ML-DSA parameter set and TAP 21 payload version in use.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
pub enum MlDsaScheme {
    /// `ml-dsa-44/1`: ML-DSA-44, TAP 21 payload version 1.
    #[serde(rename = "ml-dsa-44/1")]
    MlDsa44V1,
    /// `ml-dsa-65/1`: ML-DSA-65, TAP 21 payload version 1.
    #[serde(rename = "ml-dsa-65/1")]
    MlDsa65V1,
    /// `ml-dsa-87/1`: ML-DSA-87, TAP 21 payload version 1.
    #[serde(rename = "ml-dsa-87/1")]
    MlDsa87V1,
}

impl MlDsaScheme {
    fn algorithm(
        self,
    ) -> (
        &'static aws_lc_rs::signature::PqdsaVerificationAlgorithm,
        usize,
    ) {
        match self {
            MlDsaScheme::MlDsa44V1 => (&aws_lc_rs::signature::ML_DSA_44, 1312),
            MlDsaScheme::MlDsa65V1 => (&aws_lc_rs::signature::ML_DSA_65, 1952),
            MlDsaScheme::MlDsa87V1 => (&aws_lc_rs::signature::ML_DSA_87, 2592),
        }
    }

    /// The TAP 21 message for a canonical payload.
    fn message(payload: &[u8]) -> Vec<u8> {
        let mut m = b"tuf\x01".to_vec(); // every scheme is version 1
        m.extend_from_slice(digest(&SHA512, payload).as_ref());
        m
    }
}

/// Represents a deserialized (decoded) ML-DSA public key.
#[derive(Debug, Clone, Deserialize, Serialize, Eq, PartialEq)]
pub struct MlDsaKey {
    /// The public key.
    pub public: Decoded<MlDsaPem>,

    /// Any additional fields read during deserialization; will not be used.
    #[serde(flatten)]
    pub _extra: HashMap<String, Value>,
}

/// Represents a deserialized (decoded)  Ecdsa public key.
#[derive(Debug, Clone, Deserialize, Serialize, Eq, PartialEq)]
pub struct EcdsaKey {
    /// The public key.
    pub public: Decoded<EcdsaFlex>,

    /// Any additional fields read during deserialization; will not be used.
    #[serde(flatten)]
    pub _extra: HashMap<String, Value>,
}

impl Key {
    /// Calculate the key ID for this key.
    pub fn key_id(&self) -> Result<Decoded<Hex>> {
        let mut buf = Vec::new();
        let mut ser = serde_json::Serializer::with_formatter(&mut buf, CanonicalFormatter::new());
        self.serialize(&mut ser)
            .context(error::JsonSerializationSnafu {
                what: "key".to_owned(),
            })?;
        Ok(digest(&SHA256, &buf).as_ref().to_vec().into())
    }

    /// Verify a signature of an object made with this key.
    pub(super) fn verify(&self, msg: &[u8], signature: &[u8]) -> bool {
        if let Key::MlDsa { keyval, scheme, .. } = self {
            let (alg, key_len) = scheme.algorithm();
            // a key of another parameter set than its scheme names is invalid, not just a failed check
            return keyval.public.len() == key_len
                && alg
                    .verify_sig(&keyval.public, &MlDsaScheme::message(msg), signature)
                    .is_ok();
        }
        let (alg, public_key): (&dyn VerificationAlgorithm, untrusted::Input<'_>) = match self {
            Key::Ecdsa {
                scheme: EcdsaScheme::EcdsaSha2Nistp256,
                keyval,
                ..
            }
            | Key::EcdsaOld {
                scheme: EcdsaScheme::EcdsaSha2Nistp256,
                keyval,
                ..
            } => (
                &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
                untrusted::Input::from(&keyval.public),
            ),
            Key::Ed25519 {
                scheme: Ed25519Scheme::Ed25519,
                keyval,
                ..
            } => (
                &aws_lc_rs::signature::ED25519,
                untrusted::Input::from(&keyval.public),
            ),
            Key::Rsa {
                scheme: RsaScheme::RsassaPssSha256,
                keyval,
                ..
            } => (
                &aws_lc_rs::signature::RSA_PSS_2048_8192_SHA256,
                untrusted::Input::from(&keyval.public),
            ),
            Key::MlDsa { .. } => unreachable!("handled above"),
        };

        alg.verify_sig(public_key.as_slice_less_safe(), msg, signature)
            .is_ok()
    }
}

impl FromStr for Key {
    type Err = KeyParseError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        if let Ok(public) = serde_plain::from_str::<Decoded<RsaPem>>(s) {
            Ok(Key::Rsa {
                keyval: RsaKey {
                    public,
                    _extra: HashMap::new(),
                },
                scheme: RsaScheme::RsassaPssSha256,
                _extra: HashMap::new(),
            })
        } else if let Ok(public) = serde_plain::from_str::<Decoded<Hex>>(s) {
            if public.len() == aws_lc_rs::signature::ED25519_PUBLIC_KEY_LEN {
                Ok(Key::Ed25519 {
                    keyval: Ed25519Key {
                        public,
                        _extra: HashMap::new(),
                    },
                    scheme: Ed25519Scheme::Ed25519,
                    _extra: HashMap::new(),
                })
            } else {
                Err(KeyParseError(()))
            }
        } else if let Ok(public) = serde_plain::from_str::<Decoded<MlDsaPem>>(s) {
            let scheme = match public.len() {
                1312 => MlDsaScheme::MlDsa44V1,
                2592 => MlDsaScheme::MlDsa87V1,
                _ => MlDsaScheme::MlDsa65V1,
            };
            Ok(Key::MlDsa {
                keyval: MlDsaKey {
                    public,
                    _extra: HashMap::new(),
                },
                scheme,
                _extra: HashMap::new(),
            })
        } else if let Ok(public) = serde_plain::from_str::<Decoded<EcdsaFlex>>(s) {
            Ok(Key::Ecdsa {
                keyval: EcdsaKey {
                    public,
                    _extra: HashMap::new(),
                },
                scheme: EcdsaScheme::EcdsaSha2Nistp256,
                _extra: HashMap::new(),
            })
        } else {
            Err(KeyParseError(()))
        }
    }
}

/// An error object to be used when a key cannot be parsed.
#[derive(Debug, Clone, Copy)]
pub struct KeyParseError(());

impl fmt::Display for KeyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unrecognized or invalid public key")
    }
}

impl std::error::Error for KeyParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The root.json of `tests/data/ml-dsa-65`, written by go-tuf.
    fn fixture() -> (String, Key, Vec<u8>, Vec<u8>) {
        let root: Value = serde_json::from_str(include_str!(
            "../../tests/data/ml-dsa-65/metadata/1.root.json"
        ))
        .unwrap();
        let (id, key) = root["signed"]["keys"]
            .as_object()
            .unwrap()
            .iter()
            .next()
            .unwrap();
        let key: Key = serde_json::from_value(key.clone()).unwrap();
        let mut msg = Vec::new();
        let mut ser = serde_json::Serializer::with_formatter(&mut msg, CanonicalFormatter::new());
        root["signed"].serialize(&mut ser).unwrap();
        let sig = hex::decode(root["signatures"][0]["sig"].as_str().unwrap()).unwrap();
        (id.clone(), key, msg, sig)
    }

    #[test]
    fn ml_dsa_key_matches_go_tuf() {
        let (id, key, msg, sig) = fixture();
        assert!(matches!(
            key,
            Key::MlDsa {
                scheme: MlDsaScheme::MlDsa65V1,
                ..
            }
        ));
        // the key ID covers the re-serialized key, so this proves a byte-exact PEM round trip
        assert_eq!(hex::encode(key.key_id().unwrap()), id);
        assert!(key.verify(&msg, &sig));
    }

    #[test]
    fn ml_dsa_rejects_tampering() {
        let (_, key, mut msg, mut sig) = fixture();
        sig[10] ^= 1;
        assert!(!key.verify(&msg, &sig));
        sig[10] ^= 1;
        msg.push(b' ');
        assert!(!key.verify(&msg, &sig));
    }

    #[test]
    fn ml_dsa_scheme_must_match_key() {
        let (_, key, msg, sig) = fixture();
        if let Key::MlDsa { keyval, .. } = key {
            for scheme in [MlDsaScheme::MlDsa44V1, MlDsaScheme::MlDsa87V1] {
                let key = Key::MlDsa {
                    keyval: keyval.clone(),
                    scheme,
                    _extra: HashMap::new(),
                };
                assert!(!key.verify(&msg, &sig));
            }
        }
    }

    #[test]
    fn ml_dsa_from_pem() {
        let (_, key, _, _) = fixture();
        if let Key::MlDsa { keyval, .. } = &key {
            let pem = serde_plain::to_string(&keyval.public).unwrap();
            let parsed: Key = pem.parse().unwrap();
            assert_eq!(parsed.key_id().unwrap(), key.key_id().unwrap());
        }
    }
}
