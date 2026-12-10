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
use std::borrow::Cow;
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
///  * `MlDsa`: PUBLIC is in PEM format and a string.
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
    /// An ML-DSA key ([TAP 21]).
    ///
    /// [TAP 21]: https://github.com/theupdateframework/taps/blob/master/tap21.md
    MlDsa {
        /// The ML-DSA key.
        keyval: MlDsaKey,
        /// Denotes the key's signature scheme.
        scheme: MlDsaScheme,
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

/// Represents a deserialized (decoded)  Ecdsa public key.
#[derive(Debug, Clone, Deserialize, Serialize, Eq, PartialEq)]
pub struct EcdsaKey {
    /// The public key.
    pub public: Decoded<EcdsaFlex>,

    /// Any additional fields read during deserialization; will not be used.
    #[serde(flatten)]
    pub _extra: HashMap<String, Value>,
}

/// Used to identify the ML-DSA signature scheme in use.
///
/// A scheme is `ml-dsa-<parameter set>/<version>`. Only version 1 is defined: the signature is made
/// with pure ML-DSA and an empty context over `"tuf" || 0x01 || SHA-512(MSG)`, where `MSG` is the
/// canonical form of the metadata.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
pub enum MlDsaScheme {
    /// `ml-dsa-44/1`: ML-DSA-44, version 1.
    #[serde(rename = "ml-dsa-44/1")]
    MlDsa44V1,
    /// `ml-dsa-65/1`: ML-DSA-65, version 1.
    #[serde(rename = "ml-dsa-65/1")]
    MlDsa65V1,
    /// `ml-dsa-87/1`: ML-DSA-87, version 1.
    #[serde(rename = "ml-dsa-87/1")]
    MlDsa87V1,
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

/// The bytes that precede the digest of the metadata in a version 1 ML-DSA signature: the ASCII
/// codes for `tuf` and the version.
const ML_DSA_V1_PREFIX: [u8; 4] = [0x74, 0x75, 0x66, 0x01];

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
        let mut msg = Cow::Borrowed(msg);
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
            Key::MlDsa { scheme, keyval, .. } => {
                let mut pre_signed = ML_DSA_V1_PREFIX.to_vec();
                pre_signed.extend_from_slice(digest(&SHA512, &msg).as_ref());
                msg = Cow::Owned(pre_signed);
                let alg: &dyn VerificationAlgorithm = match scheme {
                    MlDsaScheme::MlDsa44V1 => &aws_lc_rs::signature::ML_DSA_44,
                    MlDsaScheme::MlDsa65V1 => &aws_lc_rs::signature::ML_DSA_65,
                    MlDsaScheme::MlDsa87V1 => &aws_lc_rs::signature::ML_DSA_87,
                };
                (alg, untrusted::Input::from(&keyval.public))
            }
        };

        alg.verify_sig(public_key.as_slice_less_safe(), &msg, signature)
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
    use super::{Key, ML_DSA_V1_PREFIX};
    use aws_lc_rs::digest::{digest, SHA512};
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::signature::{
        KeyPair, PqdsaKeyPair, PqdsaSigningAlgorithm, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING,
        ML_DSA_87_SIGNING,
    };
    use serde_json::json;

    const MSG: &[u8] = b"canonical metadata";

    static ML_DSA: [(&str, &PqdsaSigningAlgorithm); 3] = [
        ("ml-dsa-44/1", &ML_DSA_44_SIGNING),
        ("ml-dsa-65/1", &ML_DSA_65_SIGNING),
        ("ml-dsa-87/1", &ML_DSA_87_SIGNING),
    ];

    fn pem(contents: &[u8]) -> String {
        pem::encode(&pem::Pem::new("PUBLIC KEY", contents))
    }

    fn ml_dsa_key(scheme: &str, public: &str) -> serde_json::Result<Key> {
        serde_json::from_value(json!({
            "keytype": "ml-dsa",
            "scheme": scheme,
            "keyval": { "public": public },
        }))
    }

    fn sign(key_pair: &PqdsaKeyPair, msg: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; key_pair.algorithm().signature_len()];
        key_pair.sign(msg, &mut signature).unwrap();
        signature
    }

    fn pre_signed(prefix: &[u8]) -> Vec<u8> {
        [prefix, digest(&SHA512, MSG).as_ref()].concat()
    }

    #[test]
    fn ml_dsa_verify() {
        for (scheme, alg) in ML_DSA {
            let key_pair = PqdsaKeyPair::generate(alg).unwrap();
            let public = pem(key_pair.public_key().as_der().unwrap().as_ref());
            let key = ml_dsa_key(scheme, &public).unwrap();

            let signature = sign(&key_pair, &pre_signed(&ML_DSA_V1_PREFIX));
            assert!(key.verify(MSG, &signature));
            assert!(!key.verify(b"other metadata", &signature));

            assert!(!key.verify(MSG, &sign(&key_pair, MSG)));
            assert!(!key.verify(MSG, &sign(&key_pair, &pre_signed(b""))));
            assert!(!key.verify(MSG, &sign(&key_pair, &pre_signed(b"tuf\x02"))));

            for (other_scheme, _) in ML_DSA {
                if other_scheme != scheme {
                    let other_key = ml_dsa_key(other_scheme, &public).unwrap();
                    assert!(!other_key.verify(MSG, &signature));
                }
            }
        }
    }

    #[test]
    fn ml_dsa_unknown_scheme() {
        let key_pair = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).unwrap();
        let public = pem(key_pair.public_key().as_der().unwrap().as_ref());
        assert!(ml_dsa_key("ml-dsa-44/1", &public).is_ok());
        for scheme in ["ml-dsa-44/2", "ml-dsa-44/01", "ml-dsa-44", "ml-dsa-128/1"] {
            assert!(ml_dsa_key(scheme, &public).is_err());
        }
    }

    #[test]
    fn ml_dsa_public_key_encoding() {
        let key_pair = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).unwrap();
        let spki = key_pair.public_key().as_der().unwrap();
        assert!(ml_dsa_key("ml-dsa-44/1", &pem(spki.as_ref())).is_ok());
        assert!(ml_dsa_key("ml-dsa-44/1", &pem(key_pair.public_key().as_ref())).is_err());
        assert!(ml_dsa_key("ml-dsa-44/1", &pem(&[spki.as_ref(), &[0]].concat())).is_err());
    }
}
