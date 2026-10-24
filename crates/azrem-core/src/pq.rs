use crate::{
    keys::{GenerationProfile, KeyParameter},
    Error, Result, MAX_DOCUMENT, MAX_PLAINTEXT,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use pqcrypto_traits::{
    kem::{Ciphertext as _, PublicKey as _, SecretKey as _, SharedSecret as _},
    sign::{DetachedSignature as _, PublicKey as _, SecretKey as _},
};
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const VAULT_SUITE: &str = "Argon2id-64MiB-t3-p1/XChaCha20Poly1305";

#[derive(Clone, Copy, Default)]
pub enum Profile {
    Standard,
    #[default]
    Maximum,
}

impl Profile {
    pub fn from_id(id: &str) -> Result<Self> {
        match id {
            "mlkem768_mldsa65" => Ok(Self::Standard),
            "mlkem1024_mldsa87" => Ok(Self::Maximum),
            _ => Err(invalid("unsupported PQ generation profile")),
        }
    }

    fn from_suite(suite: &str) -> Result<Self> {
        match suite {
            "ML-KEM-768/ML-DSA-65" => Ok(Self::Standard),
            "ML-KEM-1024/ML-DSA-87" => Ok(Self::Maximum),
            _ => Err(invalid("unsupported PQ identity suite")),
        }
    }

    fn identity_suite(self) -> &'static str {
        match self {
            Self::Standard => "ML-KEM-768/ML-DSA-65",
            Self::Maximum => "ML-KEM-1024/ML-DSA-87",
        }
    }

    fn message_suite(self) -> &'static str {
        match self {
            Self::Standard => "ML-KEM-768/HKDF-SHA256/XChaCha20Poly1305",
            Self::Maximum => "ML-KEM-1024/HKDF-SHA256/XChaCha20Poly1305",
        }
    }

    fn signature_suite(self) -> &'static str {
        match self {
            Self::Standard => "ML-DSA-65",
            Self::Maximum => "ML-DSA-87",
        }
    }

    pub fn parameters(self) -> Vec<KeyParameter> {
        let (kem_name, kem_bytes, dsa_name, dsa_bytes, category) = match self {
            Self::Standard => (
                "ML-KEM-768",
                pqcrypto_mlkem::mlkem768::public_key_bytes(),
                "ML-DSA-65",
                pqcrypto_mldsa::mldsa65::public_key_bytes(),
                3,
            ),
            Self::Maximum => (
                "ML-KEM-1024",
                pqcrypto_mlkem::mlkem1024::public_key_bytes(),
                "ML-DSA-87",
                pqcrypto_mldsa::mldsa87::public_key_bytes(),
                5,
            ),
        };
        [
            ("sign", dsa_name, dsa_bytes),
            ("encrypt", kem_name, kem_bytes),
        ]
        .into_iter()
        .map(|(usage, algorithm, bytes)| KeyParameter {
            usage: usage.into(),
            algorithm: algorithm.into(),
            bits: None,
            public_bytes: Some(bytes),
            nist_category: Some(category),
        })
        .collect()
    }
}

// Dispatch only between explicitly supported parameter sets; no fallback.
macro_rules! with_kem {
    ($profile:expr, |$module:ident| $body:expr) => {
        match $profile {
            Profile::Standard => {
                use pqcrypto_mlkem::mlkem768 as $module;
                $body
            }
            Profile::Maximum => {
                use pqcrypto_mlkem::mlkem1024 as $module;
                $body
            }
        }
    };
}

macro_rules! with_dsa {
    ($profile:expr, |$module:ident| $body:expr) => {
        match $profile {
            Profile::Standard => {
                use pqcrypto_mldsa::mldsa65 as $module;
                $body
            }
            Profile::Maximum => {
                use pqcrypto_mldsa::mldsa87 as $module;
                $body
            }
        }
    };
}

pub fn generation_profiles() -> Vec<GenerationProfile> {
    [
        (Profile::Maximum, "mlkem1024_mldsa87", true),
        (Profile::Standard, "mlkem768_mldsa65", false),
    ]
    .into_iter()
    .map(|(profile, id, default)| GenerationProfile {
        id: id.into(),
        default,
        parameters: profile.parameters(),
    })
    .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicIdentity {
    pub kind: String,
    pub version: u32,
    pub suite: String,
    pub label: String,
    pub kem: String,
    pub signing: String,
    pub fingerprint: String,
}

// Secret bytes never implement Debug, Clone, or public serialization.
pub struct Identity {
    pub public: PublicIdentity,
    kem_secret: Zeroizing<Vec<u8>>,
    signing_secret: Zeroizing<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretPayload {
    kem: String,
    signing: String,
}

impl Drop for SecretPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.kem.zeroize();
        self.signing.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedIdentity {
    pub kind: String,
    pub version: u32,
    pub public: PublicIdentity,
    pub suite: String,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    kind: String,
    version: u32,
    suite: String,
    recipient: String,
    kem_ciphertext: String,
    nonce: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    header: Header,
    ciphertext: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    kind: String,
    version: u32,
    suite: String,
    signer: String,
    signature: String,
}

fn invalid(message: &str) -> Error {
    Error::Invalid(message.into())
}

fn decode(text: &str) -> Result<Vec<u8>> {
    B64.decode(text).map_err(|_| invalid("invalid base64"))
}

fn fixed<const N: usize>(text: &str) -> Result<[u8; N]> {
    decode(text)?
        .try_into()
        .map_err(|_| invalid("incorrect field length"))
}

pub fn parse<T: DeserializeOwned>(text: &str) -> Result<T> {
    if text.len() > MAX_DOCUMENT {
        return Err(Error::TooLarge);
    }
    Ok(serde_json::from_str(text)?)
}

fn fingerprint(kem: &[u8], signing: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"Azrem public identity v1\0");
    hash.update(kem);
    hash.update(signing);
    format!("{:x}", hash.finalize())
}

impl PublicIdentity {
    pub fn profile(&self) -> Result<Profile> {
        Profile::from_suite(&self.suite)
    }

    pub fn validate(&self) -> Result<()> {
        if self.kind != "azrem-pq-public" || self.version != 1 {
            return Err(invalid("unsupported public identity"));
        }
        let profile = self.profile()?;
        if self.label.is_empty()
            || self.label.chars().count() > 200
            || self.label.chars().any(char::is_control)
        {
            return Err(invalid("invalid identity label"));
        }
        let k = decode(&self.kem)?;
        let s = decode(&self.signing)?;
        with_kem!(profile, |kem| kem::PublicKey::from_bytes(&k)
            .map(|_| ())
            .map_err(|_| invalid("invalid ML-KEM public key")))?;
        with_dsa!(profile, |dsa| dsa::PublicKey::from_bytes(&s)
            .map(|_| ())
            .map_err(|_| invalid("invalid ML-DSA public key")))?;
        if self.fingerprint != fingerprint(&k, &s) {
            return Err(invalid("public fingerprint mismatch"));
        }
        Ok(())
    }
}

pub fn generate(label: &str) -> Result<Identity> {
    generate_with_profile(label, Profile::default())
}

pub fn generate_with_profile(label: &str, profile: Profile) -> Result<Identity> {
    let (kp, ks) = with_kem!(profile, |kem| {
        let (pk, sk) = kem::keypair();
        (
            pk.as_bytes().to_vec(),
            Zeroizing::new(sk.as_bytes().to_vec()),
        )
    });
    let (sp, ss) = with_dsa!(profile, |dsa| {
        let (pk, sk) = dsa::keypair();
        (
            pk.as_bytes().to_vec(),
            Zeroizing::new(sk.as_bytes().to_vec()),
        )
    });
    let public = PublicIdentity {
        kind: "azrem-pq-public".into(),
        version: 1,
        suite: profile.identity_suite().into(),
        label: label.trim().into(),
        kem: B64.encode(&kp),
        signing: B64.encode(&sp),
        fingerprint: fingerprint(&kp, &sp),
    };
    public.validate()?;
    Ok(Identity {
        public,
        kem_secret: ks,
        signing_secret: ss,
    })
}

fn password_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| invalid("Argon2 parameters"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|_| invalid("password derivation failed"))?;
    Ok(key)
}

fn vault_aad(public: &PublicIdentity) -> Result<Vec<u8>> {
    let mut aad = b"Azrem secret vault v1\0".to_vec();
    aad.extend(serde_json::to_vec(public)?);
    Ok(aad)
}

pub fn seal(identity: &Identity, password: &str) -> Result<String> {
    if password.chars().count() < 12 {
        return Err(invalid("passphrase must contain at least 12 characters"));
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = password_key(password, &salt)?;
    let payload = SecretPayload {
        kem: B64.encode(identity.kem_secret.as_slice()),
        signing: B64.encode(identity.signing_secret.as_slice()),
    };
    let bytes = Zeroizing::new(serde_json::to_vec(&payload)?);
    let ciphertext = XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &bytes,
                aad: &vault_aad(&identity.public)?,
            },
        )
        .map_err(|_| Error::Authentication)?;
    Ok(serde_json::to_string_pretty(&LockedIdentity {
        kind: "azrem-pq-secret".into(),
        version: 1,
        public: identity.public.clone(),
        suite: VAULT_SUITE.into(),
        salt: B64.encode(salt),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ciphertext),
    })?)
}

pub fn validate_locked(locked: &LockedIdentity) -> Result<()> {
    if locked.kind != "azrem-pq-secret" || locked.version != 1 || locked.suite != VAULT_SUITE {
        return Err(invalid("unsupported secret vault"));
    }
    locked.public.validate()?;
    fixed::<16>(&locked.salt)?;
    fixed::<24>(&locked.nonce)?;
    if decode(&locked.ciphertext)?.len() > 20000 {
        return Err(invalid("secret vault too large"));
    }
    Ok(())
}

pub fn unlock(text: &str, password: &str) -> Result<Identity> {
    let locked: LockedIdentity = parse(text)?;
    validate_locked(&locked)?;
    let key = password_key(password, &fixed::<16>(&locked.salt)?)?;
    let plaintext = Zeroizing::new(
        XChaCha20Poly1305::new((&*key).into())
            .decrypt(
                XNonce::from_slice(&fixed::<24>(&locked.nonce)?),
                Payload {
                    msg: &decode(&locked.ciphertext)?,
                    aad: &vault_aad(&locked.public)?,
                },
            )
            .map_err(|_| Error::Authentication)?,
    );
    let payload: SecretPayload = serde_json::from_slice(&plaintext)?;
    let identity = Identity {
        public: locked.public,
        kem_secret: Zeroizing::new(decode(&payload.kem)?),
        signing_secret: Zeroizing::new(decode(&payload.signing)?),
    };
    with_kem!(identity.public.profile()?, |kem| {
        let sk = kem::SecretKey::from_bytes(&identity.kem_secret)
            .map_err(|_| invalid("invalid KEM secret key"))?;
        let pk = kem::PublicKey::from_bytes(&decode(&identity.public.kem)?)
            .map_err(|_| invalid("invalid KEM public key"))?;
        let (shared, ct) = kem::encapsulate(&pk);
        if shared.as_bytes() != kem::decapsulate(&ct, &sk).as_bytes() {
            return Err(Error::Authentication);
        }
    });
    verify(
        &identity.public,
        b"Azrem key consistency check",
        &sign(&identity, b"Azrem key consistency check")?,
    )?;
    Ok(identity)
}

fn message_key(shared: &[u8], header: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"Azrem PQ message v1"), shared)
        .expand(header, key.as_mut())
        .map_err(|_| invalid("key derivation failed"))?;
    Ok(key)
}

pub fn encrypt(public: &PublicIdentity, plaintext: &[u8]) -> Result<String> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    public.validate()?;
    let profile = public.profile()?;
    let (shared, ct) = with_kem!(profile, |kem| {
        let pk = kem::PublicKey::from_bytes(&decode(&public.kem)?)
            .map_err(|_| invalid("invalid KEM key"))?;
        let (shared, ct) = kem::encapsulate(&pk);
        (
            Zeroizing::new(shared.as_bytes().to_vec()),
            ct.as_bytes().to_vec(),
        )
    });
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let header = Header {
        kind: "azrem-pq-message".into(),
        version: 1,
        suite: profile.message_suite().into(),
        recipient: public.fingerprint.clone(),
        kem_ciphertext: B64.encode(ct),
        nonce: B64.encode(nonce),
    };
    let aad = serde_json::to_vec(&header)?;
    let key = message_key(&shared, &aad)?;
    let ct = XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Authentication)?;
    Ok(serde_json::to_string_pretty(&Message {
        header,
        ciphertext: B64.encode(ct),
    })?)
}

pub fn decrypt(identity: &Identity, text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let message: Message = parse(text)?;
    let h = &message.header;
    let profile = identity.public.profile()?;
    if h.kind != "azrem-pq-message" || h.version != 1 || h.suite != profile.message_suite() {
        return Err(invalid("unsupported PQ message"));
    }
    if h.recipient != identity.public.fingerprint {
        return Err(Error::Authentication);
    }
    let shared = with_kem!(profile, |kem| {
        let sk = kem::SecretKey::from_bytes(&identity.kem_secret)
            .map_err(|_| invalid("invalid secret key"))?;
        let ct = kem::Ciphertext::from_bytes(&decode(&h.kem_ciphertext)?)
            .map_err(|_| invalid("invalid encapsulation"))?;
        Zeroizing::new(kem::decapsulate(&ct, &sk).as_bytes().to_vec())
    });
    let aad = serde_json::to_vec(h)?;
    let key = message_key(&shared, &aad)?;
    let plaintext = Zeroizing::new(
        XChaCha20Poly1305::new((&*key).into())
            .decrypt(
                XNonce::from_slice(&fixed::<24>(&h.nonce)?),
                Payload {
                    msg: &decode(&message.ciphertext)?,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Authentication)?,
    );
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    Ok(plaintext)
}

fn signature_input(fingerprint: &str, message: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut data = Zeroizing::new(b"Azrem detached signature v1\0".to_vec());
    data.extend_from_slice(fingerprint.as_bytes());
    data.extend_from_slice(message);
    data
}

pub fn sign(identity: &Identity, message: &[u8]) -> Result<String> {
    if message.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let profile = identity.public.profile()?;
    let signature = with_dsa!(profile, |dsa| {
        let key = dsa::SecretKey::from_bytes(&identity.signing_secret)
            .map_err(|_| invalid("invalid signing key"))?;
        dsa::detached_sign(
            &signature_input(&identity.public.fingerprint, message),
            &key,
        )
        .as_bytes()
        .to_vec()
    });
    Ok(serde_json::to_string_pretty(&Signature {
        kind: "azrem-pq-signature".into(),
        version: 1,
        suite: profile.signature_suite().into(),
        signer: identity.public.fingerprint.clone(),
        signature: B64.encode(signature),
    })?)
}

pub fn verify(public: &PublicIdentity, message: &[u8], text: &str) -> Result<()> {
    if message.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    public.validate()?;
    let profile = public.profile()?;
    let signature: Signature = parse(text)?;
    if signature.kind != "azrem-pq-signature"
        || signature.version != 1
        || signature.suite != profile.signature_suite()
    {
        return Err(invalid("unsupported signature"));
    }
    if signature.signer != public.fingerprint {
        return Err(Error::Authentication);
    }
    with_dsa!(profile, |dsa| {
        let key = dsa::PublicKey::from_bytes(&decode(&public.signing)?)
            .map_err(|_| invalid("invalid signing public key"))?;
        let sig = dsa::DetachedSignature::from_bytes(&decode(&signature.signature)?)
            .map_err(|_| invalid("invalid signature bytes"))?;
        dsa::verify_detached_signature(&sig, &signature_input(&public.fingerprint, message), &key)
            .map_err(|_| Error::Authentication)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_parameter_sets_restore_and_reject_suite_substitution() {
        for (profile, kem_bytes, signing_bytes) in [
            (Profile::Standard, 1184, 1952),
            (Profile::Maximum, 1568, 2592),
        ] {
            let identity = generate_with_profile("Aɣurzil", profile).unwrap();
            assert_eq!(decode(&identity.public.kem).unwrap().len(), kem_bytes);
            assert_eq!(
                decode(&identity.public.signing).unwrap().len(),
                signing_bytes
            );
            let encrypted = encrypt(&identity.public, b"compatible payload").unwrap();
            let locked = seal(&identity, "a long test passphrase").unwrap();
            let restored = unlock(&locked, "a long test passphrase").unwrap();
            assert_eq!(
                decrypt(&restored, &encrypted).unwrap().as_slice(),
                b"compatible payload"
            );
            let signature = sign(&restored, b"signed payload").unwrap();
            verify(&restored.public, b"signed payload", &signature).unwrap();
            let opposite = match profile {
                Profile::Standard => Profile::Maximum,
                Profile::Maximum => Profile::Standard,
            };
            let mut changed: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
            changed["header"]["suite"] = opposite.message_suite().into();
            assert!(decrypt(&restored, &changed.to_string()).is_err());
            let mut changed: serde_json::Value = serde_json::from_str(&signature).unwrap();
            changed["suite"] = opposite.signature_suite().into();
            assert!(verify(&restored.public, b"signed payload", &changed.to_string()).is_err());
            let mut changed_public = restored.public.clone();
            changed_public.suite = opposite.identity_suite().into();
            assert!(changed_public.validate().is_err());
        }
        assert!(Profile::from_id("mlkem999_mldsa999").is_err());
    }

    #[test]
    fn binary_roundtrip_and_all_authenticated_fields() {
        let alice = generate("Alice").unwrap();
        let bob = generate("Bob").unwrap();
        let plaintext = b"\0\xff\xfe Taqbaylit \xc9\xa3";
        let encrypted = encrypt(&alice.public, plaintext).unwrap();
        assert_eq!(decrypt(&alice, &encrypted).unwrap().as_slice(), plaintext);
        assert!(decrypt(&bob, &encrypted).is_err());
        for field in ["recipient", "kem_ciphertext", "nonce", "suite", "version"] {
            let mut value: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
            if field == "version" {
                value["header"][field] = 2.into();
            } else if field == "recipient" || field == "suite" {
                value["header"][field] = "bad".into();
            } else {
                let mut bytes = decode(value["header"][field].as_str().unwrap()).unwrap();
                bytes[0] ^= 1;
                value["header"][field] = B64.encode(bytes).into();
            }
            assert!(decrypt(&alice, &value.to_string()).is_err(), "{field}");
        }
        let mut value: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
        let mut bytes = decode(value["ciphertext"].as_str().unwrap()).unwrap();
        bytes[0] ^= 1;
        value["ciphertext"] = B64.encode(bytes).into();
        assert!(decrypt(&alice, &value.to_string()).is_err());
        assert!(decrypt(&alice, &encrypted[..encrypted.len() / 2]).is_err());
        assert!(encrypt(&alice.public, &vec![0; MAX_PLAINTEXT + 1]).is_err());
    }

    #[test]
    fn signature_checks_data_key_and_schema() {
        let alice = generate("Alice").unwrap();
        let bob = generate("Bob").unwrap();
        let signature = sign(&alice, b"hello").unwrap();
        verify(&alice.public, b"hello", &signature).unwrap();
        assert!(verify(&alice.public, b"changed", &signature).is_err());
        assert!(verify(&bob.public, b"hello", &signature).is_err());
        let mut value: serde_json::Value = serde_json::from_str(&signature).unwrap();
        value["extra"] = true.into();
        assert!(verify(&alice.public, b"hello", &value.to_string()).is_err());
        let mut bad_public = alice.public.clone();
        bad_public.fingerprint = bob.public.fingerprint;
        assert!(bad_public.validate().is_err());
    }

    #[test]
    fn vault_password_tamper_and_public_binding() {
        let alice = generate("Alice").unwrap();
        let password = "a long test passphrase";
        let locked = seal(&alice, password).unwrap();
        assert!(!locked.contains(&B64.encode(alice.kem_secret.as_slice())));
        let unlocked = unlock(&locked, password).unwrap();
        let encrypted = encrypt(&alice.public, b"vault restored").unwrap();
        assert_eq!(
            decrypt(&unlocked, &encrypted).unwrap().as_slice(),
            b"vault restored"
        );
        assert!(unlock(&locked, "wrong password").is_err());
        let mut value: serde_json::Value = serde_json::from_str(&locked).unwrap();
        value["public"]["label"] = "renamed".into();
        assert!(unlock(&value.to_string(), password).is_err());
        value["suite"] = "Argon2-expensive-unknown".into();
        assert!(unlock(&value.to_string(), password).is_err());
        assert!(seal(&alice, "short").is_err());
    }
}
