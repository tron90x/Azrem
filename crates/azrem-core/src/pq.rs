use crate::{
    files::{Control, Phase, Progress},
    keys::{GenerationProfile, KeyParameter},
    Error, Result, MAX_DOCUMENT, MAX_PLAINTEXT,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use hkdf::Hkdf;
use slh_dsa::{
    signature::{Keypair as _, RandomizedSigner as _, Verifier as _},
    Sha2_256f, Signature as SlhSignature, SigningKey as SlhSigningKey,
    VerifyingKey as SlhVerifyingKey,
};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use pqcrypto_traits::{
    kem::{Ciphertext as _, PublicKey as _, SecretKey as _, SharedSecret as _},
    sign::{DetachedSignature as _, PublicKey as _, SecretKey as _},
};
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

const VAULT_SUITE: &str = "Argon2id-64MiB-t3-p1/XChaCha20Poly1305";
const MESSAGE_V2_SUITE: &str = "ML-KEM/HKDF-SHA256/XChaCha20Poly1305";
const STREAM_V2_SUITE: &str = "ML-KEM/HKDF-SHA256/XChaCha20Poly1305-Chunk64K";
const STREAM_V2_MAGIC: &[u8; 8] = b"AZPQ2\0\0\x02";
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const MAX_V2_RECIPIENTS: usize = 64;
const MAX_STREAM_HEADER: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Default)]
pub enum Profile {
    Standard,
    Maximum,
    HybridMaximum,
    ArchivalSlhDsa,
    CodeBasedHqc,
    #[default]
    ConservativeFrodo,
}

impl Profile {
    pub fn from_id(id: &str) -> Result<Self> {
        match id {
            "mlkem768_mldsa65" => Ok(Self::Standard),
            "mlkem1024_mldsa87" => Ok(Self::Maximum),
            "x25519_mlkem1024_ed25519_mldsa87" => Ok(Self::HybridMaximum),
            "x25519_mlkem1024_slhdsa_sha2_256f" => Ok(Self::ArchivalSlhDsa),
            "x25519_hqc256_slhdsa_sha2_256f" => Ok(Self::CodeBasedHqc),
            "x25519_frodokem1344_slhdsa_sha2_256f" => Ok(Self::ConservativeFrodo),
            _ => Err(invalid("unsupported PQ generation profile")),
        }
    }

    fn from_suite(suite: &str) -> Result<Self> {
        match suite {
            "ML-KEM-768/ML-DSA-65" => Ok(Self::Standard),
            "ML-KEM-1024/ML-DSA-87" => Ok(Self::Maximum),
            "X25519+ML-KEM-1024/Ed25519+ML-DSA-87" => Ok(Self::HybridMaximum),
            "X25519+ML-KEM-1024/SLH-DSA-SHA2-256f" => Ok(Self::ArchivalSlhDsa),
            "X25519+HQC-256/SLH-DSA-SHA2-256f" => Ok(Self::CodeBasedHqc),
            "X25519+FrodoKEM-1344-SHAKE/SLH-DSA-SHA2-256f" => Ok(Self::ConservativeFrodo),
            _ => Err(invalid("unsupported PQ identity suite")),
        }
    }

    fn identity_suite(self) -> &'static str {
        match self {
            Self::Standard => "ML-KEM-768/ML-DSA-65",
            Self::Maximum => "ML-KEM-1024/ML-DSA-87",
            Self::HybridMaximum => "X25519+ML-KEM-1024/Ed25519+ML-DSA-87",
            Self::ArchivalSlhDsa => "X25519+ML-KEM-1024/SLH-DSA-SHA2-256f",
            Self::CodeBasedHqc => "X25519+HQC-256/SLH-DSA-SHA2-256f",
            Self::ConservativeFrodo => "X25519+FrodoKEM-1344-SHAKE/SLH-DSA-SHA2-256f",
        }
    }

    fn message_suite(self) -> &'static str {
        match self {
            Self::Standard => "ML-KEM-768/HKDF-SHA256/XChaCha20Poly1305",
            Self::Maximum => "ML-KEM-1024/HKDF-SHA256/XChaCha20Poly1305",
            Self::HybridMaximum | Self::ArchivalSlhDsa => {
                "X25519+ML-KEM-1024/HKDF-SHA256/XChaCha20Poly1305"
            }
            Self::CodeBasedHqc => "X25519+HQC-256/HKDF-SHA256/XChaCha20Poly1305",
            Self::ConservativeFrodo => "X25519+FrodoKEM-1344-SHAKE/HKDF-SHA256/XChaCha20Poly1305",
        }
    }

    fn signature_suite(self) -> &'static str {
        match self {
            Self::Standard => "ML-DSA-65",
            Self::Maximum => "ML-DSA-87",
            Self::HybridMaximum => "Ed25519+ML-DSA-87",
            Self::ArchivalSlhDsa | Self::CodeBasedHqc | Self::ConservativeFrodo => {
                "SLH-DSA-SHA2-256f"
            }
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
            Self::HybridMaximum => (
                "X25519+ML-KEM-1024",
                32 + pqcrypto_mlkem::mlkem1024::public_key_bytes(),
                "Ed25519+ML-DSA-87",
                32 + pqcrypto_mldsa::mldsa87::public_key_bytes(),
                5,
            ),
            Self::ArchivalSlhDsa => (
                "X25519+ML-KEM-1024",
                32 + pqcrypto_mlkem::mlkem1024::public_key_bytes(),
                "SLH-DSA-SHA2-256f",
                64,
                5,
            ),
            Self::CodeBasedHqc => (
                "X25519+HQC-256",
                32 + pqcrypto_hqc::hqc256::public_key_bytes(),
                "SLH-DSA-SHA2-256f",
                64,
                5,
            ),
            Self::ConservativeFrodo => (
                "X25519+FrodoKEM-1344-SHAKE",
                32 + pqcrypto_frodo::frodokem1344shake::public_key_bytes(),
                "SLH-DSA-SHA2-256f",
                64,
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

fn hybrid_kem_combine(
    ss_mlkem: &[u8],
    ss_x25519: &[u8; 32],
    eph_pk: &[u8; 32],
    recip_pk: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"Azrem-Hybrid-KEM-v1\0");
    hash.update(ss_mlkem);
    hash.update(ss_x25519);
    hash.update(eph_pk);
    hash.update(recip_pk);
    Zeroizing::new(hash.finalize().into())
}

fn kem_keypair(profile: Profile) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    match profile {
        Profile::Standard => {
            let (pk, sk) = pqcrypto_mlkem::mlkem768::keypair();
            (pk.as_bytes().to_vec(), Zeroizing::new(sk.as_bytes().to_vec()))
        }
        Profile::Maximum => {
            let (pk, sk) = pqcrypto_mlkem::mlkem1024::keypair();
            (pk.as_bytes().to_vec(), Zeroizing::new(sk.as_bytes().to_vec()))
        }
        Profile::HybridMaximum | Profile::ArchivalSlhDsa => {
            let x_sk = X25519Secret::random_from_rng(OsRng);
            let x_pk = X25519Public::from(&x_sk);
            let (pq_pk, pq_sk) = pqcrypto_mlkem::mlkem1024::keypair();
            let mut pk = Vec::with_capacity(32 + pq_pk.as_bytes().len());
            pk.extend_from_slice(x_pk.as_bytes());
            pk.extend_from_slice(pq_pk.as_bytes());
            let mut sk = Zeroizing::new(Vec::with_capacity(32 + pq_sk.as_bytes().len()));
            sk.extend_from_slice(&x_sk.to_bytes());
            sk.extend_from_slice(pq_sk.as_bytes());
            (pk, sk)
        }
        Profile::CodeBasedHqc => {
            let x_sk = X25519Secret::random_from_rng(OsRng);
            let x_pk = X25519Public::from(&x_sk);
            let (hqc_pk, hqc_sk) = pqcrypto_hqc::hqc256::keypair();
            let mut pk = Vec::with_capacity(32 + hqc_pk.as_bytes().len());
            pk.extend_from_slice(x_pk.as_bytes());
            pk.extend_from_slice(hqc_pk.as_bytes());
            let mut sk = Zeroizing::new(Vec::with_capacity(32 + hqc_sk.as_bytes().len()));
            sk.extend_from_slice(&x_sk.to_bytes());
            sk.extend_from_slice(hqc_sk.as_bytes());
            (pk, sk)
        }
        Profile::ConservativeFrodo => {
            let x_sk = X25519Secret::random_from_rng(OsRng);
            let x_pk = X25519Public::from(&x_sk);
            let (f_pk, f_sk) = pqcrypto_frodo::frodokem1344shake::keypair();
            let mut pk = Vec::with_capacity(32 + f_pk.as_bytes().len());
            pk.extend_from_slice(x_pk.as_bytes());
            pk.extend_from_slice(f_pk.as_bytes());
            let mut sk = Zeroizing::new(Vec::with_capacity(32 + f_sk.as_bytes().len()));
            sk.extend_from_slice(&x_sk.to_bytes());
            sk.extend_from_slice(f_sk.as_bytes());
            (pk, sk)
        }
    }
}

fn kem_validate_public(profile: Profile, bytes: &[u8]) -> Result<()> {
    match profile {
        Profile::Standard => pqcrypto_mlkem::mlkem768::PublicKey::from_bytes(bytes)
            .map(|_| ())
            .map_err(|_| invalid("invalid ML-KEM public key")),
        Profile::Maximum => pqcrypto_mlkem::mlkem1024::PublicKey::from_bytes(bytes)
            .map(|_| ())
            .map_err(|_| invalid("invalid ML-KEM public key")),
        Profile::HybridMaximum | Profile::ArchivalSlhDsa => {
            if bytes.len() != 32 + pqcrypto_mlkem::mlkem1024::public_key_bytes() {
                return Err(invalid("invalid hybrid KEM public key length"));
            }
            if bytes[..32].iter().all(|&b| b == 0) {
                return Err(invalid("invalid X25519 public key"));
            }
            pqcrypto_mlkem::mlkem1024::PublicKey::from_bytes(&bytes[32..])
                .map(|_| ())
                .map_err(|_| invalid("invalid ML-KEM public key"))
        }
        Profile::CodeBasedHqc => {
            if bytes.len() != 32 + pqcrypto_hqc::hqc256::public_key_bytes() {
                return Err(invalid("invalid hybrid HQC public key length"));
            }
            if bytes[..32].iter().all(|&b| b == 0) {
                return Err(invalid("invalid X25519 public key"));
            }
            pqcrypto_hqc::hqc256::PublicKey::from_bytes(&bytes[32..])
                .map(|_| ())
                .map_err(|_| invalid("invalid HQC-256 public key"))
        }
        Profile::ConservativeFrodo => {
            if bytes.len() != 32 + pqcrypto_frodo::frodokem1344shake::public_key_bytes() {
                return Err(invalid("invalid hybrid FrodoKEM public key length"));
            }
            if bytes[..32].iter().all(|&b| b == 0) {
                return Err(invalid("invalid X25519 public key"));
            }
            pqcrypto_frodo::frodokem1344shake::PublicKey::from_bytes(&bytes[32..])
                .map(|_| ())
                .map_err(|_| invalid("invalid FrodoKEM-1344 public key"))
        }
    }
}

fn kem_encapsulate(profile: Profile, pk_bytes: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    match profile {
        Profile::Standard => {
            let pk = pqcrypto_mlkem::mlkem768::PublicKey::from_bytes(pk_bytes)
                .map_err(|_| invalid("invalid KEM key"))?;
            let (shared, ct) = pqcrypto_mlkem::mlkem768::encapsulate(&pk);
            Ok((Zeroizing::new(shared.as_bytes().to_vec()), ct.as_bytes().to_vec()))
        }
        Profile::Maximum => {
            let pk = pqcrypto_mlkem::mlkem1024::PublicKey::from_bytes(pk_bytes)
                .map_err(|_| invalid("invalid KEM key"))?;
            let (shared, ct) = pqcrypto_mlkem::mlkem1024::encapsulate(&pk);
            Ok((Zeroizing::new(shared.as_bytes().to_vec()), ct.as_bytes().to_vec()))
        }
        Profile::HybridMaximum | Profile::ArchivalSlhDsa => {
            if pk_bytes.len() != 32 + pqcrypto_mlkem::mlkem1024::public_key_bytes() {
                return Err(invalid("invalid hybrid KEM public key"));
            }
            let recip_x_bytes: [u8; 32] = pk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 public key"))?;
            let recip_x = X25519Public::from(recip_x_bytes);
            let eph_sk = X25519Secret::random_from_rng(OsRng);
            let eph_pk = X25519Public::from(&eph_sk);
            let ss_x = Zeroizing::new(eph_sk.diffie_hellman(&recip_x).to_bytes());
            if ss_x.iter().all(|&b| b == 0) {
                return Err(Error::Authentication);
            }
            let pq_pk = pqcrypto_mlkem::mlkem1024::PublicKey::from_bytes(&pk_bytes[32..])
                .map_err(|_| invalid("invalid ML-KEM public key"))?;
            let (ss_pq, ct_pq) = pqcrypto_mlkem::mlkem1024::encapsulate(&pq_pk);
            let combined = hybrid_kem_combine(
                ss_pq.as_bytes(),
                &ss_x,
                eph_pk.as_bytes(),
                &recip_x_bytes,
            );
            let mut ct = Vec::with_capacity(32 + ct_pq.as_bytes().len());
            ct.extend_from_slice(eph_pk.as_bytes());
            ct.extend_from_slice(ct_pq.as_bytes());
            Ok((Zeroizing::new(combined.to_vec()), ct))
        }
        Profile::CodeBasedHqc => {
            if pk_bytes.len() != 32 + pqcrypto_hqc::hqc256::public_key_bytes() {
                return Err(invalid("invalid hybrid HQC public key"));
            }
            let recip_x_bytes: [u8; 32] = pk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 public key"))?;
            let recip_x = X25519Public::from(recip_x_bytes);
            let eph_sk = X25519Secret::random_from_rng(OsRng);
            let eph_pk = X25519Public::from(&eph_sk);
            let ss_x = Zeroizing::new(eph_sk.diffie_hellman(&recip_x).to_bytes());
            if ss_x.iter().all(|&b| b == 0) {
                return Err(Error::Authentication);
            }
            let hqc_pk = pqcrypto_hqc::hqc256::PublicKey::from_bytes(&pk_bytes[32..])
                .map_err(|_| invalid("invalid HQC-256 public key"))?;
            let (ss_hqc, ct_hqc) = pqcrypto_hqc::hqc256::encapsulate(&hqc_pk);
            let mut hash = Sha256::new();
            hash.update(b"Azrem-Hybrid-HQC-v1\0");
            hash.update(ss_hqc.as_bytes());
            hash.update(ss_x.as_slice());
            hash.update(eph_pk.as_bytes());
            hash.update(&recip_x_bytes);
            let combined: [u8; 32] = hash.finalize().into();
            let mut ct = Vec::with_capacity(32 + ct_hqc.as_bytes().len());
            ct.extend_from_slice(eph_pk.as_bytes());
            ct.extend_from_slice(ct_hqc.as_bytes());
            Ok((Zeroizing::new(combined.to_vec()), ct))
        }
        Profile::ConservativeFrodo => {
            if pk_bytes.len() != 32 + pqcrypto_frodo::frodokem1344shake::public_key_bytes() {
                return Err(invalid("invalid hybrid FrodoKEM public key"));
            }
            let recip_x_bytes: [u8; 32] = pk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 public key"))?;
            let recip_x = X25519Public::from(recip_x_bytes);
            let eph_sk = X25519Secret::random_from_rng(OsRng);
            let eph_pk = X25519Public::from(&eph_sk);
            let ss_x = Zeroizing::new(eph_sk.diffie_hellman(&recip_x).to_bytes());
            if ss_x.iter().all(|&b| b == 0) {
                return Err(Error::Authentication);
            }
            let f_pk = pqcrypto_frodo::frodokem1344shake::PublicKey::from_bytes(&pk_bytes[32..])
                .map_err(|_| invalid("invalid FrodoKEM-1344 public key"))?;
            let (ss_f, ct_f) = pqcrypto_frodo::frodokem1344shake::encapsulate(&f_pk);
            let mut hash = Sha256::new();
            hash.update(b"Azrem-Hybrid-Frodo1344-v1\0");
            hash.update(ss_f.as_bytes());
            hash.update(ss_x.as_slice());
            hash.update(eph_pk.as_bytes());
            hash.update(&recip_x_bytes);
            let combined: [u8; 32] = hash.finalize().into();
            let mut ct = Vec::with_capacity(32 + ct_f.as_bytes().len());
            ct.extend_from_slice(eph_pk.as_bytes());
            ct.extend_from_slice(ct_f.as_bytes());
            Ok((Zeroizing::new(combined.to_vec()), ct))
        }
    }
}

fn kem_decapsulate(
    profile: Profile,
    ct_bytes: &[u8],
    sk_bytes: &[u8],
    pk_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    match profile {
        Profile::Standard => {
            let sk = pqcrypto_mlkem::mlkem768::SecretKey::from_bytes(sk_bytes)
                .map_err(|_| invalid("invalid secret key"))?;
            let ct = pqcrypto_mlkem::mlkem768::Ciphertext::from_bytes(ct_bytes)
                .map_err(|_| invalid("invalid encapsulation"))?;
            Ok(Zeroizing::new(
                pqcrypto_mlkem::mlkem768::decapsulate(&ct, &sk)
                    .as_bytes()
                    .to_vec(),
            ))
        }
        Profile::Maximum => {
            let sk = pqcrypto_mlkem::mlkem1024::SecretKey::from_bytes(sk_bytes)
                .map_err(|_| invalid("invalid secret key"))?;
            let ct = pqcrypto_mlkem::mlkem1024::Ciphertext::from_bytes(ct_bytes)
                .map_err(|_| invalid("invalid encapsulation"))?;
            Ok(Zeroizing::new(
                pqcrypto_mlkem::mlkem1024::decapsulate(&ct, &sk)
                    .as_bytes()
                    .to_vec(),
            ))
        }
        Profile::HybridMaximum | Profile::ArchivalSlhDsa => {
            if sk_bytes.len() != 32 + pqcrypto_mlkem::mlkem1024::secret_key_bytes()
                || ct_bytes.len() != 32 + pqcrypto_mlkem::mlkem1024::ciphertext_bytes()
                || pk_bytes.len() != 32 + pqcrypto_mlkem::mlkem1024::public_key_bytes()
            {
                return Err(invalid("invalid hybrid KEM material"));
            }
            let x_sk_bytes: [u8; 32] = sk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 secret key"))?;
            let eph_pk_bytes: [u8; 32] = ct_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 encapsulation"))?;
            let recip_pk_bytes: [u8; 32] = pk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 public key"))?;
            let x_sk = X25519Secret::from(x_sk_bytes);
            let ss_x = Zeroizing::new(x_sk.diffie_hellman(&X25519Public::from(eph_pk_bytes)).to_bytes());
            if ss_x.iter().all(|&b| b == 0) {
                return Err(Error::Authentication);
            }
            let pq_sk = pqcrypto_mlkem::mlkem1024::SecretKey::from_bytes(&sk_bytes[32..])
                .map_err(|_| invalid("invalid ML-KEM secret key"))?;
            let pq_ct = pqcrypto_mlkem::mlkem1024::Ciphertext::from_bytes(&ct_bytes[32..])
                .map_err(|_| invalid("invalid ML-KEM encapsulation"))?;
            let ss_pq = pqcrypto_mlkem::mlkem1024::decapsulate(&pq_ct, &pq_sk);
            let combined = hybrid_kem_combine(
                ss_pq.as_bytes(),
                &ss_x,
                &eph_pk_bytes,
                &recip_pk_bytes,
            );
            Ok(Zeroizing::new(combined.to_vec()))
        }
        Profile::CodeBasedHqc => {
            if sk_bytes.len() != 32 + pqcrypto_hqc::hqc256::secret_key_bytes()
                || ct_bytes.len() != 32 + pqcrypto_hqc::hqc256::ciphertext_bytes()
                || pk_bytes.len() != 32 + pqcrypto_hqc::hqc256::public_key_bytes()
            {
                return Err(invalid("invalid hybrid HQC material"));
            }
            let x_sk_bytes: [u8; 32] = sk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 secret key"))?;
            let eph_pk_bytes: [u8; 32] = ct_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 encapsulation"))?;
            let recip_pk_bytes: [u8; 32] = pk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 public key"))?;
            let x_sk = X25519Secret::from(x_sk_bytes);
            let ss_x = Zeroizing::new(
                x_sk.diffie_hellman(&X25519Public::from(eph_pk_bytes))
                    .to_bytes(),
            );
            if ss_x.iter().all(|&b| b == 0) {
                return Err(Error::Authentication);
            }
            let hqc_sk = &sk_bytes[32..];
            let hqc_ct = &ct_bytes[32..];
            // Call FFI directly so malformed/tampered HQC ciphertexts return Err(Authentication)
            // instead of panicking inside pqcrypto_hqc::hqc256::decapsulate's assert_eq!(res, 0).
            let mut ss_hqc = Zeroizing::new(vec![0u8; pqcrypto_hqc::hqc256::shared_secret_bytes()]);
            let rc = unsafe {
                pqcrypto_hqc::ffi::PQCLEAN_HQC256_CLEAN_crypto_kem_dec(
                    ss_hqc.as_mut_ptr(),
                    hqc_ct.as_ptr(),
                    hqc_sk.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(Error::Authentication);
            }
            let mut hash = Sha256::new();
            hash.update(b"Azrem-Hybrid-HQC-v1\0");
            hash.update(ss_hqc.as_slice());
            hash.update(ss_x.as_slice());
            hash.update(&eph_pk_bytes);
            hash.update(&recip_pk_bytes);
            let combined: [u8; 32] = hash.finalize().into();
            Ok(Zeroizing::new(combined.to_vec()))
        }
        Profile::ConservativeFrodo => {
            if sk_bytes.len() != 32 + pqcrypto_frodo::frodokem1344shake::secret_key_bytes()
                || ct_bytes.len() != 32 + pqcrypto_frodo::frodokem1344shake::ciphertext_bytes()
                || pk_bytes.len() != 32 + pqcrypto_frodo::frodokem1344shake::public_key_bytes()
            {
                return Err(invalid("invalid hybrid FrodoKEM material"));
            }
            let x_sk_bytes: [u8; 32] = sk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 secret key"))?;
            let eph_pk_bytes: [u8; 32] = ct_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 encapsulation"))?;
            let recip_pk_bytes: [u8; 32] = pk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid X25519 public key"))?;
            let x_sk = X25519Secret::from(x_sk_bytes);
            let ss_x = Zeroizing::new(
                x_sk.diffie_hellman(&X25519Public::from(eph_pk_bytes))
                    .to_bytes(),
            );
            if ss_x.iter().all(|&b| b == 0) {
                return Err(Error::Authentication);
            }
            let f_sk = pqcrypto_frodo::frodokem1344shake::SecretKey::from_bytes(&sk_bytes[32..])
                .map_err(|_| invalid("invalid FrodoKEM-1344 secret key"))?;
            let f_ct = pqcrypto_frodo::frodokem1344shake::Ciphertext::from_bytes(&ct_bytes[32..])
                .map_err(|_| invalid("invalid FrodoKEM-1344 encapsulation"))?;
            let ss_f = pqcrypto_frodo::frodokem1344shake::decapsulate(&f_ct, &f_sk);
            let mut hash = Sha256::new();
            hash.update(b"Azrem-Hybrid-Frodo1344-v1\0");
            hash.update(ss_f.as_bytes());
            hash.update(ss_x.as_slice());
            hash.update(&eph_pk_bytes);
            hash.update(&recip_pk_bytes);
            let combined: [u8; 32] = hash.finalize().into();
            Ok(Zeroizing::new(combined.to_vec()))
        }
    }
}

fn sign_keypair(profile: Profile) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    match profile {
        Profile::Standard => {
            let (pk, sk) = pqcrypto_mldsa::mldsa65::keypair();
            (pk.as_bytes().to_vec(), Zeroizing::new(sk.as_bytes().to_vec()))
        }
        Profile::Maximum => {
            let (pk, sk) = pqcrypto_mldsa::mldsa87::keypair();
            (pk.as_bytes().to_vec(), Zeroizing::new(sk.as_bytes().to_vec()))
        }
        Profile::HybridMaximum => {
            let mut seed = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(seed.as_mut());
            let ed_sk = EdSigningKey::from_bytes(&seed);
            let ed_pk = ed_sk.verifying_key();
            let (pq_pk, pq_sk) = pqcrypto_mldsa::mldsa87::keypair();
            let mut pk = Vec::with_capacity(32 + pq_pk.as_bytes().len());
            pk.extend_from_slice(ed_pk.as_bytes());
            pk.extend_from_slice(pq_pk.as_bytes());
            let mut sk = Zeroizing::new(Vec::with_capacity(32 + pq_sk.as_bytes().len()));
            sk.extend_from_slice(&ed_sk.to_bytes());
            sk.extend_from_slice(pq_sk.as_bytes());
            (pk, sk)
        }
        Profile::ArchivalSlhDsa | Profile::CodeBasedHqc | Profile::ConservativeFrodo => {
            let mut rng = OsRng;
            let sk = SlhSigningKey::<Sha2_256f>::new(&mut rng);
            let vk = sk.verifying_key();
            (vk.to_bytes().to_vec(), Zeroizing::new(sk.to_bytes().to_vec()))
        }
    }
}

fn sign_validate_public(profile: Profile, bytes: &[u8]) -> Result<()> {
    match profile {
        Profile::Standard => pqcrypto_mldsa::mldsa65::PublicKey::from_bytes(bytes)
            .map(|_| ())
            .map_err(|_| invalid("invalid ML-DSA public key")),
        Profile::Maximum => pqcrypto_mldsa::mldsa87::PublicKey::from_bytes(bytes)
            .map(|_| ())
            .map_err(|_| invalid("invalid ML-DSA public key")),
        Profile::HybridMaximum => {
            if bytes.len() != 32 + pqcrypto_mldsa::mldsa87::public_key_bytes() {
                return Err(invalid("invalid hybrid signing public key length"));
            }
            let ed_bytes: [u8; 32] = bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid Ed25519 public key"))?;
            EdVerifyingKey::from_bytes(&ed_bytes)
                .map_err(|_| invalid("invalid Ed25519 public key"))?;
            pqcrypto_mldsa::mldsa87::PublicKey::from_bytes(&bytes[32..])
                .map(|_| ())
                .map_err(|_| invalid("invalid ML-DSA public key"))
        }
        Profile::ArchivalSlhDsa | Profile::CodeBasedHqc | Profile::ConservativeFrodo => {
            SlhVerifyingKey::<Sha2_256f>::try_from(bytes)
                .map(|_| ())
                .map_err(|_| invalid("invalid SLH-DSA public key"))
        }
    }
}

fn sign_detached(profile: Profile, msg: &[u8], sk_bytes: &[u8]) -> Result<Vec<u8>> {
    match profile {
        Profile::Standard => {
            let key = pqcrypto_mldsa::mldsa65::SecretKey::from_bytes(sk_bytes)
                .map_err(|_| invalid("invalid signing key"))?;
            Ok(pqcrypto_mldsa::mldsa65::detached_sign(msg, &key)
                .as_bytes()
                .to_vec())
        }
        Profile::Maximum => {
            let key = pqcrypto_mldsa::mldsa87::SecretKey::from_bytes(sk_bytes)
                .map_err(|_| invalid("invalid signing key"))?;
            Ok(pqcrypto_mldsa::mldsa87::detached_sign(msg, &key)
                .as_bytes()
                .to_vec())
        }
        Profile::HybridMaximum => {
            if sk_bytes.len() != 32 + pqcrypto_mldsa::mldsa87::secret_key_bytes() {
                return Err(invalid("invalid hybrid signing key"));
            }
            let ed_bytes: [u8; 32] = sk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid Ed25519 secret key"))?;
            let ed_sk = EdSigningKey::from_bytes(&ed_bytes);
            let ed_sig = ed_sk.sign(msg);
            let pq_sk = pqcrypto_mldsa::mldsa87::SecretKey::from_bytes(&sk_bytes[32..])
                .map_err(|_| invalid("invalid ML-DSA signing key"))?;
            let pq_sig = pqcrypto_mldsa::mldsa87::detached_sign(msg, &pq_sk);
            let mut out = Vec::with_capacity(64 + pq_sig.as_bytes().len());
            out.extend_from_slice(&ed_sig.to_bytes());
            out.extend_from_slice(pq_sig.as_bytes());
            Ok(out)
        }
        Profile::ArchivalSlhDsa | Profile::CodeBasedHqc | Profile::ConservativeFrodo => {
            let sk = SlhSigningKey::<Sha2_256f>::try_from(sk_bytes)
                .map_err(|_| invalid("invalid SLH-DSA signing key"))?;
            let mut rng = OsRng;
            let sig = sk.sign_with_rng(&mut rng, msg);
            Ok(sig.to_bytes().to_vec())
        }
    }
}

fn verify_detached(profile: Profile, msg: &[u8], sig_bytes: &[u8], pk_bytes: &[u8]) -> Result<()> {
    match profile {
        Profile::Standard => {
            let key = pqcrypto_mldsa::mldsa65::PublicKey::from_bytes(pk_bytes)
                .map_err(|_| invalid("invalid signing public key"))?;
            let sig = pqcrypto_mldsa::mldsa65::DetachedSignature::from_bytes(sig_bytes)
                .map_err(|_| invalid("invalid signature bytes"))?;
            pqcrypto_mldsa::mldsa65::verify_detached_signature(&sig, msg, &key)
                .map_err(|_| Error::Authentication)
        }
        Profile::Maximum => {
            let key = pqcrypto_mldsa::mldsa87::PublicKey::from_bytes(pk_bytes)
                .map_err(|_| invalid("invalid signing public key"))?;
            let sig = pqcrypto_mldsa::mldsa87::DetachedSignature::from_bytes(sig_bytes)
                .map_err(|_| invalid("invalid signature bytes"))?;
            pqcrypto_mldsa::mldsa87::verify_detached_signature(&sig, msg, &key)
                .map_err(|_| Error::Authentication)
        }
        Profile::HybridMaximum => {
            if pk_bytes.len() != 32 + pqcrypto_mldsa::mldsa87::public_key_bytes()
                || sig_bytes.len() != 64 + pqcrypto_mldsa::mldsa87::signature_bytes()
            {
                return Err(invalid("invalid hybrid signature or key length"));
            }
            let ed_pk_bytes: [u8; 32] = pk_bytes[..32]
                .try_into()
                .map_err(|_| invalid("invalid Ed25519 public key"))?;
            let ed_sig_bytes: [u8; 64] = sig_bytes[..64]
                .try_into()
                .map_err(|_| invalid("invalid Ed25519 signature"))?;
            let ed_pk = EdVerifyingKey::from_bytes(&ed_pk_bytes)
                .map_err(|_| invalid("invalid Ed25519 public key"))?;
            let ed_sig = ed25519_dalek::Signature::from_bytes(&ed_sig_bytes);
            ed_pk
                .verify_strict(msg, &ed_sig)
                .map_err(|_| Error::Authentication)?;
            let pq_pk = pqcrypto_mldsa::mldsa87::PublicKey::from_bytes(&pk_bytes[32..])
                .map_err(|_| invalid("invalid ML-DSA public key"))?;
            let pq_sig = pqcrypto_mldsa::mldsa87::DetachedSignature::from_bytes(&sig_bytes[64..])
                .map_err(|_| invalid("invalid ML-DSA signature"))?;
            pqcrypto_mldsa::mldsa87::verify_detached_signature(&pq_sig, msg, &pq_pk)
                .map_err(|_| Error::Authentication)
        }
        Profile::ArchivalSlhDsa | Profile::CodeBasedHqc | Profile::ConservativeFrodo => {
            let vk = SlhVerifyingKey::<Sha2_256f>::try_from(pk_bytes)
                .map_err(|_| invalid("invalid SLH-DSA public key"))?;
            let sig = SlhSignature::<Sha2_256f>::try_from(sig_bytes)
                .map_err(|_| invalid("invalid SLH-DSA signature bytes"))?;
            vk.verify(msg, &sig).map_err(|_| Error::Authentication)
        }
    }
}

pub fn generation_profiles() -> Vec<GenerationProfile> {
    [
        (
            Profile::ConservativeFrodo,
            "x25519_frodokem1344_slhdsa_sha2_256f",
            true,
        ),
        (
            Profile::CodeBasedHqc,
            "x25519_hqc256_slhdsa_sha2_256f",
            false,
        ),
        (
            Profile::HybridMaximum,
            "x25519_mlkem1024_ed25519_mldsa87",
            false,
        ),
        (
            Profile::ArchivalSlhDsa,
            "x25519_mlkem1024_slhdsa_sha2_256f",
            false,
        ),
        (Profile::Maximum, "mlkem1024_mldsa87", false),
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
struct RecipientEntryV2 {
    recipient: String,
    suite: String,
    kem_ciphertext: String,
    wrap_nonce: String,
    wrapped_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderV2 {
    kind: String,
    version: u32,
    suite: String,
    recipients: Vec<RecipientEntryV2>,
    nonce: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageV2 {
    header: HeaderV2,
    ciphertext: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamHeaderV2 {
    kind: String,
    version: u32,
    suite: String,
    chunk_size: usize,
    nonce_prefix: String,
    recipients: Vec<RecipientEntryV2>,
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
        kem_validate_public(profile, &k)?;
        sign_validate_public(profile, &s)?;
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
    let (kp, ks) = kem_keypair(profile);
    let (sp, ss) = sign_keypair(profile);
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
    if decode(&locked.ciphertext)?.len() > 128_000 {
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
    let profile = identity.public.profile()?;
    let pk_bytes = decode(&identity.public.kem)?;
    let (shared, ct) = kem_encapsulate(profile, &pk_bytes)?;
    let decapped = kem_decapsulate(profile, &ct, &identity.kem_secret, &pk_bytes)?;
    if shared.as_slice() != decapped.as_slice() {
        return Err(Error::Authentication);
    }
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
    let (shared, ct) = kem_encapsulate(profile, &decode(&public.kem)?)?;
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

fn wrap_aad(recipient: &str, suite: &str, kem_ciphertext: &[u8]) -> Vec<u8> {
    let mut aad = b"Azrem PQ wrap v2\0".to_vec();
    aad.extend_from_slice(recipient.as_bytes());
    aad.push(0);
    aad.extend_from_slice(suite.as_bytes());
    aad.push(0);
    aad.extend_from_slice(kem_ciphertext);
    aad
}

fn wrap_key_for_recipient(
    public: &PublicIdentity,
    cek: &[u8; 32],
) -> Result<RecipientEntryV2> {
    public.validate()?;
    let profile = public.profile()?;
    let (shared, ct) = kem_encapsulate(profile, &decode(&public.kem)?)?;
    let aad = wrap_aad(&public.fingerprint, &public.suite, &ct);
    let mut kek = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"Azrem PQ wrap v2"), &shared)
        .expand(&aad, kek.as_mut())
        .map_err(|_| invalid("key wrapping derivation failed"))?;
    let mut wrap_nonce = [0u8; 24];
    OsRng.fill_bytes(&mut wrap_nonce);
    let wrapped = XChaCha20Poly1305::new((&*kek).into())
        .encrypt(
            XNonce::from_slice(&wrap_nonce),
            Payload {
                msg: cek,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Authentication)?;
    Ok(RecipientEntryV2 {
        recipient: public.fingerprint.clone(),
        suite: public.suite.clone(),
        kem_ciphertext: B64.encode(ct),
        wrap_nonce: B64.encode(wrap_nonce),
        wrapped_key: B64.encode(wrapped),
    })
}

fn unwrap_cek(identity: &Identity, entries: &[RecipientEntryV2]) -> Result<Zeroizing<[u8; 32]>> {
    if entries.is_empty() || entries.len() > MAX_V2_RECIPIENTS {
        return Err(invalid("invalid PQ v2 recipient count"));
    }
    let profile = identity.public.profile()?;
    let entry = entries
        .iter()
        .find(|e| e.recipient == identity.public.fingerprint)
        .ok_or(Error::Authentication)?;
    if entry.suite != identity.public.suite {
        return Err(invalid("PQ recipient suite mismatch"));
    }
    let ct_bytes = decode(&entry.kem_ciphertext)?;
    let shared = kem_decapsulate(
        profile,
        &ct_bytes,
        &identity.kem_secret,
        &decode(&identity.public.kem)?,
    )?;
    let aad = wrap_aad(&entry.recipient, &entry.suite, &ct_bytes);
    let mut kek = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"Azrem PQ wrap v2"), &shared)
        .expand(&aad, kek.as_mut())
        .map_err(|_| invalid("key unwrapping derivation failed"))?;
    let raw = Zeroizing::new(
        XChaCha20Poly1305::new((&*kek).into())
            .decrypt(
                XNonce::from_slice(&fixed::<24>(&entry.wrap_nonce)?),
                Payload {
                    msg: &decode(&entry.wrapped_key)?,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Authentication)?,
    );
    let cek: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| Error::Authentication)?;
    Ok(Zeroizing::new(cek))
}

fn unique_recipients<'a>(recipients: &[&'a PublicIdentity]) -> Result<Vec<&'a PublicIdentity>> {
    if recipients.is_empty() || recipients.len() > MAX_V2_RECIPIENTS {
        return Err(invalid("PQ v2 requires between 1 and 64 recipients"));
    }
    let mut seen = BTreeSet::new();
    let mut unique = Vec::with_capacity(recipients.len());
    for &public in recipients {
        public.validate()?;
        if seen.insert(public.fingerprint.as_str()) {
            unique.push(public);
        }
    }
    Ok(unique)
}

pub fn encrypt_many(recipients: &[&PublicIdentity], plaintext: &[u8]) -> Result<String> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let recipients = unique_recipients(recipients)?;
    let mut cek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(cek.as_mut());
    let mut entries = Vec::with_capacity(recipients.len());
    for public in recipients {
        entries.push(wrap_key_for_recipient(public, &cek)?);
    }
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let header = HeaderV2 {
        kind: "azrem-pq-message".into(),
        version: 2,
        suite: MESSAGE_V2_SUITE.into(),
        recipients: entries,
        nonce: B64.encode(nonce),
    };
    let aad = serde_json::to_vec(&header)?;
    let ct = XChaCha20Poly1305::new((&*cek).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Authentication)?;
    Ok(serde_json::to_string_pretty(&MessageV2 {
        header,
        ciphertext: B64.encode(ct),
    })?)
}

pub fn decrypt(identity: &Identity, text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let raw: serde_json::Value = parse(text)?;
    let version = raw["header"]["version"].as_u64();
    if version == Some(2) {
        let message: MessageV2 = serde_json::from_value(raw)?;
        let h = &message.header;
        if h.kind != "azrem-pq-message" || h.version != 2 || h.suite != MESSAGE_V2_SUITE {
            return Err(invalid("unsupported PQ v2 message"));
        }
        let cek = unwrap_cek(identity, &h.recipients)?;
        let aad = serde_json::to_vec(h)?;
        let plaintext = Zeroizing::new(
            XChaCha20Poly1305::new((&*cek).into())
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
        return Ok(plaintext);
    }
    let message: Message = serde_json::from_value(raw)?;
    let h = &message.header;
    let profile = identity.public.profile()?;
    if h.kind != "azrem-pq-message" || h.version != 1 || h.suite != profile.message_suite() {
        return Err(invalid("unsupported PQ message"));
    }
    if h.recipient != identity.public.fingerprint {
        return Err(Error::Authentication);
    }
    let shared = kem_decapsulate(
        profile,
        &decode(&h.kem_ciphertext)?,
        &identity.kem_secret,
        &decode(&identity.public.kem)?,
    )?;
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

fn stream_chunk_nonce(prefix: &[u8; 15], index: u64, is_final: bool) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..15].copy_from_slice(prefix);
    nonce[15..23].copy_from_slice(&index.to_be_bytes());
    nonce[23] = u8::from(is_final);
    nonce
}

fn stream_chunk_aad(header_hash: &[u8; 32], index: u64, is_final: bool) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[..32].copy_from_slice(header_hash);
    aad[32..40].copy_from_slice(&index.to_be_bytes());
    aad[40] = u8::from(is_final);
    aad
}

fn read_chunk(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

pub fn encrypt_file_stream(
    recipients: &[&PublicIdentity],
    source: &Path,
    destination: &Path,
    control: &Control,
    progress: impl Fn(Progress),
) -> Result<()> {
    control.check()?;
    let meta = source.metadata()?;
    if !meta.is_file() {
        return Err(invalid("source must be a regular file"));
    }
    let total_bytes = meta.len();
    let recipients = unique_recipients(recipients)?;
    let mut cek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(cek.as_mut());
    let mut entries = Vec::with_capacity(recipients.len());
    for public in recipients {
        entries.push(wrap_key_for_recipient(public, &cek)?);
    }
    let mut nonce_prefix = [0u8; 15];
    OsRng.fill_bytes(&mut nonce_prefix);
    let header = StreamHeaderV2 {
        kind: "azrem-pq-stream".into(),
        version: 2,
        suite: STREAM_V2_SUITE.into(),
        chunk_size: STREAM_CHUNK_SIZE,
        nonce_prefix: B64.encode(nonce_prefix),
        recipients: entries,
    };
    let header_bytes = serde_json::to_vec(&header)?;
    if header_bytes.len() > MAX_STREAM_HEADER {
        return Err(Error::TooLarge);
    }
    let header_hash: [u8; 32] = Sha256::digest(&header_bytes).into();
    let cipher = XChaCha20Poly1305::new((&*cek).into());

    let mut stage = control.temporary(destination)?;
    let mut reader = BufReader::new(File::open(source)?);
    let mut writer = BufWriter::new(stage.as_file_mut());
    writer.write_all(STREAM_V2_MAGIC)?;
    writer.write_all(&(header_bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&header_bytes)?;

    let mut input_bytes = 0u64;
    let mut output_bytes = (STREAM_V2_MAGIC.len() + 4 + header_bytes.len()) as u64;
    let mut chunk_index = 0u64;
    let mut current = vec![0u8; STREAM_CHUNK_SIZE];
    let mut next = vec![0u8; STREAM_CHUNK_SIZE];
    let mut current_len = read_chunk(&mut reader, &mut current)?;

    loop {
        control.check()?;
        let next_len = if current_len == STREAM_CHUNK_SIZE {
            read_chunk(&mut reader, &mut next)?
        } else {
            0
        };
        let is_final = next_len == 0;
        let nonce = stream_chunk_nonce(&nonce_prefix, chunk_index, is_final);
        let aad = stream_chunk_aad(&header_hash, chunk_index, is_final);
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &current[..current_len],
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Authentication)?;
        writer.write_all(&(ct.len() as u32).to_be_bytes())?;
        writer.write_all(&ct)?;
        input_bytes += current_len as u64;
        output_bytes += (4 + ct.len()) as u64;
        progress(Progress {
            input_bytes,
            total_bytes,
            output_bytes,
            phase: Phase::Processing,
        });
        if is_final {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(Error::TooLarge)?;
    }
    writer.flush()?;
    drop(writer);
    control.check()?;
    control.publish(stage, destination)
}

pub fn decrypt_file_stream(
    identity: &Identity,
    source: &Path,
    destination: &Path,
    control: &Control,
    progress: impl Fn(Progress),
) -> Result<()> {
    control.check()?;
    let meta = source.metadata()?;
    if !meta.is_file() {
        return Err(invalid("source must be a regular file"));
    }
    let total_bytes = meta.len();
    let mut reader = BufReader::new(File::open(source)?);
    let mut magic = [0u8; 8];
    let magic_len = read_chunk(&mut reader, &mut magic)?;
    if magic_len < 8 || &magic != STREAM_V2_MAGIC {
        // Fallback: legacy PQ v1 or JSON PQ v2 file (bounded to MAX_DOCUMENT)
        drop(reader);
        let raw = Zeroizing::new(crate::read_limited(source, MAX_DOCUMENT)?);
        let text = std::str::from_utf8(&raw).map_err(|_| invalid("UTF-8 PQ document required"))?;
        let plaintext = decrypt(identity, text)?;
        control.check()?;
        let mut stage = control.temporary(destination)?;
        stage.as_file_mut().write_all(&plaintext)?;
        progress(Progress {
            input_bytes: total_bytes,
            total_bytes,
            output_bytes: plaintext.len() as u64,
            phase: Phase::Processing,
        });
        return control.publish(stage, destination);
    }

    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|_| invalid("truncated PQ v2 stream header"))?;
    let header_len = u32::from_be_bytes(len_buf) as usize;
    if header_len == 0 || header_len > MAX_STREAM_HEADER {
        return Err(invalid("invalid PQ v2 stream header length"));
    }
    let mut header_bytes = vec![0u8; header_len];
    reader
        .read_exact(&mut header_bytes)
        .map_err(|_| invalid("truncated PQ v2 stream header"))?;
    let header: StreamHeaderV2 = serde_json::from_slice(&header_bytes)?;
    if header.kind != "azrem-pq-stream"
        || header.version != 2
        || header.suite != STREAM_V2_SUITE
        || header.chunk_size == 0
        || header.chunk_size > 1024 * 1024
    {
        return Err(invalid("unsupported PQ v2 stream header"));
    }
    let nonce_prefix = fixed::<15>(&header.nonce_prefix)?;
    let cek = unwrap_cek(identity, &header.recipients)?;
    let header_hash: [u8; 32] = Sha256::digest(&header_bytes).into();
    let cipher = XChaCha20Poly1305::new((&*cek).into());

    let mut stage = control.temporary(destination)?;
    let mut writer = BufWriter::new(stage.as_file_mut());
    let mut input_bytes = (8 + 4 + header_len) as u64;
    let mut output_bytes = 0u64;
    let mut chunk_index = 0u64;
    let max_ct = header.chunk_size + 16;

    let mut pending_byte: Option<u8> = None;
    loop {
        control.check()?;
        let mut clen_buf = [0u8; 4];
        if let Some(first) = pending_byte.take() {
            clen_buf[0] = first;
            if read_chunk(&mut reader, &mut clen_buf[1..])? != 3 {
                return Err(Error::Authentication);
            }
        } else if read_chunk(&mut reader, &mut clen_buf)? != 4 {
            return Err(Error::Authentication);
        }
        let ct_len = u32::from_be_bytes(clen_buf) as usize;
        if ct_len < 16 || ct_len > max_ct {
            return Err(Error::Authentication);
        }
        let mut ct = vec![0u8; ct_len];
        reader
            .read_exact(&mut ct)
            .map_err(|_| Error::Authentication)?;
        input_bytes += (4 + ct_len) as u64;

        let mut peek = [0u8; 1];
        let has_more = reader.read(&mut peek)? > 0;
        let is_final = !has_more;
        let nonce = stream_chunk_nonce(&nonce_prefix, chunk_index, is_final);
        let aad = stream_chunk_aad(&header_hash, chunk_index, is_final);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload { msg: &ct, aad: &aad },
                )
                .map_err(|_| Error::Authentication)?,
        );
        writer.write_all(&plaintext)?;
        output_bytes += plaintext.len() as u64;
        progress(Progress {
            input_bytes,
            total_bytes,
            output_bytes,
            phase: Phase::Processing,
        });
        if is_final {
            break;
        }
        pending_byte = Some(peek[0]);
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(Error::TooLarge)?;
    }
    writer.flush()?;
    drop(writer);
    control.check()?;
    control.publish(stage, destination)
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
    let signature = sign_detached(
        profile,
        &signature_input(&identity.public.fingerprint, message),
        &identity.signing_secret,
    )?;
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
    verify_detached(
        profile,
        &signature_input(&public.fingerprint, message),
        &decode(&signature.signature)?,
        &decode(&public.signing)?,
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SymmetricHeader {
    kind: String,
    version: u32,
    suite: String,
    salt: String,
    nonce: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SymmetricMessage {
    header: SymmetricHeader,
    ciphertext: String,
}

pub fn is_symmetric_document(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .is_some_and(|v| v["header"]["kind"].as_str() == Some("azrem-pq-symmetric"))
}

pub fn encrypt_symmetric(plaintext: &[u8], password: &str) -> Result<String> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    if password.chars().count() < 12 {
        return Err(invalid("passphrase must contain at least 12 characters"));
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = password_key(password, &salt)?;
    let header = SymmetricHeader {
        kind: "azrem-pq-symmetric".into(),
        version: 1,
        suite: VAULT_SUITE.into(),
        salt: B64.encode(salt),
        nonce: B64.encode(nonce),
    };
    let aad = serde_json::to_vec(&header)?;
    let ct = XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Authentication)?;
    Ok(serde_json::to_string_pretty(&SymmetricMessage {
        header,
        ciphertext: B64.encode(ct),
    })?)
}

pub fn decrypt_symmetric(text: &str, password: &str) -> Result<Zeroizing<Vec<u8>>> {
    let msg: SymmetricMessage = parse(text)?;
    let h = &msg.header;
    if h.kind != "azrem-pq-symmetric" || h.version != 1 || h.suite != VAULT_SUITE {
        return Err(invalid("unsupported PQ symmetric document"));
    }
    let salt = fixed::<16>(&h.salt)?;
    let nonce = fixed::<24>(&h.nonce)?;
    let key = password_key(password, &salt)?;
    let aad = serde_json::to_vec(h)?;
    let plaintext = Zeroizing::new(
        XChaCha20Poly1305::new((&*key).into())
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &decode(&msg.ciphertext)?,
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
                Profile::Maximum => Profile::HybridMaximum,
                Profile::HybridMaximum => Profile::ArchivalSlhDsa,
                Profile::ArchivalSlhDsa => Profile::CodeBasedHqc,
                Profile::CodeBasedHqc => Profile::ConservativeFrodo,
                Profile::ConservativeFrodo => Profile::Standard,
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

    #[test]
    fn v2_multi_recipient_message_supports_mixed_suites_and_binds_header() {
        let alice = generate_with_profile("Alice", Profile::Maximum).unwrap();
        let bob = generate_with_profile("Bob", Profile::Standard).unwrap();
        let mallory = generate("Mallory").unwrap();
        let payload = b"multi-recipient PQ v2 \0\xff secret";
        let encrypted = encrypt_many(&[&alice.public, &bob.public, &alice.public], payload).unwrap();
        assert_eq!(decrypt(&alice, &encrypted).unwrap().as_slice(), payload);
        assert_eq!(decrypt(&bob, &encrypted).unwrap().as_slice(), payload);
        assert!(decrypt(&mallory, &encrypted).is_err());

        // Removing a recipient from the authenticated header breaks AEAD authentication.
        let mut tampered: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
        tampered["header"]["recipients"].as_array_mut().unwrap().pop();
        assert!(decrypt(&alice, &tampered.to_string()).is_err());
    }

    #[test]
    fn v2_stream_handles_empty_and_multi_chunk_files_and_rejects_truncation_or_trailing_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let alice = generate_with_profile("Alice", Profile::Maximum).unwrap();
        let bob = generate_with_profile("Bob", Profile::Standard).unwrap();
        let mallory = generate("Mallory").unwrap();

        // 1. Empty 0-byte file roundtrip
        let empty_src = dir.path().join("empty.bin");
        let empty_enc = dir.path().join("empty.azpq2");
        let empty_dec = dir.path().join("empty.out");
        std::fs::write(&empty_src, b"").unwrap();
        encrypt_file_stream(
            &[&alice.public, &bob.public],
            &empty_src,
            &empty_enc,
            &Control::default(),
            |_| {},
        )
        .unwrap();
        decrypt_file_stream(&bob, &empty_enc, &empty_dec, &Control::default(), |_| {}).unwrap();
        assert_eq!(std::fs::read(&empty_dec).unwrap(), b"");

        // 2. Multi-chunk file (> 3 chunks = 210 KiB)
        let src = dir.path().join("big.bin");
        let enc = dir.path().join("big.azpq2");
        let dec_alice = dir.path().join("big.alice");
        let dec_bob = dir.path().join("big.bob");
        let original: Vec<u8> = (0..(STREAM_CHUNK_SIZE * 3 + 1337))
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        std::fs::write(&src, &original).unwrap();
        encrypt_file_stream(
            &[&alice.public, &bob.public],
            &src,
            &enc,
            &Control::default(),
            |_| {},
        )
        .unwrap();
        decrypt_file_stream(&alice, &enc, &dec_alice, &Control::default(), |_| {}).unwrap();
        decrypt_file_stream(&bob, &enc, &dec_bob, &Control::default(), |_| {}).unwrap();
        assert_eq!(std::fs::read(&dec_alice).unwrap(), original);
        assert_eq!(std::fs::read(&dec_bob).unwrap(), original);

        // Unauthorized recipient cannot decrypt and never publishes destination
        let dec_mallory = dir.path().join("big.mallory");
        assert!(
            decrypt_file_stream(&mallory, &enc, &dec_mallory, &Control::default(), |_| {}).is_err()
        );
        assert!(!dec_mallory.exists());

        // Truncated stream (missing final chunk) is rejected and never publishes
        let raw_enc = std::fs::read(&enc).unwrap();
        let trunc = dir.path().join("trunc.azpq2");
        let trunc_out = dir.path().join("trunc.out");
        std::fs::write(&trunc, &raw_enc[..raw_enc.len() - 40]).unwrap();
        assert!(
            decrypt_file_stream(&alice, &trunc, &trunc_out, &Control::default(), |_| {}).is_err()
        );
        assert!(!trunc_out.exists());

        // Trailing bytes appended after final chunk are rejected
        let trailing = dir.path().join("trailing.azpq2");
        let trailing_out = dir.path().join("trailing.out");
        let mut with_extra = raw_enc.clone();
        with_extra.extend_from_slice(b"extra");
        std::fs::write(&trailing, &with_extra).unwrap();
        assert!(
            decrypt_file_stream(&alice, &trailing, &trailing_out, &Control::default(), |_| {})
                .is_err()
        );
        assert!(!trailing_out.exists());

        // Legacy v1 JSON file still decrypts through decrypt_file_stream
        let legacy_enc = dir.path().join("legacy.azpq1");
        let legacy_out = dir.path().join("legacy.out");
        std::fs::write(&legacy_enc, encrypt(&alice.public, b"legacy v1").unwrap()).unwrap();
        decrypt_file_stream(&alice, &legacy_enc, &legacy_out, &Control::default(), |_| {})
            .unwrap();
        assert_eq!(std::fs::read(&legacy_out).unwrap(), b"legacy v1");
    }

    #[test]
    fn hybrid_x25519_mlkem1024_and_ed25519_mldsa87_roundtrip_and_dual_tamper_resistance() {
        let hybrid = generate_with_profile("Hybrid Alice", Profile::HybridMaximum).unwrap();
        let pure_pq = generate_with_profile("Pure PQ Bob", Profile::Maximum).unwrap();

        assert_eq!(decode(&hybrid.public.kem).unwrap().len(), 32 + 1568);
        assert_eq!(decode(&hybrid.public.signing).unwrap().len(), 32 + 2592);

        // Seal & unlock hybrid vault
        let locked = seal(&hybrid, "hybrid-strong-passphrase").unwrap();
        let unlocked = unlock(&locked, "hybrid-strong-passphrase").unwrap();

        // v1 single-recipient hybrid encrypt/decrypt
        let ct_v1 = encrypt(&hybrid.public, b"hybrid v1 secret").unwrap();
        assert_eq!(decrypt(&unlocked, &ct_v1).unwrap().as_slice(), b"hybrid v1 secret");

        // v2 multi-recipient mixing Hybrid + pure ML-KEM-1024 in the SAME ciphertext
        let ct_v2 = encrypt_many(&[&hybrid.public, &pure_pq.public], b"mixed recipients").unwrap();
        assert_eq!(decrypt(&unlocked, &ct_v2).unwrap().as_slice(), b"mixed recipients");
        assert_eq!(decrypt(&pure_pq, &ct_v2).unwrap().as_slice(), b"mixed recipients");

        // Tampering with ONLY the X25519 ephemeral key half of KEM ciphertext fails decryption
        let mut msg_x: Message = serde_json::from_str(&ct_v1).unwrap();
        let mut kem_ct = decode(&msg_x.header.kem_ciphertext).unwrap();
        kem_ct[0] ^= 0x01;
        msg_x.header.kem_ciphertext = B64.encode(&kem_ct);
        assert!(decrypt(&unlocked, &serde_json::to_string(&msg_x).unwrap()).is_err());

        // Tampering with ONLY the ML-KEM-1024 half of KEM ciphertext fails decryption
        let mut msg_pq: Message = serde_json::from_str(&ct_v1).unwrap();
        let mut kem_ct2 = decode(&msg_pq.header.kem_ciphertext).unwrap();
        kem_ct2[40] ^= 0x01;
        msg_pq.header.kem_ciphertext = B64.encode(&kem_ct2);
        assert!(decrypt(&unlocked, &serde_json::to_string(&msg_pq).unwrap()).is_err());

        // Hybrid Ed25519+ML-DSA-87 sign & verify
        let sig_json = sign(&unlocked, b"signed hybrid message").unwrap();
        verify(&hybrid.public, b"signed hybrid message", &sig_json).unwrap();

        // Tampering with ONLY the Ed25519 half of signature MUST fail
        let mut sig_ed: Signature = serde_json::from_str(&sig_json).unwrap();
        let mut raw_sig = decode(&sig_ed.signature).unwrap();
        raw_sig[5] ^= 0x80;
        sig_ed.signature = B64.encode(&raw_sig);
        assert!(verify(&hybrid.public, b"signed hybrid message", &serde_json::to_string(&sig_ed).unwrap()).is_err());

        // Tampering with ONLY the ML-DSA-87 half of signature MUST fail
        let mut sig_mldsa: Signature = serde_json::from_str(&sig_json).unwrap();
        let mut raw_sig2 = decode(&sig_mldsa.signature).unwrap();
        raw_sig2[100] ^= 0x80;
        sig_mldsa.signature = B64.encode(&raw_sig2);
        assert!(verify(&hybrid.public, b"signed hybrid message", &serde_json::to_string(&sig_mldsa).unwrap()).is_err());
    }

    #[test]
    fn slh_dsa_fips205_archival_profile_roundtrip_and_tamper_rejection() {
        let archival = generate_with_profile("Archival SLH-DSA", Profile::ArchivalSlhDsa).unwrap();
        assert_eq!(decode(&archival.public.kem).unwrap().len(), 32 + 1568);
        assert_eq!(decode(&archival.public.signing).unwrap().len(), 64);

        let locked = seal(&archival, "slh-dsa-strong-passphrase").unwrap();
        let unlocked = unlock(&locked, "slh-dsa-strong-passphrase").unwrap();

        let ct = encrypt_many(&[&archival.public], b"long-term archival payload").unwrap();
        assert_eq!(
            decrypt(&unlocked, &ct).unwrap().as_slice(),
            b"long-term archival payload"
        );

        let sig_json = sign(&unlocked, b"FIPS 205 hash-based signature").unwrap();
        verify(&archival.public, b"FIPS 205 hash-based signature", &sig_json).unwrap();
        assert!(verify(&archival.public, b"tampered message", &sig_json).is_err());
    }

    #[test]
    fn code_based_x25519_hqc256_slhdsa_zero_lattice_profile_roundtrip_and_tamper_rejection() {
        let hqc = generate_with_profile("Code-Based HQC", Profile::CodeBasedHqc).unwrap();
        assert_eq!(
            decode(&hqc.public.kem).unwrap().len(),
            32 + pqcrypto_hqc::hqc256::public_key_bytes()
        );
        assert_eq!(decode(&hqc.public.signing).unwrap().len(), 64);

        let locked = seal(&hqc, "hqc-code-based-passphrase").unwrap();
        let unlocked = unlock(&locked, "hqc-code-based-passphrase").unwrap();

        let ct_v1 = encrypt(&hqc.public, b"zero-lattice secret").unwrap();
        assert_eq!(
            decrypt(&unlocked, &ct_v1).unwrap().as_slice(),
            b"zero-lattice secret"
        );

        // Tamper HQC ciphertext half -> must fail
        let mut tampered: Message = serde_json::from_str(&ct_v1).unwrap();
        let mut kem_ct = decode(&tampered.header.kem_ciphertext).unwrap();
        kem_ct[60] ^= 0x01;
        tampered.header.kem_ciphertext = B64.encode(&kem_ct);
        assert!(decrypt(&unlocked, &serde_json::to_string(&tampered).unwrap()).is_err());

        // Mixed v2 multi-recipient: HQC-256 + ML-KEM-1024 in the SAME message
        let mlkem = generate_with_profile("ML-KEM", Profile::Maximum).unwrap();
        let ct_v2 = encrypt_many(&[&hqc.public, &mlkem.public], b"diverse crypto").unwrap();
        assert_eq!(decrypt(&unlocked, &ct_v2).unwrap().as_slice(), b"diverse crypto");
        assert_eq!(decrypt(&mlkem, &ct_v2).unwrap().as_slice(), b"diverse crypto");

        let sig = sign(&unlocked, b"zero-lattice signed").unwrap();
        verify(&hqc.public, b"zero-lattice signed", &sig).unwrap();
    }

    #[test]
    fn frodokem1344_shake_default_profile_roundtrip_and_tamper_rejection() {
        let frodo = generate("Default FrodoKEM").unwrap();
        assert_eq!(
            frodo.public.suite,
            "X25519+FrodoKEM-1344-SHAKE/SLH-DSA-SHA2-256f"
        );
        assert_eq!(
            decode(&frodo.public.kem).unwrap().len(),
            32 + pqcrypto_frodo::frodokem1344shake::public_key_bytes()
        );
        assert_eq!(decode(&frodo.public.signing).unwrap().len(), 64);

        let locked = seal(&frodo, "frodo-strong-passphrase-1344").unwrap();
        let unlocked = unlock(&locked, "frodo-strong-passphrase-1344").unwrap();

        let ct_v1 = encrypt(&frodo.public, b"unstructured lattice secret").unwrap();
        assert_eq!(
            decrypt(&unlocked, &ct_v1).unwrap().as_slice(),
            b"unstructured lattice secret"
        );

        // Tamper FrodoKEM ciphertext half -> implicit rejection -> AEAD auth failure
        let mut tampered: Message = serde_json::from_str(&ct_v1).unwrap();
        let mut kem_ct = decode(&tampered.header.kem_ciphertext).unwrap();
        kem_ct[100] ^= 0x01;
        tampered.header.kem_ciphertext = B64.encode(&kem_ct);
        assert!(decrypt(&unlocked, &serde_json::to_string(&tampered).unwrap()).is_err());

        // Mixed v2 multi-recipient: FrodoKEM-1344 + HQC-256 in the same message
        let hqc = generate_with_profile("HQC", Profile::CodeBasedHqc).unwrap();
        let ct_v2 = encrypt_many(&[&frodo.public, &hqc.public], b"no structured lattices").unwrap();
        assert_eq!(decrypt(&unlocked, &ct_v2).unwrap().as_slice(), b"no structured lattices");
        assert_eq!(decrypt(&hqc, &ct_v2).unwrap().as_slice(), b"no structured lattices");

        let sig = sign(&unlocked, b"frodo+slhdsa signed").unwrap();
        verify(&frodo.public, b"frodo+slhdsa signed", &sig).unwrap();
    }

    #[test]
    fn symmetric_passphrase_roundtrip_and_tamper_rejection() {
        assert!(encrypt_symmetric(b"secret", "short").is_err());
        let enc = encrypt_symmetric(b"quantum-safe passphrase secret", "strong-passphrase-2026").unwrap();
        assert!(is_symmetric_document(&enc));
        assert_eq!(
            decrypt_symmetric(&enc, "strong-passphrase-2026").unwrap().as_slice(),
            b"quantum-safe passphrase secret"
        );
        assert!(decrypt_symmetric(&enc, "wrong-passphrase-2026").is_err());
        let mut tampered: SymmetricMessage = serde_json::from_str(&enc).unwrap();
        tampered.header.salt = B64.encode([9u8; 16]);
        assert!(decrypt_symmetric(&serde_json::to_string(&tampered).unwrap(), "strong-passphrase-2026").is_err());
    }
}
