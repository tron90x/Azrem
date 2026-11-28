use crate::{Error, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

pub const MAX_SECRET_BYTES: usize = 64 * 1024;
pub const MAX_SHARES: u8 = 16;

fn invalid(message: &str) -> Error {
    Error::Invalid(message.into())
}

/// Constant-time multiplication in GF(2^8) with AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & mask;
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & hi);
        b >>= 1;
    }
    acc
}

/// Constant-time multiplicative inverse in GF(2^8) via a^254 (Fermat's little theorem).
fn gf_inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(invalid("division by zero in GF(256)"));
    }
    // 254 = 0b11111110 = 2 + 4 + 8 + 16 + 32 + 64 + 128
    let mut base = a;
    let mut result = 1u8;
    for bit in 0..8 {
        if ((254u8 >> bit) & 1) == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
    }
    Ok(result)
}

fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut y = 0u8;
    for &c in coeffs.iter().rev() {
        y = gf_mul(y, x) ^ c;
    }
    y
}

fn lagrange_at_zero(points: &[(u8, u8)]) -> Result<u8> {
    let mut secret = 0u8;
    for (i, &(xi, yi)) in points.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, &(xj, _)) in points.iter().enumerate() {
            if i == j {
                continue;
            }
            // In GF(2^8), -xj == xj and xi - xj == xi ^ xj
            num = gf_mul(num, xj);
            den = gf_mul(den, xi ^ xj);
        }
        let basis = gf_mul(num, gf_inv(den)?);
        secret ^= gf_mul(yi, basis);
    }
    Ok(secret)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareDocument {
    pub kind: String,
    pub version: u32,
    pub set_id: String,
    pub index: u8,
    pub threshold: u8,
    pub total: u8,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    pub share: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Serialize)]
pub struct SplitResult {
    pub set_id: String,
    pub threshold: u8,
    pub total: u8,
    pub label: String,
    pub shares: Vec<String>,
}

#[derive(Debug)]
pub struct CombineResult {
    pub set_id: String,
    pub label: String,
    pub threshold: u8,
    pub total: u8,
    pub used_indices: Vec<u8>,
    pub secret: Zeroizing<Vec<u8>>,
}

fn share_aad(set_id: &str, threshold: u8, total: u8, label: &str) -> Vec<u8> {
    let mut aad = b"Azrem SSSS v1\0".to_vec();
    aad.extend_from_slice(set_id.as_bytes());
    aad.push(0);
    aad.push(threshold);
    aad.push(total);
    aad.push(0);
    aad.extend_from_slice(label.as_bytes());
    aad
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn split(secret: &[u8], threshold: u8, total: u8, label: &str) -> Result<SplitResult> {
    if secret.is_empty() || secret.len() > MAX_SECRET_BYTES {
        return Err(invalid("secret must be between 1 byte and 64 KiB"));
    }
    if threshold < 2 || total < threshold || total > MAX_SHARES {
        return Err(invalid(
            "Shamir parameters must satisfy 2 <= threshold <= total <= 16",
        ));
    }
    let label = label.trim();
    if label.chars().count() > 120 || label.chars().any(char::is_control) {
        return Err(invalid("invalid share label"));
    }

    let mut set_id_bytes = [0u8; 16];
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut set_id_bytes);
    OsRng.fill_bytes(key.as_mut());
    OsRng.fill_bytes(&mut nonce);

    let set_id = hex_encode(&set_id_bytes);
    let aad = share_aad(&set_id, threshold, total, label);
    let ciphertext = XChaCha20Poly1305::new((&*key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Authentication)?;

    let mut raw_shares: Vec<Zeroizing<[u8; 32]>> = (0..total)
        .map(|_| Zeroizing::new([0u8; 32]))
        .collect();
    let mut coeffs = Zeroizing::new(vec![0u8; threshold as usize]);
    for byte_idx in 0..32 {
        coeffs[0] = key[byte_idx];
        OsRng.fill_bytes(&mut coeffs[1..]);
        for (i, share_buf) in raw_shares.iter_mut().enumerate() {
            let x = (i as u8) + 1;
            share_buf[byte_idx] = eval_poly(&coeffs, x);
        }
    }

    let nonce_b64 = B64.encode(nonce);
    let ct_b64 = B64.encode(ciphertext);
    let mut shares = Vec::with_capacity(total as usize);
    for (i, share_buf) in raw_shares.iter().enumerate() {
        let doc = ShareDocument {
            kind: "azrem-shamir-share".into(),
            version: 1,
            set_id: set_id.clone(),
            index: (i as u8) + 1,
            threshold,
            total,
            label: label.to_owned(),
            share: B64.encode(share_buf.as_slice()),
            nonce: nonce_b64.clone(),
            ciphertext: ct_b64.clone(),
        };
        shares.push(serde_json::to_string(&doc)?);
    }

    Ok(SplitResult {
        set_id,
        threshold,
        total,
        label: label.to_owned(),
        shares,
    })
}

pub fn combine(shares: &[String]) -> Result<CombineResult> {
    if shares.len() < 2 || shares.len() > MAX_SHARES as usize {
        return Err(invalid("provide between 2 and 16 Shamir shares"));
    }
    let mut docs = Vec::with_capacity(shares.len());
    let mut seen_indices = BTreeSet::new();
    for raw in shares {
        if raw.len() > 256 * 1024 {
            return Err(Error::TooLarge);
        }
        let doc: ShareDocument = serde_json::from_str(raw.trim())?;
        if doc.kind != "azrem-shamir-share"
            || doc.version != 1
            || doc.threshold < 2
            || doc.total < doc.threshold
            || doc.total > MAX_SHARES
            || doc.index == 0
            || doc.index > doc.total
        {
            return Err(invalid("invalid Shamir share document"));
        }
        if !seen_indices.insert(doc.index) {
            return Err(invalid("duplicate Shamir share index"));
        }
        docs.push(doc);
    }

    let first = &docs[0];
    if docs.len() < first.threshold as usize {
        return Err(invalid(&format!(
            "at least {} distinct shares are required (got {})",
            first.threshold,
            docs.len()
        )));
    }
    for doc in &docs[1..] {
        if doc.set_id != first.set_id
            || doc.threshold != first.threshold
            || doc.total != first.total
            || doc.label != first.label
            || doc.nonce != first.nonce
            || doc.ciphertext != first.ciphertext
        {
            return Err(invalid("Shamir shares do not belong to the same set"));
        }
    }

    let mut decoded_shares: Vec<(u8, Zeroizing<[u8; 32]>)> = Vec::with_capacity(docs.len());
    for doc in &docs[..first.threshold as usize] {
        let bytes = B64
            .decode(&doc.share)
            .map_err(|_| invalid("invalid share base64"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| invalid("invalid share length"))?;
        decoded_shares.push((doc.index, Zeroizing::new(arr)));
    }

    let mut key = Zeroizing::new([0u8; 32]);
    let mut points = Vec::with_capacity(decoded_shares.len());
    for byte_idx in 0..32 {
        points.clear();
        for (x, buf) in &decoded_shares {
            points.push((*x, buf[byte_idx]));
        }
        key[byte_idx] = lagrange_at_zero(&points)?;
    }

    let nonce_vec = B64
        .decode(&first.nonce)
        .map_err(|_| invalid("invalid nonce base64"))?;
    let nonce: [u8; 24] = nonce_vec
        .try_into()
        .map_err(|_| invalid("invalid nonce length"))?;
    let ct = B64
        .decode(&first.ciphertext)
        .map_err(|_| invalid("invalid ciphertext base64"))?;
    let aad = share_aad(&first.set_id, first.threshold, first.total, &first.label);
    let secret = Zeroizing::new(
        XChaCha20Poly1305::new((&*key).into())
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Authentication)?,
    );

    Ok(CombineResult {
        set_id: first.set_id.clone(),
        label: first.label.clone(),
        threshold: first.threshold,
        total: first.total,
        used_indices: decoded_shares.iter().map(|(x, _)| *x).collect(),
        secret,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_inverses_are_exact_for_all_nonzero_elements() {
        assert!(gf_inv(0).is_err());
        for a in 1u8..=255 {
            let inv = gf_inv(a).unwrap();
            assert_eq!(gf_mul(a, inv), 1, "failed for {a}");
        }
    }

    #[test]
    fn split_and_combine_roundtrip_any_threshold_subset_and_reject_tampering() {
        let secret = b"azrem-master-recovery-key-2026-\x00\xff-kab";
        let result = split(secret, 3, 5, "Coffre principal").unwrap();
        assert_eq!(result.shares.len(), 5);

        // Any 3 distinct shares recover the exact secret
        for subset in [[0, 1, 2], [0, 2, 4], [1, 3, 4], [2, 3, 4]] {
            let picked: Vec<String> = subset.iter().map(|&i| result.shares[i].clone()).collect();
            let combined = combine(&picked).unwrap();
            assert_eq!(combined.secret.as_slice(), secret);
            assert_eq!(combined.label, "Coffre principal");
            assert_eq!(combined.used_indices.len(), 3);
        }

        // Fewer than threshold fails
        assert!(combine(&result.shares[..2]).is_err());

        // Duplicate index fails
        assert!(combine(&[
            result.shares[0].clone(),
            result.shares[0].clone(),
            result.shares[1].clone(),
        ])
        .is_err());

        // Tampered share byte fails AEAD authentication
        let mut tampered: ShareDocument = serde_json::from_str(&result.shares[0]).unwrap();
        let mut raw = B64.decode(&tampered.share).unwrap();
        raw[0] ^= 0x01;
        tampered.share = B64.encode(raw);
        assert!(matches!(
            combine(&[
                serde_json::to_string(&tampered).unwrap(),
                result.shares[1].clone(),
                result.shares[2].clone(),
            ]),
            Err(Error::Authentication)
        ));

        // Mixed shares from two different sets fail
        let other = split(b"other secret", 3, 5, "Autre").unwrap();
        assert!(combine(&[
            result.shares[0].clone(),
            result.shares[1].clone(),
            other.shares[2].clone(),
        ])
        .is_err());

        // Invalid parameters fail
        assert!(split(secret, 1, 3, "").is_err());
        assert!(split(secret, 4, 3, "").is_err());
        assert!(split(secret, 2, 17, "").is_err());
        assert!(split(b"", 2, 3, "").is_err());
    }
}
