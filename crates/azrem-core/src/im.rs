//! Independent codec for GpgFrontend IM wire v3 (Modules commit 0cddf993).
//! This is a transport around OpenPGP, not an authentication/encryption replacement.
use crate::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    ChaCha20Legacy,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_PAYLOAD: usize = 7000;
const MAX_WIRE: usize = 16384 * 732 / 1000;
const DEFAULT_SEED: [u8; 32] = [
    0x97, 0x47, 0, 0x3e, 0xdb, 8, 0xa8, 0x4f, 0x72, 0xe6, 0xae, 0xaa, 0xa3, 0x15, 0x54, 0xf5, 0x4c,
    0x65, 3, 0x7b, 0x0e, 0x75, 0x2a, 0xe1, 0x52, 0x59, 0x8b, 0x46, 0xb5, 0x20, 0x64, 0xf0,
];
fn invalid() -> Error {
    Error::Invalid("GpgFrontend IM v3: invalid token, phrase or unsupported frame".into())
}
fn derive(password: &[u8], salt: &[u8], memory: u32) -> Result<Zeroizing<[u8; 32]>> {
    let mut output = Zeroizing::new([0; 32]);
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(memory, 3, 1, Some(32)).map_err(|_| invalid())?,
    )
    .hash_password_into(password, salt, &mut *output)
    .map_err(|_| invalid())?;
    Ok(output)
}
fn stream(key: &[u8; 32], nonce: &[u8], size: usize) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(vec![0; size]);
    ChaCha20Legacy::new(key.into(), (&nonce[..8]).into()).apply_keystream(&mut bytes);
    bytes
}
fn book(phrase: &str) -> Result<Zeroizing<[u8; 256]>> {
    if phrase.len() > 4096 {
        return Err(Error::TooLarge);
    }
    let phrase = phrase.trim();
    let seed = if phrase.is_empty() {
        Zeroizing::new(DEFAULT_SEED)
    } else {
        derive(phrase.as_bytes(), b"GF-IM-book-salt1", 65536)?
    };
    let random = stream(&seed, b"GF-IM-bk", 255 * 8);
    let mut book = Zeroizing::new(std::array::from_fn(|index| index as u8));
    for position in (1..256).rev() {
        let offset = (255 - position) * 8;
        let value = u64::from_le_bytes(random[offset..offset + 8].try_into().unwrap());
        book.swap(position, (value % (position as u64 + 1)) as usize);
    }
    Ok(book)
}
pub fn fingerprint(phrase: &str) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"GpgFrontend-IM-book-fingerprint-v1");
    hash.update(book(phrase)?.as_slice());
    let bytes = hash.finalize();
    Ok(format!(
        "{:02X}{:02X}-{:02X}{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    ))
}
fn permutation(material: &[u8], size: usize) -> Vec<usize> {
    let mut positions: Vec<_> = (0..size).collect();
    for (offset, index) in (1..size).rev().enumerate() {
        let random = u32::from_be_bytes(material[offset * 4..offset * 4 + 4].try_into().unwrap());
        positions.swap(index, random as usize % (index + 1));
    }
    positions
}
pub fn encode(payload: &[u8], phrase: &str) -> Result<String> {
    if payload.is_empty() || payload.len() > MAX_PAYLOAD {
        return Err(Error::Invalid(
            "GpgFrontend IM v3 carries at most 7000 OpenPGP bytes".into(),
        ));
    }
    let mut seed = [0; 16];
    OsRng.fill_bytes(&mut seed);
    let key = derive(&*book(phrase)?, &seed, 131072)?;
    let prefix = stream(&key, &seed, 20);
    let content = 22 + payload.len();
    let jitter = u32::from_be_bytes(prefix[16..20].try_into().unwrap()) as usize;
    let padded = content + content * (307 + jitter % 206) / 1024;
    let mut rung = [25, 32, 37, 38, 39, 64, 82]
        .into_iter()
        .find(|rung| *rung >= 16 + padded)
        .unwrap_or(82);
    while rung < 16 + padded {
        rung += rung.div_ceil(8);
    }
    let size = padded.max(rung - 16);
    if size + 16 > MAX_WIRE {
        return Err(Error::TooLarge);
    }
    let mut inner = Zeroizing::new(vec![0; size]);
    OsRng.fill_bytes(&mut inner);
    inner[..16].copy_from_slice(&prefix[..16]);
    inner[16] = 3;
    inner[17] = 0;
    inner[18..22].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    inner[22..22 + payload.len()].copy_from_slice(payload);
    let random = stream(&key, &seed, 20 + 5 * size);
    let positions = permutation(&random[20..20 + 4 * size], size);
    let mut wire = Zeroizing::new(Vec::with_capacity(16 + size));
    wire.extend_from_slice(&seed);
    for index in positions {
        wire.push(inner[index] ^ random[20 + 4 * size + index]);
    }
    Ok(bs58::encode(&*wire).into_string())
}
pub fn decode(token: &str, phrase: &str) -> Result<Zeroizing<Vec<u8>>> {
    if token.len() > 65536 || token.contains("-----BEGIN PGP") {
        return Err(invalid());
    }
    let compact: String = token
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    if !(38..=16384).contains(&compact.len()) || !compact.is_ascii() {
        return Err(invalid());
    }
    let wire = Zeroizing::new(bs58::decode(compact).into_vec().map_err(|_| invalid())?);
    if !(38..=MAX_WIRE).contains(&wire.len()) {
        return Err(invalid());
    }
    let size = wire.len() - 16;
    let key = derive(&*book(phrase)?, &wire[..16], 131072)?;
    let random = stream(&key, &wire[..16], 20 + 5 * size);
    let positions = permutation(&random[20..20 + 4 * size], size);
    let mut inner = Zeroizing::new(vec![0; size]);
    for (offset, index) in positions.into_iter().enumerate() {
        inner[index] = wire[16 + offset] ^ random[20 + 4 * size + index];
    }
    if !bool::from(inner[..16].ct_eq(&random[..16])) || inner[16] != 3 || inner[17] != 0 {
        return Err(invalid());
    }
    let length = u32::from_be_bytes(inner[18..22].try_into().unwrap()) as usize;
    if length == 0 || length > MAX_PAYLOAD || length > size - 22 {
        return Err(invalid());
    }
    Ok(Zeroizing::new(inner[22..22 + length].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upstream_v3_books_and_public_tokens_match() {
        assert_eq!(fingerprint("").unwrap(), "9138-57AC");
        assert_eq!(
            fingerprint("correct horse battery staple").unwrap(),
            "17A9-23F6"
        );
        let token = "amKP728R77F45TnSYGQXLBccLfzhmJK57iEBodH6K93JcfC4aaMV8RDQet2wxMa65o5iduagAeEzBSK5H1DGzQyFvkpBfKzyqn22mhtbiQmc8Fg2EpoayTETXQ3xhm48mj17FvzJKARWziu55UZNkgRGXy4pBzFUqRRL1Cj2QwJ45JmQKQr9NyGvZQYoUoVfRDW2kFvwSozkbBPMRiAMoUHUzL4meTMqqVfR5KkL31w2RskYHG75TpmKyrW2fy9cHzF8W3ppUoCytsHzfDLeeHJ9HzLhHaQESmpLadTyr4RdZJ3RT8jHbsgRE63U2fQfotX4KrJczaoyg1fb58CPNQLDyJT55tUkG67N6U2HpkR4HSvF9P2kngzhTndKPssD9xCrqBreDHMKVHg6NFycpdPeitAywga9owDDZ64oZkHWvcNGJTNp5Lx4jAvZy9GX7Qx2M3zczr413Wjkdetu5tabM5W";
        let decoded = decode(token, "").unwrap();
        assert_eq!(decoded.len(), 200);
        for (index, byte) in decoded.iter().enumerate() {
            assert_eq!(
                *byte,
                if index == 0 {
                    0x84
                } else {
                    (index as u8).wrapping_mul(37).wrapping_add(11)
                }
            );
        }
        let shared_token="WBdvhtwfNxtyRamQPNSLaMToEnnLEZr9BWP4qFZSyMvUgK6JD2iw65f6MjsfjNt1jgsdr5KxQishCJLNtVNroFE8qx9G8Z2VBu4Tg6oP7SkuwE72TUbJ14GyhtmeZxYefcX5FEXg7kegwygdAWjhZyq1ZrE7kvXJxVeFpuCPznQ3APfREBa5YAdWNw7BwW28kRdZGz1A1GbZXjW18uNVsQEFZc87GQo9F3WPaDNGmQRijRaYB4GQZyBvZCWwZ3pUwrgYsEEjP2MH91ZCUkbAMEUoYxgAZTo5M3Ki295jfkmBwZz88uMDWn8Vtau4o2bWFYRwLQhCwhoxU44kWEG4fHAEkDXGAseoBLfxZfxPZECq45E92ewXkxQmawsUTNJPFFNveqCGemtYvN6PaFBK5pjpaUQR4TALwG8JPbyrYDh3VR5sFP8dJckyueW8UYPvh569oniHPorouWPqY6dD1kLw4vk";
        assert_eq!(
            decode(shared_token, "correct horse battery staple")
                .unwrap()
                .as_slice(),
            decoded.as_slice()
        );
        let encoded = encode(&decoded, "shared book").unwrap();
        assert_eq!(
            decode(&encoded, "shared book").unwrap().as_slice(),
            decoded.as_slice()
        );
        assert!(decode(&encoded, "different book").is_err());
        assert!(decode("ordinary text!", "").is_err());
        assert!(encode(&vec![0; MAX_PAYLOAD + 1], "").is_err());
    }
}
