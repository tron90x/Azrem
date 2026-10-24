//! Independent implementation of the audited GFSEC2, .gfpack and .gfp wire formats.
use crate::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use blake2::{digest::consts::U32, Blake2b, Digest};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use std::{collections::BTreeMap, io::Read, path::Path};
use zeroize::Zeroizing;
type Blake256 = Blake2b<U32>;
pub const MAX_PACKAGE: usize = 96 * 1024 * 1024;
pub const MAX_UNPACKED: usize = 64 * 1024 * 1024;
fn invalid(message: &str) -> Error {
    Error::Invalid(format!("GpgFrontend interchange: {message}"))
}
fn derive(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if password.len() > 4096 || salt.len() != 16 {
        return Err(invalid("KDF parameters"));
    }
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(65536, 3, 1, Some(32)).map_err(|_| invalid("KDF"))?,
    )
    .hash_password_into(password, salt, &mut *key)
    .map_err(|_| invalid("KDF"))?;
    Ok(key)
}
pub fn blake(bytes: &[u8]) -> [u8; 32] {
    Blake256::digest(bytes).into()
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn lite_key(raw: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut digest = Blake256::new();
    digest.update(b"GpgFrontend-Lite-XChaCha20Poly1305-v1");
    digest.update(salt);
    digest.update(raw);
    Zeroizing::new(digest.finalize().into())
}
pub fn seal(raw: &[u8], plaintext: &[u8], lite: bool) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_UNPACKED {
        return Err(Error::TooLarge);
    }
    let mut salt = [0; 16];
    let mut nonce = [0; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = if lite {
        lite_key(raw, &salt)
    } else {
        derive(raw, &salt)?
    };
    let cipher = XChaCha20Poly1305::new((&*key).into())
        .encrypt(XNonce::from_slice(&nonce), plaintext)
        .map_err(|_| Error::Authentication)?;
    let mut out = b"GFSEC2".to_vec();
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&cipher);
    Ok(out)
}
pub fn open(raw: &[u8], bytes: &[u8], lite: bool) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.len() < 62 || bytes.len() > MAX_PACKAGE || !bytes.starts_with(b"GFSEC2") {
        return Err(invalid("invalid GFSEC2 container"));
    }
    let key = if lite {
        lite_key(raw, &bytes[6..22])
    } else {
        derive(raw, &bytes[6..22])?
    };
    let clear = Zeroizing::new(
        XChaCha20Poly1305::new((&*key).into())
            .decrypt(XNonce::from_slice(&bytes[22..46]), &bytes[46..])
            .map_err(|_| Error::Authentication)?,
    );
    if clear.len() > MAX_UNPACKED {
        return Err(Error::TooLarge);
    }
    Ok(clear)
}
pub fn key_package(payload: &[u8], pin: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    if pin.is_empty() || pin.len() > 4096 || payload.len() > 32 * 1024 * 1024 {
        return Err(invalid(
            "non-empty PIN and at most 32 MiB OpenPGP payload required",
        ));
    }
    let mut phrase = Zeroizing::new(vec![0; 256]);
    OsRng.fill_bytes(&mut phrase);
    Ok((
        seal(&phrase, payload, false)?,
        seal(pin.as_bytes(), &phrase, false)?,
    ))
}
pub fn open_key_package(package: &[u8], key: &[u8], pin: &str) -> Result<Zeroizing<Vec<u8>>> {
    if key.len() > 8192 || package.len() > 40 * 1024 * 1024 {
        return Err(Error::TooLarge);
    }
    let phrase = open(pin.as_bytes(), key, false)?;
    if phrase.is_empty() || phrase.len() > 512 {
        return Err(invalid("invalid package phrase"));
    }
    let data = open(&phrase, package, false)?;
    if data.len() > 32 * 1024 * 1024 {
        return Err(Error::TooLarge);
    }
    Ok(data)
}

pub struct ProfilePackage {
    pub header: Value,
    pub manifest: Value,
    pub files: BTreeMap<String, Zeroizing<Vec<u8>>>,
}
fn tar_payload(
    files: &BTreeMap<String, Zeroizing<Vec<u8>>>,
    manifest: &Value,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut payload = Zeroizing::new(Vec::new());
    {
        let compressed =
            flate2::write::GzEncoder::new(&mut *payload, flate2::Compression::default());
        let mut archive = tar::Builder::new(compressed);
        let manifest = Zeroizing::new(serde_json::to_vec(manifest)?);
        for (name, bytes) in std::iter::once(("manifest.json", manifest.as_slice())).chain(
            files
                .iter()
                .map(|(name, data)| (name.as_str(), data.as_slice())),
        ) {
            crate::trees::relative(Path::new(name))?;
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o600);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            archive.append_data(&mut header, name, bytes)?;
        }
        archive.into_inner()?.finish()?;
    }
    if payload.len() > MAX_UNPACKED {
        return Err(Error::TooLarge);
    }
    Ok(payload)
}
fn streamed_seal(password: &str, payload: &[u8]) -> Result<Vec<u8>> {
    use crypto_secretstream::{Key, PushStream, Tag};
    let mut salt = [0; 16];
    OsRng.fill_bytes(&mut salt);
    let key = derive(password.as_bytes(), &salt)?;
    let (header, mut stream) = PushStream::init(OsRng, &Key::from(*key));
    let mut out = salt.to_vec();
    out.extend_from_slice(header.as_ref());
    for chunk in payload.chunks(1024 * 1024) {
        let mut cipher = chunk.to_vec();
        stream
            .push(&mut cipher, &[], Tag::Message)
            .map_err(|_| invalid("stream encryption"))?;
        out.extend_from_slice(&(cipher.len() as u32).to_be_bytes());
        out.extend_from_slice(&cipher);
    }
    let mut final_chunk = Vec::new();
    stream
        .push(&mut final_chunk, &[], Tag::Final)
        .map_err(|_| invalid("stream finalization"))?;
    out.extend_from_slice(&(final_chunk.len() as u32).to_be_bytes());
    out.extend_from_slice(&final_chunk);
    Ok(out)
}
fn streamed_open(password: &str, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use crypto_secretstream::{Header, Key, PullStream, Tag};
    if body.len() < 40 {
        return Err(invalid("truncated profile stream"));
    }
    let key = derive(password.as_bytes(), &body[..16])?;
    let mut stream = PullStream::init(
        Header::try_from(&body[16..40]).map_err(|_| invalid("stream header"))?,
        &Key::from(*key),
    );
    let mut cursor = 40;
    let mut output = Zeroizing::new(Vec::new());
    let mut final_seen = false;
    while cursor < body.len() {
        let prefix = body
            .get(cursor..cursor + 4)
            .ok_or_else(|| invalid("stream length"))?;
        let length = u32::from_be_bytes(prefix.try_into().unwrap()) as usize;
        cursor += 4;
        if !(17..=1024 * 1024 + 81).contains(&length) {
            return Err(invalid("oversized stream chunk"));
        }
        let bytes = body
            .get(cursor..cursor + length)
            .ok_or_else(|| invalid("truncated stream chunk"))?;
        cursor += length;
        let mut plain = Zeroizing::new(bytes.to_vec());
        let tag = stream
            .pull(&mut *plain, &[])
            .map_err(|_| Error::Authentication)?;
        if output.len() + plain.len() > MAX_UNPACKED {
            return Err(Error::TooLarge);
        }
        output.extend_from_slice(&plain);
        if tag == Tag::Final {
            final_seen = true;
            if cursor != body.len() {
                return Err(invalid("data after final profile chunk"));
            }
            break;
        }
    }
    if !final_seen {
        return Err(Error::Authentication);
    }
    Ok(output)
}
pub fn write_profile(
    mut files: BTreeMap<String, Zeroizing<Vec<u8>>>,
    mut manifest: Value,
    password: &str,
) -> Result<Vec<u8>> {
    if password.is_empty() || password.len() > 4096 || files.len() > 10000 {
        return Err(invalid("profile passphrase/member limit"));
    }
    let header = json!({"format":"gfprofile","format_version":2,"min_reader":2,"writer":format!("Azrem {}",env!("CARGO_PKG_VERSION")),"writer_stable":false,"created":time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).map_err(|_|invalid("date"))?,"protection":"pin","container":"GFSEC2"});
    let json = serde_json::to_vec(&header)?;
    let mut prefix = b"GFPROF1\n".to_vec();
    prefix.extend_from_slice(&(json.len() as u32).to_be_bytes());
    prefix.extend_from_slice(&json);
    manifest["manifest_version"] = 1.into();
    manifest["format_version"] = 2.into();
    manifest["min_reader"] = 2.into();
    manifest["protection"] = "pin".into();
    manifest["header_digest"] = hex(&blake(&prefix)).into();
    let mut total = 0usize;
    for (name, data) in &files {
        if !name.starts_with("profile/") {
            return Err(invalid("profile member namespace"));
        }
        total = total.checked_add(data.len()).ok_or(Error::TooLarge)?;
        if total > MAX_UNPACKED {
            return Err(Error::TooLarge);
        }
    }
    // Always carry a profile root even if the key database is empty.
    if !files.contains_key("profile/profile.json") {
        return Err(invalid("profile marker missing"));
    }
    let payload = tar_payload(&files, &manifest)?;
    files.clear();
    prefix.extend_from_slice(&streamed_seal(password, &payload)?);
    if prefix.len() > MAX_PACKAGE {
        return Err(Error::TooLarge);
    }
    Ok(prefix)
}
pub fn read_profile(bytes: &[u8], password: &str) -> Result<ProfilePackage> {
    if bytes.len() > MAX_PACKAGE || bytes.len() < 12 || !bytes.starts_with(b"GFPROF1\n") {
        return Err(invalid("not a .gfp profile"));
    }
    let length = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if length == 0 || length > 65536 || bytes.len() < 12 + length {
        return Err(invalid("invalid profile header length"));
    }
    let header: Value = serde_json::from_slice(&bytes[12..12 + length])?;
    if header["format"] != "gfprofile"
        || header["min_reader"]
            .as_u64()
            .is_none_or(|version| version > 2)
        || !matches!(header["format_version"].as_u64(), Some(1 | 2))
    {
        return Err(invalid("unsupported .gfp version"));
    }
    let protection = header["protection"]
        .as_str()
        .ok_or_else(|| invalid("missing profile protection"))?;
    let body = &bytes[12 + length..];
    let payload = match protection {
        "none" => Zeroizing::new(body.to_vec()),
        "pin" => {
            if password.is_empty() {
                return Err(invalid("profile passphrase required"));
            }
            if header["format_version"] == 1 {
                open(password.as_bytes(), body, false)?
            } else {
                streamed_open(password, body)?
            }
        }
        _ => return Err(invalid("unsupported profile protection")),
    };
    let reader = flate2::read::MultiGzDecoder::new(payload.as_slice());
    let mut archive = tar::Archive::new(reader);
    let mut files = BTreeMap::new();
    let mut total = 0usize;
    let mut long_name = None;
    for (index, entry) in archive.entries()?.raw(true).enumerate() {
        if index >= 10000 {
            return Err(invalid("profile entry limit"));
        }
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        if kind.is_gnu_longname() {
            if entry.size() > 4097 || long_name.is_some() {
                return Err(invalid("invalid profile long name"));
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            if bytes.last() == Some(&0) {
                bytes.pop();
            }
            long_name =
                Some(String::from_utf8(bytes).map_err(|_| invalid("non-UTF-8 profile path"))?);
            continue;
        }
        let name = match long_name.take() {
            Some(name) => name,
            None => entry
                .path()?
                .to_str()
                .ok_or_else(|| invalid("non-UTF-8 profile path"))?
                .to_owned(),
        };
        crate::trees::relative(Path::new(&name))?;
        if !kind.is_file() && !kind.is_dir() {
            return Err(invalid("profile links/devices refused"));
        }
        if name != "manifest.json" && name != "profile" && !name.starts_with("profile/") {
            return Err(invalid("profile entry outside namespace"));
        }
        if kind.is_dir() {
            continue;
        }
        if entry.size() > MAX_UNPACKED as u64 {
            return Err(Error::TooLarge);
        }
        total = total
            .checked_add(entry.size() as usize)
            .ok_or(Error::TooLarge)?;
        if total > MAX_UNPACKED {
            return Err(Error::TooLarge);
        }
        let mut data = Zeroizing::new(Vec::new());
        entry.read_to_end(&mut data)?;
        if files.insert(name, data).is_some() {
            return Err(invalid("duplicate profile member"));
        }
    }
    if long_name.is_some() {
        return Err(invalid("orphan profile long name"));
    }
    let mut reader = archive.into_inner();
    let mut tail = [0; 65536];
    let mut trailing = 0;
    loop {
        let n = reader.read(&mut tail)?;
        if n == 0 {
            break;
        }
        trailing += n;
        if trailing > 1024 * 1024 || tail[..n].iter().any(|byte| *byte != 0) {
            return Err(invalid("trailing profile data"));
        }
    }
    let manifest: Value = serde_json::from_slice(
        files
            .remove("manifest.json")
            .ok_or_else(|| invalid("profile manifest missing"))?
            .as_slice(),
    )?;
    if manifest["format_version"] != header["format_version"]
        || manifest["min_reader"] != header["min_reader"]
        || manifest["protection"] != header["protection"]
        || manifest["header_digest"].as_str().is_some_and(|digest| {
            !digest.is_empty() && digest != hex(&blake(&bytes[..12 + length]))
        })
    {
        return Err(invalid("profile header/manifest mismatch"));
    }
    if !files.contains_key("profile/profile.json") {
        return Err(invalid("profile marker missing"));
    }
    Ok(ProfilePackage {
        header,
        manifest,
        files,
    })
}
pub fn keyed_hash(key: &[u8], bytes: &[u8]) -> Result<[u8; 32]> {
    use blake2::digest::{KeyInit as BlakeKeyInit, Mac as BlakeMac};
    let mut mac = <blake2::Blake2bMac<U32> as BlakeKeyInit>::new_from_slice(key)
        .map_err(|_| invalid("BLAKE2 key"))?;
    BlakeMac::update(&mut mac, bytes);
    Ok(BlakeMac::finalize(mac).into_bytes().into())
}
fn hmac(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("HMAC key size");
    mac.update(bytes);
    mac.finalize().into_bytes().into()
}
pub fn data_object(root: &[u8], name: &str, value: &Value) -> Result<(String, Vec<u8>)> {
    data_object_bytes(root, name, &Zeroizing::new(serde_json::to_vec(value)?))
}
pub fn data_object_bytes(root: &[u8], name: &str, clear: &[u8]) -> Result<(String, Vec<u8>)> {
    let reference = hmac(root, name.as_bytes());
    let key_id = hmac(b"GpgFrontend", root);
    let normalized = if root.len() == 32 {
        root.try_into().unwrap()
    } else {
        blake(root)
    };
    let mut context = b"GpgFrontend.DataObject.v2".to_vec();
    context.extend_from_slice(&reference);
    let key = Zeroizing::new(keyed_hash(&normalized, &context)?);
    let mut out = key_id.to_vec();
    out.extend_from_slice(&seal(&*key, clear, true)?);
    Ok((hex(&reference), out))
}
pub fn object_reference(root: &[u8], name: &str) -> String {
    hex(&hmac(root, name.as_bytes()))
}
pub fn open_data_object(root: &[u8], name: &str, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.len() < 32 || bytes[..32] != hmac(b"GpgFrontend", root) {
        return Err(invalid("data object key identity"));
    }
    let reference = hmac(root, name.as_bytes());
    let normalized = if root.len() == 32 {
        root.try_into().unwrap()
    } else {
        blake(root)
    };
    let mut context = b"GpgFrontend.DataObject.v2".to_vec();
    context.extend_from_slice(&reference);
    let key = Zeroizing::new(keyed_hash(&normalized, &context)?);
    open(&*key, &bytes[32..], true)
}

#[cfg(test)]
mod tests;
