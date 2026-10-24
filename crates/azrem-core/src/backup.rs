use crate::{
    openpgp::Gpg,
    organization::{self, Organization},
    pq, Error, Result,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload as AeadPayload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_ARCHIVE: usize = 96 * 1024 * 1024;
const MAX_PAYLOAD: usize = 64 * 1024 * 1024;
const SUITE: &str = "Argon2id-64MiB-t3-p1/XChaCha20Poly1305";
const AAD: &[u8] = b"Azrem profile backup v1\0Argon2id-64MiB-t3-p1/XChaCha20Poly1305";
fn invalid(message: &str) -> Error {
    Error::Invalid(format!("backup: {message}"))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    kind: String,
    version: u32,
    suite: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Certificate {
    fingerprint: String,
    public: String,
    secret: Option<String>,
}
impl Drop for Certificate {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.secret {
            secret.zeroize();
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PqRecord {
    public: pq::PublicIdentity,
    locked: Option<pq::LockedIdentity>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Revocation {
    fingerprint: String,
    data: String,
}
impl Drop for Revocation {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    kind: String,
    version: u32,
    name: String,
    created_at: u64,
    includes_private: bool,
    openpgp: Vec<Certificate>,
    owner_trust: String,
    pq: Vec<PqRecord>,
    organization: Organization,
    revocations: Vec<Revocation>,
    unavailable_private_parts: usize,
    #[serde(default)]
    rpgp: Vec<crate::rpgp::KeyRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    application: Option<crate::application::ApplicationData>,
}

#[derive(Serialize)]
pub struct Summary {
    pub application: bool,
    pub name: String,
    pub created_at: u64,
    pub includes_private: bool,
    pub openpgp: usize,
    pub openpgp_private: usize,
    pub pq: usize,
    pub pq_private: usize,
    pub groups: usize,
    pub categories: usize,
    pub revocations: usize,
    pub unavailable_private_parts: usize,
    pub digest: String,
    pub rpgp: usize,
    pub rpgp_private: usize,
}

fn decode(value: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    if value.len() > limit.div_ceil(3) * 4 {
        return Err(Error::TooLarge);
    }
    let bytes = Zeroizing::new(B64.decode(value).map_err(|_| invalid("invalid base64"))?);
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}
fn regular(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(invalid("regular non-symlink files required"));
    }
    Ok(Zeroizing::new(crate::read_limited(path, limit)?))
}
fn fingerprint(value: &str) -> bool {
    [40, 64].contains(&value.len())
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && value == value.to_ascii_uppercase()
}
fn charge(total: &mut usize, amount: usize) -> Result<()> {
    *total = total.checked_add(amount).ok_or(Error::TooLarge)?;
    if *total > MAX_PAYLOAD {
        return Err(Error::TooLarge);
    }
    Ok(())
}
fn derive(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| invalid("KDF parameters"))?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|_| invalid("key derivation failed"))?;
    Ok(key)
}

impl Payload {
    fn validate(&self) -> Result<()> {
        if self.kind != "azrem-profile-backup"
            || ![1, 2, 3].contains(&self.version)
            || self.name.trim().is_empty()
            || self.name.chars().count() > 100
            || self.name.chars().any(char::is_control)
        {
            return Err(invalid("unsupported payload or invalid profile name"));
        }
        if self.rpgp.len() > 256 || self.version == 1 && !self.rpgp.is_empty() {
            return Err(invalid("unsupported native engine key section"));
        }
        if let Some(application) = &self.application {
            if self.version < 3 {
                return Err(invalid("application state needs payload v3"));
            }
            application.validate()?;
        }
        let mut native = BTreeSet::new();
        for record in &self.rpgp {
            crate::rpgp::validate_record(record)?;
            if !native.insert(&record.fingerprint)
                || !self.includes_private && record.secret.is_some()
            {
                return Err(invalid("duplicate or unexpected native private key"));
            }
        }
        if self.openpgp.len() > 1024 || self.pq.len() > 256 || self.revocations.len() > 1024 {
            return Err(invalid("too many keys"));
        }
        let mut known = BTreeSet::new();
        for cert in &self.openpgp {
            if !fingerprint(&cert.fingerprint)
                || !known.insert(cert.fingerprint.clone())
                || !self.includes_private && cert.secret.is_some()
            {
                return Err(invalid("invalid or duplicate certificate"));
            }
            decode(&cert.public, crate::MAX_DOCUMENT)?;
            if let Some(secret) = &cert.secret {
                decode(secret, crate::MAX_DOCUMENT)?;
            }
        }
        Gpg::validate_backup_owner_trust(&self.owner_trust, &known)?;
        let mut pq_known = BTreeSet::new();
        for record in &self.pq {
            record.public.validate()?;
            if !pq_known.insert(record.public.fingerprint.clone()) {
                return Err(invalid("duplicate PQ identity"));
            }
            if let Some(locked) = &record.locked {
                if !self.includes_private {
                    return Err(invalid("unexpected private PQ data"));
                }
                pq::validate_locked(locked)?;
                if locked.public.fingerprint != record.public.fingerprint {
                    return Err(invalid("PQ public/private binding mismatch"));
                }
            }
        }
        let mut revocations = BTreeSet::new();
        for record in &self.revocations {
            if !self.includes_private
                || !known.contains(&record.fingerprint)
                || !revocations.insert(&record.fingerprint)
            {
                return Err(invalid("unexpected revocation certificate"));
            }
            Gpg::validate_backup_revocation(
                &decode(&record.data, 1024 * 1024)?,
                &record.fingerprint,
            )?;
        }
        self.organization.validate()?;
        Ok(())
    }
    pub fn summary(&self, digest: String) -> Summary {
        Summary {
            application: self.application.is_some(),
            name: self.name.clone(),
            created_at: self.created_at,
            includes_private: self.includes_private,
            openpgp: self.openpgp.len(),
            openpgp_private: self
                .openpgp
                .iter()
                .filter(|cert| cert.secret.is_some())
                .count(),
            pq: self.pq.len(),
            pq_private: self
                .pq
                .iter()
                .filter(|record| record.locked.is_some())
                .count(),
            groups: self.organization.groups.len(),
            categories: self.organization.categories.len(),
            revocations: self.revocations.len(),
            unavailable_private_parts: self.unavailable_private_parts,
            digest,
            rpgp: self.rpgp.len(),
            rpgp_private: self
                .rpgp
                .iter()
                .filter(|record| record.secret.is_some())
                .count(),
        }
    }
    pub fn application(&self) -> Option<&crate::application::ApplicationData> {
        self.application.as_ref()
    }
    pub fn with_application(mut self, data: crate::application::ApplicationData) -> Result<Self> {
        data.validate()?;
        self.version = 3;
        self.application = Some(data);
        self.validate()?;
        Ok(self)
    }
    pub fn encode_interchange(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let bytes = Zeroizing::new(serde_json::to_vec(self)?);
        if bytes.len() > MAX_PAYLOAD {
            return Err(Error::TooLarge);
        }
        Ok(bytes)
    }
    pub fn decode_interchange(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PAYLOAD {
            return Err(Error::TooLarge);
        }
        let value: Self = serde_json::from_slice(bytes)?;
        value.validate()?;
        Ok(value)
    }
    pub fn merge_native(&mut self, source: Self) -> Result<()> {
        self.pq = source.pq;
        self.rpgp = source.rpgp;
        self.organization = source.organization;
        self.application = source.application;
        self.version = if self.application.is_some() { 3 } else { 2 };
        self.includes_private |= source.includes_private;
        self.validate()
    }
}

pub fn collect(
    root: &Path,
    name: &str,
    include_private: bool,
    key_password: Option<&str>,
) -> Result<Payload> {
    let gpg = Gpg::new(root.join("gnupg"))?;
    let certificates = gpg.certificates()?;
    if certificates.len() > 1024 {
        return Err(invalid("too many OpenPGP certificates"));
    }
    let mut budget = 0;
    let mut openpgp = Vec::new();
    let mut revocations = Vec::new();
    let mut unavailable_private_parts = 0;
    for cert in certificates {
        let fp = &cert.primary.fingerprint;
        let local_private = cert.materials().any(|part| part.local_secret());
        unavailable_private_parts += cert
            .materials()
            .filter(|part| !part.restricted && part.secret_present && !part.local_secret())
            .count();
        let record = Certificate {
            fingerprint: fp.clone(),
            public: B64.encode(gpg.backup_certificate(fp, false, None)?),
            secret: if include_private && local_private {
                Some(B64.encode(gpg.backup_certificate(fp, true, key_password)?))
            } else {
                None
            },
        };
        charge(
            &mut budget,
            record.public.len() + record.secret.as_ref().map_or(0, String::len),
        )?;
        openpgp.push(record);
        let revocation_path = root
            .join("gnupg/openpgp-revocs.d")
            .join(format!("{fp}.rev"));
        if include_private && revocation_path.exists() {
            let data = regular(&revocation_path, 1024 * 1024)?;
            charge(&mut budget, data.len().div_ceil(3) * 4)?;
            Gpg::validate_backup_revocation(&data, fp)?;
            revocations.push(Revocation {
                fingerprint: fp.clone(),
                data: B64.encode(&data),
            });
        }
    }
    let mut pq = Vec::new();
    for entry in std::fs::read_dir(root.join("pq"))? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) != Some("azpub") {
            continue;
        }
        if pq.len() >= 256 {
            return Err(invalid("too many PQ identities"));
        }
        let public: pq::PublicIdentity =
            serde_json::from_slice(&regular(&path, crate::MAX_DOCUMENT)?)?;
        public.validate()?;
        if path.file_stem().and_then(|name| name.to_str()) != Some(&public.fingerprint) {
            return Err(invalid("PQ filename fingerprint mismatch"));
        }
        let private_path = root
            .join("pq")
            .join(format!("{}.azkey", public.fingerprint));
        let locked = if include_private && private_path.exists() {
            Some(serde_json::from_slice(&regular(
                &private_path,
                crate::MAX_DOCUMENT,
            )?)?)
        } else {
            None
        };
        let record = PqRecord { public, locked };
        charge(&mut budget, serde_json::to_vec(&record)?.len())?;
        pq.push(record);
    }
    // A vault embeds its public identity: preserve recoverable vaults even if a
    // previous interrupted write left their separate .azpub file absent.
    for entry in std::fs::read_dir(root.join("pq"))? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) != Some("azkey") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|value| value.to_str())
            .ok_or_else(|| invalid("PQ vault filename"))?;
        if pq.iter().any(|record| record.public.fingerprint == stem) {
            continue;
        }
        if pq.len() >= 256 {
            return Err(invalid("too many PQ identities"));
        }
        let locked: pq::LockedIdentity =
            serde_json::from_slice(&regular(&path, crate::MAX_DOCUMENT)?)?;
        pq::validate_locked(&locked)?;
        if locked.public.fingerprint != stem {
            return Err(invalid("PQ vault filename fingerprint mismatch"));
        }
        let record = PqRecord {
            public: locked.public.clone(),
            locked: include_private.then_some(locked),
        };
        charge(&mut budget, serde_json::to_vec(&record)?.len())?;
        pq.push(record);
    }
    pq.sort_by(|a, b| a.public.fingerprint.cmp(&b.public.fingerprint));
    let known = openpgp
        .iter()
        .map(|cert| cert.fingerprint.clone())
        .collect();
    let mut native_records = Vec::new();
    if root.join("rpgp").exists() {
        let native = crate::rpgp::Rpgp::new(root.join("rpgp"))?;
        for key in native.keys()? {
            let mut record = native.record(&key.fingerprint)?;
            if !include_private {
                if let Some(mut secret) = record.secret.take() {
                    secret.zeroize();
                }
            }
            charge(
                &mut budget,
                record.public.len() + record.secret.as_ref().map_or(0, String::len),
            )?;
            native_records.push(record);
        }
    }
    let payload = Payload {
        kind: "azrem-profile-backup".into(),
        version: 2,
        name: name.into(),
        created_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        includes_private: include_private,
        openpgp,
        owner_trust: gpg.backup_owner_trust(&known)?,
        pq,
        organization: organization::load(&root.join("organization.json"))?,
        revocations,
        unavailable_private_parts,
        rpgp: native_records,
        application: None,
    };
    payload.validate()?;
    Ok(payload)
}

pub fn seal(payload: &Payload, password: &str) -> Result<Zeroizing<Vec<u8>>> {
    if password.chars().count() < 12 {
        return Err(invalid(
            "use at least 12 characters for the archive passphrase",
        ));
    }
    payload.validate()?;
    let data = Zeroizing::new(serde_json::to_vec(payload)?);
    if data.len() > MAX_PAYLOAD {
        return Err(Error::TooLarge);
    }
    let mut salt = [0; 16];
    let mut nonce = [0; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = derive(password, &salt)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| invalid("cipher key"))?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            AeadPayload {
                msg: &data,
                aad: AAD,
            },
        )
        .map_err(|_| Error::Authentication)?;
    let archive = Archive {
        kind: "azrem-backup".into(),
        version: 1,
        suite: SUITE.into(),
        salt: B64.encode(salt),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ciphertext),
    };
    let bytes = Zeroizing::new(serde_json::to_vec(&archive)?);
    if bytes.len() > MAX_ARCHIVE {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}

pub fn open(bytes: &[u8], password: &str) -> Result<(Payload, String)> {
    if bytes.len() > MAX_ARCHIVE {
        return Err(Error::TooLarge);
    }
    let archive: Archive = serde_json::from_slice(bytes)?;
    if archive.kind != "azrem-backup" || archive.version != 1 || archive.suite != SUITE {
        return Err(invalid("unsupported archive format"));
    }
    let salt = decode(&archive.salt, 16)?;
    let nonce = decode(&archive.nonce, 24)?;
    if salt.len() != 16 || nonce.len() != 24 {
        return Err(invalid("invalid salt or nonce"));
    }
    let ciphertext = decode(&archive.ciphertext, MAX_PAYLOAD + 16)?;
    let key = derive(password, &salt)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| invalid("cipher key"))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                AeadPayload {
                    msg: &ciphertext,
                    aad: AAD,
                },
            )
            .map_err(|_| Error::Authentication)?,
    );
    let payload: Payload = serde_json::from_slice(&plaintext)?;
    payload.validate()?;
    Ok((payload, format!("{:x}", Sha256::digest(bytes))))
}

struct AgentGuard(std::path::PathBuf);
impl Drop for AgentGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(&self.0)
            .args(["--kill", "all"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

pub fn restore(payload: &Payload, empty_root: &Path, key_password: Option<&str>) -> Result<()> {
    payload.validate()?;
    if std::fs::read_dir(empty_root)?.next().is_some() {
        return Err(invalid("restoration needs an empty staging directory"));
    }
    crate::private_directory(&empty_root.join("pq"))?;
    let gpg = Gpg::new(empty_root.join("gnupg"))?;
    let _agent = AgentGuard(empty_root.join("gnupg"));
    let known: BTreeSet<_> = payload
        .openpgp
        .iter()
        .map(|cert| cert.fingerprint.clone())
        .collect();
    for cert in &payload.openpgp {
        gpg.validate_backup_public(
            &decode(&cert.public, crate::MAX_DOCUMENT)?,
            &cert.fingerprint,
        )?;
    }
    for cert in &payload.openpgp {
        gpg.restore_certificate(&decode(&cert.public, crate::MAX_DOCUMENT)?, None)?;
    }
    let public_keys = gpg.keys()?;
    if public_keys.iter().any(|key| key.secret) {
        return Err(invalid("public backup section contained private material"));
    }
    if public_keys
        .into_iter()
        .map(|key| key.fingerprint)
        .collect::<BTreeSet<_>>()
        != known
    {
        return Err(invalid("public certificate fingerprint set mismatch"));
    }
    for cert in &payload.openpgp {
        if let Some(secret) = &cert.secret {
            gpg.restore_certificate(&decode(secret, crate::MAX_DOCUMENT)?, key_password)?;
        }
    }
    let keys = gpg.keys()?;
    if keys
        .iter()
        .map(|key| key.fingerprint.clone())
        .collect::<BTreeSet<_>>()
        != known
    {
        return Err(invalid("private certificate fingerprint set mismatch"));
    }
    let certificates = gpg.certificates()?;
    for cert in &payload.openpgp {
        if cert.secret.is_some()
            && !certificates.iter().any(|certificate| {
                certificate.primary.fingerprint == cert.fingerprint
                    && certificate.materials().any(|part| part.local_secret())
            })
        {
            return Err(invalid("private certificate not restored"));
        }
    }
    gpg.restore_owner_trust(&payload.owner_trust, &known)?;
    for record in &payload.pq {
        crate::write_new(
            &empty_root
                .join("pq")
                .join(format!("{}.azpub", record.public.fingerprint)),
            &serde_json::to_vec(&record.public)?,
        )?;
        if let Some(locked) = &record.locked {
            crate::write_new(
                &empty_root
                    .join("pq")
                    .join(format!("{}.azkey", record.public.fingerprint)),
                &serde_json::to_vec(locked)?,
            )?;
        }
    }
    if !payload.revocations.is_empty() {
        crate::private_directory(&empty_root.join("gnupg/openpgp-revocs.d"))?;
    }
    for revocation in &payload.revocations {
        crate::write_new(
            &empty_root
                .join("gnupg/openpgp-revocs.d")
                .join(format!("{}.rev", revocation.fingerprint)),
            &decode(&revocation.data, 1024 * 1024)?,
        )?;
    }
    crate::write_new(
        &empty_root.join("organization.json"),
        &serde_json::to_vec_pretty(&payload.organization)?,
    )?;
    if !payload.rpgp.is_empty() {
        crate::rpgp::Rpgp::new(empty_root.join("rpgp"))?.restore_records(&payload.rpgp)?;
    }
    organization::load(&empty_root.join("organization.json"))?;
    Ok(())
}

#[cfg(test)]
mod tests;
