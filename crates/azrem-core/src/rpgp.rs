//! Profile-local rPGP engine. RFC 9980 composites are delegated to pgp/pqc.
use crate::{
    openpgp_report::{SignatureReport, SignatureStatus, VerificationReport},
    Error, Result, MAX_DOCUMENT, MAX_PLAINTEXT,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use pgp::{
    composed::{
        Deserializable, DetachedSignature, KeyType, Message, MessageBuilder, PublicOrSecret,
        SignedPublicKey, SignedSecretKey,
    },
    crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm},
    ser::Serialize as PgpSerialize,
    types::{KeyDetails, KeyVersion, Password, SigningKey, Timestamp},
};
use rpgpie::{
    certificate::{Certificate, Checked},
    merge::CertificateInfo,
    tsk::Tsk,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, io::Read, path::PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const ENGINE_VERSION: &str = "rPGP 0.21.0 / rpgpie 0.12.0 / RFC 9980";
mod private_stream;
fn invalid(message: &str) -> Error {
    Error::Engine(message.into())
}
fn engine<T>(result: std::result::Result<T, impl std::fmt::Display>) -> Result<T> {
    result.map_err(|error| invalid(&error.to_string()))
}
pub fn valid_fingerprint(value: &str) -> bool {
    [40, 64].contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_hexdigit())
        && value == value.to_ascii_uppercase()
}
fn decode(value: &str) -> Result<Zeroizing<Vec<u8>>> {
    if value.len() > MAX_DOCUMENT.div_ceil(3) * 4 {
        return Err(Error::TooLarge);
    }
    let bytes = Zeroizing::new(
        B64.decode(value)
            .map_err(|_| invalid("invalid key encoding"))?,
    );
    if bytes.len() > MAX_DOCUMENT {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}
fn fp(key: &impl KeyDetails) -> String {
    key.fingerprint().to_string().to_ascii_uppercase()
}
pub fn algorithm_name(id: u8) -> &'static str {
    match id {
        1 => "RSA",
        18 => "ECDH",
        19 => "ECDSA",
        22 => "EdDSA legacy",
        25 => "X25519",
        26 => "X448",
        27 => "Ed25519",
        28 => "Ed448",
        30 => "ML-DSA-65+Ed25519",
        31 => "ML-DSA-87+Ed448",
        32 => "SLH-DSA-SHAKE-128s",
        33 => "SLH-DSA-SHAKE-128f",
        34 => "SLH-DSA-SHAKE-256s",
        35 => "ML-KEM-768+X25519",
        36 => "ML-KEM-1024+X448",
        _ => "Other OpenPGP algorithm",
    }
}

#[derive(Clone, Serialize)]
pub struct Algorithm {
    pub id: u8,
    pub name: String,
    pub fingerprint: String,
    pub version: u8,
}
#[derive(Serialize)]
pub struct Key {
    pub fingerprint: String,
    pub label: String,
    pub secret: bool,
    pub encrypt: bool,
    pub sign: bool,
    pub valid: bool,
    pub revoked: bool,
    pub expired: bool,
    pub expires_at: Option<u64>,
    pub pq_encrypt: bool,
    pub pq_sign: bool,
    pub algorithms: Vec<Algorithm>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    pub fingerprint: String,
    pub public: String,
    pub secret: Option<String>,
}
impl Drop for KeyRecord {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.secret {
            secret.zeroize();
        }
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    kind: String,
    version: u32,
    record: KeyRecord,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Encrypt,
    EncryptSign,
    Decrypt,
    DecryptVerify,
    Sign,
    Verify,
}
pub struct Operation<'a> {
    pub action: Action,
    pub input: &'a [u8],
    pub signature: &'a [u8],
    pub recipients: &'a [String],
    pub private_key: &'a str,
    pub expected: &'a str,
    pub password: Option<&'a str>,
    pub armor: bool,
    pub require_pq: bool,
}
pub struct Output {
    pub data: Zeroizing<Vec<u8>>,
    pub verification: Option<VerificationReport>,
    pub pq: bool,
}

pub struct Rpgp {
    root: PathBuf,
}
impl Rpgp {
    pub fn require_key_encrypted_message(input: &[u8]) -> Result<()> {
        let (mut message, _) = engine(Message::from_reader(std::io::Cursor::new(input)))?;
        for _ in 0..8 {
            if !message.is_compressed() {
                break;
            }
            message = engine(message.decompress())?;
        }
        match &message {
            Message::Encrypted { esk, .. }
                if !esk.is_empty()
                    && esk.iter().all(|packet| {
                        matches!(packet, pgp::composed::Esk::PublicKeyEncryptedSessionKey(_))
                    }) =>
            {
                Ok(())
            }
            _ => Err(invalid(
                "SOP private decryption requires public-key recipients only",
            )),
        }
    }
    pub fn authenticate_signing_key(&self, fingerprint: &str, password: &str) -> Result<()> {
        let record = self.record(fingerprint)?;
        let (signer, _) = choose_signer(&record, false)?;
        let selected = signer.fingerprint();
        let secret = load_secret(&record)?;
        let password = Password::from(password);
        if secret.key().primary_key.fingerprint() == selected {
            engine(engine(
                secret.key().primary_key.unlock(&password, |_, _| Ok(())),
            )?)?;
            return Ok(());
        }
        for sub in &secret.key().secret_subkeys {
            if sub.fingerprint() == selected {
                engine(engine(sub.key.unlock(&password, |_, _| Ok(())))?)?;
                return Ok(());
            }
        }
        Err(invalid("usable signing component missing"))
    }
    pub fn new(root: PathBuf) -> Result<Self> {
        if root
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.file_type().is_symlink())
        {
            return Err(invalid("rPGP directory must not be a symlink"));
        }
        crate::private_directory(&root)?;
        Ok(Self { root })
    }
    fn path(&self, fingerprint: &str) -> Result<PathBuf> {
        if !valid_fingerprint(fingerprint) {
            return Err(invalid("full uppercase primary fingerprint required"));
        }
        Ok(self.root.join(format!("{fingerprint}.json")))
    }
    pub fn record(&self, fingerprint: &str) -> Result<KeyRecord> {
        let path = self.path(fingerprint)?;
        if !path.symlink_metadata()?.is_file() {
            return Err(invalid("regular key record required"));
        }
        let bytes = Zeroizing::new(crate::read_limited(&path, 2 * MAX_DOCUMENT + 4096)?);
        let stored: Stored = serde_json::from_slice(&bytes)?;
        if stored.kind != "azrem-rpgp-key"
            || stored.version != 1
            || stored.record.fingerprint != fingerprint
        {
            return Err(invalid("invalid rPGP key record"));
        }
        validate_record(&stored.record)?;
        Ok(stored.record)
    }
    fn write_record(&self, record: KeyRecord) -> Result<()> {
        validate_record(&record)?;
        let path = self.path(&record.fingerprint)?;
        let data = Zeroizing::new(serde_json::to_vec(&Stored {
            kind: "azrem-rpgp-key".into(),
            version: 1,
            record,
        })?);
        if data.len() > 2 * MAX_DOCUMENT + 4096 {
            return Err(Error::TooLarge);
        }
        let mut temporary = tempfile::NamedTempFile::new_in(&self.root)?;
        use std::io::Write;
        temporary.write_all(&data)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(path)
            .map_err(|error| Error::Io(error.error))?;
        Ok(())
    }
    pub fn keys(&self) -> Result<Vec<Key>> {
        let mut result = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| invalid("key filename"))?;
            result.push(describe(&self.record(id)?)?);
            if result.len() > 256 {
                return Err(invalid("at most 256 native certificates per profile"));
            }
        }
        result.sort_by(|a, b| a.label.cmp(&b.label));
        Ok(result)
    }
    pub fn records(&self, private: bool) -> Result<Vec<KeyRecord>> {
        self.keys()?
            .into_iter()
            .map(|key| {
                let mut record = self.record(&key.fingerprint)?;
                if !private {
                    if let Some(mut value) = record.secret.take() {
                        value.zeroize();
                    }
                }
                Ok(record)
            })
            .collect()
    }
    pub fn restore_records(&self, records: &[KeyRecord]) -> Result<()> {
        if records.len() > 256 || !self.keys()?.is_empty() {
            return Err(invalid("restore requires an empty native keyring"));
        }
        let mut seen = BTreeSet::new();
        for record in records {
            validate_record(record)?;
            if !seen.insert(&record.fingerprint) {
                return Err(invalid("duplicate native fingerprint"));
            }
        }
        for record in records {
            self.write_record(serde_json::from_value(serde_json::to_value(record)?)?)?;
        }
        Ok(())
    }
    pub fn generate(&self, profile: &str, uid: &str, password: &str) -> Result<String> {
        if uid.trim().is_empty()
            || uid.len() > 254
            || uid.chars().any(char::is_control)
            || password.chars().count() < 12
        {
            return Err(invalid(
                "valid UID and at least 12 passphrase characters required",
            ));
        }
        let (version, signing, encryption) = match profile {
            "rfc9980-cat3" => (
                KeyVersion::V6,
                KeyType::MlDsa65Ed25519,
                KeyType::MlKem768X25519,
            ),
            "rfc9980-cat5" => (
                KeyVersion::V6,
                KeyType::MlDsa87Ed448,
                KeyType::MlKem1024X448,
            ),
            "openpgp-v4-curve25519" => (
                KeyVersion::V4,
                KeyType::Ed25519Legacy,
                KeyType::ECDH(ECCCurve::Curve25519Legacy),
            ),
            _ => return Err(invalid("unknown native generation profile")),
        };
        if self.keys()?.len() >= 256 {
            return Err(invalid("native keyring is full"));
        }
        let password = Password::from(password);
        let tsk = engine(Tsk::generate(
            version,
            signing,
            encryption,
            Some(uid.into()),
            Vec::new(),
            Some(&password),
        ))?;
        let data = Zeroizing::new(engine(tsk.key().to_bytes())?);
        self.import(&data, None)
    }
    pub fn import(&self, bytes: &[u8], password: Option<&str>) -> Result<String> {
        if bytes.len() > MAX_DOCUMENT {
            return Err(Error::TooLarge);
        }
        let (parsed, _) = engine(PublicOrSecret::from_reader_many(std::io::Cursor::new(
            bytes,
        )))?;
        let mut parsed = parsed;
        let key = engine(
            parsed
                .next()
                .ok_or_else(|| invalid("no transferable certificate"))?,
        )?;
        if parsed.next().is_some() {
            return Err(invalid("import exactly one certificate at a time"));
        }
        let (public, secret) = match key {
            PublicOrSecret::Public(public) => (public, None),
            PublicOrSecret::Secret(mut secret) => {
                let needs_password = !secret.primary_key.secret_params().is_encrypted()
                    || secret
                        .secret_subkeys
                        .iter()
                        .any(|key| !key.secret_params().is_encrypted());
                if needs_password {
                    let password = password.filter(|password| password.chars().count() >= 12).ok_or_else(|| invalid("protect unencrypted private key material with at least 12 characters before storage"))?;
                    let password = Password::from(password);
                    let mut rng = rand::thread_rng();
                    if !secret.primary_key.secret_params().is_encrypted() {
                        engine(secret.primary_key.set_password(&mut rng, &password))?;
                    }
                    for sub in &mut secret.secret_subkeys {
                        if !sub.secret_params().is_encrypted() {
                            engine(sub.key.set_password(&mut rng, &password))?;
                        }
                    }
                }
                (SignedPublicKey::from(secret.clone()), Some(secret))
            }
        };
        wire_policy(&public)?;
        let fingerprint = fp(&public);
        let mut certificate = Certificate::from(public);
        let secret = secret
            .map(|secret| engine(secret.to_bytes()).map(|bytes| B64.encode(bytes)))
            .transpose()?;
        let path = self.path(&fingerprint)?;
        let mut secret = secret;
        if path.exists() {
            let previous = self.record(&fingerprint)?;
            if let (Some(previous), Some(incoming)) = (&previous.secret, &secret) {
                if previous != incoming {
                    return Err(invalid("private key already stored; public updates can be imported without replacing private material"));
                }
            }
            let mut merged = load_public(&previous)?;
            merged.merge(vec![CertificateInfo::Cert(certificate)]);
            certificate = merged;
            secret = secret.or_else(|| previous.secret.clone());
        } else if self.keys()?.len() >= 256 {
            return Err(invalid("native keyring is full"));
        }
        let public = engine(Vec::<u8>::try_from(&certificate))?;
        self.write_record(KeyRecord {
            fingerprint: fingerprint.clone(),
            public: B64.encode(public),
            secret,
        })?;
        Ok(fingerprint)
    }
    pub fn export(
        &self,
        fingerprint: &str,
        private: bool,
        armor: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let record = self.record(fingerprint)?;
        let mut output = Zeroizing::new(Vec::new());
        if private {
            let secret = load_secret(&record)?;
            engine(secret.save(armor, &mut *output))?;
        } else {
            engine(load_public(&record)?.save(armor, &mut *output))?;
        }
        Ok(output)
    }
    pub fn operate(&self, operation: Operation<'_>) -> Result<Output> {
        let Operation {
            action,
            input,
            signature,
            recipients,
            private_key,
            expected,
            password,
            armor,
            require_pq,
        } = operation;
        if input.len() > MAX_DOCUMENT || signature.len() > MAX_DOCUMENT {
            return Err(Error::TooLarge);
        }
        let password = Password::from(password.unwrap_or(""));
        match action {
            Action::Sign => {
                if input.len() > MAX_PLAINTEXT {
                    return Err(Error::TooLarge);
                }
                let record = self.record(private_key)?;
                let (signer, pq) = choose_signer(&record, require_pq)?;
                let signature = engine(signer.sign_data(
                    input,
                    rpgpie::message::SignatureMode::Binary,
                    &password,
                    if pq {
                        HashAlgorithm::Sha3_512
                    } else {
                        HashAlgorithm::Sha512
                    },
                ))?;
                let mut data = Zeroizing::new(Vec::new());
                engine(rpgpie::signature::save(
                    std::slice::from_ref(&signature),
                    armor,
                    &mut *data,
                ))?;
                Ok(Output {
                    data,
                    verification: None,
                    pq,
                })
            }
            Action::Verify => {
                if input.len() > MAX_PLAINTEXT {
                    return Err(Error::TooLarge);
                }
                let signatures = load_signatures(signature)?;
                let report = self.verify(input, &signatures, expected, require_pq, false)?;
                Ok(Output {
                    data: Zeroizing::new(Vec::new()),
                    pq: report.all_valid
                        && signatures
                            .iter()
                            .all(|sig| sig.config().is_some_and(|config| config.pub_alg.is_pqc())),
                    verification: Some(report),
                })
            }
            Action::Encrypt | Action::EncryptSign => {
                if input.len() > MAX_PLAINTEXT || recipients.is_empty() || recipients.len() > 256 {
                    return Err(invalid(
                        "select 1 to 256 recipients and at most 16 MiB plaintext",
                    ));
                }
                let mut encryption_keys = Vec::new();
                let mut pq = true;
                let mut seen = BTreeSet::new();
                for id in recipients {
                    if !seen.insert(id) {
                        continue;
                    }
                    let record = self.record(id)?;
                    let checked = Checked::new(load_public(&record)?);
                    let mut keys = checked.valid_encryption_capable_component_keys();
                    keys.sort_by_key(|key| (key.algorithm().is_pqc(), key.created_at()));
                    let key = keys.pop().ok_or_else(|| {
                        invalid("recipient has no currently valid encryption component")
                    })?;
                    if require_pq && !key.algorithm().is_pqc() {
                        return Err(invalid(
                            "recipient would downgrade PQ encryption to a classical key",
                        ));
                    }
                    pq &= key.algorithm().is_pqc();
                    encryption_keys.push(key);
                }
                // SEIPDv1 AES-256 is RFC 9980 compatible and permits v4/v6 recipients together.
                let mut builder = MessageBuilder::from_bytes("", input.to_vec())
                    .seipd_v1(rand::thread_rng(), SymmetricKeyAlgorithm::AES256);
                let signed = if matches!(action, Action::EncryptSign) {
                    Some(choose_signer(&self.record(private_key)?, require_pq)?.0)
                } else {
                    None
                };
                pq &= signed
                    .as_ref()
                    .is_none_or(|signer| signer.algorithm().is_pqc());
                if let Some(signer) = &signed {
                    builder.sign(signer, password, signer.hash_alg());
                }
                for key in &encryption_keys {
                    engine(builder.encrypt_to_key(rand::thread_rng(), key))?;
                }
                let data = if armor {
                    engine(builder.to_armored_string(rand::thread_rng(), Default::default()))?
                        .into_bytes()
                } else {
                    engine(builder.to_vec(rand::thread_rng()))?
                };
                Ok(Output {
                    data: Zeroizing::new(data),
                    verification: None,
                    pq,
                })
            }
            Action::Decrypt | Action::DecryptVerify => {
                let secret = load_secret(&self.record(private_key)?)?;
                let (mut message, _) = engine(Message::from_reader(std::io::Cursor::new(input)))?;
                for _ in 0..8 {
                    if !message.is_compressed() {
                        break;
                    }
                    message = engine(message.decompress())?;
                }
                if !message.is_encrypted() {
                    return Err(invalid("an encrypted OpenPGP message is required"));
                }
                let recipients_pq = match &message {
                    Message::Encrypted { esk, .. } => !esk.is_empty() && esk.iter().all(|esk| matches!(esk, pgp::composed::Esk::PublicKeyEncryptedSessionKey(packet) if packet.algorithm().is_ok_and(|algorithm| [35,36].contains(&u8::from(algorithm))))),
                    _ => false,
                };
                if require_pq && !recipients_pq {
                    return Err(invalid(
                        "classical or password recipient prevents a PQ confidentiality claim",
                    ));
                }
                message = engine(message.decrypt(&password, secret.key()))?;
                for _ in 0..8 {
                    message = engine(message.decompress())?;
                }
                if message.is_compressed() {
                    return Err(invalid("compression nesting limit exceeded"));
                }
                let mut data = Zeroizing::new(Vec::new());
                (&mut message)
                    .take((MAX_PLAINTEXT + 1) as u64)
                    .read_to_end(&mut data)?;
                if data.len() > MAX_PLAINTEXT {
                    return Err(Error::TooLarge);
                }
                let signatures = match &message {
                    Message::Signed { reader, .. } if reader.get_ref().is_literal() => reader
                        .signatures()
                        .ok_or_else(|| invalid("incomplete signed message"))?
                        .iter()
                        .map(|packet| packet.signature().clone())
                        .collect::<Vec<_>>(),
                    Message::Literal { .. } => Vec::new(),
                    _ => return Err(invalid("unsupported nested OpenPGP message")),
                };
                if matches!(action, Action::DecryptVerify) {
                    let mut report =
                        self.verify(data.as_slice(), &signatures, expected, require_pq, true)?;
                    let checked = self
                        .records(false)?
                        .iter()
                        .map(|record| load_public(record).map(Checked::new))
                        .collect::<Result<Vec<_>>>()?;
                    for (index, signature) in report.signatures.iter_mut().enumerate() {
                        if signature.status != SignatureStatus::Valid {
                            continue;
                        }
                        let matched = checked.iter().any(|certificate| {
                            certificate
                                .valid_signing_capable_component_keys_at(Timestamp::now())
                                .iter()
                                .any(|verifier| {
                                    let fingerprint = verifier
                                        .as_componentkey()
                                        .fingerprint()
                                        .to_string()
                                        .to_ascii_uppercase();
                                    signature.fingerprint.as_ref() == Some(&fingerprint)
                                        && message
                                            .verify_nested_explicit(
                                                index,
                                                verifier.as_componentkey(),
                                            )
                                            .is_ok()
                                })
                        });
                        if !matched {
                            signature.status = SignatureStatus::Invalid;
                            report.all_valid = false;
                        }
                    }
                    if !report.all_valid {
                        data.zeroize();
                    } else {
                        report.content_released = true;
                    }
                    Ok(Output {
                        data,
                        pq: recipients_pq
                            && report.all_valid
                            && signatures.iter().all(|sig| {
                                sig.config().is_some_and(|config| config.pub_alg.is_pqc())
                            }),
                        verification: Some(report),
                    })
                } else {
                    Ok(Output {
                        data,
                        verification: None,
                        pq: recipients_pq,
                    })
                }
            }
        }
    }
    pub fn verify_detached_reader<R: Read>(
        &self,
        data: R,
        signature: &[u8],
        expected: &str,
    ) -> Result<VerificationReport> {
        if signature.len() > MAX_DOCUMENT {
            return Err(Error::TooLarge);
        }
        self.verify(data, &load_signatures(signature)?, expected, false, false)
    }
    fn verify<R: Read>(
        &self,
        data: R,
        signatures: &[pgp::packet::Signature],
        expected: &str,
        require_pq: bool,
        decryption_ok: bool,
    ) -> Result<VerificationReport> {
        if signatures.len() > 32 {
            return Err(invalid("at most 32 signatures"));
        }
        if !expected.is_empty() && !valid_fingerprint(expected) {
            return Err(invalid("full expected primary fingerprint required"));
        }
        let records = self.records(false)?;
        let certs: Vec<_> = records.iter().map(load_public).collect::<Result<_>>()?;
        // rpgpie hashes all signature configurations in a single bounded pass.
        let verified = engine(rpgpie::detached::verify(data, signatures, &certs))?;
        let now = Timestamp::now();
        let mut reports = Vec::new();
        for signature in signatures {
            let mut report = SignatureReport {
                status: SignatureStatus::Invalid,
                created_at: signature.created().map(|time| time.as_secs() as u64),
                ..Default::default()
            };
            if let Some(config) = signature.config() {
                report.public_key_algorithm = Some(u8::from(config.pub_alg) as u32);
                report.hash_algorithm = Some(u8::from(config.hash_alg) as u32);
            }
            let expires_at = signature
                .created()
                .zip(signature.signature_expiration_time())
                .filter(|(_, duration)| duration.as_secs() != 0)
                .map(|(time, duration)| time.as_secs() as u64 + duration.as_secs() as u64);
            report.expires_at = expires_at;
            report.signature_expired = expires_at.is_some_and(|time| time <= now.as_secs() as u64);
            for valid in verified
                .iter()
                .filter(|valid| std::ptr::eq(valid.sig.as_ref(), signature))
            {
                let Some(certificate) = valid.certs.first() else {
                    continue;
                };
                let checked = Checked::new((*certificate).clone());
                let valid_now = checked
                    .valid_signing_capable_component_keys_at(now)
                    .iter()
                    .any(|key| key.as_componentkey().fingerprint() == valid.component);
                let algorithm_ok = signature.config().is_some_and(|config| {
                    config.hash_alg.digest_size().is_some_and(|size| size >= 32)
                        && (!require_pq || config.pub_alg.is_pqc())
                });
                report.primary_fingerprint =
                    Some(certificate.fingerprint().to_string().to_ascii_uppercase());
                report.fingerprint = Some(valid.component.to_string().to_ascii_uppercase());
                report.identity = checked
                    .primary_user_id()
                    .map(|user| String::from_utf8_lossy(user.id.id()).into_owned());
                report.key_revoked = checked.revoked_at(now);
                report.key_expired = !valid_now && !report.key_revoked;
                if valid_now && algorithm_ok && !report.signature_expired {
                    report.status = SignatureStatus::Valid;
                    break;
                }
            }
            reports.push(report);
        }
        let expected_signer = (!expected.is_empty()).then(|| expected.to_owned());
        let expected_signer_matches = expected_signer.as_ref().map(|expected| {
            reports
                .iter()
                .all(|signature| signature.primary_fingerprint.as_ref() == Some(expected))
                && !reports.is_empty()
        });
        let all_valid = !reports.is_empty()
            && reports
                .iter()
                .all(|signature| signature.status == SignatureStatus::Valid)
            && expected_signer_matches != Some(false);
        Ok(VerificationReport {
            signatures: reports,
            all_valid,
            expected_signer,
            expected_signer_matches,
            decryption_ok,
            content_released: false,
        })
    }
}

fn load_signatures(bytes: &[u8]) -> Result<Vec<pgp::packet::Signature>> {
    let (signatures, _) = engine(DetachedSignature::from_reader_many(std::io::Cursor::new(
        bytes,
    )))?;
    let mut result = Vec::new();
    for signature in signatures {
        result.push(engine(signature)?.signature);
        if result.len() > 32 {
            return Err(invalid("too many signatures"));
        }
    }
    if result.is_empty() {
        return Err(invalid("no detached signature"));
    }
    Ok(result)
}
fn load_public(record: &KeyRecord) -> Result<Certificate> {
    engine(Certificate::try_from(decode(&record.public)?.as_slice()))
}
fn load_secret(record: &KeyRecord) -> Result<Tsk> {
    let mut secret = engine(Tsk::try_from(
        decode(
            record
                .secret
                .as_ref()
                .ok_or_else(|| invalid("local private key required"))?,
        )?
        .as_slice(),
    ))?;
    secret.merge(vec![CertificateInfo::Cert(load_public(record)?)]);
    Ok(secret)
}
fn choose_signer(record: &KeyRecord, require_pq: bool) -> Result<(rpgpie::tsk::DataSigner, bool)> {
    let secret = load_secret(record)?;
    let mut keys: Vec<_> = secret.signing_capable_component_keys().collect();
    keys.sort_by_key(|key| (key.algorithm().is_pqc(), key.created_at()));
    let key = keys
        .pop()
        .ok_or_else(|| invalid("no currently valid signing component"))?;
    let pq = key.algorithm().is_pqc();
    if require_pq && !pq {
        return Err(invalid("a PQ composite signing key is required"));
    }
    Ok((key, pq))
}
fn wire_policy(public: &SignedPublicKey) -> Result<()> {
    let mut keys: Vec<&dyn KeyDetails> = vec![&public.primary_key];
    for sub in &public.public_subkeys {
        keys.push(&sub.key);
    }
    for key in keys {
        let id = u8::from(key.algorithm());
        if ((30..=34).contains(&id) || id == 36) && key.version() != KeyVersion::V6 {
            return Err(invalid(
                "RFC 9980 requires v6 key material for this algorithm",
            ));
        }
    }
    for sub in &public.public_subkeys {
        if sub.algorithm().is_pqc()
            && sub.signatures.iter().any(|sig| {
                sig.config().is_some_and(|config| {
                    config.hash_alg.digest_size().is_none_or(|size| size < 32)
                })
            })
        {
            return Err(invalid("weak PQ subkey binding hash"));
        }
    }
    Ok(())
}
pub fn validate_record(record: &KeyRecord) -> Result<()> {
    if !valid_fingerprint(&record.fingerprint) {
        return Err(invalid("invalid native key fingerprint"));
    }
    let public = load_public(record)?;
    if public.fingerprint().to_string().to_ascii_uppercase() != record.fingerprint {
        return Err(invalid("native public fingerprint mismatch"));
    }
    let public_raw: SignedPublicKey = public.into();
    wire_policy(&public_raw)?;
    if let Some(secret) = &record.secret {
        let (secret, _) = engine(SignedSecretKey::from_reader_single(
            decode(secret)?.as_slice(),
        ))?;
        if fp(&secret.primary_key) != record.fingerprint
            || !secret.primary_key.secret_params().is_encrypted()
            || secret
                .secret_subkeys
                .iter()
                .any(|key| !key.secret_params().is_encrypted())
        {
            return Err(invalid(
                "private key must be protected and match its public fingerprint",
            ));
        }
    }
    Ok(())
}
fn describe(record: &KeyRecord) -> Result<Key> {
    let public = load_public(record)?;
    let checked = Checked::new(public.clone());
    let now = Timestamp::now();
    let enc = checked.valid_encryption_capable_component_keys();
    let sign = checked.valid_signing_capable_component_keys_at(now);
    let expires_at = checked
        .active_certificate_self_signature_at(now)
        .and_then(|sig| sig.key_expiration_time())
        .filter(|duration| duration.as_secs() != 0)
        .map(|duration| {
            checked.primary_creation_time().as_secs() as u64 + duration.as_secs() as u64
        });
    let raw: SignedPublicKey = public.into();
    let mut algorithms = vec![Algorithm {
        id: u8::from(raw.algorithm()),
        name: algorithm_name(u8::from(raw.algorithm())).into(),
        fingerprint: fp(&raw),
        version: u8::from(raw.version()),
    }];
    for key in &raw.public_subkeys {
        algorithms.push(Algorithm {
            id: u8::from(key.algorithm()),
            name: algorithm_name(u8::from(key.algorithm())).into(),
            fingerprint: fp(key),
            version: u8::from(key.version()),
        });
    }
    Ok(Key {
        fingerprint: record.fingerprint.clone(),
        label: checked
            .primary_user_id()
            .map(|user| String::from_utf8_lossy(user.id.id()).into_owned())
            .unwrap_or_else(|| record.fingerprint.clone()),
        secret: record.secret.is_some(),
        encrypt: !enc.is_empty(),
        sign: record.secret.is_some() && !sign.is_empty(),
        valid: engine(checked.primary_valid_at(now))?,
        revoked: checked.revoked_at(now),
        expired: expires_at.is_some_and(|time| time <= now.as_secs() as u64),
        expires_at,
        pq_encrypt: enc.iter().any(|key| key.algorithm().is_pqc()),
        pq_sign: sign
            .iter()
            .any(|key| key.as_componentkey().algorithm().is_pqc()),
        algorithms,
    })
}

#[cfg(test)]
mod tests;
