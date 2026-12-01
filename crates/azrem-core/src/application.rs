//! Profile-local preferences and an authenticated, live application vault.
use crate::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, io::Write, path::Path, time::Instant};
use zeroize::{Zeroize, Zeroizing};
pub const MAX_VAULT: usize = 96 * 1024 * 1024;
const MAX_DATA: usize = 64 * 1024 * 1024;
const VAULT: &str = "application-vault.json";
const PREFS: &str = "application-preferences.json";
fn invalid(message: &str) -> Error {
    Error::Invalid(format!("application: {message}"))
}
pub fn atomic(path: &Path, data: &[u8]) -> Result<()> {
    if path
        .symlink_metadata()
        .is_ok_and(|metadata| !metadata.is_file())
    {
        return Err(invalid("state file must be regular, not a link"));
    }
    let parent = crate::files::destination_parent(path);
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(data)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}
pub fn regular(path: &Path, limit: usize) -> Result<Vec<u8>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(invalid("regular non-symlink state file required"));
    }
    crate::read_limited(path, limit)
}
fn identifier() -> String {
    let mut bytes = [0; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn id_valid(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}
fn string(value: &str, max: usize) -> Result<()> {
    if value.len() > max || value.contains('\0') {
        Err(invalid("invalid or oversized field"))
    } else {
        Ok(())
    }
}
fn fingerprint(value: &str) -> bool {
    value.is_empty()
        || [40, 64].contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub language: String,
    pub default_mode: String,
    pub default_engine: String,
    pub armor: bool,
    pub signature_mode: String,
    pub openpgp_profile: String,
    pub pq_profile: String,
    pub keyserver: String,
    pub autosave: bool,
    pub restore_session: bool,
    pub auto_lock_minutes: u32,
    pub editor_font_size: u8,
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            language: "fr".into(),
            default_mode: "openpgp".into(),
            default_engine: "gnupg".into(),
            armor: true,
            signature_mode: "detached".into(),
            openpgp_profile: "rsa4096".into(),
            pq_profile: "x25519_frodokem1344_slhdsa_sha2_256f".into(),
            keyserver: "https://keys.openpgp.org".into(),
            autosave: true,
            restore_session: true,
            auto_lock_minutes: 15,
            editor_font_size: 13,
        }
    }
}
impl Preferences {
    pub fn validate(&self) -> Result<()> {
        if !["fr", "en", "kab"].contains(&self.language.as_str())
            || !["openpgp", "pq"].contains(&self.default_mode.as_str())
            || !["gnupg", "rpgp"].contains(&self.default_engine.as_str())
            || !["detached", "embedded", "clear"].contains(&self.signature_mode.as_str())
            || self.auto_lock_minutes > 1440
            || !(11..=24).contains(&self.editor_font_size)
        {
            return Err(invalid("unsupported profile preference"));
        }
        crate::openpgp::Profile::from_id(&self.openpgp_profile)?;
        crate::pq::Profile::from_id(&self.pq_profile)?;
        string(&self.keyserver, 2048)?;
        crate::openpgp::Keyserver::new(&self.keyserver)?;
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAttachment {
    pub kind: String,
    pub path: Option<String>,
    pub name: Option<String>,
    pub media_type: Option<String>,
    pub data_base64: Option<String>,
    pub content_id: Option<String>,
}
impl Drop for SessionAttachment {
    fn drop(&mut self) {
        if let Some(value) = &mut self.data_base64 {
            value.zeroize();
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailSession {
    pub headers: crate::mime::Headers,
    pub text: String,
    pub attachments: Vec<SessionAttachment>,
    pub options: crate::mime::ComposeOptions,
    pub source_eml: Option<String>,
    pub result_eml: Option<String>,
    pub reply_identity: String,
}
impl Drop for MailSession {
    fn drop(&mut self) {
        self.text.zeroize();
        self.source_eml.zeroize();
        self.result_eml.zeroize();
        self.reply_identity.zeroize();
        if let Some(html) = &mut self.options.html {
            html.zeroize();
        }
        for field in [
            &mut self.headers.from,
            &mut self.headers.to,
            &mut self.headers.cc,
            &mut self.headers.subject,
            &mut self.headers.reply_to,
            &mut self.headers.references,
            &mut self.headers.in_reply_to,
        ] {
            field.zeroize();
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub id: u64,
    pub mode: String,
    pub kind: String,
    pub engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_binding: Option<String>,
    pub title: String,
    pub dirty: bool,
    pub input: String,
    pub output: String,
    pub signature: String,
    pub recipients: Vec<String>,
    pub groups: Vec<String>,
    pub signer: String,
    pub signature_mode: String,
    pub require_pq: bool,
    pub private_key: String,
    pub im: bool,
    pub mail: Option<MailSession>,
}
impl Drop for Document {
    fn drop(&mut self) {
        self.title.zeroize();
        self.input.zeroize();
        self.output.zeroize();
        self.signature.zeroize();
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub version: u32,
    pub documents: Vec<Document>,
    pub active_id: u64,
    pub mode: String,
    pub tab: String,
}
impl Session {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1
            || self.documents.is_empty()
            || self.documents.len() > 16
            || !self
                .documents
                .iter()
                .any(|document| document.id == self.active_id && document.mode == self.mode)
            || !["text", "files"].contains(&self.tab.as_str())
        {
            return Err(invalid("invalid editor session"));
        }
        let mut ids = BTreeSet::new();
        for document in &self.documents {
            if document.id == 0
                || !ids.insert(document.id)
                || !["openpgp", "pq"].contains(&document.mode.as_str())
                || !["text", "mail"].contains(&document.kind.as_str())
                || !(["gnupg", "rpgp"].contains(&document.engine.as_str())
                    || document.engine.strip_prefix("sop:").is_some_and(id_valid))
                || document.provider_binding.as_ref().is_some_and(|binding| {
                    binding.len() != 64 || !binding.bytes().all(|b| b.is_ascii_hexdigit())
                })
                || document.engine.starts_with("sop:")
                    && (document.kind != "text"
                        || document.mode != "openpgp"
                        || document.im
                        || !document.groups.is_empty()
                        || document.signature_mode != "detached")
                || !["detached", "embedded", "clear"].contains(&document.signature_mode.as_str())
                || document.title.chars().count() > 80
                || document.recipients.len() > 256
                || document.groups.len() > 128
                || !document
                    .recipients
                    .iter()
                    .all(|fp| fingerprint(fp) && !fp.is_empty())
                || !fingerprint(&document.signer)
                || !fingerprint(&document.private_key)
                || document.mode == "pq"
                    && (document.kind != "text" || document.im || document.engine != "gnupg")
                || document.kind == "mail"
                    && (document.engine != "gnupg" || document.mail.is_none())
            {
                return Err(invalid("invalid document in editor session"));
            }
            string(&document.input, 32 * 1024 * 1024)?;
            string(&document.output, 32 * 1024 * 1024)?;
            string(&document.signature, 32 * 1024 * 1024)?;
            for group in &document.groups {
                if !id_valid(group) {
                    return Err(invalid("invalid recipient group ID"));
                }
            }
            if let Some(mail) = &document.mail {
                if document.kind != "mail" || mail.attachments.len() > 32 {
                    return Err(invalid("invalid mail draft"));
                }
                string(&mail.text, 16 * 1024 * 1024)?;
                if let Some(html) = &mail.options.html {
                    string(html, 16 * 1024 * 1024)?;
                }
                for value in [&mail.source_eml, &mail.result_eml].into_iter().flatten() {
                    if value.len() > 32 * 1024 * 1024 * 4 / 3 + 4
                        || B64
                            .decode(value)
                            .map_err(|_| invalid("invalid EML encoding"))?
                            .len()
                            > 32 * 1024 * 1024
                    {
                        return Err(invalid("oversized EML session"));
                    }
                }
                for attachment in &mail.attachments {
                    match attachment.kind.as_str() {
                        "file" => {
                            string(
                                attachment
                                    .path
                                    .as_deref()
                                    .ok_or_else(|| invalid("missing attachment path"))?,
                                4096,
                            )?;
                            if attachment.data_base64.is_some() {
                                return Err(invalid("unexpected attachment bytes"));
                            }
                        }
                        "data" => {
                            let data = attachment
                                .data_base64
                                .as_deref()
                                .ok_or_else(|| invalid("missing attachment bytes"))?;
                            if data.len() > 16 * 1024 * 1024 * 4 / 3 + 4
                                || B64
                                    .decode(data)
                                    .map_err(|_| invalid("invalid attachment encoding"))?
                                    .len()
                                    > 16 * 1024 * 1024
                            {
                                return Err(Error::TooLarge);
                            }
                            string(
                                attachment
                                    .name
                                    .as_deref()
                                    .ok_or_else(|| invalid("missing attachment name"))?,
                                255,
                            )?;
                        }
                        _ => return Err(invalid("unknown attachment kind")),
                    }
                }
            }
        }
        if serde_json::to_vec(self)?.len() > 32 * 1024 * 1024 {
            return Err(invalid("editor session exceeds 32 MiB"));
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEntry {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub content: String,
}
impl Drop for VaultEntry {
    fn drop(&mut self) {
        self.name.zeroize();
        self.content.zeroize();
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationData {
    pub version: u32,
    pub preferences: Preferences,
    pub session: Option<Session>,
    pub entries: Vec<VaultEntry>,
}
impl Default for ApplicationData {
    fn default() -> Self {
        Self {
            version: 1,
            preferences: Preferences::default(),
            session: None,
            entries: Vec::new(),
        }
    }
}
impl ApplicationData {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 || self.entries.len() > 256 {
            return Err(invalid("application data version/entry limit"));
        }
        self.preferences.validate()?;
        if let Some(session) = &self.session {
            session.validate()?;
        }
        let mut ids = BTreeSet::new();
        for entry in &self.entries {
            if !id_valid(&entry.id)
                || !ids.insert(&entry.id)
                || !["note", "file"].contains(&entry.kind.as_str())
                || entry.name.is_empty()
                || entry.name.len() > 255
            {
                return Err(invalid("invalid vault entry"));
            }
            string(&entry.content, 24 * 1024 * 1024)?;
            if entry.kind == "file"
                && B64
                    .decode(&entry.content)
                    .map_err(|_| invalid("invalid vault file"))?
                    .len()
                    > 16 * 1024 * 1024
            {
                return Err(Error::TooLarge);
            }
        }
        if serde_json::to_vec(self)?.len() > MAX_DATA {
            return Err(Error::TooLarge);
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    nonce: String,
    ciphertext: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Container {
    kind: String,
    version: u32,
    id: String,
    revision: u64,
    salt: String,
    wrapped_key: Sealed,
    data: Sealed,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlainPreferences {
    version: u32,
    revision: u64,
    preferences: Preferences,
}
#[derive(Serialize)]
pub struct Status {
    pub configured: bool,
    pub locked: bool,
    pub revision: u64,
    pub preferences: Preferences,
    pub entries: Vec<EntrySummary>,
    pub has_session: bool,
}
#[derive(Serialize)]
pub struct EntrySummary {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub bytes: usize,
}
#[derive(Default)]
pub struct LiveVault {
    key: Option<Zeroizing<[u8; 32]>>,
    last_activity: Option<Instant>,
    timeout_minutes: u32,
}

fn decode(value: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    if value.len() > limit.div_ceil(3) * 4 {
        return Err(Error::TooLarge);
    }
    let bytes = Zeroizing::new(
        B64.decode(value)
            .map_err(|_| invalid("invalid sealed encoding"))?,
    );
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}
fn derive(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if password.len() > 4096 || salt.len() != 16 {
        return Err(invalid("invalid wrap parameters"));
    }
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(65536, 3, 1, Some(32)).map_err(|_| invalid("KDF"))?,
    )
    .hash_password_into(password.as_bytes(), salt, &mut *key)
    .map_err(|_| invalid("KDF"))?;
    Ok(key)
}
fn seal(key: &[u8; 32], plaintext: &[u8], aad: &str) -> Result<Sealed> {
    let mut nonce = [0; 24];
    OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| Error::Authentication)?;
    Ok(Sealed {
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(cipher),
    })
}
fn open(key: &[u8; 32], sealed: &Sealed, aad: &str) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = decode(&sealed.nonce, 24)?;
    if nonce.len() != 24 {
        return Err(invalid("invalid nonce"));
    }
    let ciphertext = decode(&sealed.ciphertext, MAX_DATA + 16)?;
    Ok(Zeroizing::new(
        XChaCha20Poly1305::new(key.into())
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| Error::Authentication)?,
    ))
}
fn load(root: &Path) -> Result<Container> {
    let value: Container = serde_json::from_slice(&regular(&root.join(VAULT), MAX_VAULT)?)?;
    if value.kind != "azrem-application-vault" || value.version != 1 || !id_valid(&value.id) {
        return Err(invalid("invalid vault format"));
    }
    Ok(value)
}
fn plain(root: &Path) -> Result<PlainPreferences> {
    let path = root.join(PREFS);
    if !path.try_exists()? {
        return Ok(PlainPreferences {
            version: 1,
            revision: 0,
            preferences: Preferences::default(),
        });
    }
    let value: PlainPreferences = serde_json::from_slice(&regular(&path, 16384)?)?;
    if value.version != 1 {
        return Err(invalid("invalid preferences version"));
    }
    value.preferences.validate()?;
    Ok(value)
}
impl LiveVault {
    pub fn configured(root: &Path) -> Result<bool> {
        match root.join(VAULT).symlink_metadata() {
            Ok(metadata) if metadata.is_file() => Ok(true),
            Ok(_) => Err(invalid("vault must be a regular file")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
    pub fn lock(&mut self) {
        self.key = None;
        self.last_activity = None;
    }
    pub fn expire(&mut self) -> bool {
        if self.key.is_some()
            && self.timeout_minutes > 0
            && self.last_activity.is_some_and(|time| {
                time.elapsed().as_secs() >= u64::from(self.timeout_minutes) * 60
            })
        {
            self.lock();
            true
        } else {
            false
        }
    }
    pub fn touch(&mut self) {
        if self.key.is_some() {
            self.last_activity = Some(Instant::now());
        }
    }
    pub fn locked(&self, root: &Path) -> Result<bool> {
        Ok(Self::configured(root)? && self.key.is_none())
    }
    pub fn read(&mut self, root: &Path) -> Result<(u64, ApplicationData)> {
        let container = load(root)?;
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| invalid("application vault is locked"))?;
        let clear = open(
            key,
            &container.data,
            &format!(
                "Azrem application data v1:{}:{}",
                container.id, container.revision
            ),
        )?;
        let data: ApplicationData = serde_json::from_slice(&clear)?;
        data.validate()?;
        self.timeout_minutes = data.preferences.auto_lock_minutes;
        self.touch();
        Ok((container.revision, data))
    }
    pub fn status(&mut self, root: &Path) -> Result<Status> {
        if !Self::configured(root)? {
            let preferences = plain(root)?;
            return Ok(Status {
                configured: false,
                locked: false,
                revision: preferences.revision,
                preferences: preferences.preferences,
                entries: Vec::new(),
                has_session: false,
            });
        }
        let container = load(root)?;
        if self.key.is_none() {
            return Ok(Status {
                configured: true,
                locked: true,
                revision: container.revision,
                preferences: Preferences::default(),
                entries: Vec::new(),
                has_session: false,
            });
        }
        let previous = self.last_activity;
        let (revision, data) = self.read(root)?;
        self.last_activity = previous;
        Ok(Status {
            configured: true,
            locked: false,
            revision,
            preferences: data.preferences.clone(),
            has_session: data.session.is_some(),
            entries: data
                .entries
                .iter()
                .map(|entry| EntrySummary {
                    id: entry.id.clone(),
                    name: entry.name.clone(),
                    kind: entry.kind.clone(),
                    bytes: if entry.kind == "file" {
                        entry.content.len() / 4 * 3
                    } else {
                        entry.content.len()
                    },
                })
                .collect(),
        })
    }
    pub fn create(&mut self, root: &Path, password: &str, data: ApplicationData) -> Result<()> {
        if Self::configured(root)? {
            return Err(invalid("vault already configured"));
        }
        if password.chars().count() < 12 {
            return Err(invalid("vault phrase needs at least 12 characters"));
        }
        data.validate()?;
        let id = identifier();
        let mut key = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(&mut *key);
        let mut salt = [0; 16];
        OsRng.fill_bytes(&mut salt);
        let wrapped_key = seal(
            &*derive(password, &salt)?,
            &*key,
            &format!("Azrem application key v1:{id}"),
        )?;
        let clear = Zeroizing::new(serde_json::to_vec(&data)?);
        let container = Container {
            kind: "azrem-application-vault".into(),
            version: 1,
            id: id.clone(),
            revision: 1,
            salt: B64.encode(salt),
            wrapped_key,
            data: seal(&key, &clear, &format!("Azrem application data v1:{id}:1"))?,
        };
        crate::write_new(&root.join(VAULT), &serde_json::to_vec(&container)?)?;
        self.key = Some(key);
        self.timeout_minutes = data.preferences.auto_lock_minutes;
        self.touch();
        if root.join(PREFS).try_exists()? {
            if !root.join(PREFS).symlink_metadata()?.is_file() {
                return Err(invalid("preferences file is not regular"));
            }
            std::fs::remove_file(root.join(PREFS))?;
        }
        Ok(())
    }
    pub fn unlock(&mut self, root: &Path, password: &str) -> Result<()> {
        let container = load(root)?;
        let salt = decode(&container.salt, 16)?;
        let wrapping = derive(password, &salt)?;
        let bytes = open(
            &wrapping,
            &container.wrapped_key,
            &format!("Azrem application key v1:{}", container.id),
        )?;
        if bytes.len() != 32 {
            return Err(invalid("invalid application key"));
        }
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&bytes);
        let clear = open(
            &key,
            &container.data,
            &format!(
                "Azrem application data v1:{}:{}",
                container.id, container.revision
            ),
        )?;
        let data: ApplicationData = serde_json::from_slice(&clear)?;
        data.validate()?;
        self.timeout_minutes = data.preferences.auto_lock_minutes;
        self.key = Some(key);
        self.touch();
        Ok(())
    }
    pub fn commit(&mut self, root: &Path, expected: u64, data: &ApplicationData) -> Result<u64> {
        data.validate()?;
        let mut container = load(root)?;
        if container.revision != expected {
            return Err(invalid("application state changed; refresh before saving"));
        }
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| invalid("application vault is locked"))?;
        open(
            key,
            &container.data,
            &format!(
                "Azrem application data v1:{}:{}",
                container.id, container.revision
            ),
        )?;
        container.revision = container
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("revision overflow"))?;
        let clear = Zeroizing::new(serde_json::to_vec(data)?);
        container.data = seal(
            key,
            &clear,
            &format!(
                "Azrem application data v1:{}:{}",
                container.id, container.revision
            ),
        )?;
        atomic(&root.join(VAULT), &serde_json::to_vec(&container)?)?;
        self.timeout_minutes = data.preferences.auto_lock_minutes;
        self.touch();
        Ok(container.revision)
    }
    pub fn preferences(&mut self, root: &Path, value: Preferences, expected: u64) -> Result<()> {
        value.validate()?;
        if Self::configured(root)? {
            let (revision, mut data) = self.read(root)?;
            if revision != expected {
                return Err(invalid("stale preferences"));
            }
            data.preferences = value;
            self.commit(root, expected, &data)?;
        } else {
            let current = plain(root)?;
            if current.revision != expected {
                return Err(invalid("stale preferences"));
            }
            atomic(
                &root.join(PREFS),
                &serde_json::to_vec(&PlainPreferences {
                    version: 1,
                    revision: expected
                        .checked_add(1)
                        .ok_or_else(|| invalid("revision overflow"))?,
                    preferences: value,
                })?,
            )?;
        }
        Ok(())
    }
    pub fn save_session(
        &mut self,
        root: &Path,
        session: Option<Session>,
        expected: u64,
    ) -> Result<()> {
        if let Some(session) = &session {
            session.validate()?;
        }
        let (revision, mut data) = self.read(root)?;
        if revision != expected {
            return Err(invalid("stale session"));
        }
        data.session = session;
        self.commit(root, expected, &data)?;
        Ok(())
    }
    pub fn put_entry(
        &mut self,
        root: &Path,
        id: Option<String>,
        name: String,
        kind: String,
        content: String,
        expected: u64,
    ) -> Result<String> {
        let (revision, mut data) = self.read(root)?;
        if revision != expected {
            return Err(invalid("stale vault item"));
        }
        let id = id.unwrap_or_else(identifier);
        let entry = VaultEntry {
            id: id.clone(),
            name,
            kind,
            content,
        };
        if let Some(index) = data.entries.iter().position(|entry| entry.id == id) {
            data.entries[index] = entry;
        } else {
            data.entries.push(entry);
        }
        self.commit(root, expected, &data)?;
        Ok(id)
    }
    pub fn delete_entry(&mut self, root: &Path, id: &str, expected: u64) -> Result<()> {
        let (revision, mut data) = self.read(root)?;
        if revision != expected {
            return Err(invalid("stale vault item"));
        }
        let count = data.entries.len();
        data.entries.retain(|entry| entry.id != id);
        if data.entries.len() == count {
            return Err(invalid("vault item not found"));
        }
        self.commit(root, expected, &data)?;
        Ok(())
    }
    pub fn change_phrase(
        &mut self,
        root: &Path,
        current: &str,
        new: &str,
        expected: u64,
    ) -> Result<()> {
        if new.chars().count() < 12 {
            return Err(invalid("vault phrase needs at least 12 characters"));
        }
        self.unlock(root, current)?;
        let (_, data) = self.read(root)?;
        let mut container = load(root)?;
        if container.revision != expected {
            return Err(invalid("stale vault"));
        }
        let mut salt = [0; 16];
        OsRng.fill_bytes(&mut salt);
        container.salt = B64.encode(salt);
        container.wrapped_key = seal(
            &*derive(new, &salt)?,
            &**self.key.as_ref().unwrap(),
            &format!("Azrem application key v1:{}", container.id),
        )?;
        container.revision = container
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("revision overflow"))?;
        let clear = Zeroizing::new(serde_json::to_vec(&data)?);
        container.data = seal(
            self.key.as_ref().unwrap(),
            &clear,
            &format!(
                "Azrem application data v1:{}:{}",
                container.id, container.revision
            ),
        )?;
        atomic(&root.join(VAULT), &serde_json::to_vec(&container)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
