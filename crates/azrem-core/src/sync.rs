use crate::{backup, Error, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub const SYNC_FILENAME: &str = "azrem-sync-v1.azsync";
const CONFIG_FILENAME: &str = "sync-config.json";
const ENVELOPE_KIND: &str = "azrem-sync-envelope";
const ENVELOPE_VERSION: u32 = 1;
const MAX_ENVELOPE_BYTES: usize = 132 * 1024 * 1024;
const WEBDAV_TIMEOUT_SECS: u64 = 45;

fn invalid(msg: &str) -> Error {
    Error::Invalid(format!("sync: {msg}"))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_device_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn default_device_name() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .unwrap_or_else(|| "Azrem-Device".to_string())
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncTransport {
    Folder,
    Webdav,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    pub transport: SyncTransport,
    pub folder_path: String,
    pub webdav_url: String,
    pub webdav_username: String,
    pub device_id: String,
    pub device_name: String,
    pub include_private: bool,
    pub include_application: bool,
    pub sequence: u64,
    pub last_sync_at: Option<u64>,
    pub last_sync_digest: Option<String>,
    pub last_sync_device: Option<String>,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            transport: SyncTransport::Folder,
            folder_path: String::new(),
            webdav_url: String::new(),
            webdav_username: String::new(),
            device_id: random_device_id(),
            device_name: default_device_name(),
            include_private: true,
            include_application: true,
            sequence: 0,
            last_sync_at: None,
            last_sync_digest: None,
            last_sync_device: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEnvelope {
    pub kind: String,
    pub version: u32,
    pub device_id: String,
    pub device_name: String,
    pub profile_name: String,
    pub sequence: u64,
    pub updated_at: u64,
    pub payload_digest: String,
    pub archive: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncEnvelopeMeta {
    pub device_id: String,
    pub device_name: String,
    pub profile_name: String,
    pub sequence: u64,
    pub updated_at: u64,
    pub payload_digest: String,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictState {
    FirstSync,
    UpToDate,
    RemoteNewer,
    Conflict,
}

#[derive(Serialize)]
pub struct SyncInspectReport {
    pub remote: SyncEnvelopeMeta,
    pub summary: backup::Summary,
    pub conflict: ConflictState,
}

#[derive(Serialize)]
pub struct SyncPushReport {
    pub config: SyncConfig,
    pub remote: SyncEnvelopeMeta,
    pub summary: backup::Summary,
}

#[derive(Debug, Default)]
pub struct WebdavAuth<'a> {
    pub username: &'a str,
    pub password: Option<&'a str>,
}

pub fn load_config(profile_root: &Path) -> Result<SyncConfig> {
    let path = profile_root.join(CONFIG_FILENAME);
    if !path.exists() {
        return Ok(SyncConfig::default());
    }
    let bytes = crate::read_limited(&path, 64 * 1024)?;
    let mut cfg: SyncConfig = serde_json::from_slice(&bytes)?;
    if cfg.device_id.trim().is_empty() {
        cfg.device_id = random_device_id();
    }
    if cfg.device_name.trim().is_empty() {
        cfg.device_name = default_device_name();
    }
    Ok(cfg)
}

pub fn save_config(profile_root: &Path, cfg: &SyncConfig) -> Result<()> {
    validate_config(cfg)?;
    let path = profile_root.join(CONFIG_FILENAME);
    let data = serde_json::to_vec_pretty(cfg)?;
    write_atomic(&path, &data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn validate_config(cfg: &SyncConfig) -> Result<()> {
    let name = cfg.device_name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(invalid("device name must be between 1 and 64 characters"));
    }
    match cfg.transport {
        SyncTransport::Folder => {
            if !cfg.folder_path.trim().is_empty() {
                let p = Path::new(cfg.folder_path.trim());
                if !p.is_absolute() {
                    return Err(invalid("sync folder path must be absolute"));
                }
            }
        }
        SyncTransport::Webdav => {
            let url = cfg.webdav_url.trim();
            if !url.is_empty() {
                validate_webdav_url(url)?;
            }
        }
    }
    Ok(())
}

pub fn validate_webdav_url(url: &str) -> Result<String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://") {
        return Err(invalid("WebDAV URL must use https://"));
    }
    if trimmed.len() > 512 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid("WebDAV URL contains invalid characters"));
    }
    let host_part = trimmed.trim_start_matches("https://");
    if host_part.is_empty() || host_part.starts_with('/') {
        return Err(invalid("WebDAV URL must include a host"));
    }
    let final_url = if trimmed.ends_with(".azsync") {
        trimmed.to_string()
    } else if trimmed.ends_with('/') {
        format!("{trimmed}{SYNC_FILENAME}")
    } else {
        format!("{trimmed}/{SYNC_FILENAME}")
    };
    Ok(final_url)
}

fn folder_sync_file(folder: &str) -> Result<PathBuf> {
    let trimmed = folder.trim();
    if trimmed.is_empty() {
        return Err(invalid("choose a sync folder first"));
    }
    let dir = Path::new(trimmed);
    if !dir.is_absolute() {
        return Err(invalid("sync folder path must be absolute"));
    }
    if !dir.exists() || !dir.is_dir() {
        return Err(invalid("sync folder does not exist or is not a directory"));
    }
    let target = dir.join(SYNC_FILENAME);
    if target.exists() {
        let meta = target.symlink_metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(invalid("sync target must be a regular non-symlink file"));
        }
    }
    Ok(target)
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

fn webdav_client() -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(WEBDAV_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Azrem-Sync/1")
        .build()
        .map_err(|e| Error::Network(format!("WebDAV client: {e}")))
}

pub fn build_envelope(
    cfg: &SyncConfig,
    profile_name: &str,
    sealed_archive: &[u8],
) -> (SyncEnvelope, SyncEnvelopeMeta) {
    let payload_digest = sha256_hex(sealed_archive);
    let next_seq = cfg.sequence.saturating_add(1);
    let updated_at = now_unix();
    let archive = B64.encode(sealed_archive);
    let env = SyncEnvelope {
        kind: ENVELOPE_KIND.to_string(),
        version: ENVELOPE_VERSION,
        device_id: cfg.device_id.clone(),
        device_name: cfg.device_name.trim().to_string(),
        profile_name: profile_name.to_string(),
        sequence: next_seq,
        updated_at,
        payload_digest: payload_digest.clone(),
        archive,
    };
    let meta = SyncEnvelopeMeta {
        device_id: env.device_id.clone(),
        device_name: env.device_name.clone(),
        profile_name: env.profile_name.clone(),
        sequence: env.sequence,
        updated_at: env.updated_at,
        payload_digest,
        size_bytes: sealed_archive.len(),
    };
    (env, meta)
}

pub fn parse_envelope(bytes: &[u8]) -> Result<(SyncEnvelope, Zeroizing<Vec<u8>>, SyncEnvelopeMeta)> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(Error::TooLarge);
    }
    let env: SyncEnvelope = serde_json::from_slice(bytes)?;
    if env.kind != ENVELOPE_KIND || env.version != ENVELOPE_VERSION {
        return Err(invalid("unsupported sync envelope format or version"));
    }
    let archive = Zeroizing::new(
        B64.decode(&env.archive)
            .map_err(|_| invalid("invalid base64 archive inside sync envelope"))?,
    );
    if archive.len() > backup::MAX_ARCHIVE {
        return Err(Error::TooLarge);
    }
    let computed = sha256_hex(&archive);
    if computed != env.payload_digest {
        return Err(Error::Authentication);
    }
    let meta = SyncEnvelopeMeta {
        device_id: env.device_id.clone(),
        device_name: env.device_name.clone(),
        profile_name: env.profile_name.clone(),
        sequence: env.sequence,
        updated_at: env.updated_at,
        payload_digest: env.payload_digest.clone(),
        size_bytes: archive.len(),
    };
    Ok((env, archive, meta))
}

pub fn read_remote_bytes(cfg: &SyncConfig, auth: &WebdavAuth<'_>) -> Result<Option<Vec<u8>>> {
    match cfg.transport {
        SyncTransport::Folder => {
            let path = folder_sync_file(&cfg.folder_path)?;
            if !path.exists() {
                return Ok(None);
            }
            Ok(Some(crate::read_limited(&path, MAX_ENVELOPE_BYTES)?))
        }
        SyncTransport::Webdav => {
            let url = validate_webdav_url(&cfg.webdav_url)?;
            let client = webdav_client()?;
            let mut req = client.get(&url);
            if !auth.username.trim().is_empty() {
                req = req.basic_auth(auth.username.trim(), auth.password);
            }
            let resp = req
                .send()
                .map_err(|e| Error::Network(format!("WebDAV GET failed: {e}")))?;
            if resp.status().as_u16() == 404 {
                return Ok(None);
            }
            if !resp.status().is_success() {
                return Err(Error::Network(format!(
                    "WebDAV GET returned HTTP {}",
                    resp.status()
                )));
            }
            let bytes = resp
                .bytes()
                .map_err(|e| Error::Network(format!("WebDAV read failed: {e}")))?;
            if bytes.len() > MAX_ENVELOPE_BYTES {
                return Err(Error::TooLarge);
            }
            Ok(Some(bytes.to_vec()))
        }
    }
}

pub fn write_remote_bytes(
    cfg: &SyncConfig,
    auth: &WebdavAuth<'_>,
    data: &[u8],
) -> Result<()> {
    match cfg.transport {
        SyncTransport::Folder => {
            let path = folder_sync_file(&cfg.folder_path)?;
            write_atomic(&path, data)?;
            Ok(())
        }
        SyncTransport::Webdav => {
            let url = validate_webdav_url(&cfg.webdav_url)?;
            let client = webdav_client()?;
            let mut req = client
                .put(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(data.to_vec());
            if !auth.username.trim().is_empty() {
                req = req.basic_auth(auth.username.trim(), auth.password);
            }
            let resp = req
                .send()
                .map_err(|e| Error::Network(format!("WebDAV PUT failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(Error::Network(format!(
                    "WebDAV PUT returned HTTP {}",
                    resp.status()
                )));
            }
            Ok(())
        }
    }
}

pub fn classify_conflict(cfg: &SyncConfig, remote: &SyncEnvelopeMeta) -> ConflictState {
    match &cfg.last_sync_digest {
        None => ConflictState::FirstSync,
        Some(local_digest) if local_digest == &remote.payload_digest => ConflictState::UpToDate,
        Some(_) if remote.device_id != cfg.device_id && remote.sequence <= cfg.sequence => {
            ConflictState::Conflict
        }
        Some(_) if remote.device_id != cfg.device_id => ConflictState::RemoteNewer,
        Some(_) => ConflictState::Conflict,
    }
}

pub fn inspect_remote(
    cfg: &SyncConfig,
    sync_password: &str,
    auth: &WebdavAuth<'_>,
) -> Result<(SyncInspectReport, backup::Payload)> {
    let raw = read_remote_bytes(cfg, auth)?
        .ok_or_else(|| invalid("no sync file found at the configured destination"))?;
    let (_env, archive, meta) = parse_envelope(&raw)?;
    let (payload, digest) = backup::open(&archive, sync_password)?;
    let conflict = classify_conflict(cfg, &meta);
    let summary = payload.summary(digest);
    Ok((
        SyncInspectReport {
            remote: meta,
            summary,
            conflict,
        },
        payload,
    ))
}

pub fn push_payload(
    profile_root: &Path,
    cfg: &mut SyncConfig,
    profile_name: &str,
    payload: &backup::Payload,
    sync_password: &str,
    auth: &WebdavAuth<'_>,
    force: bool,
) -> Result<SyncPushReport> {
    if !force {
        if let Some(existing_bytes) = read_remote_bytes(cfg, auth)? {
            let (_env, _archive, existing_meta) = parse_envelope(&existing_bytes)?;
            let conflict = classify_conflict(cfg, &existing_meta);
            if matches!(conflict, ConflictState::Conflict | ConflictState::RemoteNewer)
                || (conflict == ConflictState::FirstSync
                    && existing_meta.device_id != cfg.device_id)
            {
                return Err(invalid(
                    "remote sync file changed on another device; inspect and pull first, or enable Force push",
                ));
            }
        }
    }
    let sealed = backup::seal(payload, sync_password)?;
    let (envelope, meta) = build_envelope(cfg, profile_name, &sealed);
    let bytes = serde_json::to_vec(&envelope)?;
    write_remote_bytes(cfg, auth, &bytes)?;

    cfg.sequence = meta.sequence;
    cfg.last_sync_at = Some(meta.updated_at);
    cfg.last_sync_digest = Some(meta.payload_digest.clone());
    cfg.last_sync_device = Some(meta.device_name.clone());
    save_config(profile_root, cfg)?;

    let summary = payload.summary(meta.payload_digest.clone());
    Ok(SyncPushReport {
        config: cfg.clone(),
        remote: meta,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup;

    #[test]
    fn webdav_url_requires_https_and_appends_filename() {
        assert!(validate_webdav_url("http://cloud.example/dav").is_err());
        assert!(validate_webdav_url("ftp://cloud.example/dav").is_err());
        assert_eq!(
            validate_webdav_url("https://cloud.example/remote.php/dav/files/alice/Azrem")
                .unwrap(),
            "https://cloud.example/remote.php/dav/files/alice/Azrem/azrem-sync-v1.azsync"
        );
        assert_eq!(
            validate_webdav_url("https://cloud.example/dav/custom.azsync").unwrap(),
            "https://cloud.example/dav/custom.azsync"
        );
    }

    #[test]
    fn envelope_roundtrip_and_tamper_detection() {
        let cfg = SyncConfig::default();
        let fake_archive = b"sealed-ciphertext-bytes";
        let (env, meta) = build_envelope(&cfg, "Default", fake_archive);
        assert_eq!(meta.sequence, 1);
        let serialized = serde_json::to_vec(&env).unwrap();
        let (_parsed, archive, parsed_meta) = parse_envelope(&serialized).unwrap();
        assert_eq!(&archive[..], fake_archive);
        assert_eq!(parsed_meta.payload_digest, meta.payload_digest);

        let mut tampered = env;
        tampered.archive = B64.encode(b"tampered-ciphertext");
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        assert!(matches!(
            parse_envelope(&tampered_bytes),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn folder_sync_push_conflict_and_inspect() {
        let profile_a = tempfile::tempdir().unwrap();
        let profile_b = tempfile::tempdir().unwrap();
        let shared = tempfile::tempdir().unwrap();
        crate::private_directory(&profile_a.path().join("pq")).unwrap();
        crate::private_directory(&profile_b.path().join("pq")).unwrap();

        let payload_a = backup::collect(profile_a.path(), "Work", false, None).unwrap();
        let mut cfg_a = SyncConfig {
            transport: SyncTransport::Folder,
            folder_path: shared.path().to_string_lossy().into_owned(),
            device_name: "Laptop-A".into(),
            ..SyncConfig::default()
        };
        let auth = WebdavAuth::default();
        let push_a = push_payload(
            profile_a.path(),
            &mut cfg_a,
            "Work",
            &payload_a,
            "strong-sync-passphrase-1234",
            &auth,
            false,
        )
        .unwrap();
        assert_eq!(push_a.remote.sequence, 1);
        assert!(shared.path().join(SYNC_FILENAME).exists());

        // Device B inspects remote before pulling
        let mut cfg_b = SyncConfig {
            transport: SyncTransport::Folder,
            folder_path: shared.path().to_string_lossy().into_owned(),
            device_name: "Desktop-B".into(),
            ..SyncConfig::default()
        };
        let (report, _payload) =
            inspect_remote(&cfg_b, "strong-sync-passphrase-1234", &auth).unwrap();
        assert_eq!(report.remote.device_name, "Laptop-A");
        assert_eq!(report.conflict, ConflictState::FirstSync);

        // Wrong passphrase fails
        assert!(inspect_remote(&cfg_b, "wrong-passphrase-9999", &auth).is_err());

        // Device B pushing without force is blocked because Device A already pushed
        let payload_b = backup::collect(profile_b.path(), "Work", false, None).unwrap();
        assert!(push_payload(
            profile_b.path(),
            &mut cfg_b,
            "Work",
            &payload_b,
            "strong-sync-passphrase-1234",
            &auth,
            false,
        )
        .is_err());

        // Forced push succeeds and updates config on disk
        let push_b = push_payload(
            profile_b.path(),
            &mut cfg_b,
            "Work",
            &payload_b,
            "strong-sync-passphrase-1234",
            &auth,
            true,
        )
        .unwrap();
        assert_eq!(push_b.remote.device_name, "Desktop-B");
        let reloaded = load_config(profile_b.path()).unwrap();
        assert_eq!(reloaded.last_sync_digest, Some(push_b.remote.payload_digest));
    }
}
