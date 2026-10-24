use super::*;
use azrem_core::{
    application::{ApplicationData, LiveVault},
    gf_interchange as gf,
    openpgp::SecretExport,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    ExportGfp {
        path: PathBuf,
        password: String,
        include_private: bool,
        include_application: bool,
        #[serde(default)]
        key_password: Option<String>,
    },
    InspectGfp {
        path: PathBuf,
        password: String,
        #[serde(default)]
        key_password: Option<String>,
    },
    ImportGfp {
        path: PathBuf,
        password: String,
        #[serde(default)]
        key_password: Option<String>,
        #[serde(default)]
        vault_password: Option<String>,
        expected_digest: String,
        name: String,
        parent: Option<PathBuf>,
        expected_revision: u64,
    },
    ExportKeyPackage {
        path: PathBuf,
        key_path: PathBuf,
        pin: String,
        fingerprints: Vec<String>,
        private: bool,
        #[serde(default)]
        key_password: Option<String>,
    },
    InspectKeyPackage {
        path: PathBuf,
        key_path: PathBuf,
        pin: String,
    },
    ImportKeyPackage {
        path: PathBuf,
        key_path: PathBuf,
        pin: String,
        expected_digest: String,
        #[serde(default)]
        key_password: Option<String>,
    },
}
fn random_id() -> String {
    let mut bytes = [0; 16];
    OsRng.fill_bytes(&mut bytes);
    gf::hex(&bytes)
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
struct AgentHome {
    directory: tempfile::TempDir,
}
impl AgentHome {
    fn new() -> Result<Self> {
        Ok(Self {
            directory: tempfile::tempdir()?,
        })
    }
    fn root(&self) -> &Path {
        self.directory.path()
    }
}
impl Drop for AgentHome {
    fn drop(&mut self) {
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.root().join("gnupg"))
            .args(["--kill", "all"])
            .output();
    }
}
fn restore_gfp(
    bytes: &[u8],
    password: &str,
    key_password: Option<&str>,
) -> Result<(backup::Payload, Vec<String>)> {
    let package = gf::read_profile(bytes, password)?;
    if package.manifest["min_reader_version"]
        .as_u64()
        .is_some_and(|version| version > 3)
    {
        return Err(invalid("GpgFrontend profile layout is too new"));
    }
    let databases = package.manifest["key_databases"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let supported = databases
        .iter()
        .filter(|db| db["backend_type"] == "gnupg" && db["external"] != true)
        .collect::<Vec<_>>();
    if supported.len() != 1 {
        return Err(invalid(
            ".gfp conversion currently requires exactly one managed GnuPG database",
        ));
    }
    let path = supported[0]["stored_path"]
        .as_str()
        .ok_or_else(|| invalid("GnuPG database path missing"))?
        .strip_prefix("@profile/")
        .ok_or_else(|| invalid("external database paths are not imported"))?;
    azrem_core::trees::relative(Path::new(path))?;
    if !path.starts_with("db/") && !path.starts_with("dbs/") && path != "db" {
        return Err(invalid("database is not profile-managed"));
    }
    let source = AgentHome::new()?;
    azrem_core::private_directory(&source.root().join("pq"))?;
    azrem_core::private_directory(&source.root().join("gnupg"))?;
    let prefix = format!("profile/{path}/");
    let mut ignored = Vec::new();
    let mut public_ring = false;
    for (name, data) in &package.files {
        let Some(relative) = name.strip_prefix(&prefix) else {
            continue;
        };
        let parts = relative.split('/').collect::<Vec<_>>();
        let allowed = matches!(relative, "pubring.kbx" | "pubring.gpg" | "trustdb.gpg")
            || parts.len() == 2
                && ["private-keys-v1.d", "openpgp-revocs.d"].contains(&parts[0])
                && parts[1].split('.').next().is_some_and(|name| {
                    [40, 64].contains(&name.len())
                        && name.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
                && (parts[0] == "private-keys-v1.d" && parts[1].ends_with(".key")
                    || parts[0] == "openpgp-revocs.d" && parts[1].ends_with(".rev"));
        if !allowed {
            ignored.push(name.clone());
            continue;
        }
        if relative.starts_with("pubring.") {
            public_ring = true;
        }
        let destination = source.root().join("gnupg").join(relative);
        if let Some(parent) = destination.parent() {
            azrem_core::private_directory(parent)?;
        }
        azrem_core::write_new(&destination, data)?;
    }
    if !public_ring && package.files.keys().any(|name| name.starts_with(&prefix)) {
        return Err(invalid(
            "unsupported GnuPG database layout (keyboxd is not converted)",
        ));
    }
    let name = package.manifest["display_name"]
        .as_str()
        .filter(|name| !name.is_empty())
        .unwrap_or("GpgFrontend import");
    let mut payload = backup::collect(source.root(), name, true, key_password)?;
    if let Some(root) = package
        .files
        .get("profile/secure/app.key")
        .filter(|key| [32, 256].contains(&key.len()))
    {
        let reference = gf::object_reference(root, "azrem.profile.v1");
        if let Some(object) = package.files.get(&format!("profile/data_objs/{reference}")) {
            let clear = gf::open_data_object(root, "azrem.profile.v1", object)?;
            payload.merge_native(backup::Payload::decode_interchange(&clear)?)?;
        }
    }
    if payload.application().is_none() {
        payload = payload.with_application(ApplicationData::default())?;
    }
    for name in package.files.keys() {
        if !name.starts_with(&prefix)
            && !matches!(
                name.as_str(),
                "profile/profile.json" | "profile/secure/app.key"
            )
        {
            ignored.push(name.clone());
        }
    }
    ignored.sort();
    ignored.dedup();
    Ok((payload, ignored))
}
impl Profiles {
    pub(super) fn interchange(&self, request: Request) -> Result<Value> {
        match request {
            Request::ExportGfp {
                path,
                password,
                include_private,
                include_application,
                key_password,
            } => {
                let password = Zeroizing::new(password);
                if password.chars().count() < 12 {
                    return Err(invalid(
                        "use at least 12 characters for the profile package",
                    ));
                }
                let key_password = key_password.map(Zeroizing::new);
                let store = self.active()?;
                store.expire_application()?;
                if store.application_locked()? {
                    return Err(invalid("unlock the application vault before export"));
                }
                let _guard = store
                    .operations
                    .lock()
                    .map_err(|_| invalid("operation lock"))?;
                let metadata = self.metadata()?;
                let profile_name = metadata["profiles"]
                    .as_array()
                    .and_then(|profiles| {
                        profiles
                            .iter()
                            .find(|profile| profile["id"] == metadata["active_id"])
                    })
                    .and_then(|profile| profile["name"].as_str())
                    .unwrap_or("Azrem profile");
                let mut payload = backup::collect(
                    &store.root,
                    profile_name,
                    include_private,
                    key_password.as_deref().map(String::as_str),
                )?;
                if include_application {
                    let mut live = store
                        .application
                        .lock()
                        .map_err(|_| invalid("application lock"))?;
                    let data = if LiveVault::configured(&store.root)? {
                        live.read(&store.root)?.1
                    } else {
                        ApplicationData {
                            preferences: live.status(&store.root)?.preferences,
                            ..Default::default()
                        }
                    };
                    payload = payload.with_application(data)?;
                }
                let staging = AgentHome::new()?;
                backup::restore(
                    &payload,
                    staging.root(),
                    key_password.as_deref().map(String::as_str),
                )?;
                let _ = std::process::Command::new("gpgconf")
                    .arg("--homedir")
                    .arg(staging.root().join("gnupg"))
                    .args(["--kill", "all"])
                    .output();
                let mut files = BTreeMap::new();
                for entry in
                    azrem_core::trees::scan(&staging.root().join("gnupg"), &Default::default())?
                {
                    if entry.directory {
                        continue;
                    }
                    let name = entry
                        .relative
                        .to_str()
                        .ok_or_else(|| invalid("GnuPG file name"))?;
                    if name.starts_with("S.")
                        || name.ends_with(".lock")
                        || name.ends_with('~')
                        || name.ends_with(".conf")
                        || name == "random_seed"
                    {
                        continue;
                    }
                    files.insert(
                        format!("profile/dbs/azrem/{name}"),
                        Zeroizing::new(azrem_core::read_limited(
                            &staging.root().join("gnupg").join(&entry.relative),
                            gf::MAX_UNPACKED,
                        )?),
                    );
                }
                let id = random_id();
                let created = time::OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .map_err(|_| invalid("date"))?;
                files.insert("profile/profile.json".into(),Zeroizing::new(serde_json::to_vec(&json!({"schema_version":3,"min_reader_version":3,"profile":"default","profile_uuid":random_id(),"profile_id":id,"display_name":profile_name,"kind":"directory","created":created,"last_writer_version":format!("Azrem {}",env!("CARGO_PKG_VERSION")),"policy":{"self_contained":true}}))?));
                files.insert(
                    "profile/config/config.ini".into(),
                    Zeroizing::new(
                        b"[advanced]\napp_key_protection=none\nos_secret_store=false\n".to_vec(),
                    ),
                );
                let mut root_key = Zeroizing::new(vec![0; 256]);
                OsRng.fill_bytes(&mut root_key);
                let databases = json!({"key_databases":[{"name":"Azrem GnuPG","path":"@profile/dbs/azrem","channel":1,"backend_type":"gnupg","kind":"managed"}]});
                let (reference, object) =
                    gf::data_object(&root_key, "key_database_list", &databases)?;
                files.insert(
                    format!("profile/data_objs/{reference}"),
                    Zeroizing::new(object),
                );
                let extension = payload.encode_interchange()?;
                let (reference, object) =
                    gf::data_object_bytes(&root_key, "azrem.profile.v1", &extension)?;
                files.insert(
                    format!("profile/data_objs/{reference}"),
                    Zeroizing::new(object),
                );
                files.insert("profile/secure/app.key".into(), root_key);
                let manifest = json!({"schema_version":3,"min_reader_version":3,"app_profile":"default","display_name":profile_name,"profile_id":id,"writer_version":format!("Azrem {}",env!("CARGO_PKG_VERSION")),"created":created,"package_id":random_id(),"app_key_protection":"none","workspace_included":false,"self_contained":true,"key_databases":[{"name":"Azrem GnuPG","stored_path":"@profile/dbs/azrem","backend_type":"gnupg","external":false}]});
                let bytes = gf::write_profile(files, manifest, &password)?;
                azrem_core::write_new(&path, &bytes)?;
                Ok(
                    json!({"path":path,"backup":payload.summary(String::new()),"format":"gfprofile-v2","notes":["GnuPG database is interoperable; Azrem session/native identities are in an encrypted extension object"]}),
                )
            }
            Request::InspectGfp {
                path,
                password,
                key_password,
            } => {
                let password = Zeroizing::new(password);
                let key_password = key_password.map(Zeroizing::new);
                let bytes = azrem_core::application::regular(&path, gf::MAX_PACKAGE)?;
                let (payload, ignored) = restore_gfp(
                    &bytes,
                    &password,
                    key_password.as_deref().map(String::as_str),
                )?;
                let mut value = serde_json::to_value(payload.summary(digest(&bytes)))?;
                value["ignored_members"] = json!(ignored);
                value["format"] = "gfprofile".into();
                Ok(value)
            }
            Request::ImportGfp {
                path,
                password,
                key_password,
                vault_password,
                expected_digest,
                name,
                parent,
                expected_revision,
            } => {
                let password = Zeroizing::new(password);
                let key_password = key_password.map(Zeroizing::new);
                let vault_password = vault_password.map(Zeroizing::new);
                let bytes = azrem_core::application::regular(&path, gf::MAX_PACKAGE)?;
                if digest(&bytes) != expected_digest {
                    return Err(invalid("profile package changed since inspection"));
                }
                let (payload, ignored) = restore_gfp(
                    &bytes,
                    &password,
                    key_password.as_deref().map(String::as_str),
                )?;
                let vault_phrase = vault_password
                    .as_deref()
                    .map(String::as_str)
                    .unwrap_or(&password);
                let id = self.create(
                    &name,
                    parent,
                    Some(&payload),
                    key_password.as_deref().map(String::as_str),
                    Some(vault_phrase),
                    expected_revision,
                )?;
                let mut value = self.snapshot()?;
                value["restored_profile"] = id.into();
                value["ignored_members"] = json!(ignored);
                Ok(value)
            }
            Request::ExportKeyPackage {
                path,
                key_path,
                pin,
                fingerprints,
                private,
                key_password,
            } => {
                let pin = Zeroizing::new(pin);
                let key_password = key_password.map(Zeroizing::new);
                let store = self.active()?;
                store.expire_application()?;
                if store.application_locked()? {
                    return Err(invalid("unlock the application vault before export"));
                }
                if fingerprints.is_empty() || fingerprints.len() > 128 || path == key_path {
                    return Err(invalid("select 1–128 keys and two distinct destinations"));
                }
                azrem_core::files::check_destination(&path)?;
                azrem_core::files::check_destination(&key_path)?;
                let gpg = store.gpg()?;
                let mut data = Zeroizing::new(Vec::new());
                let mut known = BTreeSet::new();
                for fp in fingerprints {
                    gpg.key_details(&fp)?;
                    if !known.insert(fp.to_ascii_uppercase()) {
                        return Err(invalid("duplicate key selection"));
                    }
                    data.extend_from_slice(&gpg.export_key(
                        &fp,
                        private,
                        SecretExport::Full,
                        true,
                        key_password.as_deref().map(String::as_str),
                    )?);
                    if data.len() > 32 * 1024 * 1024 {
                        return Err(Error::TooLarge);
                    }
                }
                let (package, key) = gf::key_package(&data, &pin)?;
                azrem_core::write_new(&key_path, &key)?;
                azrem_core::write_new(&path, &package).map_err(|error| {
                    invalid(&format!(
                        "key companion was written at {}; package write failed: {error}",
                        key_path.display()
                    ))
                })?;
                Ok(json!({"path":path,"key_path":key_path,"keys":known.len()}))
            }
            Request::InspectKeyPackage {
                path,
                key_path,
                pin,
            } => self.key_package_read(path, key_path, pin, None, None),
            Request::ImportKeyPackage {
                path,
                key_path,
                pin,
                expected_digest,
                key_password,
            } => self.key_package_read(path, key_path, pin, Some(expected_digest), key_password),
        }
    }
    fn key_package_read(
        &self,
        path: PathBuf,
        key_path: PathBuf,
        pin: String,
        expected_digest: Option<String>,
        key_password: Option<String>,
    ) -> Result<Value> {
        let pin = Zeroizing::new(pin);
        let key_password = key_password.map(Zeroizing::new);
        let bytes = azrem_core::application::regular(&path, 40 * 1024 * 1024)?;
        let key = azrem_core::application::regular(&key_path, 8192)?;
        let mut hasher = Sha256::new();
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
        hasher.update(&key);
        let fingerprint = format!("{:x}", hasher.finalize());
        if expected_digest
            .as_ref()
            .is_some_and(|expected| expected != &fingerprint)
        {
            return Err(invalid("KeyPackage changed since inspection"));
        }
        let store = self.active()?;
        store.expire_application()?;
        if store.application_locked()? {
            return Err(invalid(
                "unlock the application vault before importing keys",
            ));
        }
        let _guard = store
            .operations
            .lock()
            .map_err(|_| invalid("operation lock"))?;
        let gpg = store.gpg()?;
        let clear = gf::open_key_package(&bytes, &key, &pin)?;
        let keys = gpg.preview_key_import(&clear)?;
        if expected_digest.is_some() {
            let report =
                gpg.import_with_password(&clear, key_password.as_deref().map(String::as_str))?;
            let mut value = self.snapshot()?;
            value["import_report"] = serde_json::to_value(report)?;
            Ok(value)
        } else {
            Ok(json!({"digest":fingerprint,"keys":keys,"format":"gfpack/GFSEC2"}))
        }
    }
}

#[cfg(test)]
mod tests;
