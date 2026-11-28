use super::{invalid, jobs::Jobs, Store};
use azrem_core::{backup, sync, Error, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;
mod interchange;

#[derive(Default)]
pub(super) struct Launch {
    pub help: bool,
    pub version: bool,
    pub software_rendering: bool,
    pub diagnostics: bool,
    pub portable: bool,
    pub data_dir: Option<PathBuf>,
    pub profile: Option<String>,
}
impl Launch {
    pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Self> {
        let mut result = Self::default();
        let mut arguments = arguments.into_iter();
        while let Some(argument) = arguments.next() {
            match argument.to_str() {
                Some("--portable") => result.portable = true,
                Some("--help" | "-h") => result.help = true,
                Some("--version" | "-V") => result.version = true,
                Some("--software-rendering") => result.software_rendering = true,
                Some("--diagnostics") => result.diagnostics = true,
                Some("--data-dir") => {
                    result.data_dir = Some(PathBuf::from(
                        arguments
                            .next()
                            .ok_or_else(|| invalid("--data-dir requires a path"))?,
                    ))
                }
                Some("--profile") => {
                    result.profile = Some(
                        arguments
                            .next()
                            .and_then(|value| value.into_string().ok())
                            .ok_or_else(|| invalid("--profile requires an ID"))?,
                    )
                }
                Some(value) if value.starts_with("--data-dir=") => {
                    result.data_dir = Some(PathBuf::from(&value[11..]))
                }
                Some(value) if value.starts_with("--profile=") => {
                    result.profile = Some(value[10..].to_owned())
                }
                _ => return Err(invalid("unknown argument; use --help")),
            }
        }
        if result
            .data_dir
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(invalid("empty data directory"));
        }
        Ok(result)
    }
    pub fn location(&self, default: PathBuf) -> Result<(PathBuf, bool)> {
        let root = if let Some(path) = &self.data_dir {
            path.clone()
        } else if self.portable {
            let executable = Self::portable_executable(
                std::env::current_exe()?,
                std::env::var_os("APPDIR").map(PathBuf::from),
                std::env::var_os("APPIMAGE").map(PathBuf::from),
            );
            executable
                .parent()
                .ok_or_else(|| invalid("portable executable directory"))?
                .join("Azrem-data")
        } else if let Some(path) =
            std::env::var_os("AZREM_DATA_DIR").filter(|path| !path.is_empty())
        {
            PathBuf::from(path)
        } else {
            default
        };
        let root = if root.is_absolute() {
            root
        } else {
            std::env::current_dir()?.join(root)
        };
        Ok((root, self.portable))
    }
    fn portable_executable(
        executable: PathBuf,
        appdir: Option<PathBuf>,
        appimage: Option<PathBuf>,
    ) -> PathBuf {
        if let (Some(appdir), Some(appimage)) = (appdir, appimage) {
            let appdir = appdir.canonicalize().unwrap_or(appdir);
            if executable.starts_with(appdir) && appimage.is_absolute() {
                return appimage;
            }
        }
        executable
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    name: String,
    directory: Option<PathBuf>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    kind: String,
    version: u32,
    revision: u64,
    last_active: String,
    profiles: Vec<Entry>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    kind: String,
    version: u32,
    id: String,
}
struct State {
    catalog: Catalog,
    active_id: String,
    store: Arc<Store>,
    _lease: File,
}
pub(super) struct Profiles {
    pub access: Mutex<()>,
    base: PathBuf,
    portable: bool,
    state: Mutex<State>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    List,
    Interchange {
        operation: interchange::Request,
    },
    Create {
        name: String,
        parent: Option<PathBuf>,
        expected_revision: u64,
    },
    Attach {
        name: String,
        directory: PathBuf,
        expected_revision: u64,
    },
    Rename {
        id: String,
        name: String,
        expected_revision: u64,
    },
    Remove {
        id: String,
        expected_revision: u64,
    },
    Switch {
        id: String,
        expected_revision: u64,
    },
    Backup {
        path: PathBuf,
        include_private: bool,
        password: String,
        #[serde(default)]
        key_password: Option<String>,
        #[serde(default)]
        include_application: bool,
    },
    InspectBackup {
        path: PathBuf,
        password: String,
    },
    Restore {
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
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SyncRequest {
    GetConfig,
    SaveConfig {
        transport: sync::SyncTransport,
        folder_path: String,
        webdav_url: String,
        webdav_username: String,
        device_name: String,
        include_private: bool,
        include_application: bool,
    },
    Push {
        sync_password: String,
        #[serde(default)]
        key_password: Option<String>,
        #[serde(default)]
        webdav_password: Option<String>,
        #[serde(default)]
        force: bool,
    },
    Inspect {
        sync_password: String,
        #[serde(default)]
        webdav_password: Option<String>,
    },
    Pull {
        sync_password: String,
        #[serde(default)]
        key_password: Option<String>,
        #[serde(default)]
        vault_password: Option<String>,
        #[serde(default)]
        webdav_password: Option<String>,
        expected_digest: String,
        name: String,
        parent: Option<PathBuf>,
        expected_revision: u64,
    },
}

fn id_valid(id: &str) -> bool {
    id == "default" || id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}
fn name_valid(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        Err(invalid("invalid profile name"))
    } else {
        Ok(())
    }
}
fn new_id() -> String {
    let mut bytes = [0; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn private_lock(path: &Path, exclusive: bool) -> Result<File> {
    if path
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return Err(invalid("profile lock must not be a symlink"));
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    if exclusive {
        file.try_lock()
            .map_err(|_| invalid("profile is already in use by another Azrem process"))?;
    } else {
        file.lock()?;
    }
    Ok(file)
}

impl Catalog {
    fn validate(&self) -> Result<()> {
        if self.kind != "azrem-profiles"
            || self.version != 1
            || self.profiles.is_empty()
            || self.profiles.len() > 64
        {
            return Err(invalid(
                "unsupported or invalid profile catalog; existing data preserved",
            ));
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for entry in &self.profiles {
            name_valid(&entry.name)?;
            if !id_valid(&entry.id)
                || !ids.insert(&entry.id)
                || !names.insert(entry.name.trim().to_lowercase())
                || entry
                    .directory
                    .as_ref()
                    .is_some_and(|path| !path.is_absolute())
                || entry.id == "default" && entry.directory.is_some()
            {
                return Err(invalid("invalid or duplicate profile entry"));
            }
        }
        if !ids.contains(&"default".to_owned()) || !ids.contains(&self.last_active) {
            return Err(invalid("missing default or selected profile"));
        }
        Ok(())
    }
    fn check_name(&self, name: &str, except: Option<&str>) -> Result<()> {
        name_valid(name)?;
        if self.profiles.iter().any(|entry| {
            Some(entry.id.as_str()) != except
                && entry.name.trim().to_lowercase() == name.trim().to_lowercase()
        }) {
            return Err(invalid("profile name already exists"));
        }
        Ok(())
    }
}

impl Profiles {
    pub fn base_directory(&self) -> &Path {
        &self.base
    }
    pub fn open(base: PathBuf, portable: bool, initial: Option<&str>) -> Result<Self> {
        if base.exists()
            && !base.join("profiles.json").exists()
            && std::fs::read_dir(&base)?.next().is_some()
            && !base.join("pq").is_dir()
            && !base.join("gnupg").is_dir()
        {
            return Err(invalid(
                "choose an empty data directory or an existing Azrem data root",
            ));
        }
        azrem_core::private_directory(&base)?;
        let base = base.canonicalize()?;
        let _registry = private_lock(&base.join("profiles.lock"), false)?;
        let path = base.join("profiles.json");
        let mut catalog = if path.exists() {
            Self::read_catalog(&base)?
        } else {
            let catalog = Catalog {
                kind: "azrem-profiles".into(),
                version: 1,
                revision: 0,
                last_active: "default".into(),
                profiles: vec![Entry {
                    id: "default".into(),
                    name: "Default".into(),
                    directory: None,
                }],
            };
            azrem_core::write_new(&path, &serde_json::to_vec_pretty(&catalog)?)?;
            catalog
        };
        let active_id = initial.unwrap_or(&catalog.last_active).to_owned();
        let entry = catalog
            .profiles
            .iter()
            .find(|entry| entry.id == active_id)
            .ok_or_else(|| invalid("requested profile not found"))?;
        let (store, lease) = Self::open_store(&base, entry)?;
        if catalog.last_active != active_id {
            catalog.last_active = active_id.clone();
            Self::save_catalog(&base, &mut catalog)?;
        }
        Ok(Self {
            access: Mutex::new(()),
            base,
            portable,
            state: Mutex::new(State {
                catalog,
                active_id,
                store,
                _lease: lease,
            }),
        })
    }
    fn root(base: &Path, entry: &Entry) -> PathBuf {
        entry.directory.clone().unwrap_or_else(|| {
            if entry.id == "default" {
                base.to_owned()
            } else {
                base.join("profiles").join(&entry.id)
            }
        })
    }
    fn marker(path: &Path) -> Result<Marker> {
        let marker_path = path.join("azrem-profile.json");
        if marker_path.symlink_metadata()?.file_type().is_symlink() {
            return Err(invalid("profile marker must not be a symlink"));
        }
        let marker: Marker =
            serde_json::from_slice(&azrem_core::read_limited(&marker_path, 4096)?)?;
        if marker.kind != "azrem-profile"
            || marker.version != 1
            || !id_valid(&marker.id)
            || marker.id == "default"
        {
            return Err(invalid("invalid profile marker"));
        }
        Ok(marker)
    }
    fn open_store(base: &Path, entry: &Entry) -> Result<(Arc<Store>, File)> {
        let root = Self::root(base, entry);
        if !root.is_dir() || root.symlink_metadata()?.file_type().is_symlink() {
            return Err(invalid("profile directory is unavailable or a symlink"));
        }
        if entry.id != "default" && Self::marker(&root)?.id != entry.id {
            return Err(invalid("profile directory ID mismatch"));
        }
        for name in ["pq", "gnupg", "rpgp"] {
            if root
                .join(name)
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.file_type().is_symlink())
            {
                return Err(invalid("profile data directories must not be symlinks"));
            }
        }
        let lease = private_lock(&root.join(".azrem-session.lock"), true)?;
        azrem_core::private_directory(&root.join("pq"))?;
        Ok((
            Arc::new(Store {
                application: Mutex::new(Default::default()),
                root,
                unlocked: Mutex::new(None),
                operations: Mutex::new(()),
            }),
            lease,
        ))
    }
    fn read_catalog(base: &Path) -> Result<Catalog> {
        let path = base.join("profiles.json");
        if path.symlink_metadata()?.file_type().is_symlink() {
            return Err(invalid("profile catalog must not be a symlink"));
        }
        let catalog: Catalog =
            serde_json::from_slice(&azrem_core::read_limited(&path, 1024 * 1024)?)?;
        catalog.validate()?;
        Ok(catalog)
    }
    fn save_catalog(base: &Path, catalog: &mut Catalog) -> Result<()> {
        catalog.validate()?;
        catalog.revision = catalog
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("profile revision overflow"))?;
        let mut temporary = tempfile::NamedTempFile::new_in(base)?;
        use std::io::Write;
        temporary.write_all(&serde_json::to_vec_pretty(catalog)?)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(base.join("profiles.json"))
            .map_err(|error| Error::Io(error.error))?;
        #[cfg(unix)]
        File::open(base)?.sync_all()?;
        Ok(())
    }
    fn changed_catalog(&self, revision: u64) -> Result<(Catalog, File)> {
        let lock = private_lock(&self.base.join("profiles.lock"), false)?;
        let catalog = Self::read_catalog(&self.base)?;
        if catalog.revision != revision {
            return Err(invalid("profile list changed; refresh before saving"));
        }
        Ok((catalog, lock))
    }
    pub fn active(&self) -> Result<Arc<Store>> {
        Ok(Arc::clone(
            &self
                .state
                .lock()
                .map_err(|_| invalid("profile state lock failed"))?
                .store,
        ))
    }
    pub fn application_store(&self, profile_id: &str) -> Result<Arc<Store>> {
        let state = self
            .state
            .lock()
            .map_err(|_| invalid("profile state lock failed"))?;
        if state.active_id != profile_id {
            return Err(invalid("profile changed before session operation"));
        }
        Ok(state.store.clone())
    }
    pub fn metadata(&self) -> Result<Value> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("profile state lock failed"))?;
        state.catalog = Self::read_catalog(&self.base)?;
        Ok(
            json!({ "base_directory": self.base, "portable": self.portable, "active_id": state.active_id, "revision": state.catalog.revision,
            "profiles": state.catalog.profiles.iter().map(|entry| { let root = Self::root(&self.base, entry); json!({ "id": entry.id, "name": entry.name, "directory": root, "external": entry.directory.is_some(), "available": root.is_dir() }) }).collect::<Vec<_>>() }),
        )
    }
    pub fn decorate(&self, mut value: Value) -> Result<Value> {
        if value.get("openpgp").is_some() {
            value["workspace"] = self.metadata()?;
        }
        Ok(value)
    }
    fn snapshot(&self) -> Result<Value> {
        self.decorate(self.active()?.snapshot()?)
    }

    fn create(
        &self,
        name: &str,
        parent: Option<PathBuf>,
        payload: Option<&backup::Payload>,
        key_password: Option<&str>,
        application_password: Option<&str>,
        revision: u64,
    ) -> Result<String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("profile state lock failed"))?;
        let (mut catalog, _lock) = self.changed_catalog(revision)?;
        catalog.check_name(name, None)?;
        if catalog.profiles.len() >= 64 {
            return Err(invalid("at most 64 profiles"));
        }
        let id = new_id();
        let external = parent.is_some();
        let parent = if let Some(parent) = parent {
            if !parent.is_dir() {
                return Err(invalid("external parent directory is unavailable"));
            }
            parent.canonicalize()?
        } else {
            let parent = self.base.join("profiles");
            azrem_core::private_directory(&parent)?;
            parent.canonicalize()?
        };
        let destination = parent.join(if external {
            format!("Azrem-profile-{id}")
        } else {
            id.clone()
        });
        if destination.exists() {
            return Err(invalid("profile directory already exists"));
        }
        let staging = tempfile::Builder::new()
            .prefix(".azrem-profile-")
            .tempdir_in(&parent)?;
        if let Some(payload) = payload {
            backup::restore(payload, staging.path(), key_password)?;
            if let Some(data) = payload.application() {
                let password = application_password
                    .ok_or_else(|| invalid("restored application vault needs a passphrase"))?;
                let mut live = azrem_core::application::LiveVault::default();
                live.create(staging.path(), password, data.clone())?;
            }
        } else {
            azrem_core::private_directory(&staging.path().join("pq"))?;
        }
        azrem_core::write_new(
            &staging.path().join("azrem-profile.json"),
            &serde_json::to_vec(&Marker {
                kind: "azrem-profile".into(),
                version: 1,
                id: id.clone(),
            })?,
        )?;
        std::fs::rename(staging.path(), &destination)?;
        catalog.profiles.push(Entry {
            id: id.clone(),
            name: name.trim().into(),
            directory: external.then_some(destination.clone()),
        });
        if let Err(error) = Self::save_catalog(&self.base, &mut catalog) {
            // A directory fsync can fail after the atomic catalog replacement.
            // Preserve a fully restored profile if the catalog already names it.
            let registered = Self::read_catalog(&self.base)
                .is_ok_and(|published| published.profiles.iter().any(|entry| entry.id == id));
            if !registered {
                let _ = std::fs::remove_dir_all(&destination);
            }
            return Err(error);
        }
        state.catalog = catalog;
        Ok(id)
    }

    pub fn handle(&self, request: Request, jobs: &Jobs) -> Result<Value> {
        if !matches!(request, Request::List)
            && jobs.current().is_some_and(|job| !job.state.finished())
        {
            return Err(invalid(
                "finish or cancel the active file batch before profile or backup operations",
            ));
        }
        match request {
            Request::List => self.snapshot(),
            Request::Interchange { operation } => self.interchange(operation),
            Request::Create {
                name,
                parent,
                expected_revision,
            } => {
                let id = self.create(&name, parent, None, None, None, expected_revision)?;
                let mut snapshot = self.snapshot()?;
                snapshot["created_profile"] = id.into();
                Ok(snapshot)
            }
            Request::Attach {
                name,
                directory,
                expected_revision,
            } => {
                let directory = directory.canonicalize()?;
                let marker = Self::marker(&directory)?;
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| invalid("profile state lock failed"))?;
                let (mut catalog, _lock) = self.changed_catalog(expected_revision)?;
                catalog.check_name(&name, None)?;
                if catalog.profiles.len() >= 64
                    || catalog.profiles.iter().any(|entry| {
                        entry.id == marker.id || Self::root(&self.base, entry) == directory
                    })
                {
                    return Err(invalid("profile is already registered or catalog is full"));
                }
                catalog.profiles.push(Entry {
                    id: marker.id.clone(),
                    name: name.trim().into(),
                    directory: Some(directory),
                });
                Self::save_catalog(&self.base, &mut catalog)?;
                state.catalog = catalog;
                drop(state);
                let mut snapshot = self.snapshot()?;
                snapshot["created_profile"] = marker.id.into();
                Ok(snapshot)
            }
            Request::Rename {
                id,
                name,
                expected_revision,
            } => {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| invalid("profile state lock failed"))?;
                let (mut catalog, _lock) = self.changed_catalog(expected_revision)?;
                catalog.check_name(&name, Some(&id))?;
                catalog
                    .profiles
                    .iter_mut()
                    .find(|entry| entry.id == id)
                    .ok_or_else(|| invalid("profile not found"))?
                    .name = name.trim().into();
                Self::save_catalog(&self.base, &mut catalog)?;
                state.catalog = catalog;
                drop(state);
                self.snapshot()
            }
            Request::Remove {
                id,
                expected_revision,
            } => {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| invalid("profile state lock failed"))?;
                if id == "default" || id == state.active_id {
                    return Err(invalid("cannot unregister default or active profile"));
                }
                let (mut catalog, _lock) = self.changed_catalog(expected_revision)?;
                let entry = catalog
                    .profiles
                    .iter()
                    .find(|entry| entry.id == id)
                    .ok_or_else(|| invalid("profile not found"))?;
                let root = Self::root(&self.base, entry);
                let _lease = if root.is_dir() {
                    Some(private_lock(&root.join(".azrem-session.lock"), true)?)
                } else {
                    None
                };
                catalog.profiles.retain(|entry| entry.id != id);
                if catalog.last_active == id {
                    catalog.last_active = state.active_id.clone();
                }
                Self::save_catalog(&self.base, &mut catalog)?;
                state.catalog = catalog;
                drop(state);
                self.snapshot()
            }
            Request::Switch {
                id,
                expected_revision,
            } => {
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| invalid("profile state lock failed"))?;
                if id == state.active_id {
                    drop(state);
                    return self.snapshot();
                }
                let (mut catalog, _lock) = self.changed_catalog(expected_revision)?;
                let entry = catalog
                    .profiles
                    .iter()
                    .find(|entry| entry.id == id)
                    .ok_or_else(|| invalid("profile not found"))?;
                let (store, lease) = Self::open_store(&self.base, entry)?;
                state
                    .store
                    .unlocked
                    .lock()
                    .map_err(|_| invalid("session lock failed"))?
                    .take();
                catalog.last_active = id.clone();
                Self::save_catalog(&self.base, &mut catalog)?;
                state.catalog = catalog;
                state.active_id = id;
                state
                    .store
                    .application
                    .lock()
                    .map_err(|_| invalid("application lock"))?
                    .lock();
                state.store = store;
                state._lease = lease;
                jobs.clear_finished()?;
                drop(state);
                self.snapshot()
            }
            Request::Backup {
                path,
                include_private,
                password,
                key_password,
                include_application,
            } => {
                let password = Zeroizing::new(password);
                if password.chars().count() < 12 {
                    return Err(invalid(
                        "use at least 12 characters for the archive passphrase",
                    ));
                }
                let key_password = key_password.map(Zeroizing::new);
                let store = self.active()?;
                store.expire_application()?;
                if store.application_locked()? {
                    return Err(invalid(
                        "unlock the application vault before exporting a profile",
                    ));
                }
                let _operation = store
                    .operations
                    .lock()
                    .map_err(|_| invalid("operation lock failed"))?;
                let name = {
                    let state = self
                        .state
                        .lock()
                        .map_err(|_| invalid("profile state lock failed"))?;
                    state
                        .catalog
                        .profiles
                        .iter()
                        .find(|entry| entry.id == state.active_id)
                        .ok_or_else(|| invalid("active profile missing"))?
                        .name
                        .clone()
                };
                let mut payload = backup::collect(
                    &store.root,
                    &name,
                    include_private,
                    key_password.as_deref().map(String::as_str),
                )?;
                if include_application {
                    let mut live = store
                        .application
                        .lock()
                        .map_err(|_| invalid("application lock"))?;
                    let data = if azrem_core::application::LiveVault::configured(&store.root)? {
                        live.read(&store.root)?.1
                    } else {
                        azrem_core::application::ApplicationData {
                            preferences: live.status(&store.root)?.preferences,
                            ..Default::default()
                        }
                    };
                    payload = payload.with_application(data)?;
                }
                let bytes = backup::seal(&payload, &password)?;
                azrem_core::write_new(&path, &bytes)?;
                Ok(json!({ "path": path, "backup": payload.summary(String::new()) }))
            }
            Request::InspectBackup { path, password } => {
                let password = Zeroizing::new(password);
                let bytes = azrem_core::read_limited(&path, backup::MAX_ARCHIVE)?;
                let (payload, digest) = backup::open(&bytes, &password)?;
                Ok(serde_json::to_value(payload.summary(digest))?)
            }
            Request::Restore {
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
                let bytes = azrem_core::read_limited(&path, backup::MAX_ARCHIVE)?;
                let (payload, digest) = backup::open(&bytes, &password)?;
                if digest != expected_digest {
                    return Err(invalid(
                        "archive changed since inspection; inspect it again",
                    ));
                }
                let id = self.create(
                    &name,
                    parent,
                    Some(&payload),
                    key_password.as_deref().map(String::as_str),
                    Some(
                        vault_password
                            .as_deref()
                            .map(String::as_str)
                            .unwrap_or(&password),
                    ),
                    expected_revision,
                )?;
                let mut snapshot = self.snapshot()?;
                snapshot["restored_profile"] = id.into();
                snapshot["backup"] = serde_json::to_value(payload.summary(digest))?;
                Ok(snapshot)
            }
        }
    }

    pub fn handle_sync(&self, operation: SyncRequest) -> Result<Value> {
        let store = self.active()?;
        match operation {
            SyncRequest::GetConfig => {
                let cfg = sync::load_config(&store.root)?;
                Ok(json!({ "config": cfg }))
            }
            SyncRequest::SaveConfig {
                transport,
                folder_path,
                webdav_url,
                webdav_username,
                device_name,
                include_private,
                include_application,
            } => {
                let mut cfg = sync::load_config(&store.root)?;
                cfg.transport = transport;
                cfg.folder_path = folder_path;
                cfg.webdav_url = webdav_url;
                cfg.webdav_username = webdav_username;
                cfg.device_name = device_name;
                cfg.include_private = include_private;
                cfg.include_application = include_application;
                sync::save_config(&store.root, &cfg)?;
                Ok(json!({ "config": cfg }))
            }
            SyncRequest::Push {
                sync_password,
                key_password,
                webdav_password,
                force,
            } => {
                let sync_password = Zeroizing::new(sync_password);
                let key_password = key_password.map(Zeroizing::new);
                let webdav_password = webdav_password.map(Zeroizing::new);
                if sync_password.chars().count() < 12 {
                    return Err(invalid("sync passphrase must be at least 12 characters"));
                }
                let mut cfg = sync::load_config(&store.root)?;
                let name = {
                    let state = self.state.lock().map_err(|_| invalid("workspace lock"))?;
                    state
                        .catalog
                        .profiles
                        .iter()
                        .find(|entry| entry.id == state.active_id)
                        .ok_or_else(|| invalid("active profile missing"))?
                        .name
                        .clone()
                };
                let mut payload = backup::collect(
                    &store.root,
                    &name,
                    cfg.include_private,
                    key_password.as_deref().map(String::as_str),
                )?;
                if cfg.include_application {
                    let mut live = store
                        .application
                        .lock()
                        .map_err(|_| invalid("application lock"))?;
                    let data = if azrem_core::application::LiveVault::configured(&store.root)? {
                        live.read(&store.root)?.1
                    } else {
                        azrem_core::application::ApplicationData {
                            preferences: live.status(&store.root)?.preferences,
                            ..Default::default()
                        }
                    };
                    payload = payload.with_application(data)?;
                }
                let username = cfg.webdav_username.clone();
                let auth = sync::WebdavAuth {
                    username: &username,
                    password: webdav_password.as_deref().map(String::as_str),
                };
                let report = sync::push_payload(
                    &store.root,
                    &mut cfg,
                    &name,
                    &payload,
                    &sync_password,
                    &auth,
                    force,
                )?;
                Ok(serde_json::to_value(report)?)
            }
            SyncRequest::Inspect {
                sync_password,
                webdav_password,
            } => {
                let sync_password = Zeroizing::new(sync_password);
                let webdav_password = webdav_password.map(Zeroizing::new);
                let cfg = sync::load_config(&store.root)?;
                let username = cfg.webdav_username.clone();
                let auth = sync::WebdavAuth {
                    username: &username,
                    password: webdav_password.as_deref().map(String::as_str),
                };
                let (report, _payload) = sync::inspect_remote(&cfg, &sync_password, &auth)?;
                Ok(serde_json::to_value(report)?)
            }
            SyncRequest::Pull {
                sync_password,
                key_password,
                vault_password,
                webdav_password,
                expected_digest,
                name,
                parent,
                expected_revision,
            } => {
                let sync_password = Zeroizing::new(sync_password);
                let key_password = key_password.map(Zeroizing::new);
                let vault_password = vault_password.map(Zeroizing::new);
                let webdav_password = webdav_password.map(Zeroizing::new);
                let mut cfg = sync::load_config(&store.root)?;
                let username = cfg.webdav_username.clone();
                let auth = sync::WebdavAuth {
                    username: &username,
                    password: webdav_password.as_deref().map(String::as_str),
                };
                let (report, payload) = sync::inspect_remote(&cfg, &sync_password, &auth)?;
                if report.summary.digest != expected_digest {
                    return Err(invalid(
                        "remote sync file changed since inspection; inspect it again",
                    ));
                }
                let id = self.create(
                    &name,
                    parent,
                    Some(&payload),
                    key_password.as_deref().map(String::as_str),
                    Some(
                        vault_password
                            .as_deref()
                            .map(String::as_str)
                            .unwrap_or(&sync_password),
                    ),
                    expected_revision,
                )?;
                cfg.last_sync_at = Some(report.remote.updated_at);
                cfg.last_sync_digest = Some(report.remote.payload_digest.clone());
                cfg.last_sync_device = Some(report.remote.device_name.clone());
                cfg.sequence = cfg.sequence.max(report.remote.sequence);
                let _ = sync::save_config(&store.root, &cfg);
                let mut snapshot = self.snapshot()?;
                snapshot["restored_profile"] = id.into();
                snapshot["sync_config"] = serde_json::to_value(cfg)?;
                Ok(snapshot)
            }
        }
    }
}

#[cfg(test)]
mod tests;
