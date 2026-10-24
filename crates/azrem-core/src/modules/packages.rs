//! Signed, content-addressed module packages. Inspection never executes code.
use super::*;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::BTreeMap;
pub const MAX_PACKAGE: usize = 16 * 1024 * 1024;
const DOMAIN: &[u8] = b"Azrem application module package v1\0";
const ARCHIVE: &str = ".azrem-package.json";
#[cfg(all(test, target_os = "linux"))]
mod tests;
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn relative(path: &str) -> Result<&Path> {
    let p = Path::new(path);
    if path
        .split('/')
        .any(|s| s.is_empty() || s == "." || s == "..")
        || path.len() > 200
        || path.contains('\\')
        || path.contains('\0')
        || p.components().count() > 8
        || p.components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
        || p.file_name().is_some_and(|n| n == ARCHIVE)
    {
        return Err(failure("unsafe_package_path"));
    }
    Ok(p)
}
fn key(encoded: &str) -> Result<VerifyingKey> {
    let bytes = B64
        .decode(encoded)
        .map_err(|_| failure("invalid_publisher_key"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| failure("invalid_publisher_key"))?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| failure("invalid_publisher_key"))?;
    if key.is_weak() {
        return Err(failure("weak_publisher_key"));
    }
    Ok(key)
}
pub fn publisher_fingerprint(encoded: &str) -> Result<String> {
    Ok(hash(key(encoded)?.as_bytes()))
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageFile {
    pub path: String,
    pub executable: bool,
    pub sha256: String,
    pub content_base64: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub module_id: String,
    pub module_version: String,
    pub release: u64,
    pub files: Vec<PackageFile>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub kind: String,
    pub version: u32,
    pub publisher_key: String,
    pub payload: Payload,
    pub signature: String,
}
fn signing_bytes(payload: &Payload) -> Result<Vec<u8>> {
    let mut bytes = DOMAIN.to_vec();
    bytes.extend(serde_json::to_vec(payload)?);
    Ok(bytes)
}
struct Verified {
    package: Package,
    bytes: Vec<u8>,
    files: BTreeMap<String, (bool, Vec<u8>)>,
    manifest: Manifest,
}
impl Verified {
    fn release(&self) -> Result<Release> {
        Ok(Release {
            package_sha256: hash(&self.bytes),
            publisher: publisher_fingerprint(&self.package.publisher_key)?,
            sequence: self.package.payload.release,
            version: self.package.payload.module_version.clone(),
        })
    }
}
fn verify(bytes: Vec<u8>) -> Result<Verified> {
    if bytes.len() > MAX_PACKAGE {
        return Err(Error::TooLarge);
    }
    let package: Package = serde_json::from_slice(&bytes)?;
    if package.kind != "azrem-module-package"
        || package.version != 1
        || package.payload.release == 0
        || package.payload.release > 9_007_199_254_740_991
        || !identifier(&package.payload.module_id, 100)
        || matches!(package.payload.module_id.as_str(), "." | "..")
        || package.payload.files.is_empty()
        || package.payload.files.len() > 64
    {
        return Err(failure("invalid_package"));
    }
    let public = key(&package.publisher_key)?;
    let signature = B64
        .decode(&package.signature)
        .map_err(|_| failure("invalid_package_signature"))?;
    let signature =
        Signature::from_slice(&signature).map_err(|_| failure("invalid_package_signature"))?;
    public
        .verify_strict(&signing_bytes(&package.payload)?, &signature)
        .map_err(|_| failure("invalid_package_signature"))?;
    semver::Version::parse(&package.payload.module_version)
        .map_err(|_| failure("package_requires_semver"))?;
    let (mut files, mut total) = (BTreeMap::new(), 0usize);
    for file in &package.payload.files {
        relative(&file.path)?;
        let data = B64
            .decode(&file.content_base64)
            .map_err(|_| failure("invalid_package_content"))?;
        total = total.checked_add(data.len()).ok_or(Error::TooLarge)?;
        if total > 8 * 1024 * 1024
            || !digest(&file.sha256)
            || hash(&data) != file.sha256
            || files
                .insert(file.path.clone(), (file.executable, data))
                .is_some()
        {
            return Err(failure("package_content_mismatch"));
        }
    }
    let manifest_data = &files
        .get("module.json")
        .ok_or_else(|| failure("package_manifest_missing"))?
        .1;
    if manifest_data.len() > 128 * 1024 {
        return Err(Error::TooLarge);
    }
    let manifest: Manifest = serde_json::from_slice(manifest_data)?;
    if manifest.id != package.payload.module_id
        || manifest.version != package.payload.module_version
    {
        return Err(failure("package_manifest_mismatch"));
    }
    if manifest.program.is_absolute() {
        if manifest.program != Path::new("/usr/bin/python3") {
            return Err(failure("unsupported_package_interpreter"));
        }
    } else {
        let name = manifest
            .program
            .to_str()
            .ok_or_else(|| failure("invalid_program_path"))?;
        relative(name)?;
        if !files.get(name).is_some_and(|f| f.0) {
            return Err(failure("package_executable_missing"));
        }
    }
    if manifest
        .arguments
        .iter()
        .any(|a| Path::new(a).is_absolute())
    {
        return Err(failure("absolute_package_argument"));
    }
    let declared = manifest
        .files
        .iter()
        .map(|p| p.to_str().ok_or_else(|| failure("invalid_resource_path")))
        .collect::<Result<BTreeSet<_>>>()?;
    for name in &declared {
        relative(name)?;
        if !files.contains_key(*name) || *name == "module.json" {
            return Err(failure("package_resource_missing"));
        }
    }
    if files
        .keys()
        .any(|name| name != "module.json" && !declared.contains(name.as_str()))
    {
        return Err(failure("unattested_package_resource"));
    }
    let mut virtual_manifest = manifest.clone();
    if !virtual_manifest.program.is_absolute() {
        virtual_manifest.program = Path::new("/module").join(&manifest.program);
    }
    virtual_manifest.validate()?;
    Ok(Verified {
        package,
        bytes,
        files,
        manifest,
    })
}
#[derive(Serialize)]
pub struct Inspection {
    pub package_sha256: String,
    pub publisher_key: String,
    pub publisher_fingerprint: String,
    pub module_id: String,
    pub module_version: String,
    pub release: u64,
    pub manifest: Manifest,
    pub files: Vec<FileSummary>,
}
#[derive(Serialize)]
pub struct FileSummary {
    pub path: String,
    pub bytes: usize,
    pub sha256: String,
    pub executable: bool,
}
pub fn inspect(path: &Path) -> Result<Inspection> {
    let v = verify(crate::read_limited(path, MAX_PACKAGE)?)?;
    Ok(Inspection {
        package_sha256: hash(&v.bytes),
        publisher_fingerprint: publisher_fingerprint(&v.package.publisher_key)?,
        publisher_key: v.package.publisher_key,
        module_id: v.package.payload.module_id,
        module_version: v.package.payload.module_version,
        release: v.package.payload.release,
        manifest: v.manifest,
        files: v
            .package
            .payload
            .files
            .into_iter()
            .map(|f| FileSummary {
                bytes: v.files[&f.path].1.len(),
                path: f.path,
                sha256: f.sha256,
                executable: f.executable,
            })
            .collect(),
    })
}
/// Build only declared resources, program and file arguments; never traverse a directory.
pub fn build(directory: &Path, release: u64, signing_key: &[u8; 32]) -> Result<Vec<u8>> {
    let root = directory.canonicalize()?;
    if !root.join("module.json").symlink_metadata()?.is_file() {
        return Err(failure("package_manifest_not_regular"));
    }
    let mut manifest: Manifest =
        serde_json::from_slice(&crate::read_limited(&root.join("module.json"), 128 * 1024)?)?;
    let mut names = BTreeSet::new();
    for path in &manifest.files {
        let name = path
            .to_str()
            .ok_or_else(|| failure("invalid_resource_path"))?;
        relative(name)?;
        names.insert(name.to_owned());
    }
    if !manifest.program.is_absolute() {
        let name = manifest
            .program
            .to_str()
            .ok_or_else(|| failure("invalid_program_path"))?;
        relative(name)?;
        names.insert(name.to_owned());
    }
    for argument in &manifest.arguments {
        if !Path::new(argument).is_absolute() && root.join(argument).is_file() {
            relative(argument)?;
            names.insert(argument.clone());
        }
    }
    names.remove("module.json");
    if names.len() > 63 {
        return Err(failure("package_resource_limit"));
    }
    manifest.files = names.iter().map(PathBuf::from).collect();
    let mut files = Vec::new();
    let mut total = 0usize;
    for name in names {
        let path = root.join(&name);
        if !path.symlink_metadata()?.is_file() || !path.canonicalize()?.starts_with(&root) {
            return Err(failure("package_resource_not_regular"));
        }
        let bytes = crate::read_limited(&path, 8 * 1024 * 1024)?;
        total = total.checked_add(bytes.len()).ok_or(Error::TooLarge)?;
        if total > 8 * 1024 * 1024 {
            return Err(Error::TooLarge);
        }
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            path.metadata()?.permissions().mode() & 0o111 != 0
                || manifest.program == Path::new(&name)
        };
        #[cfg(not(unix))]
        let executable = manifest.program == Path::new(&name);
        files.push(PackageFile {
            executable,
            path: name,
            sha256: hash(&bytes),
            content_base64: B64.encode(bytes),
        });
    }
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    files.push(PackageFile {
        path: "module.json".into(),
        executable: false,
        sha256: hash(&bytes),
        content_base64: B64.encode(bytes),
    });
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let payload = Payload {
        module_id: manifest.id,
        module_version: manifest.version,
        release,
        files,
    };
    let signing_key = SigningKey::from_bytes(signing_key);
    let signature = signing_key.sign(&signing_bytes(&payload)?);
    let package = Package {
        kind: "azrem-module-package".into(),
        version: 1,
        publisher_key: B64.encode(signing_key.verifying_key().as_bytes()),
        payload,
        signature: B64.encode(signature.to_bytes()),
    };
    let bytes = serde_json::to_vec_pretty(&package)?;
    verify(bytes.clone())?;
    Ok(bytes)
}
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub package_sha256: String,
    pub publisher: String,
    pub sequence: u64,
    pub version: String,
}
pub(super) fn validate_watermark(id: &str, release: &Release) -> Result<()> {
    if !identifier(id, 100)
        || matches!(id, "." | "..")
        || !digest(&release.package_sha256)
        || !digest(&release.publisher)
        || release.sequence == 0
        || semver::Version::parse(&release.version).is_err()
    {
        return Err(failure("invalid_package_watermark"));
    }
    Ok(())
}
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub current: Release,
    pub previous: Vec<Release>,
    pub highest_release: u64,
    pub publisher_generation: u64,
}
impl Installation {
    pub(super) fn validate(&self) -> Result<()> {
        if self.publisher_generation == 0
            || self.previous.len() > 3
            || self.highest_release < self.current.sequence
        {
            return Err(failure("invalid_release_history"));
        }
        for r in std::iter::once(&self.current).chain(&self.previous) {
            if !digest(&r.package_sha256)
                || !digest(&r.publisher)
                || r.sequence == 0
                || r.sequence > self.highest_release
                || r.publisher != self.current.publisher
                || semver::Version::parse(&r.version).is_err()
            {
                return Err(failure("invalid_release_history"));
            }
        }
        Ok(())
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Publisher {
    pub key: String,
    pub fingerprint: String,
    pub label: String,
    pub enabled: bool,
    pub generation: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Publishers {
    pub kind: String,
    pub version: u32,
    pub revision: u64,
    pub publishers: Vec<Publisher>,
}
impl Publishers {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.try_exists()? {
            return Ok(Self {
                kind: "azrem-module-publishers".into(),
                version: 1,
                revision: 0,
                publishers: vec![],
            });
        }
        if !path.symlink_metadata()?.is_file() {
            return Err(failure("publisher_store_not_regular"));
        }
        let value: Self = serde_json::from_slice(&crate::read_limited(path, 64 * 1024)?)?;
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        if self.kind != "azrem-module-publishers" || self.version != 1 || self.publishers.len() > 32
        {
            return Err(failure("invalid_publisher_store"));
        }
        let mut ids = BTreeSet::new();
        for p in &self.publishers {
            if p.generation == 0
                || publisher_fingerprint(&p.key)? != p.fingerprint
                || !text(&p.label, 120)
                || !ids.insert(&p.fingerprint)
            {
                return Err(failure("invalid_publisher"));
            }
        }
        Ok(())
    }
    pub fn trusted(&self, fingerprint: &str) -> bool {
        self.publishers
            .iter()
            .any(|p| p.enabled && p.fingerprint == fingerprint)
    }
    pub fn generation(&self, fingerprint: &str) -> Result<u64> {
        self.publishers
            .iter()
            .find(|p| p.enabled && p.fingerprint == fingerprint)
            .map(|p| p.generation)
            .ok_or_else(|| failure("publisher_not_trusted"))
    }
    pub fn permits(&self, installation: &Installation) -> bool {
        self.generation(&installation.current.publisher)
            .is_ok_and(|g| g == installation.publisher_generation)
    }
    pub fn authorize(
        &mut self,
        key: String,
        expected_fingerprint: &str,
        label: String,
        enabled: bool,
    ) -> Result<()> {
        let fingerprint = publisher_fingerprint(&key)?;
        if fingerprint != expected_fingerprint || !text(&label, 120) {
            return Err(failure("publisher_confirmation_mismatch"));
        }
        if let Some(p) = self
            .publishers
            .iter_mut()
            .find(|p| p.fingerprint == fingerprint)
        {
            p.generation = p
                .generation
                .checked_add(1)
                .ok_or_else(|| failure("publisher_generation_overflow"))?;
            p.enabled = enabled;
            p.label = label;
        } else {
            if !enabled || self.publishers.len() >= 32 {
                return Err(failure("publisher_limit"));
            }
            self.publishers.push(Publisher {
                key,
                fingerprint,
                label,
                enabled,
                generation: 1,
            });
        }
        self.validate()
    }
    pub fn save(&mut self, path: &Path) -> Result<()> {
        self.validate()?;
        let next = self
            .revision
            .checked_add(1)
            .ok_or_else(|| failure("revision_overflow"))?;
        let mut value = serde_json::to_value(&*self)?;
        value["revision"] = next.into();
        let bytes = serde_json::to_vec_pretty(&value)?;
        if bytes.len() > 64 * 1024 {
            return Err(Error::TooLarge);
        }
        if path.symlink_metadata().is_ok_and(|m| !m.is_file()) {
            return Err(failure("publisher_store_not_regular"));
        }
        let mut file = tempfile::NamedTempFile::new_in(crate::files::destination_parent(path))?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|e| e.error)?;
        std::fs::File::open(crate::files::destination_parent(path))?.sync_all()?;
        self.revision = next;
        Ok(())
    }
}
fn release_path(root: &Path, id: &str, digest: &str) -> Result<PathBuf> {
    if !identifier(id, 100) || matches!(id, "." | "..") || !self::digest(digest) {
        return Err(failure("invalid_installation_path"));
    }
    Ok(root.join("module-packages").join(id).join(digest))
}
fn secure_directory(path: &Path) -> Result<()> {
    if path.symlink_metadata().is_ok_and(|m| !m.is_dir()) {
        return Err(failure("installation_directory_not_regular"));
    }
    crate::private_directory(path)
}
fn validate_profile_root(root: &Path) -> Result<()> {
    let root = root.canonicalize()?;
    for runtime in [
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/etc/ssl/certs",
        "/etc/hosts",
        "/etc/resolv.conf",
    ] {
        let path = Path::new(runtime);
        let path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        if root.starts_with(&path) || path.starts_with(&root) {
            return Err(failure("profile_overlaps_sandbox_runtime"));
        }
    }
    Ok(())
}
pub(super) fn relocate(entry: &Entry, root: &Path) -> Result<Option<Entry>> {
    let Some(installation) = &entry.installation else {
        return Ok(None);
    };
    let desired = release_path(
        root,
        &entry.manifest.id,
        &installation.current.package_sha256,
    )?
    .join("module.json");
    if !desired.try_exists()? {
        return Ok(None);
    }
    let desired = desired.canonicalize()?;
    if desired == entry.manifest_path {
        return Ok(None);
    }
    let manifest = super::load_manifest(&desired)?;
    let mut replacement = entry.clone();
    replacement.identity = Entry::capture(&desired, &manifest)?;
    replacement.manifest_path = desired;
    replacement.manifest = manifest;
    replacement.enabled = false;
    replacement.grants.clear();
    replacement.verify()?;
    Ok(Some(replacement))
}
fn tree_size(path: &Path, depth: usize, files: &mut usize) -> Result<u64> {
    if depth > 20 {
        return Err(failure("package_storage_depth"));
    }
    let metadata = path.symlink_metadata()?;
    if metadata.is_file() {
        *files += 1;
        if *files > 32768 {
            return Err(failure("package_storage_entries"));
        }
        return Ok(metadata.len());
    }
    if !metadata.is_dir() {
        return Err(failure("package_storage_link_or_special"));
    }
    let mut size = 0u64;
    for child in std::fs::read_dir(path)? {
        size = size
            .checked_add(tree_size(&child?.path(), depth + 1, files)?)
            .ok_or(Error::TooLarge)?;
    }
    Ok(size)
}
fn sync_directories(path: &Path) -> Result<()> {
    for item in std::fs::read_dir(path)? {
        let item = item?;
        if item.file_type()?.is_dir() {
            sync_directories(&item.path())?;
        }
    }
    std::fs::File::open(path)?.sync_all()?;
    Ok(())
}
pub fn verify_installed(entry: &Entry) -> Result<()> {
    let installation = entry
        .installation
        .as_ref()
        .ok_or_else(|| failure("not_managed"))?;
    installation.validate()?;
    if entry.isolation != Isolation::Bubblewrap {
        return Err(failure("managed_module_requires_isolation"));
    }
    let directory = entry
        .manifest_path
        .parent()
        .ok_or_else(|| failure("manifest_parent"))?;
    let root = directory
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or_else(|| failure("invalid_installation_root"))?;
    validate_profile_root(root)?;
    if directory.file_name().and_then(|p| p.to_str()) != Some(&installation.current.package_sha256)
        || directory
            .parent()
            .and_then(Path::file_name)
            .and_then(|p| p.to_str())
            != Some(&entry.manifest.id)
    {
        return Err(failure("installation_path_changed"));
    }
    let verified = verify(crate::read_limited(&directory.join(ARCHIVE), MAX_PACKAGE)?)?;
    if verified.release()? != installation.current
        || verified.manifest.id != entry.manifest.id
        || verified.manifest.version != entry.manifest.version
    {
        return Err(failure("installed_package_changed"));
    }
    for (name, (_, bytes)) in &verified.files {
        let path = directory.join(name);
        if !path.symlink_metadata()?.is_file()
            || crate::read_limited(&path, 8 * 1024 * 1024)? != *bytes
        {
            return Err(failure("installed_resource_changed"));
        }
    }
    Ok(())
}
/// Publish code first, registry pointer last. A crash can leave inert unreferenced
/// versions, never a partially extracted active module. Nothing executes unboxed.
pub fn install(
    root: &Path,
    package_path: &Path,
    expected_digest: &str,
    registry: &mut Registry,
    publishers: &Publishers,
    control: &Control,
) -> Result<()> {
    control.check()?;
    validate_profile_root(root)?;
    control.stage("package_verify");
    let verified = verify(crate::read_limited(package_path, MAX_PACKAGE)?)?;
    let release = verified.release()?;
    if release.package_sha256 != expected_digest {
        return Err(failure("package_preview_changed"));
    }
    if !publishers.trusted(&release.publisher) {
        return Err(failure("publisher_not_trusted"));
    }
    let id = &verified.manifest.id;
    let old = registry.modules.iter().position(|e| &e.manifest.id == id);
    if let Some(highest) = registry.package_watermarks.get(id) {
        let reinstall = old.is_none() && highest == &release;
        if highest.publisher != release.publisher
            || !reinstall && release.sequence <= highest.sequence
        {
            return Err(failure("package_downgrade_or_replay"));
        }
    } else if registry.package_watermarks.len() >= 128 {
        return Err(failure("package_history_limit"));
    }
    let previous = if let Some(index) = old {
        let installation = registry.modules[index]
            .installation
            .as_ref()
            .ok_or_else(|| failure("remove_unmanaged_module_first"))?;
        if installation.current.publisher != release.publisher {
            return Err(failure("publisher_change_refused"));
        }
        if release.sequence <= installation.highest_release
            || semver::Version::parse(&release.version).unwrap()
                <= semver::Version::parse(&installation.current.version).unwrap()
        {
            return Err(failure("package_downgrade_or_replay"));
        }
        let mut history = vec![installation.current.clone()];
        history.extend(installation.previous.clone());
        history.truncate(3);
        history
    } else {
        if registry.modules.len() >= 16 {
            return Err(failure("module_limit"));
        }
        vec![]
    };
    secure_directory(&root.join("module-packages"))?;
    secure_directory(&root.join("module-packages").join(id))?;
    let directory = release_path(root, id, &release.package_sha256)?;
    if !directory.try_exists()? {
        let stored = tree_size(&root.join("module-packages"), 0, &mut 0)?;
        let added = verified.bytes.len() as u64
            + verified
                .files
                .values()
                .map(|(_, b)| b.len() as u64)
                .sum::<u64>();
        if stored.saturating_add(added) > 512 * 1024 * 1024 {
            return Err(failure("package_storage_quota_cleanup_required"));
        }
        let staging = tempfile::tempdir_in(directory.parent().unwrap())?;
        for (name, (executable, bytes)) in &verified.files {
            control.check()?;
            let path = staging.path().join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            crate::write_new(&path, bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    &path,
                    std::fs::Permissions::from_mode(if *executable { 0o500 } else { 0o400 }),
                )?;
                std::fs::File::open(&path)?.sync_all()?;
            }
        }
        crate::write_new(&staging.path().join(ARCHIVE), &verified.bytes)?;
        sync_directories(staging.path())?;
        std::fs::rename(staging.path(), &directory)?;
        std::fs::File::open(directory.parent().unwrap())?.sync_all()?;
    } else if !directory.symlink_metadata()?.is_dir() {
        return Err(failure("installation_directory_not_regular"));
    }
    control.stage("package_probe_isolated");
    // Verify the stored signature/content before the first execution, including
    // an orphan version recovered after an interrupted previous installation.
    let mut entry = Entry {
        manifest_path: directory.join("module.json").canonicalize()?,
        manifest: super::load_manifest(&directory.join("module.json"))?,
        identity: Entry::capture(
            &directory.join("module.json"),
            &super::load_manifest(&directory.join("module.json"))?,
        )?,
        enabled: false,
        grants: vec![],
        timeout_seconds: 120,
        isolation: Isolation::Bubblewrap,
        installation: Some(Installation {
            current: release.clone(),
            previous,
            highest_release: release.sequence,
            publisher_generation: publishers.generation(&release.publisher)?,
        }),
    };
    entry.verify()?;
    super::protocol::execute(&entry, None, control)?;
    entry.verify()?;
    if let Some(index) = old {
        entry.timeout_seconds = registry.modules[index].timeout_seconds;
        registry.modules[index] = entry;
    } else {
        registry.modules.push(entry);
    }
    registry.package_watermarks.insert(id.clone(), release);
    control.commit(|| registry.save(&root.join("application-modules.json")))
}
/// Remove only intact signed versions no longer referenced by current/history.
/// Unknown, modified or additional files are preserved for investigation.
pub fn cleanup(root: &Path, registry: &Registry, control: &Control) -> Result<usize> {
    let base = root.join("module-packages");
    if !base.try_exists()? {
        return Ok(0);
    }
    if !base.symlink_metadata()?.is_dir() {
        return Err(failure("installation_directory_not_regular"));
    }
    let retained = registry
        .modules
        .iter()
        .filter_map(|e| e.installation.as_ref())
        .flat_map(|i| std::iter::once(&i.current).chain(&i.previous))
        .map(|r| r.package_sha256.as_str())
        .collect::<BTreeSet<_>>();
    let mut removed = 0;
    for module in std::fs::read_dir(&base)? {
        let module = module?;
        if !module.file_type()?.is_dir() {
            continue;
        }
        let id = module.file_name();
        let Some(id) = id.to_str() else { continue };
        if !identifier(id, 100) || matches!(id, "." | "..") {
            continue;
        }
        for version in std::fs::read_dir(module.path())? {
            control.check()?;
            let version = version?;
            if !version.file_type()?.is_dir() {
                continue;
            }
            let name = version.file_name();
            let Some(name) = name.to_str() else { continue };
            if !digest(name) || retained.contains(name) {
                continue;
            }
            let candidate = (|| -> Result<bool> {
                let verified = verify(crate::read_limited(
                    &version.path().join(ARCHIVE),
                    MAX_PACKAGE,
                )?)?;
                if verified.manifest.id != id || hash(&verified.bytes) != name {
                    return Ok(false);
                }
                let mut count = 0;
                tree_size(&version.path(), 0, &mut count)?;
                if count != verified.files.len() + 1 {
                    return Ok(false);
                }
                for (name, (_, bytes)) in &verified.files {
                    let path = version.path().join(name);
                    if !path.symlink_metadata()?.is_file()
                        || crate::read_limited(&path, 8 * 1024 * 1024)? != *bytes
                    {
                        return Ok(false);
                    }
                }
                Ok(true)
            })();
            if candidate.unwrap_or(false) {
                std::fs::remove_dir_all(version.path())?;
                std::fs::File::open(module.path())?.sync_all()?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}
pub fn rollback(
    root: &Path,
    id: &str,
    expected_binding: &str,
    registry: &mut Registry,
    publishers: &Publishers,
    control: &Control,
) -> Result<()> {
    let index = registry
        .modules
        .iter()
        .position(|e| e.manifest.id == id)
        .ok_or_else(|| failure("module_not_found"))?;
    let old = &registry.modules[index];
    if old.binding()? != expected_binding {
        return Err(failure("module_binding_changed"));
    }
    let installation = old
        .installation
        .as_ref()
        .ok_or_else(|| failure("not_managed"))?;
    let previous = installation
        .previous
        .first()
        .ok_or_else(|| failure("no_previous_release"))?
        .clone();
    if !publishers.trusted(&previous.publisher) {
        return Err(failure("publisher_not_trusted"));
    }
    let directory = release_path(root, id, &previous.package_sha256)?;
    let manifest_path = directory.join("module.json").canonicalize()?;
    let manifest = super::load_manifest(&manifest_path)?;
    let mut history = installation.previous[1..].to_vec();
    history.push(installation.current.clone());
    history.truncate(3);
    let publisher_generation = publishers.generation(&previous.publisher)?;
    let entry = Entry {
        identity: Entry::capture(&manifest_path, &manifest)?,
        manifest_path,
        manifest,
        enabled: false,
        grants: vec![],
        timeout_seconds: old.timeout_seconds,
        isolation: Isolation::Bubblewrap,
        installation: Some(Installation {
            current: previous,
            previous: history,
            highest_release: installation.highest_release,
            publisher_generation,
        }),
    };
    entry.verify()?;
    super::protocol::execute(&entry, None, control)?;
    entry.verify()?;
    registry.modules[index] = entry;
    control.commit(|| registry.save(&root.join("application-modules.json")))
}
