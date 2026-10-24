//! Application module API v1: explicit, bounded JSONL processes and declarative UI.
use crate::{
    extensions::{
        metadata::{fingerprint, invocation_identity, FileIdentity, Identity},
        Control,
    },
    Error, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
};
pub mod packages;
mod protocol;
mod sandbox;
pub use protocol::{Context, Document, PublicKey, RunResult, Target};
pub use sandbox::Isolation;
pub const API_VERSION: u32 = 1;
pub const MAX_CONTEXT: usize = 2 * 1024 * 1024;
fn failure(code: &str) -> Error {
    Error::Engine(format!("module API: {code}"))
}
fn text(value: &str, max: usize) -> bool {
    value.len() <= max && !value.contains('\0')
}
fn identifier(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    DocumentRead,
    SelectionPublic,
    ProfileInfo,
    Network,
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionContext {
    Document,
    Keys,
    Global,
}
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    pub value: String,
    pub label: String,
}
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Field {
    String {
        id: String,
        label: String,
        default: String,
        max_length: usize,
    },
    Integer {
        id: String,
        label: String,
        default: i64,
        min: i64,
        max: i64,
    },
    Boolean {
        id: String,
        label: String,
        default: bool,
    },
    Enum {
        id: String,
        label: String,
        default: String,
        options: Vec<Choice>,
    },
}
impl Field {
    fn id(&self) -> &str {
        match self {
            Self::String { id, .. }
            | Self::Integer { id, .. }
            | Self::Boolean { id, .. }
            | Self::Enum { id, .. } => id,
        }
    }
    fn validate(&self) -> bool {
        let label = match self {
            Self::String { label, .. }
            | Self::Integer { label, .. }
            | Self::Boolean { label, .. }
            | Self::Enum { label, .. } => label,
        };
        identifier(self.id(), 64)
            && text(label, 160)
            && match self {
                Self::String {
                    default,
                    max_length,
                    ..
                } => *max_length <= 65536 && text(default, *max_length),
                Self::Integer {
                    default, min, max, ..
                } => {
                    *min >= -1_000_000_000
                        && *max <= 1_000_000_000
                        && min <= default
                        && default <= max
                }
                Self::Boolean { .. } => true,
                Self::Enum {
                    default, options, ..
                } => {
                    !options.is_empty()
                        && options.len() <= 32
                        && options
                            .iter()
                            .all(|o| text(&o.value, 128) && text(&o.label, 160))
                        && options.iter().any(|o| o.value == *default)
                        && options
                            .iter()
                            .map(|o| &o.value)
                            .collect::<BTreeSet<_>>()
                            .len()
                            == options.len()
                }
            }
    }
    fn default_value(&self) -> Value {
        match self {
            Self::String { default, .. } | Self::Enum { default, .. } => default.clone().into(),
            Self::Integer { default, .. } => (*default).into(),
            Self::Boolean { default, .. } => (*default).into(),
        }
    }
    fn accepts(&self, value: &Value) -> bool {
        match self {
            Self::String { max_length, .. } => value.as_str().is_some_and(|s| text(s, *max_length)),
            Self::Integer { min, max, .. } => {
                value.as_i64().is_some_and(|n| n >= *min && n <= *max)
            }
            Self::Boolean { .. } => value.is_boolean(),
            Self::Enum { options, .. } => value
                .as_str()
                .is_some_and(|s| options.iter().any(|o| o.value == s)),
        }
    }
}
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub id: String,
    pub label: String,
    pub context: ActionContext,
    #[serde(default)]
    pub requires: Vec<Capability>,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub allow_apply: bool,
}
impl Action {
    pub fn parameters(&self, values: &Map<String, Value>) -> Result<Map<String, Value>> {
        if values
            .keys()
            .any(|key| !self.fields.iter().any(|f| f.id() == key))
        {
            return Err(failure("unknown_parameter"));
        }
        self.fields
            .iter()
            .map(|field| {
                let value = values
                    .get(field.id())
                    .cloned()
                    .unwrap_or_else(|| field.default_value());
                if !field.accepts(&value) {
                    return Err(failure("invalid_parameter"));
                }
                Ok((field.id().into(), value))
            })
            .collect()
    }
}
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub kind: String,
    pub api_version: u32,
    pub id: String,
    pub version: String,
    pub name: String,
    pub description: String,
    pub program: PathBuf,
    #[serde(default)]
    pub arguments: Vec<String>,
    #[serde(default)]
    pub files: Vec<PathBuf>,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    pub actions: Vec<Action>,
}
impl Manifest {
    fn validate(&self) -> Result<()> {
        if self.kind != "azrem-application-module" || self.api_version != API_VERSION {
            return Err(failure("unsupported_manifest_api"));
        }
        let caps: BTreeSet<_> = self.capabilities.iter().collect();
        if !identifier(&self.id, 100)
            || !identifier(&self.version, 64)
            || !text(&self.name, 120)
            || self.name.is_empty()
            || !text(&self.description, 2048)
            || !self.program.is_absolute()
            || self.arguments.len() > 16
            || self.arguments.iter().any(|a| !text(a, 4096))
            || self.files.len() > 16
            || self.actions.is_empty()
            || self.actions.len() > 16
            || caps.len() != self.capabilities.len()
        {
            return Err(failure("invalid_manifest"));
        }
        let mut ids = BTreeSet::new();
        for action in &self.actions {
            if !identifier(&action.id, 64)
                || !ids.insert(&action.id)
                || !text(&action.label, 160)
                || action.fields.len() > 12
                || action.fields.iter().any(|f| !f.validate())
                || action
                    .fields
                    .iter()
                    .map(Field::id)
                    .collect::<BTreeSet<_>>()
                    .len()
                    != action.fields.len()
                || action.requires.iter().any(|c| !caps.contains(c))
                || action.requires.iter().collect::<BTreeSet<_>>().len() != action.requires.len()
                || (action.allow_apply || action.requires.contains(&Capability::DocumentRead))
                    && action.context != ActionContext::Document
            {
                return Err(failure("invalid_action"));
            }
        }
        Ok(())
    }
}
fn load_manifest(path: &Path) -> Result<Manifest> {
    if !path.symlink_metadata()?.is_file() {
        return Err(failure("manifest_not_regular"));
    }
    let mut manifest: Manifest = serde_json::from_slice(&crate::read_limited(path, 128 * 1024)?)?;
    let root = path
        .parent()
        .ok_or_else(|| failure("manifest_parent"))?
        .canonicalize()?;
    if !manifest.program.is_absolute() {
        manifest.program = root.join(&manifest.program);
    }
    manifest.program = manifest.program.canonicalize()?;
    for argument in &mut manifest.arguments {
        let candidate = root.join(&*argument);
        if !Path::new(argument).is_absolute() && candidate.is_file() {
            *argument = candidate.canonicalize()?.to_string_lossy().into_owned();
        }
    }
    for file in &mut manifest.files {
        let candidate = if file.is_absolute() {
            file.clone()
        } else {
            root.join(&*file)
        }
        .canonicalize()?;
        if !candidate.starts_with(&root) {
            return Err(failure("declared_file_escapes_module"));
        }
        *file = candidate;
    }
    manifest.validate()?;
    Ok(manifest)
}
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleIdentity {
    pub invocation: Identity,
    pub manifest: FileIdentity,
    pub files: Vec<FileIdentity>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub manifest_path: PathBuf,
    pub manifest: Manifest,
    pub identity: ModuleIdentity,
    pub enabled: bool,
    pub grants: Vec<Capability>,
    pub timeout_seconds: u64,
    #[serde(default)]
    pub isolation: Isolation,
    #[serde(default)]
    pub installation: Option<packages::Installation>,
}
impl Entry {
    fn capture(path: &Path, manifest: &Manifest) -> Result<ModuleIdentity> {
        Ok(ModuleIdentity {
            invocation: invocation_identity(&manifest.program, &manifest.arguments)?,
            manifest: fingerprint(path, 128 * 1024)?,
            files: manifest
                .files
                .iter()
                .map(|p| fingerprint(p, 16 * 1024 * 1024))
                .collect::<Result<_>>()?,
        })
    }
    pub fn binding(&self) -> Result<String> {
        Ok(format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&(
                &self.manifest.id,
                &self.identity,
                &self.isolation,
                &self.installation
            ))?)
        ))
    }
    pub fn verify(&self) -> Result<()> {
        self.manifest.validate()?;
        if self.installation.is_some() {
            packages::verify_installed(self)?;
        }
        if load_manifest(&self.manifest_path)? != self.manifest
            || Self::capture(&self.manifest_path, &self.manifest)? != self.identity
        {
            return Err(failure("module_changed"));
        }
        Ok(())
    }
    pub fn health(&self) -> &'static str {
        for file in std::iter::once(&self.identity.manifest)
            .chain(std::iter::once(&self.identity.invocation.executable))
            .chain(&self.identity.invocation.argument_files)
            .chain(&self.identity.files)
        {
            let Ok(metadata) = file.path.metadata() else {
                return "unavailable";
            };
            let modified = metadata
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|t| t.as_nanos().to_string());
            if !metadata.is_file()
                || metadata.len() != file.bytes
                || modified.as_deref() != Some(&file.modified_ns)
            {
                return "changed";
            }
        }
        "ready"
    }
    pub fn probe(path: &Path, control: &Control) -> Result<Self> {
        Self::probe_isolated(path, Isolation::None, control)
    }
    pub fn probe_isolated(path: &Path, isolation: Isolation, control: &Control) -> Result<Self> {
        let path = path.canonicalize()?;
        let manifest = load_manifest(&path)?;
        let identity = Self::capture(&path, &manifest)?;
        let entry = Self {
            manifest_path: path,
            manifest,
            identity,
            enabled: false,
            grants: vec![],
            timeout_seconds: 120,
            isolation,
            installation: None,
        };
        protocol::execute(&entry, None, control)?;
        entry.verify()?;
        Ok(entry)
    }
    pub fn recheck(&self, control: &Control) -> Result<Self> {
        if self.installation.is_some() {
            packages::verify_installed(self)?;
        }
        let mut entry = Self::probe_isolated(&self.manifest_path, self.isolation, control)?;
        if entry.manifest.id != self.manifest.id {
            return Err(failure("module_id_changed"));
        }
        entry.timeout_seconds = self.timeout_seconds;
        entry.installation = self.installation.clone();
        entry.verify()?;
        Ok(entry)
    }
    pub fn invoke(
        &self,
        action_id: &str,
        parameters: &Map<String, Value>,
        context: Context,
        control: &Control,
    ) -> Result<RunResult> {
        if !self.enabled {
            return Err(failure("module_disabled"));
        }
        self.verify()?;
        let action = self
            .manifest
            .actions
            .iter()
            .find(|a| a.id == action_id)
            .ok_or_else(|| failure("unknown_action"))?;
        if action.requires.iter().any(|c| !self.grants.contains(c)) {
            return Err(failure("permission_denied"));
        }
        let parameters = action.parameters(parameters)?;
        let context = context.filtered(action)?;
        let result = protocol::execute(self, Some((action, parameters, context)), control)?
            .ok_or_else(|| failure("missing_result"))?;
        self.verify()?;
        control.check()?;
        Ok(result)
    }
}
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub kind: String,
    pub version: u32,
    pub revision: u64,
    pub modules: Vec<Entry>,
    #[serde(default)]
    pub package_watermarks: std::collections::BTreeMap<String, packages::Release>,
}
impl Registry {
    pub fn load(path: &Path) -> Result<Self> {
        match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    kind: "azrem-application-modules".into(),
                    version: 2,
                    revision: 0,
                    modules: vec![],
                    package_watermarks: Default::default(),
                })
            }
            Ok(m) if m.is_file() => {}
            _ => return Err(failure("registry_not_regular")),
        }
        let mut registry: Self =
            serde_json::from_slice(&crate::read_limited(path, 2 * 1024 * 1024)?)?;
        if registry.version == 1 {
            registry.version = 2;
        }
        registry.validate()?;
        let root = crate::files::destination_parent(path).canonicalize()?;
        for entry in &mut registry.modules {
            if let Some(relocated) = packages::relocate(entry, &root)? {
                *entry = relocated;
            }
        }
        Ok(registry)
    }
    fn validate(&self) -> Result<()> {
        if self.kind != "azrem-application-modules" || self.version != 2 || self.modules.len() > 16
        {
            return Err(failure("unsupported_registry"));
        }
        let mut ids = BTreeSet::new();
        if self.package_watermarks.len() > 128 {
            return Err(failure("package_history_limit"));
        }
        for (id, release) in &self.package_watermarks {
            packages::validate_watermark(id, release)?;
        }
        for entry in &self.modules {
            entry.manifest.validate()?;
            if let Some(installation) = &entry.installation {
                installation.validate()?;
                if !self
                    .package_watermarks
                    .get(&entry.manifest.id)
                    .is_some_and(|r| {
                        r.sequence == installation.highest_release
                            && r.publisher == installation.current.publisher
                    })
                {
                    return Err(failure("package_watermark_mismatch"));
                }
                if entry.isolation != Isolation::Bubblewrap {
                    return Err(failure("managed_module_requires_isolation"));
                }
            }
            if !ids.insert(&entry.manifest.id)
                || !entry.manifest_path.is_absolute()
                || !(5..=600).contains(&entry.timeout_seconds)
                || entry
                    .grants
                    .iter()
                    .any(|c| !entry.manifest.capabilities.contains(c))
                || entry.grants.iter().collect::<BTreeSet<_>>().len() != entry.grants.len()
            {
                return Err(failure("invalid_registry_entry"));
            }
        }
        Ok(())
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
        if bytes.len() > 2 * 1024 * 1024 {
            return Err(Error::TooLarge);
        }
        if path.symlink_metadata().is_ok_and(|m| !m.is_file()) {
            return Err(failure("registry_not_regular"));
        }
        let mut temp = tempfile::NamedTempFile::new_in(crate::files::destination_parent(path))?;
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|e| e.error)?;
        std::fs::File::open(crate::files::destination_parent(path))?.sync_all()?;
        self.revision = next;
        Ok(())
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Panel {
    Text {
        title: String,
        text: String,
        #[serde(default)]
        apply_input: bool,
    },
    Table {
        title: String,
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
    },
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub panels: Vec<Panel>,
}
impl Output {
    fn validate(&self, action: &Action) -> Result<()> {
        if self.panels.len() > 8 {
            return Err(failure("panel_limit"));
        }
        let mut bytes = 0;
        for panel in &self.panels {
            match panel {
                Panel::Text {
                    title,
                    text: body,
                    apply_input,
                } => {
                    if !text(title, 160)
                        || !text(body, 512 * 1024)
                        || *apply_input && !action.allow_apply
                    {
                        return Err(failure("invalid_text_panel"));
                    }
                    bytes += body.len() + title.len();
                }
                Panel::Table {
                    title,
                    columns,
                    rows,
                } => {
                    if !text(title, 160)
                        || columns.is_empty()
                        || columns.len() > 8
                        || columns.iter().any(|c| !text(c, 160))
                        || rows.len() > 200
                        || rows.iter().any(|row| {
                            row.len() != columns.len() || row.iter().any(|c| !text(c, 2048))
                        })
                    {
                        return Err(failure("invalid_table_panel"));
                    }
                    bytes += title.len()
                        + columns.iter().map(String::len).sum::<usize>()
                        + rows.iter().flatten().map(String::len).sum::<usize>();
                }
            }
        }
        if bytes > 1024 * 1024 {
            return Err(failure("result_limit"));
        }
        Ok(())
    }
}
#[cfg(all(test, unix))]
mod tests;
