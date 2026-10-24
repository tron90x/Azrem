use super::{invalid, Store};
use azrem_core::{
    extensions::Control,
    modules::{
        packages::{self, Publishers},
        Capability, Context, Document, Entry, Isolation, PublicKey, Registry,
    },
    Result,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    InspectPackage {
        path: PathBuf,
    },
    InstallPackage {
        path: PathBuf,
        expected_digest: String,
        expected_revision: u64,
    },
    Rollback {
        id: String,
        binding: String,
        expected_revision: u64,
    },
    Publisher {
        key: String,
        fingerprint: String,
        label: String,
        enabled: bool,
        expected_revision: u64,
    },
    Cleanup {
        expected_revision: u64,
    },
    Register {
        path: PathBuf,
        expected_revision: u64,
    },
    Recheck {
        id: String,
        expected_revision: u64,
    },
    Configure {
        id: String,
        binding: String,
        enabled: bool,
        grants: Vec<Capability>,
        timeout_seconds: u64,
        expected_revision: u64,
        #[serde(default)]
        isolation: Option<Isolation>,
    },
    Remove {
        id: String,
        expected_revision: u64,
    },
    Invoke {
        id: String,
        binding: String,
        action: String,
        parameters: Map<String, Value>,
        profile_id: String,
        document: Option<Document>,
        selection: Vec<String>,
        selection_engine: String,
    },
}
impl Request {
    pub fn profile_id(&self) -> Option<&str> {
        match self {
            Self::Invoke { profile_id, .. } => Some(profile_id),
            _ => None,
        }
    }
    pub fn document_id(&self) -> Option<u64> {
        match self {
            Self::Invoke { document, .. } => document.as_ref().map(|d| d.id),
            _ => None,
        }
    }
    pub fn binding(&self) -> Option<String> {
        match self {
            Self::Rollback { binding, .. } => Some(binding.clone()),
            Self::Invoke { binding, .. } | Self::Configure { binding, .. } => Some(binding.clone()),
            _ => None,
        }
    }
    pub fn task_context(&self) -> (&'static str, Option<String>) {
        match self {
            Self::InspectPackage { .. } => ("package_inspect", None),
            Self::InstallPackage { .. } => ("package_install", None),
            Self::Rollback { id, .. } => ("package_rollback", Some(id.clone())),
            Self::Publisher { .. } => ("module_publisher", None),
            Self::Cleanup { .. } => ("package_cleanup", None),
            Self::Register { .. } => ("module_register", None),
            Self::Recheck { id, .. } => ("module_recheck", Some(id.clone())),
            Self::Configure { id, .. } => ("module_configure", Some(id.clone())),
            Self::Remove { id, .. } => ("module_remove", Some(id.clone())),
            Self::Invoke { id, .. } => ("module_invoke", Some(id.clone())),
        }
    }
}
impl Store {
    pub(super) fn module_snapshot(&self) -> Result<Value> {
        let registry = Registry::load(&self.root.join("application-modules.json"))?;
        let publishers = Publishers::load(&self.root.join("module-publishers.json"))?;
        let mut value = serde_json::to_value(&registry)?;
        for (entry, value) in registry
            .modules
            .iter()
            .zip(value["modules"].as_array_mut().unwrap())
        {
            value["health"] = entry.health().into();
            if entry
                .installation
                .as_ref()
                .is_some_and(|i| !publishers.permits(i))
            {
                value["health"] = "publisher_revoked".into();
                value["enabled"] = false.into();
                value["grants"] = json!([]);
            }
            value["binding"] = entry.binding()?.into();
        }
        value["publishers"] = serde_json::to_value(publishers)?;
        Ok(value)
    }
    pub(super) fn application_modules(&self, request: Request, control: &Control) -> Result<Value> {
        let path = self.root.join("application-modules.json");
        let mut registry = Registry::load(&path)?;
        let publisher_path = self.root.join("module-publishers.json");
        let mut publishers = Publishers::load(&publisher_path)?;
        let revision = match &request {
            Request::InstallPackage {
                expected_revision, ..
            }
            | Request::Rollback {
                expected_revision, ..
            }
            | Request::Cleanup { expected_revision } => Some(*expected_revision),
            Request::Register {
                expected_revision, ..
            }
            | Request::Recheck {
                expected_revision, ..
            }
            | Request::Configure {
                expected_revision, ..
            }
            | Request::Remove {
                expected_revision, ..
            } => Some(*expected_revision),
            _ => None,
        };
        if revision.is_some_and(|r| r != registry.revision) {
            return Err(invalid("module registry changed; refresh"));
        }
        match request {
            Request::InspectPackage { path } => {
                control.check()?;
                control.stage("package_inspect");
                let preview = packages::inspect(&path)?;
                control.check()?;
                return Ok(
                    json!({"package_preview":preview,"publisher_trusted":publishers.trusted(&preview.publisher_fingerprint)}),
                );
            }
            Request::InstallPackage {
                path,
                expected_digest,
                ..
            } => {
                packages::install(
                    &self.root,
                    &path,
                    &expected_digest,
                    &mut registry,
                    &publishers,
                    control,
                )?;
                return Ok(Value::Null);
            }
            Request::Rollback { id, binding, .. } => {
                packages::rollback(
                    &self.root,
                    &id,
                    &binding,
                    &mut registry,
                    &publishers,
                    control,
                )?;
                return Ok(Value::Null);
            }
            Request::Publisher {
                key,
                fingerprint,
                label,
                enabled,
                expected_revision,
            } => {
                if publishers.revision != expected_revision {
                    return Err(invalid("publisher store changed; refresh"));
                }
                publishers.authorize(key, &fingerprint, label, enabled)?;
                control.commit(|| publishers.save(&publisher_path))?;
                return Ok(Value::Null);
            }
            Request::Cleanup { .. } => {
                packages::cleanup(&self.root, &registry, control)?;
                return Ok(Value::Null);
            }
            Request::Register { path, .. } => {
                if registry.modules.len() >= 16 {
                    return Err(invalid("at most 16 application modules"));
                }
                let entry = Entry::probe_isolated(&path, Isolation::Bubblewrap, control)?;
                if registry
                    .modules
                    .iter()
                    .any(|e| e.manifest.id == entry.manifest.id)
                {
                    return Err(invalid("module ID already registered"));
                }
                registry.modules.push(entry);
            }
            Request::Recheck { id, .. } => {
                let entry = registry
                    .modules
                    .iter_mut()
                    .find(|e| e.manifest.id == id)
                    .ok_or_else(|| invalid("module not found"))?;
                if let Some(installation) = &entry.installation {
                    publishers.generation(&installation.current.publisher)?;
                }
                *entry = entry.recheck(control)?;
                if let Some(installation) = &mut entry.installation {
                    installation.publisher_generation =
                        publishers.generation(&installation.current.publisher)?;
                }
            }
            Request::Configure {
                id,
                binding,
                enabled,
                grants,
                timeout_seconds,
                isolation,
                ..
            } => {
                let entry = registry
                    .modules
                    .iter_mut()
                    .find(|e| e.manifest.id == id)
                    .ok_or_else(|| invalid("module not found"))?;
                if entry.binding()? != binding {
                    return Err(invalid("module identity changed; refresh"));
                }
                if let Some(isolation) = isolation {
                    if entry.installation.is_some() && isolation != Isolation::Bubblewrap {
                        return Err(invalid("managed modules require Bubblewrap isolation"));
                    }
                    if isolation != entry.isolation {
                        entry.isolation = isolation;
                        entry.enabled = false;
                        entry.grants.clear();
                        entry.verify()?;
                        control.commit(|| registry.save(&path))?;
                        return Ok(Value::Null);
                    }
                }
                if (enabled || !grants.is_empty())
                    && entry
                        .installation
                        .as_ref()
                        .is_some_and(|i| !publishers.permits(i))
                {
                    return Err(invalid(
                        "publisher authorization changed; authorize and recheck first",
                    ));
                }
                if enabled || !grants.is_empty() {
                    entry.verify()?;
                }
                entry.enabled = enabled;
                entry.grants = grants;
                entry.timeout_seconds = timeout_seconds;
            }
            Request::Remove { id, .. } => {
                if !registry.modules.iter().any(|e| e.manifest.id == id) {
                    return Err(invalid("module not found"));
                }
                registry.modules.retain(|e| e.manifest.id != id);
            }
            Request::Invoke {
                id,
                binding,
                action,
                parameters,
                profile_id,
                document,
                selection,
                selection_engine,
            } => {
                let entry = registry
                    .modules
                    .iter()
                    .find(|e| e.manifest.id == id)
                    .ok_or_else(|| invalid("module not found"))?;
                if entry.binding()? != binding {
                    return Err(invalid("module identity changed; refresh"));
                }
                if entry
                    .installation
                    .as_ref()
                    .is_some_and(|i| !publishers.permits(i))
                {
                    return Err(invalid("module publisher is revoked or needs rechecking"));
                }
                if selection.len() > 128 {
                    return Err(invalid("too many selected keys"));
                }
                // Resolve only public summaries from an explicit native keyring. No
                // secret material, passphrase, trust verdict or host filesystem path.
                let public = if selection.is_empty() {
                    vec![]
                } else {
                    match selection_engine.as_str() {
                        "gnupg" => self
                            .gpg()?
                            .keys()?
                            .into_iter()
                            .map(|k| PublicKey {
                                fingerprint: k.fingerprint,
                                user_ids: vec![k.label],
                                algorithm: String::new(),
                            })
                            .collect::<Vec<_>>(),
                        "rpgp" => modules_public_rpgp(self)?,
                        _ => return Err(invalid("select a native keyring for module context")),
                    }
                };
                let selected = selection
                    .iter()
                    .map(|id| {
                        public
                            .iter()
                            .find(|k| &k.fingerprint == id)
                            .cloned()
                            .ok_or_else(|| invalid("selected public key no longer exists"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let result = entry.invoke(
                    &action,
                    &parameters,
                    Context {
                        profile_id,
                        profile_name: String::new(),
                        document,
                        selection: selected,
                    },
                    control,
                )?;
                return Ok(json!({"module_result":result,"module_id":id,"binding":binding}));
            }
        }
        control.commit(|| registry.save(&path))?;
        Ok(Value::Null)
    }
}
fn modules_public_rpgp(store: &Store) -> Result<Vec<PublicKey>> {
    Ok(azrem_core::rpgp::Rpgp::new(store.root.join("rpgp"))?
        .keys()?
        .into_iter()
        .map(|k| PublicKey {
            fingerprint: k.fingerprint,
            user_ids: vec![k.label],
            algorithm: k
                .algorithms
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn managed_package_ipc_enforces_publisher_generations_before_invocation() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path().join("profile"));
        let reference =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../packaging/extensions/text-tools");
        let package = root.path().join("fixture.azmod");
        std::fs::write(&package, packages::build(&reference, 1, &[9; 32]).unwrap()).unwrap();
        let preview = packages::inspect(&package).unwrap();
        assert!(store
            .application_modules(
                Request::InstallPackage {
                    path: package.clone(),
                    expected_digest: preview.package_sha256.clone(),
                    expected_revision: 0
                },
                &Control::default()
            )
            .is_err());
        let authorize = |enabled, revision| Request::Publisher {
            key: preview.publisher_key.clone(),
            fingerprint: preview.publisher_fingerprint.clone(),
            label: "IPC fixture".into(),
            enabled,
            expected_revision: revision,
        };
        store
            .application_modules(authorize(true, 0), &Control::default())
            .unwrap();
        store
            .application_modules(
                Request::InstallPackage {
                    path: package,
                    expected_digest: preview.package_sha256.clone(),
                    expected_revision: 0,
                },
                &Control::default(),
            )
            .unwrap();
        let snapshot = store.module_snapshot().unwrap();
        let id = snapshot["modules"][0]["manifest"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let binding = snapshot["modules"][0]["binding"]
            .as_str()
            .unwrap()
            .to_owned();
        store
            .application_modules(
                Request::Configure {
                    id: id.clone(),
                    binding: binding.clone(),
                    enabled: true,
                    grants: vec![Capability::DocumentRead],
                    timeout_seconds: 30,
                    expected_revision: 1,
                    isolation: None,
                },
                &Control::default(),
            )
            .unwrap();
        store
            .application_modules(authorize(false, 1), &Control::default())
            .unwrap();
        assert_eq!(
            store.module_snapshot().unwrap()["modules"][0]["health"],
            "publisher_revoked"
        );
        let invoke = || Request::Invoke {
            id: id.clone(),
            binding: binding.clone(),
            action: "transform".into(),
            parameters: Map::new(),
            profile_id: "default".into(),
            document: Some(Document {
                id: 1,
                text: "private input".into(),
            }),
            selection: vec![],
            selection_engine: "rpgp".into(),
        };
        assert!(store
            .application_modules(invoke(), &Control::default())
            .is_err());
        store
            .application_modules(authorize(true, 2), &Control::default())
            .unwrap();
        assert!(store
            .application_modules(invoke(), &Control::default())
            .is_err());
        store
            .application_modules(
                Request::Recheck {
                    id,
                    expected_revision: 2,
                },
                &Control::default(),
            )
            .unwrap();
        let snapshot = store.module_snapshot().unwrap();
        assert_eq!(snapshot["modules"][0]["enabled"], false);
        assert_eq!(snapshot["modules"][0]["grants"], json!([]));
        assert_ne!(snapshot["modules"][0]["binding"], binding);
        let other = super::tests::store(root.path().join("other"));
        assert!(other.module_snapshot().unwrap()["publishers"]["publishers"]
            .as_array()
            .unwrap()
            .is_empty());
    }
    fn store(root: PathBuf) -> Store {
        azrem_core::private_directory(&root).unwrap();
        Store {
            root,
            application: std::sync::Mutex::new(Default::default()),
            unlocked: std::sync::Mutex::new(None),
            operations: std::sync::Mutex::new(()),
        }
    }
    #[test]
    fn module_registry_is_profile_local_revision_checked_and_grants_reset() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path().join("profile"));
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../packaging/extensions/text-tools/module.json");
        let control = Control::default();
        store
            .application_modules(
                Request::Register {
                    path: path.clone(),
                    expected_revision: 0,
                },
                &control,
            )
            .unwrap();
        let snapshot = store.module_snapshot().unwrap();
        let entry = &snapshot["modules"][0];
        assert_eq!(entry["enabled"], false);
        assert_eq!(snapshot["revision"], 1);
        let id = entry["manifest"]["id"].as_str().unwrap().to_owned();
        let binding = entry["binding"].as_str().unwrap().to_owned();
        assert!(store
            .application_modules(
                Request::Register {
                    path,
                    expected_revision: 0
                },
                &Control::default()
            )
            .is_err());
        store
            .application_modules(
                Request::Configure {
                    id: id.clone(),
                    binding: binding.clone(),
                    enabled: true,
                    grants: vec![Capability::DocumentRead],
                    timeout_seconds: 30,
                    isolation: None,
                    expected_revision: 1,
                },
                &Control::default(),
            )
            .unwrap();
        let result = store
            .application_modules(
                Request::Invoke {
                    id: id.clone(),
                    binding,
                    action: "transform".into(),
                    parameters: Map::new(),
                    profile_id: "default".into(),
                    document: Some(Document {
                        id: 17,
                        text: "text".into(),
                    }),
                    selection: vec![],
                    selection_engine: "rpgp".into(),
                },
                &Control::default(),
            )
            .unwrap();
        assert_eq!(result["module_result"]["target"]["document_id"], 17);
        store
            .application_modules(
                Request::Recheck {
                    id,
                    expected_revision: 2,
                },
                &Control::default(),
            )
            .unwrap();
        let snapshot = store.module_snapshot().unwrap();
        assert_eq!(snapshot["modules"][0]["enabled"], false);
        assert_eq!(snapshot["modules"][0]["grants"], json!([]));
        let other = super::tests::store(root.path().join("other"));
        assert_eq!(other.module_snapshot().unwrap()["modules"], json!([]));
    }
}
