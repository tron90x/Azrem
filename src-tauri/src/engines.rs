use super::{invalid, Store};
use azrem_core::{
    extensions::{Control, Provider, Registry},
    openpgp::{Options, SignatureMode},
    rpgp::{self, Action, Operation, Output, Rpgp},
    Error, Result, MAX_DOCUMENT, MAX_PLAINTEXT,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    #[serde(default)]
    pub provider_binding: Option<String>,
    pub engine: String,
    pub action: Action,
    pub recipients: Vec<String>,
    pub private_key: String,
    pub expected: String,
    pub armor: bool,
    pub require_pq: bool,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Module {
        operation: super::application_modules::Request,
    },
    List,
    Generate {
        profile: String,
        uid: String,
        password: String,
    },
    Import {
        engine: String,
        path: PathBuf,
        #[serde(default)]
        password: Option<String>,
    },
    Export {
        engine: String,
        fingerprint: String,
        private: bool,
        armor: bool,
        path: PathBuf,
        #[serde(default)]
        password: Option<String>,
    },
    Text {
        #[serde(default)]
        document_id: Option<u64>,
        settings: Settings,
        input: String,
        signature: String,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        im: bool,
        #[serde(default)]
        im_phrase: Option<String>,
    },
    File {
        settings: Settings,
        source: PathBuf,
        signature: Option<PathBuf>,
        destination: Option<PathBuf>,
        #[serde(default)]
        password: Option<String>,
    },
    Register {
        name: String,
        program: PathBuf,
        arguments: Vec<String>,
        expected_revision: u64,
    },
    Enable {
        id: String,
        enabled: bool,
        expected_revision: u64,
    },
    Remove {
        id: String,
        expected_revision: u64,
    },
    Recheck {
        id: String,
        expected_revision: u64,
    },
    Diagnose {
        id: String,
        expected_revision: u64,
    },
    Timeout {
        id: String,
        seconds: u64,
        expected_revision: u64,
    },
    ExportDiagnostic {
        id: String,
        path: PathBuf,
    },
    PrivateAccess {
        id: String,
        binding: String,
        keys: Vec<String>,
        expected_revision: u64,
    },
}
impl Request {
    pub(super) fn provider_binding(&self) -> Option<String> {
        match self {
            Self::Module { operation } => operation.binding(),
            Self::Text { settings, .. } | Self::File { settings, .. } => {
                settings.provider_binding.clone()
            }
            _ => None,
        }
    }
    pub(super) fn document_id(&self) -> Option<u64> {
        match self {
            Self::Module { operation } => operation.document_id(),
            Self::Text { document_id, .. } => *document_id,
            _ => None,
        }
    }
    pub(super) fn task_context(&self) -> (&'static str, Option<String>) {
        match self {
            Self::Module { operation } => operation.task_context(),
            Self::Register { .. } => ("register", None),
            Self::Recheck { id, .. } => ("recheck", Some(id.clone())),
            Self::Diagnose { id, .. } => ("diagnose", Some(id.clone())),
            Self::Text { settings, .. } => ("text", Some(settings.engine.clone())),
            Self::File { settings, .. } => ("file", Some(settings.engine.clone())),
            _ => ("unknown", None),
        }
    }
    pub(super) fn external(&self) -> bool {
        match self {
            Self::Module { .. } => true,
            Self::Register { .. } | Self::Recheck { .. } | Self::Diagnose { .. } => true,
            Self::Text { settings, .. } | Self::File { settings, .. } => {
                !matches!(settings.engine.as_str(), "rpgp" | "gnupg")
            }
            _ => false,
        }
    }
}
fn regular(path: &std::path::Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !path.metadata()?.is_file() {
        return Err(invalid("select a regular file"));
    }
    Ok(Zeroizing::new(azrem_core::read_limited(path, limit)?))
}
impl Store {
    fn native(&self) -> Result<Rpgp> {
        Rpgp::new(self.root.join("rpgp"))
    }
    fn engine_snapshot(&self) -> Result<Value> {
        let gpg = self.gpg()?;
        let (version, keys, error) =
            match gpg.version().and_then(|version| Ok((version, gpg.keys()?))) {
                Ok((version, keys)) => (version, keys, String::new()),
                Err(error) => (String::new(), Vec::new(), error.to_string()),
            };
        let registry = Registry::load(&self.root.join("extensions.json"))?;
        let mut extensions = serde_json::to_value(&registry)?;
        for (provider, value) in registry
            .providers
            .iter()
            .zip(extensions["providers"].as_array_mut().unwrap())
        {
            value["health"] = provider.health().into();
            value["binding"] = serde_json::to_value(provider.binding().ok())?;
        }
        Ok(
            json!({ "gnupg": { "version": version, "keys": keys, "error": error, "rfc9980_verified": false }, "rpgp": { "version": rpgp::ENGINE_VERSION, "keys": self.native()?.keys()?, "rfc9980_algorithms": [30,31,35,36] }, "extensions": extensions,"modules":self.module_snapshot()? }),
        )
    }
    fn engine_operate(
        &self,
        settings: &Settings,
        input: &[u8],
        signature: &[u8],
        password: Option<&str>,
        control: &Control,
    ) -> Result<Output> {
        if input.len() > MAX_DOCUMENT || signature.len() > MAX_DOCUMENT {
            return Err(Error::TooLarge);
        }
        if settings.engine == "rpgp" {
            return self.native()?.operate(Operation {
                action: settings.action,
                input,
                signature,
                recipients: &settings.recipients,
                private_key: &settings.private_key,
                expected: &settings.expected,
                password,
                armor: settings.armor,
                require_pq: settings.require_pq,
            });
        }
        if settings.require_pq {
            return Err(invalid("this provider has no Azrem-verified RFC 9980 path; select rPGP or explicitly turn off the PQ requirement"));
        }
        if settings.engine == "gnupg" {
            let gpg = self.gpg()?;
            let options = Options {
                armor: settings.armor,
                signature_mode: SignatureMode::Detached,
            };
            let (data, verification) = match settings.action {
                Action::Encrypt => (
                    gpg.encrypt_with_options(&settings.recipients, input, None, options, None)?,
                    None,
                ),
                Action::EncryptSign => (
                    gpg.encrypt_with_options(
                        &settings.recipients,
                        input,
                        Some(&settings.private_key),
                        options,
                        password,
                    )?,
                    None,
                ),
                Action::Sign => (
                    gpg.sign_with_options(&settings.private_key, input, options, password)?,
                    None,
                ),
                Action::Decrypt => (gpg.decrypt_with_password(input, password)?, None),
                Action::DecryptVerify => {
                    let output = gpg.decrypt_verify(input, Some(&settings.expected), password)?;
                    (output.data, Some(output.report))
                }
                Action::Verify => {
                    let output =
                        gpg.verify_report(input, Some(signature), Some(&settings.expected))?;
                    (Zeroizing::new(Vec::new()), Some(output.report))
                }
            };
            return Ok(Output {
                data,
                verification,
                pq: false,
            });
        }
        let registry = Registry::load(&self.root.join("extensions.json"))?;
        let provider = registry
            .providers
            .iter()
            .find(|provider| provider.id == settings.engine && provider.enabled)
            .ok_or_else(|| invalid("enabled SOP provider not found"))?;
        if settings
            .provider_binding
            .as_ref()
            .is_some_and(|binding| provider.binding().ok().as_ref() != Some(binding))
        {
            return Err(invalid(
                "SOP provider binding changed; explicitly select this provider version again",
            ));
        }
        let native = self.native()?;
        if !matches!(settings.action, Action::Encrypt | Action::Verify) {
            if settings.provider_binding.is_none() {
                return Err(invalid("select the private provider identity explicitly"));
            }
            let output =
                self.private_text(provider, &native, settings, input, password, control)?;
            let fresh = Registry::load(&self.root.join("extensions.json"))?;
            let current = fresh
                .providers
                .iter()
                .find(|p| p.id == provider.id)
                .ok_or_else(|| invalid("private provider removed during operation"))?;
            current.check_private(&settings.private_key)?;
            if current.binding()? != provider.binding()? {
                return Err(invalid(
                    "private provider identity changed during operation",
                ));
            }
            return Ok(output);
        }
        let temporary = tempfile::tempdir()?;
        match settings.action {
            Action::Encrypt => {
                control.stage("prepare_certificates");control.check()?;
                if input.len() > MAX_PLAINTEXT || settings.recipients.is_empty() || settings.recipients.len() > 256 { return Err(invalid("select native public recipients and at most 16 MiB plaintext")); }
                let mut arguments = vec!["encrypt".to_owned(), "--as=binary".into()]; if !settings.armor { arguments.push("--no-armor".into()); } arguments.push("--".into());
                let known = native.keys()?;
                for (index, fp) in settings.recipients.iter().enumerate() {
                    control.check()?;
                    let metadata = known.iter().find(|key| key.fingerprint == *fp && key.encrypt).ok_or_else(|| invalid("extension recipient is missing or unusable"))?;
                    let path = temporary.path().join(format!("recipient-{index}.pgp")); azrem_core::write_new(&path, &native.export(&metadata.fingerprint, false, false)?)?; arguments.push(path.to_string_lossy().into_owned());
                }
                Ok(Output { data: provider.run_controlled(&arguments, input, control)?, verification: None, pq: false })
            }
            Action::Verify => {
                control.stage("native_verify");control.check()?;
                // The native verifier enforces Azrem's all-signatures and temporal policy.
                // The extension is an additional, independent SOP verification requirement.
                let mut output = native.operate(Operation { action: Action::Verify, input, signature, recipients: &[], private_key: "", expected: &settings.expected, password: None, armor: true, require_pq: false })?;
                control.check()?;
                if !output.verification.as_ref().is_some_and(|report| report.all_valid) { return Ok(output); }
                let signature_path = temporary.path().join("signature.pgp"); azrem_core::write_new(&signature_path, signature)?;
                let mut arguments = vec!["verify".into(), "--".into(), signature_path.to_string_lossy().into_owned()];
                let keys = native.keys()?; if keys.len() > 256 { return Err(invalid("native keyring limit")); }
                for (index, key) in keys.iter().enumerate() { control.check()?;let path = temporary.path().join(format!("certificate-{index}.pgp")); azrem_core::write_new(&path, &native.export(&key.fingerprint, false, false)?)?; arguments.push(path.to_string_lossy().into_owned()); }
                let result = provider.run_controlled(&arguments, input, control)?; let lines = std::str::from_utf8(&result).map_err(|_| invalid("SOP verification output is not UTF-8"))?;
                let records: Vec<_> = lines.lines().map(|line| line.split_whitespace().take(4).collect::<Vec<_>>()).collect();
                let accepted = output.verification.as_ref().is_some_and(|report| report.signatures.iter().all(|signature| records.iter().any(|fields| fields.len() >= 3 && signature.fingerprint.as_ref().is_some_and(|fp| fp.eq_ignore_ascii_case(fields[1])) && signature.primary_fingerprint.as_ref().is_some_and(|fp| fp.eq_ignore_ascii_case(fields[2])))));
                if !accepted { return Err(invalid("SOP returned no matching verification record")); }
                output.pq = false; Ok(output)
            }
            _ => Err(invalid("extension API v1 exposes only encryption and detached verification, without sending private keys")),
        }
    }
    pub(super) fn engines(&self, request: Request) -> Result<Value> {
        self.engines_controlled(request, &Control::default())
    }
    pub(super) fn engines_controlled(&self, request: Request, control: &Control) -> Result<Value> {
        control.check()?;
        let recheck = matches!(&request, Request::Recheck { .. });
        match request {
            Request::List => self.engine_snapshot(),
            Request::Module { operation } => {
                let result = self.application_modules(operation, control)?;
                if result.is_null() {
                    self.engine_snapshot()
                } else {
                    Ok(result)
                }
            }
            Request::Generate {
                profile,
                uid,
                password,
            } => {
                let password = Zeroizing::new(password);
                let fingerprint = self.native()?.generate(&profile, &uid, &password)?;
                let mut value = self.engine_snapshot()?;
                value["generated"] = fingerprint.into();
                Ok(value)
            }
            Request::Import {
                engine,
                path,
                password,
            } => {
                let data = regular(&path, MAX_DOCUMENT)?;
                let password = password.map(Zeroizing::new);
                match engine.as_str() {
                    "rpgp" => {
                        self.native()?
                            .import(&data, password.as_deref().map(String::as_str))?;
                    }
                    "gnupg" => {
                        self.gpg()?
                            .import_with_password(&data, password.as_deref().map(String::as_str))?;
                    }
                    _ => return Err(invalid("import through a built-in engine")),
                }
                self.engine_snapshot()
            }
            Request::Export {
                engine,
                fingerprint,
                private,
                armor,
                path,
                password,
            } => {
                let password = password.map(Zeroizing::new);
                let data = match engine.as_str() {
                    "rpgp" => self.native()?.export(&fingerprint, private, armor)?,
                    "gnupg" => self.gpg()?.export_key(
                        &fingerprint,
                        private,
                        azrem_core::openpgp::SecretExport::Full,
                        armor,
                        password.as_deref().map(String::as_str),
                    )?,
                    _ => return Err(invalid("export through a built-in engine")),
                };
                azrem_core::write_new(&path, &data)?;
                Ok(json!({ "path": path }))
            }
            Request::Text {
                document_id: _,
                mut settings,
                input,
                signature,
                password,
                im,
                im_phrase,
            } => {
                let password = password.map(Zeroizing::new);
                let phrase = im_phrase.map(Zeroizing::new);
                if im
                    && (!matches!(settings.engine.as_str(), "gnupg" | "rpgp")
                        || !matches!(
                            settings.action,
                            Action::Encrypt
                                | Action::EncryptSign
                                | Action::Decrypt
                                | Action::DecryptVerify
                        ))
                {
                    return Err(invalid(
                        "IM transport requires built-in OpenPGP encryption/decryption",
                    ));
                }
                let decoded = if im
                    && matches!(settings.action, Action::Decrypt | Action::DecryptVerify)
                {
                    azrem_core::im::decode(&input, phrase.as_deref().map_or("", String::as_str))?
                } else {
                    Zeroizing::new(input.as_bytes().to_vec())
                };
                if im {
                    settings.armor = false;
                }
                let output = self.engine_operate(
                    &settings,
                    &decoded,
                    signature.as_bytes(),
                    password.as_deref().map(String::as_str),
                    control,
                )?;
                let transport =
                    if im && matches!(settings.action, Action::Encrypt | Action::EncryptSign) {
                        Some(azrem_core::im::encode(
                            &output.data,
                            phrase.as_deref().map_or("", String::as_str),
                        )?)
                    } else {
                        None
                    };
                let text = if let Some(token) = transport.as_deref() {
                    token
                } else {
                    std::str::from_utf8(&output.data)
                        .map_err(|_| invalid("binary output: use file operations or armor"))?
                };
                Ok(
                    json!({ "action":settings.action,"output": text, "verification": output.verification, "pq": output.pq }),
                )
            }
            Request::File {
                settings,
                source,
                signature,
                destination,
                password,
            } => {
                if !matches!(settings.engine.as_str(), "gnupg" | "rpgp") {
                    return Err(invalid(
                        "SOP file operations use the streaming file batch API",
                    ));
                }
                let data = regular(
                    &source,
                    if matches!(settings.action, Action::Decrypt | Action::DecryptVerify) {
                        MAX_DOCUMENT
                    } else {
                        MAX_PLAINTEXT
                    },
                )?;
                let signature = signature
                    .as_ref()
                    .map(|path| regular(path, MAX_DOCUMENT))
                    .transpose()?
                    .unwrap_or_else(|| Zeroizing::new(Vec::new()));
                let password = password.map(Zeroizing::new);
                let output = self.engine_operate(
                    &settings,
                    &data,
                    &signature,
                    password.as_deref().map(String::as_str),
                    control,
                )?;
                let mut response = json!({ "verification": output.verification, "pq": output.pq, "written": false });
                let publish = match settings.action {
                    Action::Verify => false,
                    Action::DecryptVerify => output
                        .verification
                        .as_ref()
                        .is_some_and(|report| report.content_released),
                    _ => true,
                };
                if publish {
                    let destination = destination.ok_or_else(|| invalid("select a destination"))?;
                    control.commit(|| azrem_core::write_new(&destination, &output.data))?;
                    response["path"] = json!(destination);
                    response["written"] = true.into();
                }
                Ok(response)
            }
            Request::Register {
                name,
                program,
                arguments,
                expected_revision,
            } => {
                let path = self.root.join("extensions.json");
                let mut registry = Registry::load(&path)?;
                if registry.revision != expected_revision {
                    return Err(invalid("extension registry changed; refresh"));
                }
                if registry.providers.len() >= 16 {
                    return Err(invalid("at most 16 extensions"));
                }
                registry.providers.push(Provider::probe_controlled(
                    name, program, arguments, control,
                )?);
                control.commit(|| registry.save(&path))?;
                self.engine_snapshot()
            }
            Request::Enable {
                id,
                enabled,
                expected_revision,
            } => {
                let path = self.root.join("extensions.json");
                let mut registry = Registry::load(&path)?;
                if registry.revision != expected_revision {
                    return Err(invalid("extension registry changed; refresh"));
                }
                let provider = registry
                    .providers
                    .iter_mut()
                    .find(|provider| provider.id == id)
                    .ok_or_else(|| invalid("extension not found"))?;
                if enabled {
                    provider.verify_identity()?;
                }
                provider.enabled = enabled;
                registry.save(&path)?;
                self.engine_snapshot()
            }
            Request::Remove {
                id,
                expected_revision,
            } => {
                let path = self.root.join("extensions.json");
                let mut registry = Registry::load(&path)?;
                if registry.revision != expected_revision {
                    return Err(invalid("extension registry changed; refresh"));
                }
                if !registry.providers.iter().any(|provider| provider.id == id) {
                    return Err(invalid("extension not found"));
                }
                registry.providers.retain(|provider| provider.id != id);
                registry.save(&path)?;
                self.engine_snapshot()
            }
            Request::Recheck {
                id,
                expected_revision,
            }
            | Request::Diagnose {
                id,
                expected_revision,
            } => {
                let path = self.root.join("extensions.json");
                let mut registry = Registry::load(&path)?;
                if registry.revision != expected_revision {
                    return Err(invalid("extension registry changed; refresh"));
                }
                let provider = registry
                    .providers
                    .iter_mut()
                    .find(|p| p.id == id)
                    .ok_or_else(|| invalid("extension not found"))?;
                // Recheck and diagnostic have different effects: replacing the identity
                // always disables the provider, testing known bytes does not enable it.
                if recheck {
                    *provider = provider.recheck(control)?;
                } else {
                    provider.diagnose(control)?;
                }
                control.commit(|| registry.save(&path))?;
                self.engine_snapshot()
            }
            Request::Timeout {
                id,
                seconds,
                expected_revision,
            } => {
                if !(5..=600).contains(&seconds) {
                    return Err(invalid("timeout must be 5 to 600 seconds"));
                }
                let path = self.root.join("extensions.json");
                let mut registry = Registry::load(&path)?;
                if registry.revision != expected_revision {
                    return Err(invalid("extension registry changed; refresh"));
                }
                registry
                    .providers
                    .iter_mut()
                    .find(|p| p.id == id)
                    .ok_or_else(|| invalid("extension not found"))?
                    .timeout_seconds = seconds;
                registry.save(&path)?;
                self.engine_snapshot()
            }
            Request::ExportDiagnostic { id, path } => {
                let registry = Registry::load(&self.root.join("extensions.json"))?;
                let provider = registry
                    .providers
                    .iter()
                    .find(|p| p.id == id)
                    .ok_or_else(|| invalid("extension not found"))?;
                azrem_core::write_new(&path, &serde_json::to_vec_pretty(&provider.report())?)?;
                Ok(json!({"path":path}))
            }
            Request::PrivateAccess {
                id,
                binding,
                keys,
                expected_revision,
            } => {
                let path = self.root.join("extensions.json");
                let mut registry = Registry::load(&path)?;
                if registry.revision != expected_revision {
                    return Err(invalid("extension registry changed; refresh"));
                }
                let provider = registry
                    .providers
                    .iter_mut()
                    .find(|p| p.id == id)
                    .ok_or_else(|| invalid("extension not found"))?;
                if keys.is_empty() {
                    provider.private_access = None;
                } else {
                    if !provider.enabled || provider.binding()? != binding {
                        return Err(invalid("enable and recheck this provider identity first"));
                    }
                    provider.verify_identity()?;
                    let known = self.native()?.keys()?;
                    let selected: std::collections::BTreeSet<_> = keys.into_iter().collect();
                    if selected.len() > 256
                        || !selected
                            .iter()
                            .all(|fp| known.iter().any(|key| key.fingerprint == *fp && key.secret))
                    {
                        return Err(invalid("select native protected private keys"));
                    }
                    provider.private_access = Some(azrem_core::extensions::PrivateAccess {
                        binding,
                        keys: selected.into_iter().collect(),
                    });
                }
                registry.save(&path)?;
                self.engine_snapshot()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    #[test]
    fn native_im_transport_preserves_verification_and_refuses_classical_pq_fallback() {
        let directory = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&directory.path().join("pq")).unwrap();
        let store = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let call = |operation| {
            store.handle(
                serde_json::from_value(json!({"kind":"engines","operation":operation})).unwrap(),
            )
        };
        let password = "native IM private passphrase";
        let generated=call(json!({"op":"generate","profile":"openpgp-v4-curve25519","uid":"IM Native","password":password})).unwrap();
        let fingerprint = generated["generated"].as_str().unwrap();
        let mut settings = json!({"engine":"rpgp","action":"encrypt_sign","recipients":[fingerprint],"private_key":fingerprint,"expected":fingerprint,"armor":true,"require_pq":true});
        assert!(call(json!({"op":"text","settings":settings,"input":"IM private plaintext","signature":"","password":password,"im":true,"im_phrase":"shared IM phrase"})).is_err());
        settings["require_pq"] = false.into();
        let encrypted=call(json!({"op":"text","settings":settings,"input":"IM private plaintext","signature":"","password":password,"im":true,"im_phrase":"shared IM phrase"})).unwrap();
        assert!(encrypted["output"]
            .as_str()
            .unwrap()
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric()));
        settings["action"] = "decrypt_verify".into();
        let decrypted=call(json!({"op":"text","settings":settings,"input":encrypted["output"],"signature":"","password":password,"im":true,"im_phrase":"shared IM phrase"})).unwrap();
        assert_eq!(decrypted["output"], "IM private plaintext");
        assert_eq!(decrypted["verification"]["all_valid"], true);
        assert_eq!(decrypted["pq"], false);
        assert!(call(json!({"op":"text","settings":settings,"input":encrypted["output"],"signature":"","password":password,"im":true,"im_phrase":"wrong book"})).is_err());
    }

    #[test]
    fn engine_json_commands_generate_composites_and_withhold_unaccepted_file_output() {
        let directory = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&directory.path().join("pq")).unwrap();
        let store = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let call = |operation| {
            store.handle(
                serde_json::from_value(json!({ "kind": "engines", "operation": operation }))
                    .unwrap(),
            )
        };
        let password = "native IPC engine passphrase";
        let generated = call(json!({ "op": "generate", "profile": "rfc9980-cat3", "uid": "IPC Native", "password": password })).unwrap();
        let fingerprint = generated["generated"].as_str().unwrap();
        assert_eq!(generated["rpgp"]["keys"][0]["algorithms"][0]["id"], 30);
        let mut settings = json!({ "engine": "rpgp", "action": "encrypt_sign", "recipients": [fingerprint], "private_key": fingerprint, "expected": fingerprint, "armor": true, "require_pq": true });
        let encrypted = call(json!({ "op": "text", "settings": settings, "input": "Azul ɣ", "signature": "", "password": password })).unwrap();
        assert!(encrypted["pq"].as_bool().unwrap());
        settings["action"] = "decrypt_verify".into();
        let decrypted = call(json!({ "op": "text", "settings": settings, "input": encrypted["output"], "signature": "", "password": password })).unwrap();
        assert_eq!(decrypted["output"], "Azul ɣ");
        assert_eq!(decrypted["verification"]["content_released"], true);
        let source = directory.path().join("message.asc");
        let destination = directory.path().join("must-not-exist");
        std::fs::write(&source, encrypted["output"].as_str().unwrap()).unwrap();
        settings["expected"] = "F".repeat(64).into();
        let rejected = call(json!({ "op": "file", "settings": settings, "source": source, "signature": null, "destination": destination, "password": password })).unwrap();
        assert_eq!(rejected["written"], false);
        assert!(!destination.exists());
        let export = directory.path().join("public.asc");
        call(json!({ "op": "export", "engine": "rpgp", "fingerprint": fingerprint, "private": false, "armor": true, "path": export })).unwrap();
        assert!(std::fs::read_to_string(export)
            .unwrap()
            .contains("BEGIN PGP PUBLIC KEY BLOCK"));
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(directory.path().join("gnupg"))
            .args(["--kill", "all"])
            .status();
    }
}
