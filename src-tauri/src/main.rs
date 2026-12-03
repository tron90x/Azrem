#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use azrem_core::{
    files::{self, Action, Control, Outcome as FileOutcome, Phase, Progress},
    openpgp::{
        CardAction, Gpg, ImportReport, Keyserver, ManagementAction, Options, OwnerTrust,
        SecretExport, SignatureMode, TrustAction, WkdClient,
    },
    openpgp_report::VerificationReport,
    organization::{self, OrganizationAction},
    pq, Error, Result, MAX_DOCUMENT, MAX_PLAINTEXT,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tauri::{Emitter, Manager};
use zeroize::Zeroizing;
mod advanced_keys;
mod application;
mod application_modules;
mod browser_bridge;
mod engines;
mod extension_tasks;
mod jobs;
mod mail;
mod profiles;
mod sop_files;
mod sop_private;
mod sop_private_files;
mod startup;
mod window_geometry;
use jobs::{BatchRequest, FileItem, Jobs, Settings};

struct Store {
    root: PathBuf,
    application: Mutex<azrem_core::application::LiveVault>,
    unlocked: Mutex<Option<pq::Identity>>,
    operations: Mutex<()>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Openpgp,
    Pq,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    BrowserBridge {
        operation: browser_bridge::Request,
    },
    Bootstrap,
    Application {
        profile_id: String,
        operation: application::Request,
    },
    Keys {
        operation: advanced_keys::Request,
    },
    Engines {
        operation: engines::Request,
    },
    ExtensionTaskStart {
        profile_id: String,
        operation: engines::Request,
    },
    ExtensionTaskStatus {
        id: u64,
    },
    ExtensionTaskCancel {
        id: u64,
    },
    ExtensionTaskCurrent,
    Workspace {
        operation: profiles::Request,
    },
    Mail {
        operation: mail::Request,
    },
    FileJobStart {
        batch: BatchRequest,
    },
    FileJobStatus {
        id: u64,
    },
    FileJobCancel {
        id: u64,
    },
    FileJobCurrent,
    FileJobRunning,
    FileJobResume {
        id: u64,
        #[serde(default)]
        password: Option<String>,
    },
    FileTree {
        root: PathBuf,
    },
    KeyserverSearch {
        server: String,
        query: String,
    },
    KeyserverPreview {
        server: String,
        reference: String,
    },
    KeyserverImport {
        server: String,
        fingerprint: String,
    },
    KeyserverPublish {
        server: String,
        fingerprints: Vec<String>,
    },
    KeyserverRefresh {
        server: String,
        fingerprints: Vec<String>,
    },
    WkdPreview {
        email: String,
    },
    WkdImport {
        email: String,
        fingerprint: String,
    },
    VksUpload {
        server: String,
        fingerprint: String,
    },
    VksRequestVerify {
        server: String,
        token: String,
        addresses: Vec<String>,
        #[serde(default)]
        locale: Option<String>,
    },
    KeyDetails {
        fingerprint: String,
    },
    ManageTrust {
        operation: TrustAction,
        #[serde(default)]
        password: Option<String>,
    },
    Smartcard {
        operation: CardAction,
    },
    Shamir {
        operation: ShamirAction,
    },
    Sync {
        operation: profiles::SyncRequest,
    },
    Organize {
        expected_revision: u64,
        operation: OrganizationAction,
    },
    GroupTrust {
        group: String,
        level: OwnerTrust,
    },
    ManageKey {
        fingerprint: String,
        operation: ManagementAction,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        new_password: Option<String>,
    },
    SaveRevocation {
        fingerprint: String,
        reason: u8,
        description: String,
        path: PathBuf,
        #[serde(default)]
        password: Option<String>,
    },
    ImportRevocation {
        fingerprint: String,
        path: PathBuf,
        confirmed: bool,
    },
    Generate {
        mode: Mode,
        label: String,
        email: String,
        password: String,
        #[serde(default)]
        profile: Option<String>,
    },
    Import {
        mode: Mode,
        data: String,
        #[serde(default)]
        password: Option<String>,
    },
    ImportFile {
        mode: Mode,
        path: PathBuf,
        #[serde(default)]
        password: Option<String>,
    },
    Export {
        mode: Mode,
        fingerprint: String,
        secret: bool,
        #[serde(default)]
        export_mode: SecretExport,
        #[serde(default)]
        password: Option<String>,
    },
    SaveExport {
        mode: Mode,
        fingerprint: String,
        secret: bool,
        path: PathBuf,
        #[serde(default = "default_armor")]
        armor: bool,
        #[serde(default)]
        export_mode: SecretExport,
        #[serde(default)]
        password: Option<String>,
    },
    Unlock {
        fingerprint: String,
        password: String,
    },
    Lock,
    Text {
        mode: Mode,
        action: Action,
        input: String,
        signature: String,
        recipients: Vec<String>,
        #[serde(default)]
        groups: Vec<String>,
        signer: String,
        #[serde(default)]
        signers: Vec<String>,
        #[serde(default)]
        options: Options,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        im: bool,
        #[serde(default)]
        im_phrase: Option<String>,
    },
    File {
        mode: Mode,
        action: Action,
        source: PathBuf,
        destination: Option<PathBuf>,
        signature: Option<PathBuf>,
        recipients: Vec<String>,
        #[serde(default)]
        groups: Vec<String>,
        signer: String,
        #[serde(default)]
        signers: Vec<String>,
        #[serde(default)]
        options: Options,
        #[serde(default)]
        password: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ShamirAction {
    Split {
        secret: String,
        threshold: u8,
        total: u8,
        #[serde(default)]
        label: String,
    },
    Combine {
        shares: Vec<String>,
    },
}

fn invalid(text: &str) -> Error {
    Error::Invalid(text.into())
}

fn default_armor() -> bool {
    true
}

struct OperationRequest<'a> {
    mode: Mode,
    action: Action,
    input: &'a [u8],
    signature: &'a [u8],
    recipients: &'a [String],
    groups: &'a [String],
    signer: &'a str,
    signers: &'a [String],
    options: Options,
    password: Option<&'a str>,
}

struct OperationOutcome {
    output: Zeroizing<Vec<u8>>,
    fingerprint: Option<String>,
    verification: Option<VerificationReport>,
}

impl OperationOutcome {
    fn plain(output: Zeroizing<Vec<u8>>) -> Self {
        Self {
            output,
            fingerprint: None,
            verification: None,
        }
    }
    fn checked(output: azrem_core::openpgp::VerifiedOutput) -> Self {
        let fingerprint = output
            .report
            .all_valid
            .then(|| {
                output.report.expected_signer.clone().or_else(|| {
                    output.report.signatures.first().and_then(|s| {
                        s.primary_fingerprint
                            .clone()
                            .or_else(|| s.fingerprint.clone())
                    })
                })
            })
            .flatten();
        Self {
            output: output.data,
            fingerprint,
            verification: Some(output.report),
        }
    }
    fn response(&self) -> Value {
        json!({ "fingerprint": self.fingerprint, "verified": self.fingerprint.is_some(), "verification": self.verification })
    }
}

impl Store {
    fn process_file(
        &self,
        settings: &Settings,
        item: &FileItem,
        password: Option<&str>,
        control: &Control,
        progress: impl Fn(Progress) + Sync,
    ) -> Result<FileOutcome> {
        control.check()?;
        if settings.provider.is_some() {
            return self.sop_file_with_password(settings, item, password, control, progress);
        }
        if matches!(settings.mode, Mode::Openpgp) {
            let gpg = self.gpg()?;
            let recipients = if matches!(settings.action, Action::Encrypt | Action::EncryptSign) {
                organization::load(&self.root.join("organization.json"))?.recipients(
                    &settings.recipients,
                    &settings.groups,
                    &gpg.keys()?,
                )?
            } else {
                settings.recipients.clone()
            };
            return gpg.stream_file_with_signers(
                files::Request {
                    action: settings.action,
                    source: &item.source,
                    destination: item.destination.as_deref(),
                    signature: item.signature.as_deref(),
                    recipients: &recipients,
                    signer: &settings.signer,
                    options: settings.options,
                    password,
                },
                &settings.signers,
                control,
                progress,
            );
        }
        if matches!(settings.mode, Mode::Pq)
            && matches!(settings.action, Action::Encrypt | Action::Decrypt)
        {
            if !settings.groups.is_empty() {
                return Err(invalid(
                    "recipient groups are available in OpenPGP mode only",
                ));
            }
            let destination = item
                .destination
                .as_deref()
                .ok_or_else(|| invalid("destination path is required"))?;
            match settings.action {
                Action::Encrypt => {
                    if settings.recipients.is_empty() || settings.recipients.len() > 64 {
                        return Err(invalid("PQ v2 requires between 1 and 64 recipients"));
                    }
                    let publics: Vec<pq::PublicIdentity> = settings
                        .recipients
                        .iter()
                        .map(|fp| self.public(fp))
                        .collect::<Result<_>>()?;
                    let refs: Vec<&pq::PublicIdentity> = publics.iter().collect();
                    pq::encrypt_file_stream(&refs, &item.source, destination, control, progress)?;
                }
                Action::Decrypt => {
                    let session = self
                        .unlocked
                        .lock()
                        .map_err(|_| invalid("session lock failed"))?;
                    let identity = session
                        .as_ref()
                        .ok_or_else(|| invalid("unlock your PQ secret key first"))?;
                    pq::decrypt_file_stream(identity, &item.source, destination, control, progress)?;
                }
                _ => unreachable!(),
            }
            return Ok(FileOutcome {
                path: Some(destination.to_path_buf()),
                written: true,
                verified: false,
                fingerprint: None,
                verification: None,
            });
        }
        if !item.source.metadata()?.is_file() {
            return Err(invalid("source must be a regular file"));
        }
        let total_bytes = item.source.metadata()?.len();
        let limit = if matches!(settings.action, Action::Decrypt) {
            MAX_DOCUMENT
        } else {
            MAX_PLAINTEXT
        };
        progress(Progress {
            input_bytes: 0,
            total_bytes,
            output_bytes: 0,
            phase: Phase::Reading,
        });
        let input = Zeroizing::new(azrem_core::read_limited(&item.source, limit)?);
        control.check()?;
        let signature = match &item.signature {
            Some(path) => {
                if !path.metadata()?.is_file() {
                    return Err(invalid("signature must be a regular file"));
                }
                azrem_core::read_limited(path, MAX_DOCUMENT)?
            }
            None => Vec::new(),
        };
        progress(Progress {
            input_bytes: total_bytes,
            total_bytes,
            output_bytes: 0,
            phase: Phase::Processing,
        });
        let result = self.operate(OperationRequest {
            mode: settings.mode,
            action: settings.action,
            input: &input,
            signature: &signature,
            recipients: &settings.recipients,
            groups: &settings.groups,
            signer: &settings.signer,
            signers: &settings.signers,
            options: settings.options,
            password,
        })?;
        control.check()?;
        let mut outcome = FileOutcome {
            path: None,
            written: false,
            verified: result.fingerprint.is_some(),
            fingerprint: result.fingerprint,
            verification: result.verification,
        };
        if matches!(settings.action, Action::Verify) {
            return Ok(outcome);
        }
        let destination = item
            .destination
            .as_deref()
            .ok_or_else(|| invalid("select a destination"))?;
        files::check_destination(destination)?;
        let mut temporary = control.temporary(destination)?;
        use std::io::Write;
        let mut written = 0;
        for chunk in result.output.chunks(64 * 1024) {
            control.check()?;
            temporary.write_all(chunk)?;
            written += chunk.len() as u64;
            progress(Progress {
                input_bytes: total_bytes,
                total_bytes,
                output_bytes: written,
                phase: Phase::Processing,
            });
        }
        progress(Progress {
            input_bytes: total_bytes,
            total_bytes,
            output_bytes: written,
            phase: Phase::Publishing,
        });
        control.publish(temporary, destination)?;
        outcome.path = Some(destination.to_owned());
        outcome.written = true;
        Ok(outcome)
    }

    fn gpg(&self) -> Result<Gpg> {
        Gpg::new(self.root.join("gnupg"))
    }

    fn pq_path(&self, fingerprint: &str, secret: bool) -> Result<PathBuf> {
        if fingerprint.len() != 64
            || !fingerprint
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(invalid("invalid PQ fingerprint"));
        }
        Ok(self.root.join("pq").join(format!(
            "{fingerprint}.{}",
            if secret { "azkey" } else { "azpub" }
        )))
    }

    fn public(&self, fingerprint: &str) -> Result<pq::PublicIdentity> {
        let bytes = azrem_core::read_limited(&self.pq_path(fingerprint, false)?, MAX_DOCUMENT)?;
        let public: pq::PublicIdentity = serde_json::from_slice(&bytes)?;
        public.validate()?;
        if public.fingerprint != fingerprint {
            return Err(invalid("stored identity fingerprint mismatch"));
        }
        Ok(public)
    }

    fn save_public(&self, public: &pq::PublicIdentity) -> Result<()> {
        public.validate()?;
        let path = self.pq_path(&public.fingerprint, false)?;
        if path.exists() {
            self.public(&public.fingerprint)?;
            return Ok(());
        }
        azrem_core::write_new(&path, &serde_json::to_vec_pretty(public)?)
    }

    fn snapshot(&self) -> Result<Value> {
        let gpg = self.gpg()?;
        let (version, gpg_keys, engine_error) =
            match gpg.version().and_then(|v| Ok((v, gpg.keys()?))) {
                Ok((v, keys)) => (v, keys, String::new()),
                Err(e) => (String::new(), Vec::new(), e.to_string()),
            };
        let mut pq_keys = Vec::new();
        for entry in std::fs::read_dir(self.root.join("pq"))? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("azpub") {
                continue;
            }
            let fingerprint = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| invalid("key filename"))?;
            let public = self.public(fingerprint)?;
            pq_keys.push(
                json!({ "fingerprint": public.fingerprint, "label": public.label,
                "secret": self.pq_path(fingerprint, true)?.exists(), "encrypt": true, "sign": true,
                "parameters": public.profile()?.parameters() }),
            );
        }
        pq_keys.sort_by(|a, b| a["label"].as_str().cmp(&b["label"].as_str()));
        let organization = organization::load(&self.root.join("organization.json"))?;
        let group_states = organization.group_states(&gpg_keys);
        let unlocked = self
            .unlocked
            .lock()
            .map_err(|_| invalid("session lock failed"))?;
        Ok(
            json!({ "gpg_version": version, "engine_error": engine_error, "openpgp": gpg_keys, "pq": pq_keys,
            "unlocked": unlocked.as_ref().map(|i| i.public.fingerprint.clone()),
            "key_management": { "passphrase_change": cfg!(unix) },
            "organization": organization, "group_states": group_states,
            "advanced_key_algorithms": gpg.key_algorithms().unwrap_or_default(),
            "application": self.application.lock().map_err(|_|invalid("application lock"))?.status(&self.root)?,
            "generation_profiles": { "openpgp": gpg.supported_generation_profiles().unwrap_or_else(|_|azrem_core::openpgp::generation_profiles()), "pq": pq::generation_profiles() } }),
        )
    }

    fn import(
        &self,
        mode: Mode,
        data: &[u8],
        password: Option<&str>,
    ) -> Result<Option<ImportReport>> {
        match mode {
            Mode::Openpgp => self.gpg()?.import_with_password(data, password).map(Some),
            Mode::Pq => {
                let data = std::str::from_utf8(data)
                    .map_err(|_| invalid("UTF-8 PQ key document required"))?;
                let value: Value = pq::parse(data)?;
                if value["kind"] == "azrem-pq-secret" {
                    let locked: pq::LockedIdentity = pq::parse(data)?;
                    pq::validate_locked(&locked)?;
                    let path = self.pq_path(&locked.public.fingerprint, true)?;
                    if path.exists() {
                        return Err(invalid(
                            "secret key already exists; existing vault is preserved",
                        ));
                    }
                    // Validate any existing public record before publishing the secret record.
                    let public_path = self.pq_path(&locked.public.fingerprint, false)?;
                    if public_path.exists() {
                        self.public(&locked.public.fingerprint)?;
                    }
                    azrem_core::write_new(&path, &serde_json::to_vec_pretty(&locked)?)?;
                    self.save_public(&locked.public).map(|_| None)
                } else {
                    let public: pq::PublicIdentity = pq::parse(data)?;
                    self.save_public(&public).map(|_| None)
                }
            }
        }
    }

    fn export(&self, mode: Mode, fingerprint: &str, secret: bool) -> Result<String> {
        let data = self.export_bytes(mode, fingerprint, secret, SecretExport::Full, true, None)?;
        String::from_utf8(data.to_vec()).map_err(|_| invalid("UTF-8 key file required"))
    }

    fn export_bytes(
        &self,
        mode: Mode,
        fingerprint: &str,
        secret: bool,
        export_mode: SecretExport,
        armor: bool,
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        match mode {
            Mode::Openpgp => {
                self.gpg()?
                    .export_key(fingerprint, secret, export_mode, armor, password)
            }
            Mode::Pq => {
                let path = self.pq_path(fingerprint, secret)?;
                let data = azrem_core::read_limited(&path, MAX_DOCUMENT)?;
                Ok(Zeroizing::new(data))
            }
        }
    }

    fn operate(&self, operation: OperationRequest<'_>) -> Result<OperationOutcome> {
        let OperationRequest {
            mode,
            action,
            input,
            signature,
            recipients,
            groups,
            signer,
            signers,
            options,
            password,
        } = operation;
        match mode {
            Mode::Openpgp => {
                let gpg = self.gpg()?;
                let expanded = if matches!(action, Action::Encrypt | Action::EncryptSign) {
                    Some(
                        organization::load(&self.root.join("organization.json"))?.recipients(
                            recipients,
                            groups,
                            &gpg.keys()?,
                        )?,
                    )
                } else {
                    None
                };
                let recipients = expanded.as_deref().unwrap_or(recipients);
                let all_signers = || -> Vec<String> {
                    let mut list = Vec::new();
                    if !signer.is_empty() {
                        list.push(signer.to_owned());
                    }
                    for s in signers {
                        if !s.is_empty() && !list.iter().any(|e| e.eq_ignore_ascii_case(s)) {
                            list.push(s.clone());
                        }
                    }
                    list
                };
                match action {
                    Action::Encrypt => Ok(OperationOutcome::plain(
                        gpg.encrypt_with_options(recipients, input, None, options, None)?,
                    )),
                    Action::EncryptSign => Ok(OperationOutcome::plain(
                        gpg.encrypt_sign_many_with_options(
                            recipients,
                            &all_signers(),
                            input,
                            options,
                            password,
                        )?,
                    )),
                    Action::EncryptSymmetric => {
                        Ok(OperationOutcome::plain(gpg.encrypt_symmetric(
                            input,
                            options,
                            password.ok_or_else(|| {
                                invalid("enter and confirm the symmetric passphrase")
                            })?,
                        )?))
                    }
                    Action::Decrypt => Ok(OperationOutcome::plain(
                        gpg.decrypt_with_password(input, password)?,
                    )),
                    Action::DecryptVerify => Ok(OperationOutcome::checked(gpg.decrypt_verify(
                        input,
                        Some(signer),
                        password,
                    )?)),
                    Action::Sign => Ok(OperationOutcome::plain(
                        gpg.sign_many_with_options(&all_signers(), input, options, password)?,
                    )),
                    Action::Verify => Ok(OperationOutcome::checked(
                        gpg.verify_report(
                            input,
                            matches!(options.signature_mode, SignatureMode::Detached)
                                .then_some(signature),
                            Some(signer),
                        )?,
                    )),
                }
            }
            Mode::Pq => {
                if !groups.is_empty() {
                    return Err(invalid(
                        "recipient groups are available in OpenPGP mode only",
                    ));
                }
                let session = self
                    .unlocked
                    .lock()
                    .map_err(|_| invalid("session lock failed"))?;
                match action {
                    Action::Encrypt => {
                        if recipients.is_empty() || recipients.len() > 64 {
                            return Err(invalid("PQ v2 requires between 1 and 64 recipients"));
                        }
                        if recipients.len() == 1 {
                            Ok(OperationOutcome::plain(Zeroizing::new(
                                pq::encrypt(&self.public(&recipients[0])?, input)?.into_bytes(),
                            )))
                        } else {
                            let publics: Vec<pq::PublicIdentity> = recipients
                                .iter()
                                .map(|fp| self.public(fp))
                                .collect::<Result<_>>()?;
                            let refs: Vec<&pq::PublicIdentity> = publics.iter().collect();
                            Ok(OperationOutcome::plain(Zeroizing::new(
                                pq::encrypt_many(&refs, input)?.into_bytes(),
                            )))
                        }
                    }
                    Action::Decrypt => {
                        let text = std::str::from_utf8(input)
                            .map_err(|_| invalid("UTF-8 PQ document required"))?;
                        if pq::is_symmetric_document(text) {
                            let pass = password.ok_or_else(|| {
                                invalid("enter the passphrase to decrypt this symmetric PQ message")
                            })?;
                            return Ok(OperationOutcome::plain(pq::decrypt_symmetric(text, pass)?));
                        }
                        let identity = session
                            .as_ref()
                            .ok_or_else(|| invalid("unlock your PQ secret key first"))?;
                        Ok(OperationOutcome::plain(pq::decrypt(identity, text)?))
                    }
                    Action::Sign => {
                        let identity = session
                            .as_ref()
                            .filter(|i| i.public.fingerprint == signer)
                            .ok_or_else(|| invalid("unlock the selected PQ signing key first"))?;
                        Ok(OperationOutcome::plain(Zeroizing::new(
                            pq::sign(identity, input)?.into_bytes(),
                        )))
                    }
                    Action::Verify => {
                        let public = self.public(signer)?;
                        pq::verify(
                            &public,
                            input,
                            std::str::from_utf8(signature)
                                .map_err(|_| invalid("UTF-8 signature required"))?,
                        )?;
                        Ok(OperationOutcome {
                            output: Zeroizing::new(Vec::new()),
                            fingerprint: Some(public.fingerprint),
                            verification: None,
                        })
                    }
                    Action::EncryptSymmetric => {
                        let pass = password.ok_or_else(|| {
                            invalid("passphrase of at least 12 characters required")
                        })?;
                        Ok(OperationOutcome::plain(Zeroizing::new(
                            pq::encrypt_symmetric(input, pass)?.into_bytes(),
                        )))
                    }
                    Action::EncryptSign | Action::DecryptVerify => {
                        Err(invalid("this operation is available in OpenPGP mode only"))
                    }
                }
            }
        }
    }

    fn handle(&self, request: Request) -> Result<Value> {
        let publish_keys = matches!(&request, Request::KeyserverPublish { .. });
        let _operation = self
            .operations
            .lock()
            .map_err(|_| invalid("operation lock failed"))?;
        if !matches!(
            &request,
            Request::Application {
                operation: application::Request::Status,
                ..
            }
        ) {
            self.expire_application()?;
        }
        if !matches!(&request, Request::Bootstrap | Request::Application { .. })
            && self.application_locked()?
        {
            return Err(invalid("application vault is locked"));
        }
        match request {
            Request::BrowserBridge { .. } => Err(invalid(
                "browser bridge configuration requires its own dispatcher",
            )),
            Request::Workspace { .. } | Request::Sync { .. } => Err(invalid(
                "profile operations require the workspace dispatcher",
            )),
            Request::FileJobStart { .. }
            | Request::FileJobStatus { .. }
            | Request::FileJobCancel { .. }
            | Request::FileJobResume { .. }
            | Request::FileJobCurrent
            | Request::FileJobRunning => {
                Err(invalid("file jobs require the asynchronous dispatcher"))
            }
            Request::ExtensionTaskStart { .. }
            | Request::ExtensionTaskStatus { .. }
            | Request::ExtensionTaskCancel { .. }
            | Request::ExtensionTaskCurrent => Err(invalid(
                "extension tasks require the asynchronous dispatcher",
            )),
            Request::Bootstrap => self.snapshot(),
            Request::Application { operation, .. } => self.application(operation),
            Request::Keys { operation } => self.advanced_keys(operation),
            Request::FileTree { root } => {
                if !root.symlink_metadata()?.is_dir() {
                    return Err(invalid("select a real directory"));
                }
                let root = root.canonicalize()?;
                let prefix = PathBuf::from(
                    root.file_name()
                        .ok_or_else(|| invalid("source directory needs a name"))?,
                );
                azrem_core::trees::relative(&prefix)?;
                let entries = azrem_core::trees::scan(&root, &Control::default())?;
                let mut directories = vec![prefix.clone()];
                let mut files = Vec::new();
                for entry in entries {
                    if entry.directory {
                        directories.push(prefix.join(entry.relative));
                    } else {
                        files.push(json!({ "source": root.join(&entry.relative), "relative": prefix.join(entry.relative) }));
                    }
                }
                if files.is_empty() || files.len() > 256 {
                    return Err(invalid("recursive crypto batches need 1–256 files; use an archive for empty or larger trees"));
                }
                Ok(json!({ "root": root, "files": files, "directories": directories }))
            }
            Request::Engines { operation } => self.engines(operation),
            Request::Mail { operation } => self.mail(operation),
            Request::KeyserverSearch { server, query } => Ok(serde_json::to_value(
                Keyserver::new(&server)?.search(&query)?,
            )?),
            Request::KeyserverPreview { server, reference } => Ok(serde_json::to_value(
                Keyserver::new(&server)?.preview(&self.gpg()?, &reference)?,
            )?),
            Request::KeyserverImport {
                server,
                fingerprint,
            } => {
                let report = Keyserver::new(&server)?.import(&self.gpg()?, &fingerprint)?;
                let mut snapshot = self.snapshot()?;
                snapshot["import_report"] = serde_json::to_value(report)?;
                Ok(snapshot)
            }
            Request::KeyserverPublish {
                server,
                fingerprints,
            }
            | Request::KeyserverRefresh {
                server,
                fingerprints,
            } => {
                let report =
                    Keyserver::new(&server)?.batch(&self.gpg()?, &fingerprints, publish_keys)?;
                let mut snapshot = self.snapshot()?;
                snapshot["keyserver_report"] = serde_json::to_value(report)?;
                Ok(snapshot)
            }
            Request::WkdPreview { email } => Ok(serde_json::to_value(
                WkdClient::new()?.preview(&self.gpg()?, &email)?,
            )?),
            Request::WkdImport { email, fingerprint } => {
                let report = WkdClient::new()?.import(&self.gpg()?, &email, &fingerprint)?;
                let mut snapshot = self.snapshot()?;
                snapshot["import_report"] = serde_json::to_value(report)?;
                Ok(snapshot)
            }
            Request::VksUpload {
                server,
                fingerprint,
            } => Ok(serde_json::to_value(
                Keyserver::new(&server)?.vks_upload(&self.gpg()?, &fingerprint)?,
            )?),
            Request::VksRequestVerify {
                server,
                token,
                addresses,
                locale,
            } => Ok(serde_json::to_value(Keyserver::new(&server)?.vks_request_verify(
                &token,
                &addresses,
                locale.as_deref(),
            )?)?),
            Request::KeyDetails { fingerprint } => Ok(serde_json::to_value(
                self.gpg()?.key_details(&fingerprint)?,
            )?),
            Request::ManageTrust {
                operation,
                password,
            } => {
                let password = password.map(Zeroizing::new);
                let details = self
                    .gpg()?
                    .manage_trust(operation, password.as_ref().map(|s| s.as_str()))?;
                let mut snapshot = self.snapshot()?;
                if let Some(details) = details {
                    snapshot["details"] = serde_json::to_value(details)?;
                }
                Ok(snapshot)
            }
            Request::Smartcard { operation } => {
                let refresh_keyring = matches!(
                    operation,
                    CardAction::KeyToCard { .. }
                        | CardAction::FetchPublicKey
                        | CardAction::GenerateOnCard { .. }
                );
                let card_status = self.gpg()?.manage_card(operation)?;
                if refresh_keyring {
                    let mut snapshot = self.snapshot()?;
                    snapshot["card_status"] = serde_json::to_value(card_status)?;
                    Ok(snapshot)
                } else {
                    Ok(json!({ "card_status": card_status }))
                }
            }
            Request::Shamir { operation } => match operation {
                ShamirAction::Split {
                    secret,
                    threshold,
                    total,
                    label,
                } => {
                    let secret = Zeroizing::new(secret);
                    let result =
                        azrem_core::shamir::split(secret.as_bytes(), threshold, total, &label)?;
                    Ok(serde_json::to_value(result)?)
                }
                ShamirAction::Combine { shares } => {
                    let result = azrem_core::shamir::combine(&shares)?;
                    let secret = std::str::from_utf8(&result.secret)
                        .map_err(|_| invalid("reconstructed secret is not UTF-8"))?;
                    Ok(json!({
                        "set_id": result.set_id,
                        "label": result.label,
                        "threshold": result.threshold,
                        "total": result.total,
                        "used_indices": result.used_indices,
                        "secret": secret,
                    }))
                }
            },
            Request::Organize {
                expected_revision,
                operation,
            } => {
                let keys = self.gpg()?.keys().unwrap_or_default();
                let mut pq_fingerprints = Vec::new();
                for entry in std::fs::read_dir(self.root.join("pq"))? {
                    let path = entry?.path();
                    if path.extension().and_then(|s| s.to_str()) == Some("azpub") {
                        let fp = path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .ok_or_else(|| invalid("invalid PQ identity filename"))?;
                        pq_fingerprints.push(self.public(fp)?.fingerprint);
                    }
                }
                organization::mutate(
                    &self.root.join("organization.json"),
                    expected_revision,
                    operation,
                    &keys,
                    &pq_fingerprints,
                )?;
                self.snapshot()
            }
            Request::GroupTrust { group, level } => {
                let gpg = self.gpg()?;
                let recipients = organization::load(&self.root.join("organization.json"))?
                    .recipients(&[], &[group], &gpg.keys()?)?;
                gpg.set_owner_trust(&recipients, level)?;
                self.snapshot()
            }
            Request::ManageKey {
                fingerprint,
                operation,
                password,
                new_password,
            } => {
                let password = password.map(Zeroizing::new);
                let new_password = new_password.map(Zeroizing::new);
                let details = self.gpg()?.manage_key(
                    &fingerprint,
                    operation,
                    password.as_ref().map(|s| s.as_str()),
                    new_password.as_ref().map(|s| s.as_str()),
                )?;
                let mut snapshot = self.snapshot()?;
                snapshot["details"] = serde_json::to_value(details)?;
                snapshot["managed_fingerprint"] = fingerprint.into();
                Ok(snapshot)
            }
            Request::SaveRevocation {
                fingerprint,
                reason,
                description,
                path,
                password,
            } => {
                let password = password.map(Zeroizing::new);
                let data = self.gpg()?.revocation_certificate(
                    &fingerprint,
                    reason,
                    &description,
                    password.as_ref().map(|s| s.as_str()),
                )?;
                azrem_core::write_new(&path, &data)?;
                Ok(json!({ "path": path }))
            }
            Request::ImportRevocation {
                fingerprint,
                path,
                confirmed,
            } => {
                if !confirmed {
                    return Err(invalid("explicit confirmation required"));
                }
                let data = Zeroizing::new(azrem_core::read_limited(&path, MAX_DOCUMENT)?);
                let report = self.gpg()?.import_revocation(&fingerprint, &data)?;
                let mut snapshot = self.snapshot()?;
                snapshot["import_report"] = serde_json::to_value(report)?;
                snapshot["details"] = serde_json::to_value(self.gpg()?.key_details(&fingerprint)?)?;
                snapshot["managed_fingerprint"] = fingerprint.into();
                Ok(snapshot)
            }
            Request::Generate {
                mode,
                label,
                email,
                password,
                profile,
            } => {
                let password = Zeroizing::new(password);
                match mode {
                    Mode::Openpgp => {
                        let profile = profile
                            .as_deref()
                            .map(azrem_core::openpgp::Profile::from_id)
                            .transpose()?
                            .unwrap_or_default();
                        self.gpg()?.generate(&label, &email, &password, profile)?;
                    }
                    Mode::Pq => {
                        let profile = profile
                            .as_deref()
                            .map(pq::Profile::from_id)
                            .transpose()?
                            .unwrap_or_default();
                        let identity = pq::generate_with_profile(&label, profile)?;
                        let locked = pq::seal(&identity, &password)?;
                        azrem_core::write_new(
                            &self.pq_path(&identity.public.fingerprint, true)?,
                            locked.as_bytes(),
                        )?;
                        self.save_public(&identity.public)?;
                        *self
                            .unlocked
                            .lock()
                            .map_err(|_| invalid("session lock failed"))? = Some(identity);
                    }
                }
                self.snapshot()
            }
            Request::Import {
                mode,
                data,
                password,
            } => {
                let data = Zeroizing::new(data);
                let password = password.map(Zeroizing::new);
                let imported =
                    self.import(mode, data.as_bytes(), password.as_ref().map(|s| s.as_str()))?;
                let mut snapshot = self.snapshot()?;
                snapshot["import_report"] = serde_json::to_value(imported)?;
                Ok(snapshot)
            }
            Request::ImportFile {
                mode,
                path,
                password,
            } => {
                let data = Zeroizing::new(azrem_core::read_limited(&path, MAX_DOCUMENT)?);
                let password = password.map(Zeroizing::new);
                let imported = self.import(mode, &data, password.as_ref().map(|s| s.as_str()))?;
                let mut snapshot = self.snapshot()?;
                snapshot["import_report"] = serde_json::to_value(imported)?;
                Ok(snapshot)
            }
            Request::Export {
                mode,
                fingerprint,
                secret,
                export_mode,
                password,
            } => {
                let password = password.map(Zeroizing::new);
                let data = self.export_bytes(
                    mode,
                    &fingerprint,
                    secret,
                    export_mode,
                    true,
                    password.as_ref().map(|s| s.as_str()),
                )?;
                Ok(
                    json!({ "output": std::str::from_utf8(&data).map_err(|_| invalid("UTF-8 key document required"))? }),
                )
            }
            Request::SaveExport {
                mode,
                fingerprint,
                secret,
                path,
                armor,
                export_mode,
                password,
            } => {
                let password = password.map(Zeroizing::new);
                let data = self.export_bytes(
                    mode,
                    &fingerprint,
                    secret,
                    export_mode,
                    armor,
                    password.as_ref().map(|s| s.as_str()),
                )?;
                azrem_core::write_new(&path, &data)?;
                Ok(json!({ "path": path }))
            }
            Request::Unlock {
                fingerprint,
                password,
            } => {
                let password = Zeroizing::new(password);
                let data = self.export(Mode::Pq, &fingerprint, true)?;
                let identity = pq::unlock(&data, &password)?;
                if identity.public.fingerprint != fingerprint {
                    return Err(invalid("vault fingerprint mismatch"));
                }
                *self
                    .unlocked
                    .lock()
                    .map_err(|_| invalid("session lock failed"))? = Some(identity);
                self.snapshot()
            }
            Request::Lock => {
                *self
                    .unlocked
                    .lock()
                    .map_err(|_| invalid("session lock failed"))? = None;
                self.snapshot()
            }
            Request::Text {
                mode,
                action,
                input,
                signature,
                recipients,
                groups,
                signer,
                signers,
                mut options,
                password,
                im,
                im_phrase,
            } => {
                let input = Zeroizing::new(input);
                let password = password.map(Zeroizing::new);
                let phrase = im_phrase.map(Zeroizing::new);
                if im
                    && (!matches!(mode, Mode::Openpgp)
                        || !matches!(
                            action,
                            Action::Encrypt
                                | Action::EncryptSign
                                | Action::Decrypt
                                | Action::DecryptVerify
                        ))
                {
                    return Err(invalid(
                        "IM v3 transport is available only for OpenPGP encryption/decryption",
                    ));
                }
                let decoded = if im && matches!(action, Action::Decrypt | Action::DecryptVerify) {
                    azrem_core::im::decode(&input, phrase.as_deref().map_or("", String::as_str))?
                } else {
                    Zeroizing::new(input.as_bytes().to_vec())
                };
                options.armor = !im;
                let result = self.operate(OperationRequest {
                    mode,
                    action,
                    input: &decoded,
                    signature: signature.as_bytes(),
                    recipients: &recipients,
                    groups: &groups,
                    signer: &signer,
                    signers: &signers,
                    options,
                    password: password.as_ref().map(|s| s.as_str()),
                })?;
                let transport = if im && matches!(action, Action::Encrypt | Action::EncryptSign) {
                    Some(azrem_core::im::encode(
                        &result.output,
                        phrase.as_deref().map_or("", String::as_str),
                    )?)
                } else {
                    None
                };
                let output = if let Some(token) = transport.as_deref() {
                    token
                } else {
                    std::str::from_utf8(&result.output)
                        .map_err(|_| invalid("binary output: use file operations"))?
                };
                let mut response = result.response();
                response["output"] = output.into();
                Ok(response)
            }
            Request::File {
                mode,
                action,
                source,
                destination,
                signature,
                recipients,
                groups,
                signer,
                signers,
                options,
                password,
            } => {
                let password = password.map(Zeroizing::new);
                Ok(serde_json::to_value(self.process_file(
                    &Settings {
                        provider: None,
                        task: jobs::Task::Crypto,
                        mode,
                        action,
                        recipients,
                        groups,
                        signer,
                        signers,
                        options,
                    },
                    &FileItem {
                        source,
                        destination,
                        signature,
                    },
                    password.as_deref().map(String::as_str),
                    &Control::default(),
                    |_| {},
                )?)?)
            }
        }
    }
}

#[tauri::command]
async fn azrem(
    profiles: tauri::State<'_, Arc<profiles::Profiles>>,
    jobs: tauri::State<'_, Arc<Jobs>>,
    extensions: tauri::State<'_, Arc<extension_tasks::Tasks>>,
    browser: tauri::State<'_, Arc<browser_bridge::Bridge>>,
    request: Request,
) -> std::result::Result<Value, String> {
    let profiles = Arc::clone(&profiles);
    let jobs = Arc::clone(&jobs);
    let extensions = Arc::clone(&extensions);
    let browser = Arc::clone(&browser);
    // Job status and cancellation deliberately bypass the operation mutex.
    tauri::async_runtime::spawn_blocking(move || -> Result<Value> {
        match request {
            Request::BrowserBridge{operation}=>browser.handle(operation),
            Request::FileJobStatus { id } => Ok(serde_json::to_value(jobs.status(id)?)?),
            Request::FileJobRunning => Ok(json!({
                "running": jobs.current().is_some_and(|job| !job.state.finished()) || extensions.running()
            })),
            Request::ExtensionTaskStatus {id} => Ok(serde_json::to_value(extensions.status(id)?)?),
            Request::ExtensionTaskCancel {id} => Ok(serde_json::to_value(extensions.cancel(id)?)?),
            Request::ExtensionTaskCurrent => Ok(serde_json::to_value(extensions.current())?),
            Request::Application {profile_id,operation} if extensions.running()&&matches!(&operation,application::Request::Touch|application::Request::LockStatus|application::Request::SaveSession{..}) => {
                // Sessions have their own vault mutex. Snapshot ID + store atomically;
                // never wait on a crypto operation or write into a switched profile.
                profiles.application_store(&profile_id)?.application(operation)
            }
            Request::ExtensionTaskStart {profile_id,operation} => {
                let _access=profiles.access.try_lock().map_err(|_|invalid("another operation is active"))?;
                if profiles.metadata()?["active_id"]!=profile_id{return Err(invalid("profile changed before extension task"));}
                if jobs.current().is_some_and(|job|!job.state.finished()){return Err(invalid("finish or cancel the file batch first"));}
                Ok(serde_json::to_value(extensions.start(profiles.clone(),profile_id,operation)?)?)
            }
            Request::FileJobCancel { id } => Ok(serde_json::to_value(jobs.cancel(id)?)?),
            Request::FileJobCurrent => {
                if extensions.running(){return Err(invalid("extension task active"));}
                let _access = profiles
                    .access
                    .lock()
                    .map_err(|_| invalid("workspace access lock failed"))?;
                let mut value = serde_json::to_value(jobs.recover(profiles.active()?.as_ref())?)?;
                if !value.is_null() {
                    if let Ok(workspace) = profiles.metadata() {
                        value["workspace"] = workspace;
                    }
                }
                Ok(value)
            }
            request => {
                if extensions.running(){return Err(invalid("finish or cancel the extension task first"));}
                if matches!(&request,Request::Engines {operation} if operation.external()){return Err(invalid("external operations require the cancellable extension task API"));}
                let _access = profiles
                    .access
                    .lock()
                    .map_err(|_| invalid("workspace access lock failed"))?;
                match request {
                    Request::Application {
                        profile_id,
                        operation,
                    } => {
                        if profiles.metadata()?["active_id"] != profile_id {
                            return Err(invalid("profile changed before application operation"));
                        }
                        if matches!(operation, application::Request::Lock)
                            && jobs.current().is_some_and(|job| !job.state.finished())
                        {
                            return Err(invalid(
                                "finish or cancel the active file batch before locking",
                            ));
                        }
                        profiles.active()?.handle(Request::Application {
                            profile_id,
                            operation,
                        })
                    }
                    Request::Workspace { operation } => profiles.handle(operation, &jobs),
                    Request::Sync { operation } => profiles.handle_sync(operation),
                    Request::FileJobStart { batch } => {
                        let store = profiles.active()?;
                        store.expire_application()?;
                        if store.application_locked()? {
                            return Err(invalid("application vault is locked"));
                        }
                        Ok(serde_json::to_value(jobs.start(store, batch)?)?)
                    }
                    Request::FileJobResume { id, password } => {
                        let store = profiles.active()?;
                        store.expire_application()?;
                        if store.application_locked()? {
                            return Err(invalid("application vault is locked"));
                        }
                        Ok(serde_json::to_value(jobs.resume(store, id, password)?)?)
                    }
                    request => profiles.decorate(profiles.active()?.handle(request)?),
                }
            }
        }
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())
}

fn main() {
    let launch = match profiles::Launch::parse(std::env::args_os().skip(1)) {
        Ok(launch) => launch,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    if launch.help {
        println!("Azrem {}\nUsage: azrem [--data-dir PATH] [--portable] [--profile ID] [--software-rendering] [--diagnostics]\nAZREM_DATA_DIR selects a data root when no CLI location is supplied.\n--portable uses Azrem-data beside the executable or original AppImage.\n--profile selects a registered profile ID.\n--software-rendering forces WebKit acceleration policy Never and disables DMA-BUF on Linux.\n--diagnostics prints fixed startup stages and graphics/runtime settings to stderr.\n--version displays the version.", env!("CARGO_PKG_VERSION"));
        return;
    }
    if launch.version {
        println!("Azrem {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    startup::environment(launch.software_rendering, launch.diagnostics);
    let startup = Arc::new(startup::Startup::new(launch.diagnostics));
    #[cfg(target_os = "linux")]
    let _media_registry =
        window_geometry::media_environment().expect("Azrem private media registry");
    tauri::Builder::default()
        .manage(startup.clone())
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            let (base, portable) = launch.location(app.path().app_data_dir()?)?;
            let profiles = Arc::new(profiles::Profiles::open(
                base,
                portable,
                launch.profile.as_deref(),
            )?);
            let jobs = Arc::new(Jobs::default());
            let extensions = Arc::new(extension_tasks::Tasks::default());
            let browser =
                browser_bridge::Bridge::start(profiles.clone(), jobs.clone(), extensions.clone());
            let watcher_profiles = Arc::clone(&profiles);
            let watcher_jobs = Arc::clone(&jobs);
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(5));
                if watcher_jobs
                    .current()
                    .is_some_and(|job| !job.state.finished())
                {
                    continue;
                }
                let Ok(_access) = watcher_profiles.access.try_lock() else {
                    continue;
                };
                if let Ok(store) = watcher_profiles.active() {
                    if store.expire_application().unwrap_or(false) {
                        let profile_id = watcher_profiles
                            .metadata()
                            .ok()
                            .and_then(|value| value["active_id"].as_str().map(str::to_owned));
                        let _ = handle.emit("azrem-vault-locked", json!({"profile_id":profile_id}));
                    }
                }
            });
            app.manage(profiles);
            app.manage(jobs);
            app.manage(extensions);
            app.manage(browser);
            window_geometry::open(app, launch.diagnostics, launch.software_rendering)?;
            startup.watch();
            Ok(())
        })
        .on_window_event(|window, event| {
            if matches!(event, tauri::WindowEvent::Destroyed) {
                window.state::<Arc<browser_bridge::Bridge>>().shutdown();
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let jobs = window.state::<Arc<Jobs>>();
                let extensions = window.state::<Arc<extension_tasks::Tasks>>();
                let browser = window.state::<Arc<browser_bridge::Bridge>>();
                if jobs.current().is_some_and(|job| !job.state.finished())
                    || extensions.running()
                    || browser.running()
                {
                    api.prevent_close();
                    let jobs = Arc::clone(&jobs);
                    let extensions = Arc::clone(&extensions);
                    let browser = Arc::clone(&browser);
                    let window = window.clone();
                    tauri::async_runtime::spawn_blocking(move || {
                        jobs.shutdown();
                        extensions.shutdown();
                        browser.shutdown();
                        let _ = window.close();
                    });
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            azrem,
            startup::frontend_ready,
            startup::frontend_failed
        ])
        .run(tauri::generate_context!())
        .expect("Azrem startup failed");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gnupg_im_json_transport_roundtrips_without_bypassing_signature_policy() {
        let directory = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&directory.path().join("pq")).unwrap();
        let store = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let password = "GnuPG IM test passphrase";
        let gpg = store.gpg().unwrap();
        gpg.generate(
            "IM Test",
            "im@example.invalid",
            password,
            azrem_core::openpgp::Profile::Curve25519,
        )
        .unwrap();
        let fingerprint = gpg.keys().unwrap()[0].fingerprint.clone();
        let call = |action, input: &str| {
            store.handle(serde_json::from_value(json!({"kind":"text","mode":"openpgp","action":action,"input":input,"signature":"","recipients":[fingerprint],"signer":fingerprint,"password":password,"im":true,"im_phrase":"shared IM phrase"})).unwrap())
        };
        let encrypted = call("encrypt_sign", "GnuPG IM plaintext").unwrap();
        let decrypted = call("decrypt_verify", encrypted["output"].as_str().unwrap()).unwrap();
        assert_eq!(decrypted["output"], "GnuPG IM plaintext");
        assert_eq!(decrypted["verified"], true);
        assert!(call("sign", "plaintext").is_err());
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(directory.path().join("gnupg"))
            .args(["--kill", "all"])
            .status();
    }

    #[test]
    fn organization_json_persistence_group_encryption_and_trust() {
        let directory = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&directory.path().join("pq")).unwrap();
        let store = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let password = "long organization test passphrase";
        for name in ["Alice", "Bob"] {
            store
                .handle(Request::Generate {
                    mode: Mode::Openpgp,
                    label: name.into(),
                    email: format!("{}@example.invalid", name.to_lowercase()),
                    password: password.into(),
                    profile: Some("curve25519".into()),
                })
                .unwrap();
        }
        let keys = store.gpg().unwrap().keys().unwrap();
        let alice = keys
            .iter()
            .find(|k| k.label.starts_with("Alice "))
            .unwrap()
            .fingerprint
            .clone();
        let bob = keys
            .iter()
            .find(|k| k.label.starts_with("Bob "))
            .unwrap()
            .fingerprint
            .clone();
        let request = |value| serde_json::from_value::<Request>(value).unwrap();
        let trust = store.handle(request(json!({ "kind": "manage_trust", "operation": { "op": "set_owner_trust", "fingerprints": [bob], "level": "full" } }))).unwrap();
        assert_eq!(trust["details"]["owner_trust"], "f");
        let snapshot = store.handle(request(json!({ "kind": "organize", "expected_revision": 0, "operation": { "op": "put_group", "id": null, "name": "Team", "email": "", "comment": "", "members": [{ "kind": "key", "fingerprint": alice }, { "kind": "key", "fingerprint": bob }] } }))).unwrap();
        let group = snapshot["organization"]["groups"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            snapshot["group_states"][0]["fingerprints"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let trusted = store
            .handle(request(
                json!({ "kind": "group_trust", "group": group, "level": "marginal" }),
            ))
            .unwrap();
        assert!(trusted["openpgp"]
            .as_array()
            .unwrap()
            .iter()
            .all(|key| key["owner_trust"] == "m"));
        store.handle(request(json!({ "kind": "organize", "expected_revision": 1, "operation": { "op": "put_category", "id": null, "mode": "openpgp", "name": "Work", "color": "#44aa99", "fingerprints": [alice, bob] } }))).unwrap();
        let input = directory.path().join("input");
        let encrypted = directory.path().join("team.gpg");
        azrem_core::write_new(&input, b"real group encryption\0\xff").unwrap();
        let file = |destination: PathBuf| Request::File {
            mode: Mode::Openpgp,
            action: Action::EncryptSign,
            source: input.clone(),
            destination: Some(destination),
            signature: None,
            recipients: vec![alice.clone()],
            groups: vec![group.clone()],
            signer: alice.clone(),
            signers: Vec::new(),
            options: Options {
                armor: false,
                signature_mode: SignatureMode::Embedded,
            },
            password: Some(password.into()),
        };
        store.handle(file(encrypted.clone())).unwrap();
        let data = azrem_core::read_limited(&encrypted, MAX_DOCUMENT).unwrap();
        let decrypted = store
            .gpg()
            .unwrap()
            .decrypt_verify(&data, Some(&alice), Some(password))
            .unwrap();
        assert_eq!(decrypted.data.as_slice(), b"real group encryption\0\xff");
        store.handle(request(json!({ "kind": "manage_key", "fingerprint": bob, "operation": { "op": "delete_key", "scope": "both", "confirmed": true } }))).unwrap();
        let refused = directory.path().join("must-not-exist.gpg");
        assert!(store.handle(file(refused.clone())).is_err());
        assert!(!refused.exists());
        assert!(store
            .handle(request(
                json!({ "kind": "group_trust", "group": group, "level": "ultimate" })
            ))
            .is_err());
        assert_eq!(
            store
                .gpg()
                .unwrap()
                .key_details(&alice)
                .unwrap()
                .owner_trust,
            "m"
        );
        let reopened = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let snapshot = reopened.handle(Request::Bootstrap).unwrap();
        assert_eq!(snapshot["organization"]["revision"], 2);
        assert_eq!(snapshot["organization"]["categories"][0]["name"], "Work");
        assert_eq!(snapshot["group_states"][0]["enabled"], false);
        assert_eq!(snapshot["openpgp"].as_array().unwrap().len(), 1);
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(directory.path().join("gnupg"))
            .args(["--kill", "gpg-agent"])
            .status();
    }

    #[test]
    fn lifecycle_json_commands_details_revocation_and_confirmation() {
        let directory = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&directory.path().join("pq")).unwrap();
        let store = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let password = "long lifecycle test passphrase";
        let snapshot = store
            .handle(Request::Generate {
                mode: Mode::Openpgp,
                label: "Alice".into(),
                email: "alice@example.invalid".into(),
                password: password.into(),
                profile: Some("curve25519".into()),
            })
            .unwrap();
        let fingerprint = snapshot["openpgp"][0]["fingerprint"]
            .as_str()
            .unwrap()
            .to_owned();
        let request = |value| serde_json::from_value::<Request>(value).unwrap();
        let details = store
            .handle(request(
                json!({ "kind": "key_details", "fingerprint": fingerprint }),
            ))
            .unwrap();
        assert_eq!(details["primary"]["secret_available"], true);
        assert_eq!(details["version"], 4);
        let managed = store.handle(request(json!({ "kind": "manage_key", "fingerprint": fingerprint, "password": password,
            "operation": { "op": "add_uid", "name": "Aɣurzil", "email": "work@example.invalid", "comment": "Work" } }))).unwrap();
        assert_eq!(managed["details"]["user_ids"].as_array().unwrap().len(), 2);
        let managed = store
            .handle(request(
                json!({ "kind": "manage_key", "fingerprint": fingerprint, "password": password,
            "operation": { "op": "set_expiry", "target": null, "expiry": "0" } }),
            ))
            .unwrap();
        assert!(managed["details"]["primary"]["expires_at"].is_null());
        let path = directory.path().join("certificate.rev");
        store.handle(request(json!({ "kind": "save_revocation", "fingerprint": fingerprint, "reason": 3, "description": "Retired", "path": path, "password": password }))).unwrap();
        assert_eq!(
            store
                .handle(request(
                    json!({ "kind": "key_details", "fingerprint": fingerprint })
                ))
                .unwrap()["primary"]["revoked"],
            false
        );
        assert!(store.handle(request(json!({ "kind": "import_revocation", "fingerprint": fingerprint, "path": path, "confirmed": false }))).is_err());
        let managed = store.handle(request(json!({ "kind": "import_revocation", "fingerprint": fingerprint, "path": path, "confirmed": true }))).unwrap();
        assert_eq!(managed["details"]["primary"]["revoked"], true);
        assert_eq!(managed["openpgp"][0]["encrypt"], false);
        assert!(store
            .handle(request(
                json!({ "kind": "manage_key", "fingerprint": fingerprint,
            "operation": { "op": "delete_key", "scope": "both", "confirmed": false } })
            ))
            .is_err());
        let deleted = store
            .handle(request(
                json!({ "kind": "manage_key", "fingerprint": fingerprint,
            "operation": { "op": "delete_key", "scope": "both", "confirmed": true } }),
            ))
            .unwrap();
        assert_eq!(deleted["openpgp"], json!([]));
        assert!(deleted["details"].is_null());
        assert!(serde_json::from_value::<Request>(json!({ "kind": "manage_key", "fingerprint": fingerprint, "operation": { "op": "shell", "command": "bad" } })).is_err());
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(directory.path().join("gnupg"))
            .args(["--kill", "gpg-agent"])
            .status();
    }

    #[test]
    fn persisted_vault_lock_restore_and_binary_file_operations() {
        // One directory per test, unrelated to the actual application's store.
        let directory = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&directory.path().join("pq")).unwrap();
        let store = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let password = "a long test passphrase";
        let generated = store
            .handle(Request::Generate {
                mode: Mode::Pq,
                label: "Aɣurzil".into(),
                email: String::new(),
                password: password.into(),
                profile: None,
            })
            .unwrap();
        let fingerprint = generated["pq"][0]["fingerprint"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(generated["unlocked"], fingerprint);
        assert_eq!(
            generated["pq"][0]["parameters"][0]["algorithm"],
            "ML-DSA-87"
        );
        assert_eq!(generated["pq"][0]["parameters"][1]["public_bytes"], 1568);
        let export = store.export(Mode::Pq, &fingerprint, true).unwrap();
        assert_eq!(
            pq::unlock(&export, password).unwrap().public.fingerprint,
            fingerprint
        );
        let source = directory.path().join("binary");
        let encrypted = directory.path().join("encrypted.azpq");
        let restored = directory.path().join("restored");
        let signature = directory.path().join("signature.azsig");
        azrem_core::write_new(&source, b"\0\xff\xfe hello").unwrap();
        let file_request =
            |action, source: &PathBuf, destination: Option<PathBuf>, sig| Request::File {
                mode: Mode::Pq,
                action,
                source: source.clone(),
                destination,
                signature: sig,
                recipients: vec![fingerprint.clone()],
                groups: Vec::new(),
                signer: fingerprint.clone(),
                signers: Vec::new(),
                options: Options::default(),
                password: None,
            };
        store
            .handle(file_request(
                Action::Encrypt,
                &source,
                Some(encrypted.clone()),
                None,
            ))
            .unwrap();
        store.handle(Request::Lock).unwrap();
        assert!(store
            .handle(file_request(
                Action::Decrypt,
                &encrypted,
                Some(restored.clone()),
                None
            ))
            .is_err());
        assert!(!restored.exists());
        assert!(store
            .handle(Request::Unlock {
                fingerprint: fingerprint.clone(),
                password: "wrong".into()
            })
            .is_err());
        store
            .handle(Request::Unlock {
                fingerprint: fingerprint.clone(),
                password: password.into(),
            })
            .unwrap();
        store
            .handle(file_request(
                Action::Decrypt,
                &encrypted,
                Some(restored.clone()),
                None,
            ))
            .unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), b"\0\xff\xfe hello");
        assert!(store
            .handle(file_request(
                Action::Decrypt,
                &encrypted,
                Some(restored.clone()),
                None
            ))
            .is_err());
        store
            .handle(file_request(
                Action::Sign,
                &source,
                Some(signature.clone()),
                None,
            ))
            .unwrap();
        assert_eq!(
            store
                .handle(file_request(Action::Verify, &source, None, Some(signature)))
                .unwrap()["verified"],
            true
        );
        let other_directory = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&other_directory.path().join("pq")).unwrap();
        let other = Store {
            application: Mutex::new(Default::default()),
            root: other_directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        other.import(Mode::Pq, export.as_bytes(), None).unwrap();
        assert!(other.unlocked.lock().unwrap().is_none());
        assert!(other.import(Mode::Pq, export.as_bytes(), None).is_err());
        assert!(other.pq_path("../escape", true).is_err());
        let legacy = pq::generate_with_profile("Legacy", pq::Profile::Standard).unwrap();
        let legacy_vault = pq::seal(&legacy, password).unwrap();
        other
            .import(Mode::Pq, legacy_vault.as_bytes(), None)
            .unwrap();
        other
            .handle(Request::Unlock {
                fingerprint: legacy.public.fingerprint.clone(),
                password: password.into(),
            })
            .unwrap();
        assert_eq!(
            other.public(&legacy.public.fingerprint).unwrap().suite,
            "ML-KEM-768/ML-DSA-65"
        );
        assert!(other
            .handle(Request::Generate {
                mode: Mode::Pq,
                label: "bad".into(),
                email: String::new(),
                password: password.into(),
                profile: Some("rsa4096".into())
            })
            .is_err());
    }

    #[test]
    fn openpgp_private_file_backup_restore_and_verified_publication() {
        let directory = tempfile::tempdir().unwrap();
        let restored_directory = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&directory.path().join("pq")).unwrap();
        azrem_core::private_directory(&restored_directory.path().join("pq")).unwrap();
        let store = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let restored = Store {
            application: Mutex::new(Default::default()),
            root: restored_directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let password = "a long test passphrase";
        let snapshot = store
            .handle(Request::Generate {
                mode: Mode::Openpgp,
                label: "Alice".into(),
                email: "alice@example.invalid".into(),
                password: password.into(),
                profile: Some("curve25519".into()),
            })
            .unwrap();
        let fingerprint = snapshot["openpgp"][0]["fingerprint"]
            .as_str()
            .unwrap()
            .to_owned();
        let backup = directory.path().join("private.gpg");
        store
            .handle(Request::SaveExport {
                mode: Mode::Openpgp,
                fingerprint: fingerprint.clone(),
                secret: true,
                path: backup.clone(),
                armor: false,
                export_mode: SecretExport::Minimal,
                password: Some(password.into()),
            })
            .unwrap();
        let imported = restored
            .handle(Request::ImportFile {
                mode: Mode::Openpgp,
                path: backup,
                password: Some(password.into()),
            })
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(directory.path().join("private.gpg"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert_eq!(imported["import_report"]["secret_imported"], 1);
        assert_eq!(imported["openpgp"][0]["secret"], true);
        let source = directory.path().join("original");
        let encrypted = directory.path().join("signed.gpg");
        let destination = restored_directory.path().join("decrypted");
        azrem_core::write_new(&source, b"\0\xff binary").unwrap();
        let request = |action, source, destination, signer: String| Request::File {
            mode: Mode::Openpgp,
            action,
            source,
            destination,
            signature: None,
            recipients: vec![fingerprint.clone()],
            groups: Vec::new(),
            signer,
            signers: Vec::new(),
            options: Options {
                armor: false,
                signature_mode: SignatureMode::Embedded,
            },
            password: Some(password.into()),
        };
        store
            .handle(request(
                Action::EncryptSign,
                source.clone(),
                Some(encrypted.clone()),
                fingerprint.clone(),
            ))
            .unwrap();
        let result = restored
            .handle(request(
                Action::DecryptVerify,
                encrypted.clone(),
                Some(destination.clone()),
                fingerprint.clone(),
            ))
            .unwrap();
        assert_eq!(result["verified"], true);
        assert_eq!(result["written"], true);
        assert_eq!(
            result["verification"]["signatures"][0]["primary_fingerprint"],
            fingerprint
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"\0\xff binary");
        let refused = restored_directory.path().join("not-written");
        let result = restored
            .handle(request(
                Action::DecryptVerify,
                encrypted.clone(),
                Some(refused.clone()),
                "0".repeat(40),
            ))
            .unwrap();
        assert_eq!(result["verified"], false);
        assert_eq!(result["written"], false);
        assert!(!refused.exists());
        store
            .handle(request(
                Action::Encrypt,
                source,
                Some(directory.path().join("unsigned.gpg")),
                String::new(),
            ))
            .unwrap();
        let result = restored
            .handle(request(
                Action::DecryptVerify,
                directory.path().join("unsigned.gpg"),
                Some(refused.clone()),
                String::new(),
            ))
            .unwrap();
        assert_eq!(result["written"], false);
        assert_eq!(result["verification"]["signatures"], json!([]));
        assert!(!refused.exists());
        assert!(restored
            .handle(request(
                Action::DecryptVerify,
                encrypted,
                Some(destination),
                fingerprint.clone()
            ))
            .is_err());
        for store in [&store, &restored] {
            let _ = std::process::Command::new("gpgconf")
                .args(["--homedir"])
                .arg(store.root.join("gnupg"))
                .args(["--kill", "gpg-agent"])
                .status();
        }
    }
}
