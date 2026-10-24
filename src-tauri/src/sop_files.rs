use super::{invalid, Mode, Result, Store};
use crate::jobs::{BatchRequest, FileItem, ProviderSelection, Settings, Task};
use azrem_core::{
    extensions::{Provider, Registry},
    files::{self, Action, Control, Outcome, Phase, Progress},
    openpgp::SignatureMode,
    rpgp::Rpgp,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    time::{Duration, Instant},
};

impl Store {
    pub(super) fn sop_file_with_password(
        &self,
        settings: &Settings,
        item: &FileItem,
        password: Option<&str>,
        control: &Control,
        observe: impl FnMut(Progress),
    ) -> Result<Outcome> {
        if !matches!(settings.action, Action::Encrypt | Action::Verify) {
            self.sop_private_file(settings, item, password, control, observe)
        } else {
            self.sop_file(settings, item, control, observe)
        }
    }
    pub(super) fn provider_for(&self, selection: &ProviderSelection) -> Result<Provider> {
        if selection.id.len() != 32
            || !selection.id.bytes().all(|b| b.is_ascii_hexdigit())
            || selection.binding.len() != 64
            || !selection.binding.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid("invalid SOP provider binding"));
        }
        let registry = Registry::load(&self.root.join("extensions.json"))?;
        let provider = registry
            .providers
            .into_iter()
            .find(|p| p.id == selection.id && p.enabled)
            .ok_or_else(|| invalid("SOP provider missing or disabled"))?;
        if provider.binding()? != selection.binding {
            return Err(invalid(
                "SOP provider identity changed; prepare a new selection or batch",
            ));
        }
        provider.verify_identity()?;
        Ok(provider)
    }
    pub(super) fn validate_provider_batch(&self, batch: &BatchRequest) -> Result<()> {
        if let Some(selection) = &batch.operation.provider {
            if selection.require_pq {
                return Err(invalid("SOP provider has no attested PQ streaming path"));
            }
            if batch.operation.task != Task::Crypto
                || !matches!(batch.operation.mode, Mode::Openpgp)
                || !matches!(
                    batch.operation.action,
                    Action::Encrypt
                        | Action::Verify
                        | Action::Sign
                        | Action::EncryptSign
                        | Action::Decrypt
                        | Action::DecryptVerify
                )
                || !batch.operation.groups.is_empty()
                || batch.password.is_some()
                    && matches!(batch.operation.action, Action::Encrypt | Action::Verify)
                || !matches!(
                    batch.operation.options.signature_mode,
                    SignatureMode::Detached
                )
            {
                return Err(invalid(
                    "SOP batches expose only public encryption and detached verification",
                ));
            }
            let provider = self.provider_for(selection)?;
            if !matches!(batch.operation.action, Action::Encrypt | Action::Verify) {
                provider.check_private(&selection.private_key)?;
            }
            let capability = match batch.operation.action {
                Action::Encrypt | Action::EncryptSign => provider.capabilities.encrypt,
                Action::Verify => provider.capabilities.verify,
                Action::Sign => provider.capabilities.sign,
                _ => provider.capabilities.decrypt,
            };
            if capability == azrem_core::extensions::Capability::Unsupported {
                return Err(invalid(
                    "SOP provider reports this batch operation unsupported",
                ));
            }
        }
        Ok(())
    }
    pub(super) fn sop_file(
        &self,
        settings: &Settings,
        item: &FileItem,
        control: &Control,
        mut observe: impl FnMut(Progress),
    ) -> Result<Outcome> {
        let selection = settings
            .provider
            .as_ref()
            .ok_or_else(|| invalid("select a SOP provider"))?;
        let provider = self.provider_for(selection)?;
        let native = Rpgp::new(self.root.join("rpgp"))?;
        let before = azrem_core::trees::fingerprint(&item.source, control)?;
        let mut input = File::open(&item.source)?;
        let size = input.metadata()?.len();
        if !input.metadata()?.is_file() {
            return Err(invalid("regular SOP input required"));
        }
        let temporary = tempfile::tempdir()?;
        let mut arguments = Vec::new();
        let mut report = None;
        match settings.action {
            Action::Encrypt => {
                if settings.recipients.is_empty() || settings.recipients.len() > 256 {
                    return Err(invalid("select up to 256 native public recipients"));
                }
                arguments.extend(["encrypt".into(), "--as=binary".into()]);
                if !settings.options.armor {
                    arguments.push("--no-armor".into());
                }
                arguments.push("--".into());
                let known = native.keys()?;
                for (index, fp) in settings.recipients.iter().enumerate() {
                    control.check()?;
                    if !known
                        .iter()
                        .any(|key| key.fingerprint == *fp && key.encrypt)
                    {
                        return Err(invalid("SOP recipient missing or unusable"));
                    }
                    let path = temporary.path().join(format!("recipient-{index}.pgp"));
                    azrem_core::write_new(&path, &native.export(fp, false, false)?)?;
                    arguments.push(path.to_string_lossy().into_owned());
                }
            }
            Action::Verify => {
                let signature = azrem_core::read_limited(
                    item.signature
                        .as_ref()
                        .ok_or_else(|| invalid("detached signature required"))?,
                    azrem_core::MAX_DOCUMENT,
                )?;
                let reader = CheckedReader {
                    file: input.try_clone()?,
                    control,
                    total: size,
                    read: 0,
                    last: Instant::now(),
                    observe: &mut observe,
                };
                let native_report =
                    native.verify_detached_reader(reader, &signature, &settings.signer)?;
                control.check()?;
                if !native_report.all_valid {
                    return Ok(Outcome {
                        path: None,
                        written: false,
                        verified: false,
                        fingerprint: None,
                        verification: Some(native_report),
                    });
                }
                let path = temporary.path().join("signature.pgp");
                azrem_core::write_new(&path, &signature)?;
                arguments.extend([
                    "verify".into(),
                    "--".into(),
                    path.to_string_lossy().into_owned(),
                ]);
                for (index, key) in native.keys()?.iter().enumerate() {
                    control.check()?;
                    let path = temporary.path().join(format!("certificate-{index}.pgp"));
                    azrem_core::write_new(&path, &native.export(&key.fingerprint, false, false)?)?;
                    arguments.push(path.to_string_lossy().into_owned());
                }
                report = Some(native_report);
                input.seek(SeekFrom::Start(0))?;
            }
            _ => return Err(invalid("unsupported SOP file operation")),
        }
        control.check()?;
        let mut stage = if matches!(settings.action, Action::Encrypt) {
            let destination = item
                .destination
                .as_deref()
                .ok_or_else(|| invalid("select a destination"))?;
            files::check_destination(destination)?;
            Some(control.temporary(destination)?)
        } else {
            None
        };
        let mut records = Vec::new();
        let output: &mut dyn std::io::Write = if let Some(stage) = stage.as_mut() {
            stage.as_file_mut()
        } else {
            &mut records
        };
        provider.run_streamed(&arguments, &mut input, output, size, control, &mut observe)?;
        if let Some(report) = &report {
            let text = std::str::from_utf8(&records)
                .map_err(|_| invalid("SOP verification output is not UTF-8"))?;
            let rows: Vec<Vec<&str>> = text
                .lines()
                .map(|line| line.split_whitespace().take(4).collect())
                .collect();
            if !report.signatures.iter().all(|sig| {
                rows.iter().any(|row| {
                    row.len() >= 3
                        && sig
                            .fingerprint
                            .as_ref()
                            .is_some_and(|fp| fp.eq_ignore_ascii_case(row[1]))
                        && sig
                            .primary_fingerprint
                            .as_ref()
                            .is_some_and(|fp| fp.eq_ignore_ascii_case(row[2]))
                })
            }) {
                return Err(invalid("SOP returned no matching verification record"));
            }
        }
        control.check()?;
        self.provider_for(selection)?;
        if before != azrem_core::trees::fingerprint(&item.source, control)? {
            return Err(invalid("SOP input changed during processing"));
        }
        let path = if let Some(stage) = stage {
            let destination = item.destination.as_ref().unwrap();
            observe(Progress {
                input_bytes: size,
                total_bytes: size,
                output_bytes: stage.as_file().metadata()?.len(),
                phase: Phase::Publishing,
            });
            control.publish(stage, destination)?;
            Some(destination.clone())
        } else {
            None
        };
        Ok(Outcome {
            written: path.is_some(),
            path,
            verified: report.is_some(),
            fingerprint: report
                .as_ref()
                .and_then(|r| r.signatures.first())
                .and_then(|s| s.primary_fingerprint.clone()),
            verification: report,
        })
    }
}
struct CheckedReader<'a, F: FnMut(Progress)> {
    file: File,
    control: &'a Control,
    total: u64,
    read: u64,
    last: Instant,
    observe: &'a mut F,
}
impl<F: FnMut(Progress)> Read for CheckedReader<'_, F> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.control.is_cancelled() {
            return Err(std::io::Error::other("cancelled"));
        }
        let n = self.file.read(buffer)?;
        self.read += n as u64;
        if n == 0 || self.last.elapsed() > Duration::from_millis(100) {
            (self.observe)(Progress {
                input_bytes: self.read,
                total_bytes: self.total,
                output_bytes: 0,
                phase: Phase::Reading,
            });
            self.last = Instant::now();
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
