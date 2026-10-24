use super::{invalid, Result, Store};
use crate::jobs::{FileItem, Settings};
use azrem_core::{
    extensions::PrivateChannels,
    files::{self, Action, Control, Outcome, Phase, Progress},
    rpgp::Rpgp,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};
use zeroize::Zeroizing;
impl Store {
    pub(super) fn sop_private_file(
        &self,
        settings: &Settings,
        item: &FileItem,
        password: Option<&str>,
        control: &Control,
        mut observe: impl FnMut(Progress),
    ) -> Result<Outcome> {
        let selection = settings
            .provider
            .as_ref()
            .ok_or_else(|| invalid("provider selection missing"))?;
        let provider = self.provider_for(selection)?;
        provider.check_private(&selection.private_key)?;
        control.check()?;
        let native = Rpgp::new(self.root.join("rpgp"))?;
        let password = password.unwrap_or("");
        let signing = matches!(settings.action, Action::Sign | Action::EncryptSign);
        let verify = matches!(settings.action, Action::DecryptVerify);
        let destination = item
            .destination
            .as_deref()
            .ok_or_else(|| invalid("private operation destination missing"))?;
        files::check_destination(destination)?;
        let before = azrem_core::trees::fingerprint(&item.source, control)?;
        let mut input = File::open(&item.source)?;
        let size = input.metadata()?.len();
        let temporary = tempfile::tempdir()?;
        let mut local = if signing {
            native.authenticate_signing_key(&selection.private_key, password)?;
            None
        } else {
            Some(tempfile::tempfile()?)
        };
        let limit = if matches!(settings.action, Action::Sign) {
            azrem_core::MAX_DOCUMENT as u64
        } else if signing {
            size.saturating_mul(2).saturating_add(16 * 1024 * 1024)
        } else {
            size.saturating_mul(1024)
                .clamp(256 * 1024 * 1024, 8 * 1024 * 1024 * 1024)
        };
        let mut report = None;
        if let Some(clear) = local.as_mut() {
            report = native.decrypt_stream_native(
                &item.source,
                clear,
                &selection.private_key,
                password,
                verify,
                &settings.signer,
                limit,
                control,
                &mut observe,
            )?;
            if verify && !report.as_ref().is_some_and(|r| r.all_valid) {
                return Ok(Outcome {
                    path: None,
                    written: false,
                    verified: false,
                    fingerprint: None,
                    verification: report,
                });
            }
        }
        control.check()?;
        let material = native.export(&selection.private_key, true, false)?;
        let mut channels =
            PrivateChannels::new(&selection.private_key, &material, password, verify)?;
        let mut arguments = vec![if matches!(settings.action, Action::Sign) {
            "sign".into()
        } else if signing {
            "encrypt".into()
        } else {
            "decrypt".into()
        }];
        if signing {
            arguments.push("--as=binary".into());
            if !settings.options.armor {
                arguments.push("--no-armor".into());
            }
        }
        arguments.push(channels.password_option());
        if matches!(settings.action, Action::EncryptSign) {
            arguments.push(format!("--sign-with={}", channels.key_designator()));
            arguments.push("--".into());
            let known = native.keys()?;
            if settings.recipients.is_empty() || settings.recipients.len() > 256 {
                return Err(invalid("select public recipients"));
            }
            for (index, fp) in settings.recipients.iter().enumerate() {
                control.check()?;
                if !known
                    .iter()
                    .any(|key| key.fingerprint == *fp && key.encrypt)
                {
                    return Err(invalid("recipient unusable"));
                }
                let path = temporary.path().join(format!("recipient-{index}.pgp"));
                azrem_core::write_new(&path, &native.export(fp, false, false)?)?;
                arguments.push(path.to_string_lossy().into_owned());
            }
        } else {
            if verify {
                arguments.push(channels.verification_option()?);
                for path in
                    crate::sop_private::certificates(&native, temporary.path(), || control.check())?
                {
                    arguments.push(format!("--verify-with={path}"));
                }
            }
            arguments.push("--".into());
            arguments.push(channels.key_designator());
        }
        let mut stage = control.temporary(destination)?;
        provider.run_private_streamed(
            &arguments,
            &mut input,
            stage.as_file_mut(),
            size,
            limit,
            &channels,
            control,
            &mut observe,
        )?;
        control.check()?;
        if signing && matches!(settings.action, Action::Sign) {
            let signature = azrem_core::read_limited(stage.path(), azrem_core::MAX_DOCUMENT)?;
            input.seek(SeekFrom::Start(0))?;
            let checked = native.verify_detached_reader(
                CancelReader {
                    file: input.try_clone()?,
                    control,
                },
                &signature,
                &selection.private_key,
            )?;
            if !checked.all_valid {
                return Err(invalid(
                    "external file signature rejected by native verifier",
                ));
            }
            report = Some(checked);
        }
        if let Some(clear) = local.as_mut() {
            clear.seek(SeekFrom::Start(0))?;
            stage.as_file_mut().seek(SeekFrom::Start(0))?;
            let (mut left, mut right) = (Zeroizing::new([0; 65536]), Zeroizing::new([0; 65536]));
            let mut remaining = clear.metadata()?.len();
            if remaining != stage.as_file().metadata()?.len() {
                return Err(invalid(
                    "external file plaintext length differs from native decryption",
                ));
            }
            while remaining > 0 {
                control.check()?;
                let count = remaining.min(left.len() as u64) as usize;
                clear.read_exact(&mut left[..count])?;
                stage.as_file_mut().read_exact(&mut right[..count])?;
                if left[..count] != right[..count] {
                    return Err(invalid(
                        "external file plaintext differs from native decryption",
                    ));
                }
                remaining -= count as u64;
            }
            if verify {
                crate::sop_private::records_match(
                    &channels.records()?,
                    report
                        .as_ref()
                        .ok_or_else(|| invalid("native verification absent"))?,
                )?;
                if let Some(report) = report.as_mut() {
                    report.content_released = true;
                }
            }
        }
        self.provider_for(selection)?
            .check_private(&selection.private_key)?;
        if before != azrem_core::trees::fingerprint(&item.source, control)? {
            return Err(invalid("private input changed during processing"));
        }
        let bytes = stage.as_file().metadata()?.len();
        observe(Progress {
            input_bytes: size,
            total_bytes: size,
            output_bytes: bytes,
            phase: Phase::Publishing,
        });
        control.publish(stage, destination)?;
        Ok(Outcome {
            path: Some(destination.to_owned()),
            written: true,
            verified: report.as_ref().is_some_and(|r| r.all_valid),
            fingerprint: report
                .as_ref()
                .and_then(|r| r.signatures.first())
                .and_then(|s| s.primary_fingerprint.clone()),
            verification: report,
        })
    }
}
struct CancelReader<'a> {
    file: File,
    control: &'a Control,
}
impl Read for CancelReader<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        if self.control.is_cancelled() {
            return Err(std::io::Error::other("cancelled"));
        }
        self.file.read(b)
    }
}
