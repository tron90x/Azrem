use super::{invalid, Result, Store};
use crate::engines::Settings;
use azrem_core::{
    extensions::{Control, PrivateChannels, Provider},
    openpgp_report::VerificationReport,
    rpgp::{Action, Operation, Output, Rpgp},
};
use std::path::Path;
pub(super) fn records_match(bytes: &[u8], report: &VerificationReport) -> Result<()> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| invalid("SOP verification output is not UTF-8"))?;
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
    Ok(())
}
pub(super) fn certificates(
    native: &Rpgp,
    temporary: &Path,
    control: impl Fn() -> Result<()>,
) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    for (index, key) in native.keys()?.iter().enumerate() {
        control()?;
        let path = temporary.join(format!("public-{index}.pgp"));
        azrem_core::write_new(&path, &native.export(&key.fingerprint, false, false)?)?;
        paths.push(path.to_string_lossy().into_owned());
    }
    Ok(paths)
}
impl Store {
    pub(super) fn private_text(
        &self,
        provider: &Provider,
        native: &Rpgp,
        settings: &Settings,
        input: &[u8],
        password: Option<&str>,
        control: &Control,
    ) -> Result<Output> {
        provider.check_private(&settings.private_key)?;
        control.check()?;
        let signing = matches!(settings.action, Action::Sign | Action::EncryptSign);
        let verify = matches!(settings.action, Action::DecryptVerify);
        let password = password.unwrap_or("");
        let local = if signing {
            native.authenticate_signing_key(&settings.private_key, password)?;
            None
        } else {
            Rpgp::require_key_encrypted_message(input)?;
            control.stage("native_decrypt");
            let output = native.operate(Operation {
                action: settings.action,
                input,
                signature: &[],
                recipients: &[],
                private_key: &settings.private_key,
                expected: &settings.expected,
                password: Some(password),
                armor: false,
                require_pq: false,
            })?;
            if verify
                && !output
                    .verification
                    .as_ref()
                    .is_some_and(|r| r.all_valid && r.content_released)
            {
                return Ok(output);
            }
            Some(output)
        };
        control.check()?;
        let key = native.export(&settings.private_key, true, false)?;
        let mut channels = PrivateChannels::new(&settings.private_key, &key, password, verify)?;
        let temporary = tempfile::tempdir()?;
        let mut arguments = vec![if matches!(settings.action, Action::Sign) {
            "sign".into()
        } else if signing {
            "encrypt".into()
        } else {
            "decrypt".into()
        }];
        if signing {
            arguments.push("--as=binary".into());
            if !settings.armor {
                arguments.push("--no-armor".into());
            }
        }
        arguments.push(channels.password_option());
        if matches!(settings.action, Action::EncryptSign) {
            if settings.recipients.is_empty() || settings.recipients.len() > 256 {
                return Err(invalid("select public recipients"));
            }
            arguments.push(format!("--sign-with={}", channels.key_designator()));
            arguments.push("--".into());
            let known = native.keys()?;
            for (index, fp) in settings.recipients.iter().enumerate() {
                control.check()?;
                if !known
                    .iter()
                    .any(|key| key.fingerprint == *fp && key.encrypt)
                {
                    return Err(invalid("recipient missing or unusable"));
                }
                let path = temporary.path().join(format!("recipient-{index}.pgp"));
                azrem_core::write_new(&path, &native.export(fp, false, false)?)?;
                arguments.push(path.to_string_lossy().into_owned());
            }
        } else {
            if verify {
                arguments.push(channels.verification_option()?);
                for path in certificates(native, temporary.path(), || control.check())? {
                    arguments.push(format!("--verify-with={path}"));
                }
            }
            arguments.push("--".into());
            arguments.push(channels.key_designator());
        }
        let data = provider.run_private(&arguments, input, &channels, control)?;
        control.check()?;
        if matches!(settings.action, Action::Sign) {
            let checked = native.operate(Operation {
                action: Action::Verify,
                input,
                signature: &data,
                recipients: &[],
                private_key: "",
                expected: &settings.private_key,
                password: None,
                armor: false,
                require_pq: false,
            })?;
            if !checked.verification.as_ref().is_some_and(|r| r.all_valid) {
                return Err(invalid("external signature rejected by native verifier"));
            }
            return Ok(Output {
                data,
                verification: checked.verification,
                pq: false,
            });
        }
        if let Some(mut local) = local {
            if data.as_slice() != local.data.as_slice() {
                return Err(invalid("external plaintext differs from native decryption"));
            }
            if verify {
                records_match(
                    &channels.records()?,
                    local
                        .verification
                        .as_ref()
                        .ok_or_else(|| invalid("native verification absent"))?,
                )?;
            }
            local.data = data;
            local.pq = false;
            return Ok(local);
        }
        Ok(Output {
            data,
            verification: None,
            pq: false,
        })
    }
}
#[cfg(test)]
mod tests;
