use super::{metadata::now, Capability, Control, Diagnostic, Provider};
use crate::{
    rpgp::{Action, Operation, Rpgp},
    Result,
};
use zeroize::Zeroizing;
fn failure_code(error: &crate::Error) -> &'static str {
    let text = error.to_string();
    if text.contains("timeout") {
        "timeout"
    } else if text.contains("changed") {
        "identity_changed"
    } else if text.contains("unsupported") {
        "unsupported"
    } else if text.contains("exit code") {
        "provider_exit"
    } else {
        "provider_failed"
    }
}
impl Provider {
    pub fn diagnose(&mut self, control: &Control) -> Result<Diagnostic> {
        control.check()?;
        self.verify_identity()?;
        control.stage("diagnostic_prepare");
        let directory = tempfile::tempdir()?;
        let native = Rpgp::new(directory.path().join("native"))?;
        let mut random = [0; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut random);
        let password = Zeroizing::new(
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        );
        let fingerprint = native.generate(
            "openpgp-v4-curve25519",
            "Azrem SOP local diagnostic",
            &password,
        )?;
        let certificate = directory.path().join("public.pgp");
        crate::write_new(&certificate, &native.export(&fingerprint, false, false)?)?;
        let input = b"Azrem SOP diagnostic public fixture\0\xff";
        let mut provider = self.clone();
        let mut errors = Vec::new();
        provider.enabled = true;
        let arguments = vec![
            "encrypt".into(),
            "--as=binary".into(),
            "--no-armor".into(),
            "--".into(),
            certificate.to_string_lossy().into_owned(),
        ];
        let encrypt = match provider.run_controlled(&arguments, input, control) {
            Ok(cipher) => native
                .operate(Operation {
                    action: Action::Decrypt,
                    input: &cipher,
                    signature: &[],
                    recipients: &[],
                    private_key: &fingerprint,
                    expected: "",
                    password: Some(&password),
                    armor: false,
                    require_pq: false,
                })
                .is_ok_and(|output| output.data.as_slice() == input),
            Err(error) => {
                errors.push(format!("encrypt:{}", failure_code(&error)));
                false
            }
        };
        if !encrypt && errors.is_empty() {
            errors.push("encrypt:roundtrip_failed".into());
        }
        control.check()?;
        let signed = native.operate(Operation {
            action: Action::Sign,
            input,
            signature: &[],
            recipients: &[],
            private_key: &fingerprint,
            expected: "",
            password: Some(&password),
            armor: false,
            require_pq: false,
        })?;
        let signature = directory.path().join("signature.pgp");
        crate::write_new(&signature, &signed.data)?;
        let arguments = vec![
            "verify".into(),
            "--".into(),
            signature.to_string_lossy().into_owned(),
            certificate.to_string_lossy().into_owned(),
        ];
        let verify = match provider.run_controlled(&arguments, input, control) {
            Ok(output) => std::str::from_utf8(&output).is_ok_and(|text| {
                text.lines().any(|line| {
                    line.split_whitespace()
                        .nth(2)
                        .is_some_and(|fp| fp.eq_ignore_ascii_case(&fingerprint))
                })
            }),
            Err(error) => {
                errors.push(format!("verify:{}", failure_code(&error)));
                false
            }
        };
        if !verify && !errors.iter().any(|e| e.starts_with("verify:")) {
            errors.push("verify:record_missing".into());
        }
        control.check()?;
        let rejects_tampering = matches!(provider.run_controlled(&arguments,b"altered diagnostic",control),Err(crate::Error::Engine(message)) if message.contains("exit code 3 "));
        if !rejects_tampering {
            errors.push("verify:tamper_not_rejected".into());
        }
        control.check()?;
        self.verify_identity()?;
        let result = Diagnostic {
            checked_at: now(),
            encrypt,
            verify,
            rejects_tampering,
            suite: "OpenPGP v4 Ed25519/cv25519, binary public fixture".into(),
            errors,
        };
        self.capabilities.encrypt =
            if !encrypt && self.capabilities.encrypt == Capability::Unsupported {
                Capability::Unsupported
            } else if encrypt {
                Capability::Verified
            } else {
                Capability::Failed
            };
        self.capabilities.verify = if !verify && self.capabilities.verify == Capability::Unsupported
        {
            Capability::Unsupported
        } else if verify && rejects_tampering {
            Capability::Verified
        } else {
            Capability::Failed
        };
        self.diagnostic = Some(result.clone());
        Ok(result)
    }
}
