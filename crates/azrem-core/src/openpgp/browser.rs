//! Bounded text operations for explicitly approved browser requests.
use super::*;
use crate::{extensions::Control, files::Action};
use std::{io::Read, time::Duration};

pub struct BrowserText<'a> {
    pub action: Action,
    pub input: &'a [u8],
    pub signature: &'a [u8],
    pub recipients: &'a [String],
    pub identity: &'a str,
    pub expected: &'a str,
    pub password: &'a str,
}
impl Gpg {
    pub fn browser_text(
        &self,
        request: BrowserText<'_>,
        control: &Control,
    ) -> Result<VerifiedOutput> {
        let BrowserText {
            action,
            input,
            signature,
            recipients,
            identity,
            expected,
            password,
        } = request;
        if input.len() > 24 * 1024
            || signature.len() > 24 * 1024
            || password.len() > 4096
            || password.contains(['\r', '\n', '\0'])
        {
            return Err(Error::Invalid("browser text limits".into()));
        }
        let status = tempfile::NamedTempFile::new()?;
        let mut command = Command::new("gpg");
        command
            .args(["--no-options", "--homedir"])
            .arg(self.home())
            .args([
                "--batch",
                "--no-tty",
                "--no-auto-key-retrieve",
                "--auto-key-locate",
                "clear",
                "--display-charset",
                "utf-8",
                "--status-file",
            ])
            .arg(status.path())
            .args([
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--max-output",
                "262144",
            ])
            .env("LC_ALL", "C");
        let mut signature_file = None;
        match action {
            Action::Encrypt | Action::EncryptSign => {
                if recipients.is_empty() || recipients.len() > 32 {
                    return Err(Error::Invalid("recipient limits".into()));
                }
                command.args(["--armor", "--trust-model", "always"]);
                for recipient in recipients {
                    validate_fingerprint(recipient)?;
                    command.args(["--recipient", recipient]);
                }
                if matches!(action, Action::EncryptSign) {
                    validate_fingerprint(identity)?;
                    command.args(["--local-user", identity, "--sign"]);
                }
                command.arg("--encrypt");
            }
            Action::Sign => {
                validate_fingerprint(identity)?;
                command.args(["--armor", "--local-user", identity, "--detach-sign"]);
            }
            Action::Decrypt => {
                command.arg("--decrypt");
            }
            Action::Verify => {
                let mut file = tempfile::NamedTempFile::new()?;
                file.write_all(signature)?;
                command.arg("--verify").arg(file.path()).arg("-");
                signature_file = Some(file);
            }
            _ => return Err(Error::Invalid("unsupported browser action".into())),
        }
        if !expected.is_empty() {
            validate_fingerprint(expected)?;
        }
        let mut combined = Zeroizing::new(Vec::with_capacity(password.len() + 1 + input.len()));
        combined.extend_from_slice(password.as_bytes());
        combined.push(b'\n');
        combined.extend_from_slice(input);
        let data = crate::extensions::supervisor::run(
            command,
            &combined,
            262144,
            Duration::from_secs(45),
            control,
        )?;
        drop(signature_file);
        let mut status_bytes = Vec::new();
        status
            .reopen()?
            .take(65537)
            .read_to_end(&mut status_bytes)?;
        if status_bytes.len() > 65536 {
            return Err(Error::TooLarge);
        }
        let status = String::from_utf8_lossy(&status_bytes);
        let mut report = openpgp_report::parse(&status, (!expected.is_empty()).then_some(expected));
        if matches!(action, Action::Decrypt)
            && (!report.decryption_ok || openpgp_report::has_status(&status, "BADMDC"))
        {
            return Err(Error::Invalid("decryption integrity failed".into()));
        }
        if (matches!(action, Action::Verify)
            || matches!(action, Action::Decrypt)
                && (!report.signatures.is_empty() || !expected.is_empty()))
            && !report.all_valid
        {
            return Err(Error::Invalid("signature verification failed".into()));
        }
        report.content_released = true;
        Ok(VerifiedOutput { data, report })
    }
}
