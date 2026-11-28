use crate::{
    keys::{GenerationProfile, KeyParameter},
    openpgp_report::{self, VerificationReport},
    Error, Result, MAX_DOCUMENT, MAX_PLAINTEXT,
};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

mod advanced_keys;
mod agent;
mod backup;
mod browser;
mod details;
mod interaction;
mod keyserver;
mod lifecycle;
mod packets;
mod smartcard;
mod stream;
mod trust;
pub use advanced_keys::{
    AdvancedGeneration, GenerationOutcome, GenerationSubkey, KeyAlgorithm, KeyBatchAction,
    KeyBatchReport, Photo, PhotoAction,
};
pub use browser::BrowserText;
pub use details::{Certificate, Certification, Material, UserId};
pub use keyserver::{
    Keyserver, KeyserverBatchReport, KeyserverSearch, VksAddressStatus, VksUploadReport,
    VksVerifyReport, WkdClient, WkdPreview,
};
pub use lifecycle::{DeleteScope, ManagementAction, SubkeyUsage};
pub use smartcard::{CardAction, CardSlot, CardStatus, PinTarget, TouchPolicy};
pub use trust::{CertificationScope, OwnerTrust, TrustAction};

#[derive(Debug, Clone, Serialize)]
pub struct Key {
    pub fingerprint: String,
    pub label: String,
    pub secret: bool,
    pub encrypt: bool,
    pub sign: bool,
    pub parameters: Vec<KeyParameter>,
    pub created_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub revoked: bool,
    pub expired: bool,
    pub disabled: bool,
    pub certify: bool,
    pub owner_trust: String,
    pub validity: String,
    pub uids: Vec<String>,
    pub expiring_soon: bool,
    pub missing_primary: bool,
}

#[derive(Clone, Copy, Default)]
pub enum Profile {
    #[default]
    Rsa4096,
    Rsa3072,
    Curve25519,
    Curve448,
    NistP256,
    NistP384,
    NistP521,
    Brainpool256,
    Brainpool384,
    Brainpool512,
    Secp256k1,
}

impl Profile {
    pub fn from_id(id: &str) -> Result<Self> {
        match id {
            "rsa4096" => Ok(Self::Rsa4096),
            "rsa3072" => Ok(Self::Rsa3072),
            "curve25519" => Ok(Self::Curve25519),
            "curve448" => Ok(Self::Curve448),
            "nistp256" => Ok(Self::NistP256),
            "nistp384" => Ok(Self::NistP384),
            "nistp521" => Ok(Self::NistP521),
            "brainpoolP256r1" => Ok(Self::Brainpool256),
            "brainpoolP384r1" => Ok(Self::Brainpool384),
            "brainpoolP512r1" => Ok(Self::Brainpool512),
            "secp256k1" => Ok(Self::Secp256k1),
            _ => Err(Error::Invalid(
                "unsupported OpenPGP generation profile".into(),
            )),
        }
    }

    fn algorithms(self) -> (&'static str, &'static str) {
        match self {
            Self::Rsa4096 => ("rsa4096", "rsa4096"),
            Self::Rsa3072 => ("rsa3072", "rsa3072"),
            Self::Curve25519 => ("ed25519", "cv25519"),
            Self::Curve448 => ("ed448", "cv448"),
            Self::NistP256 => ("nistp256", "nistp256"),
            Self::NistP384 => ("nistp384", "nistp384"),
            Self::NistP521 => ("nistp521", "nistp521"),
            Self::Brainpool256 => ("brainpoolP256r1", "brainpoolP256r1"),
            Self::Brainpool384 => ("brainpoolP384r1", "brainpoolP384r1"),
            Self::Brainpool512 => ("brainpoolP512r1", "brainpoolP512r1"),
            Self::Secp256k1 => ("secp256k1", "secp256k1"),
        }
    }
}

pub fn generation_profiles() -> Vec<GenerationProfile> {
    [
        ("rsa4096", "RSA", "RSA", 4096),
        ("rsa3072", "RSA", "RSA", 3072),
        ("curve25519", "Ed25519", "cv25519", 255),
        ("curve448", "Ed448", "cv448", 448),
        ("nistp256", "nistp256", "nistp256", 256),
        ("nistp384", "nistp384", "nistp384", 384),
        ("nistp521", "nistp521", "nistp521", 521),
        ("brainpoolP256r1", "brainpoolP256r1", "brainpoolP256r1", 256),
        ("brainpoolP384r1", "brainpoolP384r1", "brainpoolP384r1", 384),
        ("brainpoolP512r1", "brainpoolP512r1", "brainpoolP512r1", 512),
        ("secp256k1", "secp256k1", "secp256k1", 256),
    ]
    .into_iter()
    .map(|(id, signing, encryption, bits)| GenerationProfile {
        id: id.into(),
        default: id == "rsa4096",
        parameters: [("sign", signing), ("encrypt", encryption)]
            .into_iter()
            .map(|(usage, algorithm)| KeyParameter {
                usage: usage.into(),
                algorithm: algorithm.into(),
                bits: Some(bits),
                public_bytes: None,
                nist_category: None,
            })
            .collect(),
    })
    .collect()
}

pub struct Gpg {
    home: PathBuf,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureMode {
    #[default]
    Detached,
    Embedded,
    Clear,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretExport {
    #[default]
    Full,
    Minimal,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    pub armor: bool,
    pub signature_mode: SignatureMode,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            armor: true,
            signature_mode: SignatureMode::Detached,
        }
    }
}

pub struct VerifiedOutput {
    pub data: Zeroizing<Vec<u8>>,
    pub report: VerificationReport,
}

#[derive(Debug, Default, Serialize)]
pub struct ImportReport {
    pub considered: u32,
    pub imported: u32,
    pub unchanged: u32,
    pub new_user_ids: u32,
    pub new_subkeys: u32,
    pub new_signatures: u32,
    pub new_revocations: u32,
    pub secret_read: u32,
    pub secret_imported: u32,
    pub secret_unchanged: u32,
    pub not_imported: u32,
}

struct ProcessOutput {
    data: Zeroizing<Vec<u8>>,
    status: String,
    diagnostics: String,
    success: bool,
}

fn validate_fingerprint(value: &str) -> Result<()> {
    if ![40, 64].contains(&value.len()) || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Invalid("full OpenPGP fingerprint required".into()));
    }
    Ok(())
}

impl Gpg {
    pub fn new(home: PathBuf) -> Result<Self> {
        crate::private_directory(&home)?;
        Ok(Self { home })
    }

    fn execute(
        &self,
        args: &[&str],
        input: &[u8],
        password: Option<&str>,
    ) -> Result<ProcessOutput> {
        if input.len() > MAX_DOCUMENT {
            return Err(Error::TooLarge);
        }
        if password.is_some_and(|s| s.contains(['\r', '\n'])) {
            return Err(Error::Invalid(
                "passphrase cannot contain line breaks".into(),
            ));
        }
        // Keep machine status separate from diagnostics and untrusted payloads.
        let status_file = tempfile::NamedTempFile::new()?;
        let mut command = Command::new("gpg");
        command
            .args(["--no-options", "--homedir"])
            .arg(&self.home)
            .args([
                "--batch",
                "--no-tty",
                "--display-charset",
                "utf-8",
                "--utf8-strings",
                "--status-file",
            ])
            .arg(status_file.path());
        if password.is_some() {
            command.args(["--pinentry-mode", "loopback", "--passphrase-fd", "0"]);
        }
        let mut child = command
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::Gpg("stdin unavailable".into()))?;
        // Drain stdout/stderr concurrently with stdin to avoid pipe deadlocks on large files.
        let owned = Zeroizing::new(input.to_vec());
        let password = password.map(|s| Zeroizing::new(s.to_owned()));
        let writer = std::thread::spawn(move || {
            if let Some(password) = password {
                stdin.write_all(password.as_bytes())?;
                stdin.write_all(b"\n")?;
            }
            stdin.write_all(&owned)
        });
        let output = child.wait_with_output()?;
        let data = Zeroizing::new(output.stdout);
        let write_result = writer
            .join()
            .map_err(|_| Error::Gpg("input worker failed".into()))?;
        if output.status.success() {
            write_result?;
        }
        let status = crate::read_limited(status_file.path(), 2 * 1024 * 1024)?;
        Ok(ProcessOutput {
            data,
            status: String::from_utf8_lossy(&status).into_owned(),
            diagnostics: String::from_utf8_lossy(&output.stderr).into_owned(),
            success: output.status.success(),
        })
    }

    fn run(&self, args: &[&str], input: &[u8]) -> Result<(Vec<u8>, String)> {
        let mut output = self.execute(args, input, None)?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        Ok((std::mem::take(&mut *output.data), output.status))
    }

    pub fn version(&self) -> Result<String> {
        let (bytes, _) = self.run(&["--version"], &[])?;
        Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .next()
            .unwrap_or("GnuPG")
            .into())
    }

    pub fn keys(&self) -> Result<Vec<Key>> {
        Ok(self
            .certificates()?
            .iter()
            .map(Certificate::summary)
            .collect())
    }

    pub fn generate(
        &self,
        label: &str,
        email: &str,
        password: &str,
        profile: Profile,
    ) -> Result<()> {
        if label.trim().is_empty()
            || label.chars().count() > 150
            || label.chars().any(char::is_control)
            || email
                .chars()
                .any(|c| c.is_control() || c == '<' || c == '>')
            || !email.contains('@')
        {
            return Err(Error::Invalid("valid name and email required".into()));
        }
        if password.chars().count() < 12 || password.contains(['\r', '\n']) {
            return Err(Error::Invalid(
                "passphrase must have 12 characters and no line breaks".into(),
            ));
        }
        let uid = format!("{} <{}>", label.trim(), email.trim());
        let (signing_algorithm, encryption_algorithm) = profile.algorithms();
        self.validate_algorithm(signing_algorithm, &[SubkeyUsage::Sign], true)?;
        self.validate_algorithm(encryption_algorithm, &[SubkeyUsage::Encrypt], false)?;
        let pass = Zeroizing::new(format!("{password}\n"));
        let (_, status) = self.run(
            &[
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--quick-generate-key",
                &uid,
                signing_algorithm,
                "sign",
                "1y",
            ],
            pass.as_bytes(),
        )?;
        let fingerprint = status
            .lines()
            .find_map(|line| line.strip_prefix("[GNUPG:] KEY_CREATED P "))
            .ok_or_else(|| Error::Gpg("created key fingerprint missing".into()))?;
        self.run(
            &[
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--quick-add-key",
                fingerprint,
                encryption_algorithm,
                "encr",
                "1y",
            ],
            pass.as_bytes(),
        )?;
        Ok(())
    }

    pub fn import(&self, data: &[u8]) -> Result<()> {
        self.import_with_password(data, None)?;
        Ok(())
    }
    pub fn preview_key_import(&self, data: &[u8]) -> Result<Vec<Key>> {
        let output = self.execute(
            &[
                "--with-colons",
                "--with-fingerprint",
                "--import-options",
                "show-only",
                "--dry-run",
                "--import",
            ],
            data,
            None,
        )?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        let text = String::from_utf8_lossy(&output.data);
        let mut secret = std::collections::BTreeSet::new();
        let mut secret_primary = false;
        let normalized = text
            .lines()
            .map(|line| {
                if let Some(rest) = line.strip_prefix("sec:") {
                    secret_primary = true;
                    format!("pub:{rest}")
                } else if let Some(rest) = line.strip_prefix("ssb:") {
                    secret_primary = false;
                    format!("sub:{rest}")
                } else {
                    if line.starts_with("pub:") || line.starts_with("sub:") {
                        secret_primary = false;
                    }
                    if line.starts_with("fpr:") && secret_primary {
                        if let Some(fp) = line.split(':').nth(9) {
                            secret.insert(fp.to_owned());
                        }
                        secret_primary = false;
                    }
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let keys = details::parse(&normalized, "", 0)
            .into_iter()
            .map(|cert| {
                let mut key = cert.summary();
                key.secret = secret.contains(&key.fingerprint);
                key
            })
            .collect::<Vec<_>>();
        if keys.is_empty() || keys.len() > 128 {
            return Err(Error::Invalid(
                "package must carry 1–128 supported OpenPGP certificates".into(),
            ));
        }
        Ok(keys)
    }

    pub fn import_with_password(
        &self,
        data: &[u8],
        password: Option<&str>,
    ) -> Result<ImportReport> {
        let output = self.execute(&["--import"], data, password)?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        let fields: Vec<_> = output
            .status
            .lines()
            .filter_map(|line| line.strip_prefix("[GNUPG:] IMPORT_RES "))
            .next_back()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        let number = |index| {
            fields
                .get(index)
                .and_then(|s: &&str| s.parse().ok())
                .unwrap_or(0)
        };
        Ok(ImportReport {
            considered: number(0),
            imported: number(2),
            unchanged: number(4),
            new_user_ids: number(5),
            new_subkeys: number(6),
            new_signatures: number(7),
            new_revocations: number(8),
            secret_read: number(9),
            secret_imported: number(10),
            secret_unchanged: number(11),
            not_imported: number(12),
        })
    }

    pub fn export_public(&self, fingerprint: &str) -> Result<String> {
        let bytes = self.export_key(fingerprint, false, SecretExport::Full, true, None)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| Error::Invalid("UTF-8 public key expected".into()))
    }

    pub fn export_key(
        &self,
        fingerprint: &str,
        secret: bool,
        mode: SecretExport,
        armor: bool,
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        validate_fingerprint(fingerprint)?;
        let mut args = Vec::new();
        if armor {
            args.push("--armor");
        }
        if matches!(mode, SecretExport::Minimal) {
            args.extend(["--export-options", "export-minimal"]);
        }
        let private_filter = if secret {
            self.private_export_filter(fingerprint)?
        } else {
            None
        };
        if let Some(filter) = private_filter.as_deref() {
            args.extend(["--export-filter", filter]);
        }
        args.extend([
            if secret {
                "--export-secret-keys"
            } else {
                "--export"
            },
            fingerprint,
        ]);
        let output = self.execute(&args, &[], password)?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        if output.data.is_empty() {
            return Err(Error::Gpg(
                "key not found or no secret part available".into(),
            ));
        }
        Ok(output.data)
    }

    pub fn encrypt_with_options(
        &self,
        recipients: &[String],
        input: &[u8],
        signer: Option<&str>,
        options: Options,
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let signers: Vec<String> = signer.into_iter().map(str::to_owned).collect();
        self.encrypt_sign_many_with_options(recipients, &signers, input, options, password)
    }

    pub fn encrypt_sign_many_with_options(
        &self,
        recipients: &[String],
        signers: &[String],
        input: &[u8],
        options: Options,
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if input.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }
        if recipients.is_empty() {
            return Err(Error::Invalid("select a recipient".into()));
        }
        if signers.len() > 16 {
            return Err(Error::Invalid("select at most 16 signers".into()));
        }
        let mut args = vec!["--trust-model", "always"];
        if options.armor {
            args.push("--armor");
        }
        for recipient in recipients {
            validate_fingerprint(recipient)?;
            args.extend(["--recipient", recipient]);
        }
        let mut seen = std::collections::BTreeSet::new();
        for signer in signers {
            validate_fingerprint(signer)?;
            if seen.insert(signer.to_ascii_uppercase()) {
                args.extend(["--local-user", signer.as_str()]);
            }
        }
        if !seen.is_empty() {
            args.push("--sign");
        }
        args.push("--encrypt");
        let output = self.execute(&args, input, password)?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        Ok(output.data)
    }

    pub fn encrypt_symmetric(
        &self,
        input: &[u8],
        options: Options,
        password: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if input.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }
        if password.chars().count() < 12 {
            return Err(Error::Invalid(
                "use at least 12 characters for symmetric encryption".into(),
            ));
        }
        let mut args = vec![
            "--symmetric",
            "--cipher-algo",
            "AES256",
            "--no-symkey-cache",
        ];
        if options.armor {
            args.push("--armor");
        }
        let output = self.execute(&args, input, Some(password))?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        Ok(output.data)
    }

    pub fn sign_with_options(
        &self,
        fingerprint: &str,
        input: &[u8],
        options: Options,
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.sign_many_with_options(&[fingerprint.to_owned()], input, options, password)
    }

    pub fn sign_many_with_options(
        &self,
        signers: &[String],
        input: &[u8],
        options: Options,
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if input.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }
        if signers.is_empty() || signers.len() > 16 {
            return Err(Error::Invalid("select between 1 and 16 signers".into()));
        }
        if matches!(options.signature_mode, SignatureMode::Clear)
            && std::str::from_utf8(input).is_err()
        {
            return Err(Error::Invalid("clear signatures require UTF-8 text".into()));
        }
        let mut args = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for fingerprint in signers {
            validate_fingerprint(fingerprint)?;
            if seen.insert(fingerprint.to_ascii_uppercase()) {
                args.extend(["--local-user", fingerprint.as_str()]);
            }
        }
        if options.armor {
            args.push("--armor");
        }
        args.push(match options.signature_mode {
            SignatureMode::Detached => "--detach-sign",
            SignatureMode::Embedded => "--sign",
            SignatureMode::Clear => "--clearsign",
        });
        let output = self.execute(&args, input, password)?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        Ok(output.data)
    }

    pub fn decrypt_with_password(
        &self,
        input: &[u8],
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let output = self.execute(
            &["--max-output", "16777216", "--skip-verify", "--decrypt"],
            input,
            password,
        )?;
        if !output.success
            || !openpgp_report::has_status(&output.status, "DECRYPTION_OKAY")
            || openpgp_report::has_status(&output.status, "BADMDC")
        {
            return Err(Error::Gpg(output.diagnostics));
        }
        if output.data.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }
        Ok(output.data)
    }

    pub fn decrypt_verify(
        &self,
        input: &[u8],
        expected: Option<&str>,
        password: Option<&str>,
    ) -> Result<VerifiedOutput> {
        if let Some(expected) = expected.filter(|s| !s.is_empty()) {
            validate_fingerprint(expected)?;
        }
        let output = self.execute(&["--max-output", "16777216", "--decrypt"], input, password)?;
        let mut report = openpgp_report::parse(&output.status, expected);
        if !report.decryption_ok
            || openpgp_report::has_status(&output.status, "BADMDC")
            || openpgp_report::has_status(&output.status, "DECRYPTION_FAILED")
        {
            return Err(Error::Gpg(output.diagnostics));
        }
        if output.data.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }
        report.all_valid &= output.success;
        report.content_released = report.all_valid;
        let data = if report.content_released {
            output.data
        } else {
            Zeroizing::new(Vec::new())
        };
        Ok(VerifiedOutput { data, report })
    }

    pub(crate) fn mime_signature(
        &self,
        signer: &str,
        input: &[u8],
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        validate_fingerprint(signer)?;
        if input.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }
        let output = self.execute(
            &[
                "--digest-algo",
                "SHA256",
                "--local-user",
                signer,
                "--armor",
                "--detach-sign",
            ],
            input,
            password,
        )?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        Ok(output.data)
    }

    // Quarantined MIME plaintext stays inside the core until both MIME and any
    // nested/combined signatures have been checked by mime::read.
    pub(crate) fn decrypt_mime_payload(
        &self,
        input: &[u8],
        expected: &str,
        password: Option<&str>,
    ) -> Result<VerifiedOutput> {
        if !expected.is_empty() {
            validate_fingerprint(expected)?;
        }
        let output = self.execute(&["--max-output", "16777216", "--decrypt"], input, password)?;
        let mut report = openpgp_report::parse(&output.status, Some(expected));
        if !report.decryption_ok
            || openpgp_report::has_status(&output.status, "BADMDC")
            || openpgp_report::has_status(&output.status, "DECRYPTION_FAILED")
            || !output.success && report.signatures.is_empty()
        {
            return Err(Error::Gpg(output.diagnostics));
        }
        if output.data.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }
        report.all_valid &= output.success;
        report.content_released = false;
        Ok(VerifiedOutput {
            data: output.data,
            report,
        })
    }

    pub fn verify_report(
        &self,
        input: &[u8],
        signature: Option<&[u8]>,
        expected: Option<&str>,
    ) -> Result<VerifiedOutput> {
        if let Some(expected) = expected.filter(|s| !s.is_empty()) {
            validate_fingerprint(expected)?;
        }
        let mut signature_file = None;
        let output = if let Some(signature) = signature {
            if input.len() > MAX_PLAINTEXT || signature.len() > MAX_DOCUMENT {
                return Err(Error::TooLarge);
            }
            let mut file = tempfile::NamedTempFile::new()?;
            file.write_all(signature)?;
            signature_file = Some(file);
            let path = signature_file
                .as_ref()
                .unwrap()
                .path()
                .to_str()
                .ok_or_else(|| Error::Invalid("signature path".into()))?;
            self.execute(&["--verify", path, "-"], input, None)?
        } else {
            self.execute(&["--max-output", "16777216", "--decrypt"], input, None)?
        };
        drop(signature_file);
        let mut report = openpgp_report::parse(&output.status, expected);
        if report.signatures.is_empty() {
            return Err(Error::Gpg(if output.diagnostics.is_empty() {
                "no OpenPGP signature found".into()
            } else {
                output.diagnostics
            }));
        }
        if output.data.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }
        report.all_valid &= output.success && !openpgp_report::has_status(&output.status, "BADMDC");
        report.content_released = report.all_valid
            && signature.is_none()
            && !openpgp_report::has_status(&output.status, "BADMDC");
        let data = if report.content_released {
            output.data
        } else {
            Zeroizing::new(Vec::new())
        };
        Ok(VerifiedOutput { data, report })
    }

    pub fn encrypt(&self, recipients: &[String], input: &[u8]) -> Result<Vec<u8>> {
        Ok(self
            .encrypt_with_options(recipients, input, None, Options::default(), None)?
            .to_vec())
    }

    pub fn decrypt(&self, input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.decrypt_with_password(input, None)
    }

    pub fn sign(&self, fingerprint: &str, input: &[u8]) -> Result<Vec<u8>> {
        Ok(self
            .sign_with_options(fingerprint, input, Options::default(), None)?
            .to_vec())
    }

    pub fn verify(&self, input: &[u8], signature: &[u8]) -> Result<String> {
        let result = self.verify_report(input, Some(signature), None)?;
        if !result.report.all_valid {
            return Err(Error::Authentication);
        }
        result
            .report
            .signatures
            .first()
            .and_then(|s| s.primary_fingerprint.clone())
            .ok_or(Error::Authentication)
    }

    pub fn verify_with_key(
        &self,
        fingerprint: &str,
        input: &[u8],
        signature: &[u8],
    ) -> Result<String> {
        validate_fingerprint(fingerprint)?;
        let result = self.verify_report(input, Some(signature), Some(fingerprint))?;
        if !result.report.all_valid {
            return Err(Error::Authentication);
        }
        Ok(fingerprint.to_ascii_uppercase())
    }

    pub fn home(&self) -> &Path {
        &self.home
    }
}

fn unescape_uid(value: &str) -> String {
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'x' {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_backups_binary_restore_combined_operations_and_signature_reports() {
        let directory = tempfile::tempdir().unwrap();
        let alice = Gpg::new(directory.path().join("alice")).unwrap();
        let bob = Gpg::new(directory.path().join("bob")).unwrap();
        let password = "a long test passphrase";
        alice
            .generate(
                "Aɣurzil",
                "alice@example.invalid",
                password,
                Profile::Curve25519,
            )
            .unwrap();
        bob.generate("Bob", "bob@example.invalid", password, Profile::Curve25519)
            .unwrap();
        let a = alice.keys().unwrap()[0].fingerprint.clone();
        let b = bob.keys().unwrap()[0].fingerprint.clone();
        let bob_public = bob
            .export_key(&b, false, SecretExport::Full, false, None)
            .unwrap();
        assert!(!bob_public.starts_with(b"-----BEGIN"));
        assert_eq!(
            alice
                .import_with_password(&bob_public, None)
                .unwrap()
                .imported,
            1
        );
        let payload = b"real binary\0\xff\xfe";
        let binary_options = Options {
            armor: false,
            signature_mode: SignatureMode::Embedded,
        };
        let encrypted = alice
            .encrypt_with_options(
                &[a.clone(), b.clone()],
                payload,
                Some(&a),
                binary_options,
                Some(password),
            )
            .unwrap();
        let missing = bob
            .decrypt_verify(&encrypted, None, Some(password))
            .unwrap();
        assert_eq!(
            bob.decrypt_with_password(&encrypted, Some(password))
                .unwrap()
                .as_slice(),
            payload
        );
        assert_eq!(
            alice
                .decrypt_verify(&encrypted, Some(&a), Some(password))
                .unwrap()
                .data
                .as_slice(),
            payload
        );
        assert!(missing.data.is_empty());
        assert!(!missing.report.all_valid);
        assert_eq!(
            missing.report.signatures[0].status,
            crate::openpgp_report::SignatureStatus::MissingKey
        );
        bob.import(alice.export_public(&a).unwrap().as_bytes())
            .unwrap();
        let good = bob
            .decrypt_verify(&encrypted, Some(&a), Some(password))
            .unwrap();
        assert_eq!(good.data.as_slice(), payload);
        assert!(good.report.all_valid && good.report.content_released && good.report.decryption_ok);
        assert!(good.report.signatures[0].created_at.is_some());
        assert!(good.report.signatures[0].public_key_algorithm.is_some());
        let wrong_sender = bob
            .decrypt_verify(&encrypted, Some(&b), Some(password))
            .unwrap();
        assert!(wrong_sender.data.is_empty());
        assert_eq!(wrong_sender.report.expected_signer_matches, Some(false));
        let unsigned = alice
            .encrypt_with_options(
                std::slice::from_ref(&b),
                payload,
                None,
                Options::default(),
                None,
            )
            .unwrap();
        let unsigned = bob.decrypt_verify(&unsigned, None, Some(password)).unwrap();
        assert!(unsigned.report.signatures.is_empty() && unsigned.data.is_empty());
        let detached = alice
            .sign_with_options(&a, payload, Options::default(), Some(password))
            .unwrap();
        assert!(
            bob.verify_report(payload, Some(&detached), None)
                .unwrap()
                .report
                .all_valid
        );
        let bad = bob
            .verify_report(b"tampered", Some(&detached), None)
            .unwrap();
        assert!(!bad.report.all_valid);
        assert_eq!(
            bad.report.signatures[0].status,
            crate::openpgp_report::SignatureStatus::Invalid
        );
        let signed = alice
            .sign_with_options(&a, payload, binary_options, Some(password))
            .unwrap();
        assert_eq!(
            bob.verify_report(&signed, None, Some(&a))
                .unwrap()
                .data
                .as_slice(),
            payload
        );
        let clear = alice
            .sign_with_options(
                &a,
                b"Azul fell-awen\n",
                Options {
                    armor: true,
                    signature_mode: SignatureMode::Clear,
                },
                Some(password),
            )
            .unwrap();
        assert!(clear.starts_with(b"-----BEGIN PGP SIGNED MESSAGE-----"));
        assert!(
            bob.verify_report(&clear, None, None)
                .unwrap()
                .report
                .all_valid
        );
        let symmetric = alice
            .encrypt_symmetric(payload, binary_options, password)
            .unwrap();
        assert_eq!(
            bob.decrypt_with_password(&symmetric, Some(password))
                .unwrap()
                .as_slice(),
            payload
        );
        assert!(bob
            .decrypt_with_password(&symmetric, Some("wrong password"))
            .is_err());
        let for_restored = alice
            .encrypt_with_options(
                std::slice::from_ref(&a),
                payload,
                None,
                Options::default(),
                None,
            )
            .unwrap();
        for (index, mode, armor) in [
            (0, SecretExport::Full, true),
            (1, SecretExport::Minimal, false),
        ] {
            let backup = alice
                .export_key(&a, true, mode, armor, Some(password))
                .unwrap();
            assert_eq!(
                backup.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
                armor
            );
            let restored = Gpg::new(directory.path().join(format!("restored{index}"))).unwrap();
            let imported = restored
                .import_with_password(&backup, Some(password))
                .unwrap();
            assert_eq!(imported.secret_imported, 1);
            assert!(restored.keys().unwrap()[0].secret);
            assert_eq!(
                restored
                    .decrypt_with_password(&for_restored, Some(password))
                    .unwrap()
                    .as_slice(),
                payload
            );
            let signature = restored
                .sign_with_options(&a, payload, Options::default(), Some(password))
                .unwrap();
            assert!(
                bob.verify_report(payload, Some(&signature), Some(&a))
                    .unwrap()
                    .report
                    .all_valid
            );
            let _ = Command::new("gpgconf")
                .args(["--homedir"])
                .arg(restored.home())
                .args(["--kill", "gpg-agent"])
                .status();
        }
        let bob_secret = bob
            .export_key(&b, true, SecretExport::Full, true, Some(password))
            .unwrap();
        alice
            .import_with_password(&bob_secret, Some(password))
            .unwrap();
        let multiple = alice
            .execute(
                &[
                    "--armor",
                    "--local-user",
                    &a,
                    "--local-user",
                    &b,
                    "--detach-sign",
                ],
                payload,
                Some(password),
            )
            .unwrap();
        assert!(multiple.success);
        let multiple = bob
            .verify_report(payload, Some(&multiple.data), Some(&a))
            .unwrap();
        assert!(multiple.report.all_valid);
        assert_eq!(multiple.report.signatures.len(), 2);
        let mut corrupted = encrypted.to_vec();
        let middle = corrupted.len() - 5;
        corrupted[middle] ^= 0x80;
        let corrupted = bob.decrypt_verify(&corrupted, None, Some(password));
        assert!(corrupted
            .as_ref()
            .map_or(true, |result| result.data.is_empty()
                && !result.report.content_released));
        for gpg in [&alice, &bob] {
            let _ = Command::new("gpgconf")
                .args(["--homedir"])
                .arg(gpg.home())
                .args(["--kill", "gpg-agent"])
                .status();
        }
    }

    #[test]
    fn rsa_profiles_use_requested_lengths_and_roundtrip() {
        assert!(Profile::from_id("rsa4096 --bad-option").is_err());
        for (profile, bits) in [(Profile::Rsa3072, 3072), (Profile::Rsa4096, 4096)] {
            let directory = tempfile::tempdir().unwrap();
            let gpg = Gpg::new(directory.path().join("gpg")).unwrap();
            gpg.generate(
                "RSA test",
                "rsa@example.invalid",
                "a long test passphrase",
                profile,
            )
            .unwrap();
            let keys = gpg.keys().unwrap();
            assert_eq!(keys[0].parameters.len(), 2);
            assert!(keys[0]
                .parameters
                .iter()
                .all(|p| p.bits == Some(bits) && p.algorithm == "RSA"));
            let fingerprint = &keys[0].fingerprint;
            let input = b"RSA binary\0\xff";
            let encrypted = gpg
                .encrypt(std::slice::from_ref(fingerprint), input)
                .unwrap();
            let (restored, _) = gpg
                .run(
                    &[
                        "--pinentry-mode",
                        "loopback",
                        "--passphrase-fd",
                        "0",
                        "--decrypt",
                    ],
                    &[b"a long test passphrase\n".as_slice(), encrypted.as_slice()].concat(),
                )
                .unwrap();
            assert_eq!(restored, input);
            let (signature, _) = gpg
                .run(
                    &[
                        "--pinentry-mode",
                        "loopback",
                        "--passphrase-fd",
                        "0",
                        "--local-user",
                        fingerprint,
                        "--armor",
                        "--detach-sign",
                    ],
                    &[b"a long test passphrase\n".as_slice(), input].concat(),
                )
                .unwrap();
            assert_eq!(
                gpg.verify_with_key(fingerprint, input, &signature).unwrap(),
                *fingerprint
            );
            let _ = Command::new("gpgconf")
                .args(["--homedir"])
                .arg(gpg.home())
                .args(["--kill", "gpg-agent"])
                .status();
        }
    }

    #[test]
    fn gpg_interoperability_isolated_keyring() {
        let directory = tempfile::tempdir().unwrap();
        let gpg = Gpg::new(directory.path().join("gpg")).unwrap();
        gpg.version()
            .expect("GnuPG must be installed to run the interoperability test");
        gpg.generate(
            "Aɣurzil",
            "test@example.invalid",
            "a long test passphrase",
            Profile::Curve25519,
        )
        .unwrap();
        let keys = gpg.keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert!(keys[0].secret && keys[0].encrypt && keys[0].sign);
        assert!(keys[0].label.contains("Aɣurzil"));
        assert_eq!(keys[0].parameters[0].bits, Some(255));
        assert!(keys[0]
            .parameters
            .iter()
            .any(|p| p.usage == "encrypt" && p.bits == Some(255)));
        let fpr = &keys[0].fingerprint;
        let public = gpg.export_public(fpr).unwrap();
        let recipient = Gpg::new(directory.path().join("recipient")).unwrap();
        recipient.import(public.as_bytes()).unwrap();
        assert!(!recipient.keys().unwrap()[0].secret);
        let data = b"binary\0\xff";
        let encrypted = recipient.encrypt(std::slice::from_ref(fpr), data).unwrap();
        // Test loopback pinentry only in this isolated test keyring.
        let mut pass_data = b"a long test passphrase\n".to_vec();
        pass_data.extend(&encrypted);
        let (plain, _) = gpg
            .run(
                &[
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--decrypt",
                ],
                &pass_data,
            )
            .unwrap();
        assert_eq!(plain, data);
        let (signature, _) = gpg
            .run(
                &[
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--local-user",
                    fpr,
                    "--armor",
                    "--detach-sign",
                ],
                &[b"a long test passphrase\n".as_slice(), data].concat(),
            )
            .unwrap();
        assert_eq!(
            recipient.verify_with_key(fpr, data, &signature).unwrap(),
            *fpr
        );
        assert!(recipient
            .verify_with_key(&"0".repeat(40), data, &signature)
            .is_err());
        assert!(recipient.verify(b"modified", &signature).is_err());
        assert!(gpg.export_public("--bad-option").is_err());
        let _ = Command::new("gpgconf")
            .args(["--homedir"])
            .arg(gpg.home())
            .args(["--kill", "gpg-agent"])
            .status();
    }

    #[test]
    fn multi_signer_detached_embedded_clear_and_encrypt_sign_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let gpg = Gpg::new(dir.path().join("gpg")).unwrap();
        let password = "multi-signer-passphrase-2026";
        gpg.generate("Alice", "alice@example.invalid", password, Profile::Curve25519)
            .unwrap();
        gpg.generate("Bob", "bob@example.invalid", password, Profile::Curve25519)
            .unwrap();
        let keys = gpg.keys().unwrap();
        let alice = keys
            .iter()
            .find(|k| k.label.contains("Alice"))
            .unwrap()
            .fingerprint
            .clone();
        let bob = keys
            .iter()
            .find(|k| k.label.contains("Bob"))
            .unwrap()
            .fingerprint
            .clone();
        let signers = vec![alice.clone(), bob.clone(), alice.clone()];
        let message = b"co-signed multi-party document\n";

        // Detached multi-signature
        let detached = gpg
            .sign_many_with_options(
                &signers,
                message,
                Options {
                    armor: true,
                    signature_mode: SignatureMode::Detached,
                },
                Some(password),
            )
            .unwrap();
        let verified = gpg.verify_report(message, Some(&detached), None).unwrap();
        assert!(verified.report.all_valid);
        assert_eq!(verified.report.signatures.len(), 2);
        let found: std::collections::BTreeSet<_> = verified
            .report
            .signatures
            .iter()
            .filter_map(|s| s.primary_fingerprint.clone())
            .collect();
        assert!(found.contains(&alice) && found.contains(&bob));

        // Embedded multi-signature
        let embedded = gpg
            .sign_many_with_options(
                &signers,
                message,
                Options {
                    armor: true,
                    signature_mode: SignatureMode::Embedded,
                },
                Some(password),
            )
            .unwrap();
        let verified_emb = gpg.verify_report(&embedded, None, None).unwrap();
        assert!(verified_emb.report.all_valid);
        assert_eq!(verified_emb.report.signatures.len(), 2);

        // Encrypt + multi-sign
        let encrypted = gpg
            .encrypt_sign_many_with_options(
                std::slice::from_ref(&alice),
                &signers,
                message,
                Options {
                    armor: true,
                    signature_mode: SignatureMode::Embedded,
                },
                Some(password),
            )
            .unwrap();
        let dec = gpg.decrypt_verify(&encrypted, None, Some(password)).unwrap();
        assert_eq!(dec.data.as_slice(), message);
        assert!(dec.report.all_valid);
        assert_eq!(dec.report.signatures.len(), 2);

        let _ = Command::new("gpgconf")
            .args(["--homedir"])
            .arg(gpg.home())
            .args(["--kill", "gpg-agent"])
            .status();
    }
}
