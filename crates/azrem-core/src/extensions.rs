//! Versioned public SOP providers. External processes are supervised, not sandboxed.
use crate::{Result, MAX_DOCUMENT, MAX_PLAINTEXT};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use zeroize::Zeroizing;
mod channels;
mod diagnostic;
pub(crate) mod metadata;
pub(crate) mod supervisor;
pub use channels::PrivateChannels;
pub use metadata::{Capabilities, Capability, Diagnostic, Identity, PrivateAccess};
pub use supervisor::{Control, Progress};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub program: PathBuf,
    pub arguments: Vec<String>,
    pub enabled: bool,
    pub version: String,
    #[serde(default)]
    pub announced_sop_spec: Option<String>,
    #[serde(default)]
    pub identity: Option<Identity>,
    #[serde(default)]
    pub capabilities: Capabilities,
    #[serde(default)]
    pub diagnostic: Option<Diagnostic>,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_access: Option<PrivateAccess>,
}
fn default_timeout() -> u64 {
    120
}
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub kind: String,
    pub version: u32,
    pub revision: u64,
    pub providers: Vec<Provider>,
}
fn invalid(message: &str) -> crate::Error {
    crate::Error::Engine(format!("SOP extension: {message}"))
}
impl Provider {
    pub fn check_private(&self, fingerprint: &str) -> Result<()> {
        self.validate()?;
        if !self.enabled {
            return Err(invalid("provider is disabled"));
        }
        let access = self
            .private_access
            .as_ref()
            .ok_or_else(|| invalid("private access not granted"))?;
        if access.binding != self.binding()? || !access.keys.iter().any(|key| key == fingerprint) {
            return Err(invalid(
                "private access not granted for this provider identity and key",
            ));
        }
        self.verify_identity()
    }
    fn private_command(
        &self,
        arguments: &[String],
        home: &Path,
        channels: &PrivateChannels,
    ) -> Result<Command> {
        self.check_private(channels.fingerprint())?;
        let operation = arguments.first().map(String::as_str).unwrap_or("");
        let capability = match operation {
            "sign" => &self.capabilities.sign,
            "decrypt" => &self.capabilities.decrypt,
            "encrypt" => &self.capabilities.encrypt,
            _ => return Err(invalid("unsupported private SOP operation")),
        };
        if *capability == Capability::Unsupported {
            return Err(invalid("private SOP command unsupported"));
        }
        if !arguments.iter().any(|a| a == &channels.password_option())
            || !arguments.iter().any(|a| {
                a == &channels.key_designator()
                    || a == &format!("--sign-with={}", channels.key_designator())
            })
        {
            return Err(invalid("private inputs must use dedicated SOP FD channels"));
        }
        let mut command = self.command(arguments, home);
        channels.attach(&mut command)?;
        Ok(command)
    }
    pub fn run_private(
        &self,
        arguments: &[String],
        input: &[u8],
        channels: &PrivateChannels,
        control: &Control,
    ) -> Result<Zeroizing<Vec<u8>>> {
        control.check()?;
        if input.len() > MAX_DOCUMENT {
            return Err(crate::Error::TooLarge);
        }
        let home = tempfile::tempdir()?;
        control.stage(arguments.first().map_or("private", String::as_str));
        let limit = if arguments.first().is_some_and(|s| s == "decrypt") {
            MAX_PLAINTEXT
        } else {
            MAX_DOCUMENT
        };
        let result = supervisor::run(
            self.private_command(arguments, home.path(), channels)?,
            input,
            limit,
            Duration::from_secs(self.timeout_seconds),
            control,
        )?;
        self.check_private(channels.fingerprint())?;
        control.check()?;
        Ok(result)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn run_private_streamed(
        &self,
        arguments: &[String],
        input: &mut dyn std::io::Read,
        output: &mut dyn std::io::Write,
        total: u64,
        limit: u64,
        channels: &PrivateChannels,
        control: &crate::files::Control,
        mut observe: impl FnMut(crate::files::Progress),
    ) -> Result<u64> {
        control.check()?;
        let home = tempfile::tempdir()?;
        let result = supervisor::pump(
            self.private_command(arguments, home.path(), channels)?,
            input,
            output,
            total,
            limit,
            Duration::from_secs(self.timeout_seconds),
            &|| control.check(),
            &mut |sent, received| {
                observe(crate::files::Progress {
                    input_bytes: sent,
                    total_bytes: total,
                    output_bytes: received,
                    phase: crate::files::Phase::Processing,
                })
            },
        )?;
        self.check_private(channels.fingerprint())?;
        control.check()?;
        Ok(result)
    }
    fn validate(&self) -> Result<()> {
        if self.id.len() != 32
            || !self.id.bytes().all(|b| b.is_ascii_hexdigit())
            || self.name.trim().is_empty()
            || self.name.len() > 100
            || self.name.chars().any(char::is_control)
            || !self.program.is_absolute()
            || self.arguments.len() > 16
            || self
                .arguments
                .iter()
                .any(|a| a.len() > 2048 || a.contains('\0'))
            || self.version.len() > 4096
            || self
                .announced_sop_spec
                .as_ref()
                .is_some_and(|s| s.len() > 256)
            || !(5..=600).contains(&self.timeout_seconds)
        {
            return Err(invalid("invalid provider manifest"));
        }
        if let Some(identity) = &self.identity {
            for file in std::iter::once(&identity.executable).chain(&identity.argument_files) {
                if !file.path.is_absolute()
                    || file.sha256.len() != 64
                    || !file.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                    || file.modified_ns.len() > 40
                {
                    return Err(invalid("invalid provider identity"));
                }
            }
            if identity.argument_files.len() > 16 {
                return Err(invalid("argument file limit"));
            }
        }
        if self.diagnostic.as_ref().is_some_and(|d| {
            d.suite.len() > 128
                || d.checked_at > 253402300799
                || d.errors.len() > 8
                || d.errors.iter().any(|code| code.len() > 128)
        }) {
            return Err(invalid("diagnostic metadata"));
        }
        if let Some(access) = &self.private_access {
            if access.binding.len() != 64
                || !access.binding.bytes().all(|b| b.is_ascii_hexdigit())
                || access.keys.is_empty()
                || access.keys.len() > 256
                || access
                    .keys
                    .iter()
                    .any(|key| !crate::rpgp::valid_fingerprint(key))
            {
                return Err(invalid("invalid private permission"));
            }
        }
        Ok(())
    }
    pub fn probe(name: String, program: PathBuf, arguments: Vec<String>) -> Result<Self> {
        Self::probe_controlled(name, program, arguments, &Control::default())
    }
    pub fn probe_controlled(
        name: String,
        program: PathBuf,
        arguments: Vec<String>,
        control: &Control,
    ) -> Result<Self> {
        let mut id = [0; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut id);
        let mut value = Self {
            id: id.iter().map(|b| format!("{b:02x}")).collect(),
            name,
            program: program.canonicalize()?,
            arguments,
            enabled: false,
            version: String::new(),
            announced_sop_spec: None,
            identity: None,
            capabilities: Capabilities::default(),
            diagnostic: None,
            timeout_seconds: default_timeout(),
            private_access: None,
        };
        value.validate()?;
        value.identity = Some(value.capture_identity()?);
        control.stage("probe_version");
        let output = value.run_unchecked(
            &["version".into()],
            &[],
            4096,
            Duration::from_secs(5),
            control,
        )?;
        value.version = String::from_utf8(output.to_vec())
            .map_err(|_| invalid("version output must be UTF-8"))?
            .trim()
            .to_owned();
        if value.version.is_empty() {
            return Err(invalid("empty SOP version response"));
        }
        control.stage("probe_protocol");
        if let Ok(data) = value.run_unchecked(
            &["version".into(), "--sop-spec".into()],
            &[],
            256,
            Duration::from_secs(5),
            control,
        ) {
            if let Ok(text) = std::str::from_utf8(&data) {
                let text = text.trim();
                if !text.is_empty() && text != value.version {
                    value.announced_sop_spec = Some(text.into());
                }
            }
        }
        control.check()?;
        for operation in ["encrypt", "verify", "sign", "decrypt"] {
            control.stage(&format!("probe_{operation}"));
            let capability = match value.run_unchecked(
                &[operation.into(), "--help".into()],
                &[],
                16384,
                Duration::from_secs(5),
                control,
            ) {
                Ok(data)
                    if std::str::from_utf8(&data).is_ok_and(|s| {
                        s.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                            .any(|word| word == operation)
                    }) =>
                {
                    Capability::Detected
                }
                Err(crate::Error::Engine(message)) if message.contains("exit code 69 ") => {
                    Capability::Unsupported
                }
                _ => Capability::Unknown,
            };
            control.check()?;
            match operation {
                "encrypt" => value.capabilities.encrypt = capability,
                "verify" => value.capabilities.verify = capability,
                "sign" => value.capabilities.sign = capability,
                _ => value.capabilities.decrypt = capability,
            }
        }
        value.verify_identity()?;
        Ok(value)
    }
    pub fn recheck(&self, control: &Control) -> Result<Self> {
        let mut value = Self::probe_controlled(
            self.name.clone(),
            self.program.clone(),
            self.arguments.clone(),
            control,
        )?;
        value.id = self.id.clone();
        value.timeout_seconds = self.timeout_seconds;
        Ok(value)
    }
    pub fn run(&self, arguments: &[String], input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.run_controlled(arguments, input, &Control::default())
    }
    pub fn run_controlled(
        &self,
        arguments: &[String],
        input: &[u8],
        control: &Control,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        if arguments
            .iter()
            .any(|arg| arg.starts_with("--sign-with") || arg.starts_with("--with-key-password"))
        {
            return Err(invalid("private options require granted FD channels"));
        }
        if !self.enabled {
            return Err(invalid("provider is disabled"));
        }
        let operation = arguments.first().map(String::as_str).unwrap_or("");
        let capability = match operation {
            "encrypt" => &self.capabilities.encrypt,
            "verify" => &self.capabilities.verify,
            _ => {
                return Err(invalid(
                    "only encrypt and detached verify are exposed by extension API v1",
                ))
            }
        };
        if *capability == Capability::Unsupported {
            return Err(invalid("provider reports an unsupported operation"));
        }
        control.stage(operation);
        self.run_unchecked(
            arguments,
            input,
            if operation == "verify" {
                64 * 1024
            } else {
                MAX_DOCUMENT
            },
            Duration::from_secs(self.timeout_seconds),
            control,
        )
    }
    fn run_unchecked(
        &self,
        arguments: &[String],
        input: &[u8],
        limit: usize,
        timeout: Duration,
        control: &Control,
    ) -> Result<Zeroizing<Vec<u8>>> {
        control.check()?;
        if input.len() > MAX_PLAINTEXT {
            return Err(crate::Error::TooLarge);
        }
        self.verify_identity()?;
        let home = tempfile::tempdir()?;
        let command = self.command(arguments, home.path());
        let output = supervisor::run(command, input, limit, timeout, control)?;
        self.verify_identity()?;
        Ok(output)
    }
    fn command(&self, arguments: &[String], home: &Path) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(&self.arguments)
            .args(arguments)
            .env_clear()
            .env("HOME", home)
            .env("GNUPGHOME", home.join("gnupg"))
            .env("LC_ALL", "C")
            .env("AZREM_SOP_WORKDIR", home)
            .current_dir(home);
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        command
    }
    #[allow(clippy::too_many_arguments)]
    pub fn run_streamed(
        &self,
        arguments: &[String],
        input: &mut dyn std::io::Read,
        output: &mut dyn std::io::Write,
        total: u64,
        control: &crate::files::Control,
        mut observe: impl FnMut(crate::files::Progress),
    ) -> Result<u64> {
        self.validate()?;
        if arguments
            .iter()
            .any(|arg| arg.starts_with("--sign-with") || arg.starts_with("--with-key-password"))
        {
            return Err(invalid("private options require granted FD channels"));
        }
        control.check()?;
        if !self.enabled {
            return Err(invalid("provider is disabled"));
        }
        let operation = arguments.first().map(String::as_str).unwrap_or("");
        let capability = match operation {
            "encrypt" => &self.capabilities.encrypt,
            "verify" => &self.capabilities.verify,
            _ => return Err(invalid("only encrypt and detached verify are exposed")),
        };
        if *capability == Capability::Unsupported {
            return Err(invalid("provider reports an unsupported operation"));
        }
        self.verify_identity()?;
        let home = tempfile::tempdir()?;
        let limit = if operation == "verify" {
            64 * 1024
        } else {
            total.saturating_mul(2).saturating_add(16 * 1024 * 1024)
        };
        let bytes = supervisor::pump(
            self.command(arguments, home.path()),
            input,
            output,
            total,
            limit,
            Duration::from_secs(self.timeout_seconds),
            &|| control.check(),
            &mut |sent, received| {
                observe(crate::files::Progress {
                    input_bytes: sent,
                    total_bytes: total,
                    output_bytes: received,
                    phase: crate::files::Phase::Processing,
                })
            },
        )?;
        control.check()?;
        self.verify_identity()?;
        Ok(bytes)
    }
    pub fn report(&self) -> serde_json::Value {
        serde_json::json!({"kind":"azrem-sop-diagnostic","version":2,"provider_id":self.id,"name":self.name,"program":self.program,"announced_version":self.version,"announced_sop_spec":self.announced_sop_spec,"protocol":"SOP FD messaging","capabilities":self.capabilities,"identity":self.identity,"health":self.health(),"diagnostic":self.diagnostic,"timeout_seconds":self.timeout_seconds,"confinement":"none","private_access":self.private_access,"private_channel":"Linux sealed memfd, SOP @FD","plaintext_transmitted_for_encrypt":true})
    }
}
impl Registry {
    pub fn load(path: &Path) -> Result<Self> {
        if matches!(path.symlink_metadata(),Err(error) if error.kind()==std::io::ErrorKind::NotFound)
        {
            return Ok(Self {
                kind: "azrem-sop-extensions".into(),
                version: 3,
                revision: 0,
                providers: Vec::new(),
            });
        }
        if !path.symlink_metadata()?.is_file() {
            return Err(invalid("regular extension registry required"));
        }
        let value: Self = serde_json::from_slice(&crate::read_limited(path, 512 * 1024)?)?;
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        if self.kind != "azrem-sop-extensions"
            || ![1, 2, 3].contains(&self.version)
            || self.providers.len() > 16
        {
            return Err(invalid("unsupported extension registry"));
        }
        let mut ids = BTreeSet::new();
        for provider in &self.providers {
            provider.validate()?;
            if !ids.insert(&provider.id) {
                return Err(invalid("duplicate provider ID"));
            }
        }
        Ok(())
    }
    pub fn save(&mut self, path: &Path) -> Result<()> {
        self.validate()?;
        let revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("extension revision overflow"))?;
        let mut data = serde_json::to_value(&*self)?;
        data["version"] = 3.into();
        data["revision"] = revision.into();
        let bytes = serde_json::to_vec_pretty(&data)?;
        if bytes.len() > 512 * 1024 {
            return Err(crate::Error::TooLarge);
        }
        let mut file = tempfile::NamedTempFile::new_in(
            path.parent().ok_or_else(|| invalid("registry parent"))?,
        )?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|e| crate::Error::Io(e.error))?;
        self.version = 3;
        self.revision = revision;
        Ok(())
    }
}
#[cfg(all(test, unix))]
mod tests;
