use super::{invalid, Provider};
use crate::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

#[derive(Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    #[default]
    Unknown,
    Detected,
    Verified,
    Failed,
    Unsupported,
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub encrypt: Capability,
    pub verify: Capability,
    #[serde(default)]
    pub sign: Capability,
    #[serde(default)]
    pub decrypt: Capability,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateAccess {
    pub binding: String,
    pub keys: Vec<String>,
}
#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileIdentity {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
    pub modified_ns: String,
}
#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub executable: FileIdentity,
    pub argument_files: Vec<FileIdentity>,
    pub arguments_sha256: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub checked_at: u64,
    pub encrypt: bool,
    pub verify: bool,
    pub rejects_tampering: bool,
    pub suite: String,
    #[serde(default)]
    pub errors: Vec<String>,
}
pub(super) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub(crate) fn fingerprint(path: &Path, max: u64) -> Result<FileIdentity> {
    let metadata = path.metadata()?;
    if !metadata.is_file() || metadata.len() > max {
        return Err(invalid("provider file limit or type"));
    }
    let mut file = std::fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    let mut bytes = 0;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        if bytes > max {
            return Err(invalid("provider file limit"));
        }
        digest.update(&buffer[..n]);
    }
    Ok(FileIdentity {
        path: path.to_owned(),
        sha256: format!("{:x}", digest.finalize()),
        bytes,
        modified_ns: metadata
            .modified()?
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_string(),
    })
}
impl Provider {
    pub fn binding(&self) -> Result<String> {
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| invalid("provider must be rechecked"))?;
        Ok(format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&(&self.id, identity))?)
        ))
    }
    pub(super) fn capture_identity(&self) -> Result<Identity> {
        invocation_identity(&self.program, &self.arguments)
    }
    pub fn verify_identity(&self) -> Result<()> {
        let expected = self
            .identity
            .as_ref()
            .ok_or_else(|| invalid("recheck legacy provider before execution"))?;
        if expected != &self.capture_identity()? {
            return Err(invalid("provider changed; recheck and enable explicitly"));
        }
        Ok(())
    }
    pub fn health(&self) -> &'static str {
        let Some(identity) = &self.identity else {
            return "needs_recheck";
        };
        if serde_json::to_vec(&self.arguments)
            .is_ok_and(|bytes| format!("{:x}", Sha256::digest(bytes)) != identity.arguments_sha256)
        {
            return "changed";
        }
        for file in std::iter::once(&identity.executable).chain(&identity.argument_files) {
            let Ok(metadata) = file.path.metadata() else {
                return "unavailable";
            };
            let modified = metadata
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|t| t.as_nanos().to_string());
            if metadata.len() != file.bytes || modified.as_deref() != Some(&file.modified_ns) {
                return "changed";
            }
        }
        "ready"
    }
}
pub(crate) fn invocation_identity(program: &Path, arguments: &[String]) -> Result<Identity> {
    let executable = fingerprint(program, 256 * 1024 * 1024)?;
    let mut argument_files = Vec::new();
    for arg in arguments {
        let path = Path::new(arg);
        if path.is_absolute() && path.is_file() {
            argument_files.push(fingerprint(path, 16 * 1024 * 1024)?);
        }
    }
    Ok(Identity {
        executable,
        argument_files,
        arguments_sha256: format!("{:x}", Sha256::digest(serde_json::to_vec(arguments)?)),
    })
}
