pub mod application;
pub mod backup;
pub mod extensions;
pub mod files;
pub mod gf_interchange;
pub mod im;
pub mod keys;
pub mod mime;
pub mod modules;
pub mod openpgp;
pub mod openpgp_report;
pub mod organization;
pub mod pq;
pub mod rpgp;
pub mod shamir;
pub mod sync;
pub mod trees;

use std::io::{Read, Write};
use std::path::Path;

pub const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;
pub const MAX_DOCUMENT: usize = 32 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Invalid or unsupported document: {0}")]
    Invalid(String),
    #[error("Authentication failed: wrong key, passphrase, or modified data")]
    Authentication,
    #[error("GnuPG: {0}")]
    Gpg(String),
    #[error("OpenPGP engine: {0}")]
    Engine(String),
    #[error("Keyserver: {0}")]
    Network(String),
    #[error("Input exceeds the supported size limit")]
    TooLarge,
    #[error("Operation cancelled")]
    Cancelled,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut data = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(Error::TooLarge);
    }
    Ok(data)
}

pub fn private_directory(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path)
        .map_err(|e| Error::Io(e.error))?;
    Ok(())
}
