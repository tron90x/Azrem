use crate::{Error, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    io::{Read, Write},
    path::Path,
};
pub fn read_private_json<T: DeserializeOwned>(path: &Path, maximum: usize) -> Result<T> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.len() > maximum as u64 {
        return Err(Error::Permissions);
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Permissions);
        }
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(path)?;
    let actual = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if actual.uid() != unsafe { libc::geteuid() } || actual.permissions().mode() & 0o077 != 0 {
            return Err(Error::Permissions);
        }
    }
    if !actual.is_file() || actual.len() > maximum as u64 {
        return Err(Error::Permissions);
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(Error::TooLarge);
    }
    Ok(serde_json::from_slice(&bytes)?)
}
pub fn write_private_json(path: &Path, value: &impl Serialize, maximum: usize) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    if bytes.len() > maximum {
        return Err(Error::TooLarge);
    }
    if path.symlink_metadata().is_ok_and(|m| !m.is_file()) {
        return Err(Error::Permissions);
    }
    let parent = path.parent().ok_or(Error::Configuration)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}
