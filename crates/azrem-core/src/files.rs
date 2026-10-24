use crate::{openpgp::Options, openpgp_report::VerificationReport, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Encrypt,
    Decrypt,
    Sign,
    Verify,
    EncryptSign,
    DecryptVerify,
    EncryptSymmetric,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Reading,
    Processing,
    Publishing,
}

#[derive(Clone, Copy, Serialize)]
pub struct Progress {
    pub input_bytes: u64,
    pub total_bytes: u64,
    pub output_bytes: u64,
    pub phase: Phase,
}

#[derive(Default)]
pub struct Control {
    cancelled: AtomicBool,
    publication: Mutex<()>,
    observer: Mutex<Option<PublicationObserver>>,
    staging: Mutex<Option<PublicationObserver>>,
}

type PublicationObserver = Box<dyn Fn(&Path, &Path) -> Result<()> + Send + Sync>;

impl Control {
    pub fn set_staging_observer(&self, observer: PublicationObserver) {
        *self
            .staging
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(observer);
    }
    fn staged(&self, source: &Path, destination: &Path) -> Result<()> {
        if let Some(observer) = self
            .staging
            .lock()
            .map_err(|_| Error::Invalid("staging observer lock".into()))?
            .as_ref()
        {
            observer(source, destination)?;
        }
        Ok(())
    }
    pub fn temporary(&self, destination: &Path) -> Result<tempfile::NamedTempFile> {
        let temporary = tempfile::Builder::new()
            .prefix(".azrem-stage-")
            .tempfile_in(destination_parent(destination))?;
        self.staged(temporary.path(), destination)?;
        Ok(temporary)
    }
    pub fn temporary_directory(&self, destination: &Path) -> Result<tempfile::TempDir> {
        let temporary = tempfile::Builder::new()
            .prefix(".azrem-stage-")
            .tempdir_in(destination_parent(destination))?;
        self.staged(temporary.path(), destination)?;
        Ok(temporary)
    }
    pub fn set_publication_observer(&self, observer: PublicationObserver) {
        *self
            .observer
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(observer);
    }
    fn preparing(&self, source: &Path, destination: &Path) -> Result<()> {
        if let Some(observer) = self
            .observer
            .lock()
            .map_err(|_| Error::Invalid("publication observer lock".into()))?
            .as_ref()
        {
            observer(source, destination)?;
        }
        self.check()
    }
    pub fn publish_directory(
        &self,
        temporary: tempfile::TempDir,
        destination: &Path,
    ) -> Result<()> {
        self.check()?;
        self.preparing(temporary.path(), destination)?;
        let _guard = self
            .publication
            .lock()
            .map_err(|_| Error::Invalid("publication lock".into()))?;
        self.check()?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            let source = std::ffi::CString::new(temporary.path().as_os_str().as_bytes())
                .map_err(|_| Error::Invalid("directory path".into()))?;
            let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())
                .map_err(|_| Error::Invalid("directory path".into()))?;
            if unsafe {
                libc::renameat2(
                    libc::AT_FDCWD,
                    source.as_ptr(),
                    libc::AT_FDCWD,
                    destination.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(Error::Invalid(
                "atomic directory publication currently requires Linux".into(),
            ));
        }
        #[allow(unreachable_code)]
        {
            std::fs::File::open(destination_parent(destination))?.sync_all()?;
            Ok(())
        }
    }
    pub fn cancel(&self) {
        let _guard = self
            .publication
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.cancelled.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }
    pub fn publish(&self, temporary: tempfile::NamedTempFile, destination: &Path) -> Result<()> {
        temporary.as_file().sync_all()?;
        self.check()?;
        self.preparing(temporary.path(), destination)?;
        let _guard = self
            .publication
            .lock()
            .map_err(|_| Error::Invalid("publication lock failed".into()))?;
        self.check()?;
        temporary
            .persist_noclobber(destination)
            .map_err(|error| Error::Io(error.error))?;
        std::fs::File::open(destination_parent(destination))?.sync_all()?;
        Ok(())
    }
}

pub struct Request<'a> {
    pub action: Action,
    pub source: &'a Path,
    pub destination: Option<&'a Path>,
    pub signature: Option<&'a Path>,
    pub recipients: &'a [String],
    pub signer: &'a str,
    pub options: Options,
    pub password: Option<&'a str>,
}

#[derive(Clone, Serialize)]
pub struct Outcome {
    pub path: Option<PathBuf>,
    pub written: bool,
    pub verified: bool,
    pub fingerprint: Option<String>,
    pub verification: Option<VerificationReport>,
}

pub fn destination_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub fn check_destination(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(_) => Err(Error::Invalid(
            "destination already exists; overwrite refused".into(),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if path.file_name().is_none() || !destination_parent(path).is_dir() {
                return Err(Error::Invalid(
                    "destination directory does not exist".into(),
                ));
            }
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}
