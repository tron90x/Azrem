//! SOP indirect inputs: protected TSK/password stay off argv, environment and disk.
use super::invalid;
use crate::Result;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    process::Command,
};
use zeroize::Zeroizing;

pub struct PrivateChannels {
    fingerprint: String,
    key: File,
    password: File,
    verifications: Option<File>,
}
impl PrivateChannels {
    pub fn new(fingerprint: &str, key: &[u8], password: &str, verifications: bool) -> Result<Self> {
        if !crate::rpgp::valid_fingerprint(fingerprint)
            || key.is_empty()
            || key.len() > crate::MAX_DOCUMENT
            || password.len() > 4096
            || password.contains('\0')
        {
            return Err(invalid("private channel input limits"));
        }
        Ok(Self {
            fingerprint: fingerprint.into(),
            key: anonymous("azrem-protected-key", key, true)?,
            password: anonymous("azrem-key-password", password.as_bytes(), true)?,
            verifications: if verifications {
                Some(anonymous(
                    "azrem-verifications",
                    &vec![0; 64 * 1024],
                    false,
                )?)
            } else {
                None
            },
        })
    }
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    #[cfg(unix)]
    pub fn key_designator(&self) -> String {
        use std::os::fd::AsRawFd;
        format!("@FD:{}", self.key.as_raw_fd())
    }
    #[cfg(unix)]
    pub fn password_option(&self) -> String {
        use std::os::fd::AsRawFd;
        format!("--with-key-password=@FD:{}", self.password.as_raw_fd())
    }
    #[cfg(unix)]
    pub fn verification_option(&self) -> Result<String> {
        use std::os::fd::AsRawFd;
        Ok(format!(
            "--verifications-out=@FD:{}",
            self.verifications
                .as_ref()
                .ok_or_else(|| invalid("verification channel absent"))?
                .as_raw_fd()
        ))
    }
    #[cfg(not(unix))]
    pub fn key_designator(&self) -> String {
        String::new()
    }
    #[cfg(not(unix))]
    pub fn password_option(&self) -> String {
        String::new()
    }
    #[cfg(not(unix))]
    pub fn verification_option(&self) -> Result<String> {
        Err(invalid("private FD channels require Linux"))
    }
    pub fn records(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        let file = self
            .verifications
            .as_mut()
            .ok_or_else(|| invalid("verification channel absent"))?;
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(64 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > 64 * 1024 {
            return Err(crate::Error::TooLarge);
        }
        while bytes.last() == Some(&0) {
            bytes.pop();
        }
        if bytes.contains(&0) {
            return Err(invalid("invalid SOP verification record"));
        }
        Ok(bytes)
    }
    pub(super) fn attach(&self, command: &mut Command) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::{fd::AsRawFd, unix::process::CommandExt};
            let mut descriptors = vec![self.key.as_raw_fd(), self.password.as_raw_fd()];
            if let Some(file) = &self.verifications {
                descriptors.push(file.as_raw_fd());
            }
            // Only async-signal-safe fcntl calls after fork; parent's CLOEXEC is untouched.
            unsafe {
                command.pre_exec(move || {
                    for fd in &descriptors {
                        let flags = libc::fcntl(*fd, libc::F_GETFD);
                        if flags < 0
                            || libc::fcntl(*fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                        {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = command;
            Err(invalid("private FD channels require Linux"))
        }
    }
}
fn anonymous(name: &str, bytes: &[u8], readonly: bool) -> Result<File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::FromRawFd;
        let name = std::ffi::CString::new(name).map_err(|_| invalid("channel name"))?;
        let fd = unsafe {
            libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(bytes)?;
        file.seek(SeekFrom::Start(0))?;
        let seals = libc::F_SEAL_GROW
            | libc::F_SEAL_SHRINK
            | libc::F_SEAL_SEAL
            | if readonly { libc::F_SEAL_WRITE } else { 0 };
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(file)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (name, bytes, readonly);
        Err(invalid("private FD channels require Linux"))
    }
}
