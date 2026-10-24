use super::*;
use std::process::Command;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Isolation {
    #[default]
    None,
    Bubblewrap,
}
fn system_path(path: &str) -> Result<PathBuf> {
    let path = Path::new(path);
    if !path.is_file() {
        return Err(failure("sandbox_unavailable"));
    }
    Ok(path.canonicalize()?)
}
pub(super) fn command(entry: &Entry, work: &Path, network: bool) -> Result<Command> {
    if entry.isolation == Isolation::None {
        let mut command = Command::new(&entry.manifest.program);
        command
            .args(&entry.manifest.arguments)
            .current_dir(work)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", work)
            .env("GNUPGHOME", work)
            .env("TMPDIR", work)
            .env("LANG", "C.UTF-8");
        return Ok(command);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (entry, work, network);
        Err(failure("sandbox_requires_linux"))
    }
    #[cfg(target_os = "linux")]
    {
        let mut command = Command::new(system_path("/usr/bin/bwrap")?);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C.UTF-8");
        command.args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/usr",
            "/usr",
        ]);
        for name in ["lib", "lib64", "bin", "sbin"] {
            let source = Path::new("/").join(name);
            if source.is_symlink() {
                command.args(["--symlink", &format!("usr/{name}"), &format!("/{name}")]);
            } else if source.is_dir() {
                command.arg("--ro-bind").arg(&source).arg(&source);
            }
        }
        command.args([
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--size",
            "67108864",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/module",
            "--chdir",
            "/tmp",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "LANG",
            "C.UTF-8",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "GNUPGHOME",
            "/tmp",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--setenv",
            "PYTHONDONTWRITEBYTECODE",
            "1",
        ]);
        if network {
            command.arg("--share-net");
            for source in ["/etc/resolv.conf", "/etc/hosts", "/etc/ssl/certs"] {
                if Path::new(source).exists() {
                    command.arg("--ro-bind").arg(source).arg(source);
                }
            }
        }
        let root = entry
            .manifest_path
            .parent()
            .ok_or_else(|| failure("manifest_parent"))?;
        let mut mounts = BTreeSet::new();
        for file in std::iter::once(&entry.identity.manifest)
            .chain(std::iter::once(&entry.identity.invocation.executable))
            .chain(&entry.identity.invocation.argument_files)
            .chain(&entry.identity.files)
        {
            if file.path.starts_with("/usr") && !file.path.starts_with(root) {
                continue;
            }
            let destination = if let Ok(relative) = file.path.strip_prefix(root) {
                Path::new("/module").join(relative)
            } else {
                return Err(failure("sandbox_resource_outside_module"));
            };
            if mounts.insert(destination.clone()) {
                command.arg("--ro-bind").arg(&file.path).arg(destination);
            }
        }
        let remap = |path: &Path| -> PathBuf {
            path.strip_prefix(root)
                .map(|p| Path::new("/module").join(p))
                .unwrap_or_else(|_| path.to_owned())
        };
        command.arg("--").arg(remap(&entry.manifest.program));
        for argument in &entry.manifest.arguments {
            let path = Path::new(argument);
            if path.is_absolute() && path.starts_with(root) {
                command.arg(remap(path));
            } else {
                command.arg(argument);
            }
        }
        use std::os::unix::process::CommandExt;
        let cpu = entry.timeout_seconds.saturating_add(2);
        // This pre-exec closure uses only async-signal-safe libc operations.
        unsafe {
            command.pre_exec(move || {
                for (resource, maximum) in [
                    (libc::RLIMIT_AS, 1024 * 1024 * 1024),
                    (libc::RLIMIT_FSIZE, 16 * 1024 * 1024),
                    (libc::RLIMIT_NOFILE, 128),
                    (libc::RLIMIT_CPU, cpu),
                ] {
                    let limit = libc::rlimit {
                        rlim_cur: maximum as libc::rlim_t,
                        rlim_max: maximum as libc::rlim_t,
                    };
                    if libc::setrlimit(resource, &limit) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(command)
    }
}
