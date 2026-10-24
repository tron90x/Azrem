use super::{Material, Result};
use crate::Error;

#[cfg(unix)]
pub(super) fn change(
    home: &std::path::Path,
    materials: &[&Material],
    current: &str,
    new: &str,
) -> Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::net::UnixStream,
        process::Command,
        time::Duration,
    };
    use zeroize::Zeroizing;
    let output = Command::new("gpgconf")
        .arg("--homedir")
        .arg(home)
        .args(["--list-dirs", "agent-socket"])
        .output()?;
    if !output.status.success() {
        return Err(Error::Gpg("cannot locate this keyring's gpg-agent".into()));
    }
    use std::os::unix::ffi::OsStringExt;
    let encoded = String::from_utf8_lossy(&output.stdout);
    let encoded = encoded.trim().as_bytes();
    let mut decoded = Vec::new();
    let mut index = 0;
    while index < encoded.len() {
        if encoded[index] == b'%' {
            let text = std::str::from_utf8(
                encoded
                    .get(index + 1..index + 3)
                    .ok_or_else(|| Error::Gpg("invalid agent socket path".into()))?,
            )
            .map_err(|_| Error::Gpg("invalid agent socket path".into()))?;
            decoded.push(
                u8::from_str_radix(text, 16)
                    .map_err(|_| Error::Gpg("invalid agent socket path".into()))?,
            );
            index += 3;
        } else {
            decoded.push(encoded[index]);
            index += 1;
        }
    }
    let path = std::path::PathBuf::from(std::ffi::OsString::from_vec(decoded));
    let socket = UnixStream::connect(path)?;
    socket.set_read_timeout(Some(Duration::from_secs(30)))?;
    socket.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut reader = BufReader::new(socket.try_clone()?);
    let mut writer = socket;
    let mut greeting = String::new();
    reader.read_line(&mut greeting)?;
    if !greeting.starts_with("OK") {
        return Err(Error::Gpg("unexpected agent greeting".into()));
    }
    fn transact(
        reader: &mut BufReader<UnixStream>,
        writer: &mut UnixStream,
        command: &str,
        old: &str,
        new: &str,
    ) -> Result<()> {
        writer.write_all(command.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        for _ in 0..64 {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                return Err(Error::Gpg("agent connection closed".into()));
            }
            if line.len() > 16384 {
                return Err(Error::TooLarge);
            }
            let record = line.trim_end();
            if record == "OK" || record.starts_with("OK ") {
                return Ok(());
            }
            if record.starts_with("ERR ") {
                return Err(Error::Authentication);
            }
            if let Some(inquiry) = record.strip_prefix("INQUIRE ") {
                let password = match inquiry.split_whitespace().next() {
                    Some("PASSPHRASE") => old,
                    Some("NEW_PASSPHRASE") => new,
                    _ => {
                        writer.write_all(b"CAN\n")?;
                        return Err(Error::Gpg("unsupported agent inquiry".into()));
                    }
                };
                let mut escaped = Zeroizing::new(String::from("D "));
                for byte in password.as_bytes() {
                    if !(0x21..=0x7e).contains(byte) || *byte == b'%' {
                        escaped.push_str(&format!("%{byte:02X}"));
                    } else {
                        escaped.push(*byte as char);
                    }
                }
                escaped.push_str("\nEND\n");
                writer.write_all(escaped.as_bytes())?;
                writer.flush()?;
            }
        }
        Err(Error::Gpg("too many agent records".into()))
    }
    transact(
        &mut reader,
        &mut writer,
        "OPTION pinentry-mode=loopback",
        current,
        new,
    )?;
    let mut grips = Vec::new();
    for material in materials {
        let grip = material
            .keygrip
            .as_deref()
            .filter(|g| g.len() == 40 && g.bytes().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| Error::Invalid("local secret keygrip unavailable".into()))?;
        if !grips.contains(&grip) {
            grips.push(grip);
        }
    }
    // Validate every current passphrase before changing any private part.
    for grip in &grips {
        transact(
            &mut reader,
            &mut writer,
            &format!("CLEAR_PASSPHRASE {grip}"),
            current,
            new,
        )?;
        transact(
            &mut reader,
            &mut writer,
            &format!("PASSWD --verify {grip}"),
            current,
            new,
        )?;
    }
    let mut changed = Vec::new();
    for grip in &grips {
        if let Err(error) = transact(
            &mut reader,
            &mut writer,
            &format!("PASSWD {grip}"),
            current,
            new,
        ) {
            let mut rollback_failed = false;
            for changed_grip in changed.iter().rev() {
                if transact(
                    &mut reader,
                    &mut writer,
                    &format!("PASSWD {changed_grip}"),
                    new,
                    current,
                )
                .is_err()
                {
                    rollback_failed = true;
                }
            }
            return if rollback_failed {
                Err(Error::Gpg(
                    "partial passphrase change: rollback failed; inspect each local private part"
                        .into(),
                ))
            } else {
                Err(error)
            };
        }
        changed.push(*grip);
    }
    for grip in &grips {
        transact(
            &mut reader,
            &mut writer,
            &format!("CLEAR_PASSPHRASE {grip}"),
            new,
            new,
        )?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn change(
    _home: &std::path::Path,
    _materials: &[&Material],
    _current: &str,
    _new: &str,
) -> Result<()> {
    Err(Error::Invalid(
        "passphrase management is currently available on Unix desktop builds".into(),
    ))
}
