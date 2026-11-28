use super::{Gpg, Result};
use crate::Error;
use std::{
    collections::VecDeque,
    io::{BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};
use zeroize::Zeroizing;

impl Gpg {
    pub(super) fn interact(
        &self,
        args: &[&str],
        commands: Vec<String>,
        reason: Option<(u8, &str)>,
        password: Option<&str>,
    ) -> Result<()> {
        self.interact_exchange(args, commands, reason, password, None)
    }
    pub(super) fn interact_photo(
        &self,
        args: &[&str],
        commands: Vec<String>,
        password: Option<&str>,
        path: &str,
    ) -> Result<()> {
        if path.contains(['\r', '\n', '\0']) {
            return Err(Error::Invalid("invalid photo path".into()));
        }
        self.interact_exchange(args, commands, None, password, Some(path))
    }
    fn interact_exchange(
        &self,
        args: &[&str],
        commands: Vec<String>,
        reason: Option<(u8, &str)>,
        password: Option<&str>,
        photo: Option<&str>,
    ) -> Result<()> {
        if password.is_some_and(|s| s.contains(['\r', '\n', '\0'])) {
            return Err(Error::Invalid("invalid passphrase characters".into()));
        }
        let mut command = Command::new("gpg");
        command
            .args(["--no-options", "--homedir"])
            .arg(&self.home)
            .args([
                "--no-batch",
                "--no-tty",
                "--yes",
                "--with-colons",
                "--display-charset",
                "utf-8",
                "--utf8-strings",
                "--status-fd",
                "1",
                "--command-fd",
                "0",
            ]);
        if password.is_some() {
            command.args(["--pinentry-mode", "loopback"]);
        }
        let mut process = command
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = process
            .stdin
            .take()
            .ok_or_else(|| Error::Gpg("missing command channel".into()))?;
        let stdout = process
            .stdout
            .take()
            .ok_or_else(|| Error::Gpg("missing status channel".into()))?;
        let mut stderr = process
            .stderr
            .take()
            .ok_or_else(|| Error::Gpg("missing diagnostics channel".into()))?;
        let diagnostics = std::thread::spawn(move || {
            let mut data = Vec::new();
            stderr.read_to_end(&mut data).map(|_| data)
        });
        let child = Arc::new(Mutex::new(process));
        let completion = Arc::new((Mutex::new(false), Condvar::new()));
        let watchdog_child = child.clone();
        let watchdog_completion = completion.clone();
        let watchdog = std::thread::spawn(move || {
            let (done, wake) = &*watchdog_completion;
            let (done, elapsed) = wake
                .wait_timeout_while(done.lock().unwrap(), Duration::from_secs(90), |done| !*done)
                .unwrap();
            if !*done && elapsed.timed_out() {
                let _ = watchdog_child.lock().unwrap().kill();
            }
        });
        let mut commands: VecDeque<_> = commands.into();
        let mut reason_lines = 0;
        let mut password_requests = 0;
        let mut photo_requests = 0;
        let mut total = 0;
        let exchange = (|| -> Result<()> {
            for line in BufReader::new(stdout).lines() {
                let line = line?;
                total += line.len();
                if total > 2 * 1024 * 1024 {
                    return Err(Error::TooLarge);
                }
                let Some(record) = line.strip_prefix("[GNUPG:] ") else {
                    continue;
                };
                let (kind, prompt) = record.split_once(' ').unwrap_or((record, ""));
                let response = match (kind, prompt) {
                    ("GET_LINE", "photoid.jpeg.add") if photo.is_some() && photo_requests == 0 => {
                        photo_requests += 1;
                        Some(Zeroizing::new(photo.unwrap().to_owned()))
                    }
                    ("GET_BOOL", "photoid.jpeg.size") if photo.is_some() => {
                        Some(Zeroizing::new("y".into()))
                    }
                    (
                        "GET_LINE",
                        "keyedit.prompt"
                        | "cardedit.prompt"
                        | "cardutil.change_pin.menu"
                        | "cardedit.change_name.surname"
                        | "cardedit.change_name.givenname"
                        | "cardedit.change_lang"
                        | "cardedit.change_url"
                        | "cardedit.change_login"
                        | "cardedit.factory-reset.really"
                        | "keygen.card.slot"
                        | "keygen.valid"
                        | "keygen.name"
                        | "keygen.email"
                        | "keygen.comment"
                        | "keygen.userid.cmd",
                    ) => Some(Zeroizing::new(commands.pop_front().ok_or_else(|| {
                        Error::Gpg("unexpected extra key/card edit prompt".into())
                    })?)),
                    ("GET_LINE", "ask_revocation_reason.code") if reason.is_some() => {
                        Some(Zeroizing::new(reason.unwrap().0.to_string()))
                    }
                    ("GET_LINE", "ask_revocation_reason.text")
                        if reason.is_some() && reason_lines < 2 =>
                    {
                        reason_lines += 1;
                        Some(Zeroizing::new(if reason_lines == 1 {
                            reason.unwrap().1.to_owned()
                        } else {
                            String::new()
                        }))
                    }
                    (
                        "GET_BOOL",
                        "gen_revoke.okay"
                        | "ask_revocation_reason.okay"
                        | "keyedit.revoke.subkey.okay"
                        | "keyedit.revoke.uid.okay",
                    ) if reason.is_some() => Some(Zeroizing::new("y".into())),
                    ("GET_BOOL", "cardedit.genkeys.backup_enc") => {
                        Some(Zeroizing::new(commands.pop_front().ok_or_else(|| {
                            Error::Gpg("unexpected card backup_enc prompt".into())
                        })?))
                    }
                    (
                        "GET_BOOL",
                        "keyedit.remove.uid.okay"
                        | "keyedit.remove.subkey.okay"
                        | "keyedit.save.okay"
                        | "keyedit.keytocard.use_primary"
                        | "cardedit.genkeys.replace_key"
                        | "cardedit.factory-reset.okay",
                    ) => Some(Zeroizing::new("y".into())),
                    ("GET_HIDDEN", "passphrase.enter")
                        if password.is_some() && password_requests == 0 =>
                    {
                        password_requests += 1;
                        Some(Zeroizing::new(password.unwrap().to_owned()))
                    }
                    ("GET_LINE" | "GET_BOOL" | "GET_HIDDEN", _) => {
                        return Err(Error::Gpg(format!(
                            "unsupported or repeated GnuPG prompt: {prompt}"
                        )))
                    }
                    _ => None,
                };
                if let Some(response) = response {
                    stdin.write_all(response.as_bytes())?;
                    stdin.write_all(b"\n")?;
                    stdin.flush()?;
                }
            }
            if !commands.is_empty() {
                return Err(Error::Gpg(
                    "GnuPG did not complete the requested key edit".into(),
                ));
            }
            Ok(())
        })();
        if exchange.is_err() {
            let _ = child.lock().unwrap().kill();
        }
        drop(stdin);
        let status = child.lock().unwrap().wait();
        *completion.0.lock().unwrap() = true;
        completion.1.notify_all();
        let _ = watchdog.join();
        let diagnostics = diagnostics
            .join()
            .map_err(|_| Error::Gpg("diagnostics worker failed".into()))??;
        exchange?;
        if !status?.success() {
            return Err(Error::Gpg(
                String::from_utf8_lossy(&diagnostics).into_owned(),
            ));
        }
        Ok(())
    }
}
