use super::{Gpg, SignatureMode};
use crate::{
    files::{self, Action, Control, Outcome, Phase, Progress, Request},
    openpgp_report, Error, Result,
};
use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};
use zeroize::Zeroizing;

const CHUNK: usize = 64 * 1024;

fn invalid(message: &str) -> Error {
    Error::Invalid(message.into())
}

fn utf8_chunk(tail: &mut Vec<u8>, bytes: &[u8], eof: bool) -> Result<()> {
    tail.extend_from_slice(bytes);
    match std::str::from_utf8(tail) {
        Ok(_) => tail.clear(),
        Err(error) if error.error_len().is_none() && !eof => {
            tail.drain(..error.valid_up_to());
        }
        Err(_) => return Err(invalid("clear signatures require UTF-8 text")),
    }
    Ok(())
}

impl Gpg {
    pub fn stream_file(
        &self,
        request: Request<'_>,
        control: &Control,
        progress: impl Fn(Progress) + Sync,
    ) -> Result<Outcome> {
        self.stream_file_with_signers(request, &[], control, progress)
    }

    pub fn stream_file_with_signers(
        &self,
        request: Request<'_>,
        extra_signers: &[String],
        control: &Control,
        progress: impl Fn(Progress) + Sync,
    ) -> Result<Outcome> {
        control.check()?;
        if !request.source.metadata()?.is_file() {
            return Err(invalid("source must be a regular file"));
        }
        let mut source = File::open(request.source)?;
        let metadata = source.metadata()?;
        if !metadata.is_file() {
            return Err(invalid("source must be a regular file"));
        }
        if request
            .password
            .is_some_and(|password| password.contains(['\r', '\n']))
        {
            return Err(invalid("passphrase cannot contain line breaks"));
        }
        let mut args: Vec<OsString> = Vec::new();
        if request.options.armor {
            args.push("--armor".into());
        }
        if !request.signer.is_empty() {
            super::validate_fingerprint(request.signer)?;
        }
        match request.action {
            Action::Encrypt | Action::EncryptSign => {
                if request.recipients.is_empty() {
                    return Err(invalid("select a recipient"));
                }
                args.extend(["--trust-model".into(), "always".into()]);
                for recipient in request.recipients {
                    super::validate_fingerprint(recipient)?;
                    args.extend(["--recipient".into(), recipient.into()]);
                }
                if matches!(request.action, Action::EncryptSign) {
                    let mut seen = std::collections::BTreeSet::new();
                    let all_signers = std::iter::once(request.signer)
                        .chain(extra_signers.iter().map(String::as_str))
                        .filter(|s| !s.is_empty());
                    let mut count = 0usize;
                    for signer in all_signers {
                        super::validate_fingerprint(signer)?;
                        if seen.insert(signer.to_ascii_uppercase()) {
                            count += 1;
                            if count > 16 {
                                return Err(invalid("select at most 16 signers"));
                            }
                            args.extend(["--local-user".into(), signer.into()]);
                        }
                    }
                    if count == 0 {
                        return Err(invalid("select a signing key"));
                    }
                    args.push("--sign".into());
                }
                args.push("--encrypt".into());
            }
            Action::EncryptSymmetric => {
                if request
                    .password
                    .is_none_or(|password| password.chars().count() < 12)
                {
                    return Err(invalid(
                        "use at least 12 characters for symmetric encryption",
                    ));
                }
                args.extend(
                    [
                        "--symmetric",
                        "--cipher-algo",
                        "AES256",
                        "--no-symkey-cache",
                    ]
                    .map(OsString::from),
                );
            }
            Action::Decrypt => args.extend(["--skip-verify", "--decrypt"].map(OsString::from)),
            Action::DecryptVerify => args.push("--decrypt".into()),
            Action::Sign => {
                let mut seen = std::collections::BTreeSet::new();
                let all_signers = std::iter::once(request.signer)
                    .chain(extra_signers.iter().map(String::as_str))
                    .filter(|s| !s.is_empty());
                let mut count = 0usize;
                for signer in all_signers {
                    super::validate_fingerprint(signer)?;
                    if seen.insert(signer.to_ascii_uppercase()) {
                        count += 1;
                        if count > 16 {
                            return Err(invalid("select at most 16 signers"));
                        }
                        args.extend(["--local-user".into(), signer.into()]);
                    }
                }
                if count == 0 {
                    return Err(invalid("select a signing key"));
                }
                args.push(
                    match request.options.signature_mode {
                        SignatureMode::Detached => "--detach-sign",
                        SignatureMode::Embedded => "--sign",
                        SignatureMode::Clear => "--clearsign",
                    }
                    .into(),
                );
            }
            Action::Verify => {
                args.push("--verify".into());
                if matches!(request.options.signature_mode, SignatureMode::Detached) {
                    let signature = request
                        .signature
                        .ok_or_else(|| invalid("select a detached signature file"))?;
                    if !File::open(signature)?.metadata()?.is_file() {
                        return Err(invalid("signature must be a regular file"));
                    }
                    args.push("--".into());
                    args.push(signature.as_os_str().to_owned());
                }
                args.push("-".into());
            }
        }
        let temporary = if matches!(request.action, Action::Verify) {
            None
        } else {
            let destination = request
                .destination
                .ok_or_else(|| invalid("select a destination"))?;
            files::check_destination(destination)?;
            Some(control.temporary(destination)?)
        };
        let status_file = tempfile::NamedTempFile::new()?;
        let mut command = Command::new("gpg");
        command
            .args(["--no-options", "--homedir"])
            .arg(&self.home)
            .args([
                "--batch",
                "--no-tty",
                "--no-auto-key-retrieve",
                "--display-charset",
                "utf-8",
                "--utf8-strings",
                "--status-file",
            ])
            .arg(status_file.path());
        if request.password.is_some() {
            command.args(["--pinentry-mode", "loopback", "--passphrase-fd", "0"]);
        }
        if !matches!(request.action, Action::Verify) {
            command.args(["--output", "-"]);
        }
        let input_bytes = AtomicU64::new(0);
        let output_bytes = AtomicU64::new(0);
        let worker_failed = AtomicBool::new(false);
        let notify = |phase| {
            progress(Progress {
                input_bytes: input_bytes.load(Ordering::Relaxed),
                total_bytes: metadata.len(),
                output_bytes: output_bytes.load(Ordering::Relaxed),
                phase,
            })
        };
        notify(Phase::Reading);
        control.check()?;
        let output_file = temporary
            .as_ref()
            .map(|file| file.as_file().try_clone())
            .transpose()?;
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
            .ok_or_else(|| invalid("GPG stdin unavailable"))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| invalid("GPG stdout unavailable"))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| invalid("GPG stderr unavailable"))?;
        let clear = matches!(request.action, Action::Sign)
            && matches!(request.options.signature_mode, SignatureMode::Clear);
        let (exit, sent, received, diagnostics) = std::thread::scope(|scope| -> Result<_> {
            let sender = scope.spawn(|| -> Result<()> {
                let result = (|| {
                    if let Some(password) = request.password {
                        stdin.write_all(password.as_bytes())?;
                        stdin.write_all(b"\n")?;
                    }
                    let mut buffer = Zeroizing::new(vec![0; CHUNK]);
                    let mut tail = Zeroizing::new(Vec::new());
                    loop {
                        control.check()?;
                        let count = source.read(&mut buffer)?;
                        if clear {
                            utf8_chunk(&mut tail, &buffer[..count], count == 0)?;
                        }
                        if count == 0 {
                            break;
                        }
                        stdin.write_all(&buffer[..count])?;
                        input_bytes.fetch_add(count as u64, Ordering::Relaxed);
                    }
                    Ok(())
                })();
                if result.is_err() {
                    worker_failed.store(true, Ordering::Relaxed);
                }
                drop(stdin);
                result
            });
            let receiver = scope.spawn(|| -> Result<()> {
                let result = (|| {
                    let mut sink: Box<dyn Write> = match output_file {
                        Some(file) => Box::new(file),
                        None => Box::new(std::io::sink()),
                    };
                    let mut buffer = Zeroizing::new(vec![0; CHUNK]);
                    loop {
                        control.check()?;
                        let count = stdout.read(&mut buffer)?;
                        if count == 0 {
                            break;
                        }
                        sink.write_all(&buffer[..count])?;
                        output_bytes.fetch_add(count as u64, Ordering::Relaxed);
                    }
                    Ok(())
                })();
                if result.is_err() {
                    worker_failed.store(true, Ordering::Relaxed);
                }
                drop(stdout);
                result
            });
            let diagnostic = scope.spawn(|| -> std::io::Result<String> {
                let mut captured = Vec::new();
                let mut buffer = [0; 4096];
                loop {
                    let count = stderr.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    let keep = count.min((64 * 1024usize).saturating_sub(captured.len()));
                    captured.extend_from_slice(&buffer[..keep]);
                }
                Ok(String::from_utf8_lossy(&captured).into_owned())
            });
            let exit = loop {
                notify(if input_bytes.load(Ordering::Relaxed) >= metadata.len() {
                    Phase::Processing
                } else {
                    Phase::Reading
                });
                if control.is_cancelled() || worker_failed.load(Ordering::Relaxed) {
                    let _ = child.kill();
                    break child.wait();
                }
                match child.try_wait() {
                    Ok(Some(exit)) => break Ok(exit),
                    Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                    Err(error) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break Err(error);
                    }
                }
            };
            let sent = sender
                .join()
                .map_err(|_| invalid("file input worker failed"))?;
            let received = receiver
                .join()
                .map_err(|_| invalid("file output worker failed"))?;
            let diagnostics = diagnostic
                .join()
                .map_err(|_| invalid("GPG diagnostic worker failed"))??;
            Ok((exit?, sent, received, diagnostics))
        })?;
        control.check()?;
        sent?;
        received?;
        if input_bytes.load(Ordering::Relaxed) != metadata.len()
            || source.metadata()?.len() != metadata.len()
            || source.metadata()?.modified().ok() != metadata.modified().ok()
        {
            return Err(invalid(
                "source changed while processing; output not published",
            ));
        }
        let status =
            String::from_utf8_lossy(&crate::read_limited(status_file.path(), 2 * 1024 * 1024)?)
                .into_owned();
        if matches!(request.action, Action::Decrypt | Action::DecryptVerify)
            && (!openpgp_report::has_status(&status, "DECRYPTION_OKAY")
                || openpgp_report::has_status(&status, "BADMDC")
                || openpgp_report::has_status(&status, "DECRYPTION_FAILED"))
        {
            return Err(Error::Gpg(diagnostics));
        }
        let verification = if matches!(request.action, Action::Verify | Action::DecryptVerify) {
            let mut report = openpgp_report::parse(&status, Some(request.signer));
            report.all_valid &= exit.success() && !openpgp_report::has_status(&status, "BADMDC");
            report.content_released = false;
            if matches!(request.action, Action::Verify) && report.signatures.is_empty() {
                return Err(Error::Gpg(if diagnostics.is_empty() {
                    "no OpenPGP signature found".into()
                } else {
                    diagnostics
                }));
            }
            Some(report)
        } else {
            if !exit.success() {
                return Err(Error::Gpg(diagnostics));
            }
            None
        };
        let verified = verification.as_ref().is_some_and(|report| report.all_valid);
        let fingerprint = verification
            .as_ref()
            .filter(|report| report.all_valid)
            .and_then(|report| {
                report.expected_signer.clone().or_else(|| {
                    report.signatures.first().and_then(|signature| {
                        signature
                            .primary_fingerprint
                            .clone()
                            .or_else(|| signature.fingerprint.clone())
                    })
                })
            });
        let mut outcome = Outcome {
            path: None,
            written: false,
            verified,
            fingerprint,
            verification,
        };
        if matches!(request.action, Action::DecryptVerify) && !verified {
            return Ok(outcome);
        }
        if let Some(temporary) = temporary {
            notify(Phase::Publishing);
            let destination = request.destination.unwrap();
            control.publish(temporary, destination)?;
            outcome.path = Some(destination.to_owned());
            outcome.written = true;
            if let Some(report) = &mut outcome.verification {
                report.content_released = true;
            }
        }
        control
            .check()
            .or_else(|error| if outcome.written { Ok(()) } else { Err(error) })?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openpgp::{Options, Profile};
    use std::{
        io::{Seek, SeekFrom},
        path::Path,
        sync::atomic::AtomicUsize,
    };

    struct Fixture {
        directory: tempfile::TempDir,
        gpg: Gpg,
        recipients: Vec<String>,
    }
    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let gpg = Gpg::new(directory.path().join("gpg")).unwrap();
            gpg.generate(
                "Stream Test",
                "stream@example.invalid",
                "long stream test passphrase",
                Profile::Curve25519,
            )
            .unwrap();
            let recipients = vec![gpg.keys().unwrap()[0].fingerprint.clone()];
            Self {
                directory,
                gpg,
                recipients,
            }
        }
        fn path(&self, name: &str) -> std::path::PathBuf {
            self.directory.path().join(name)
        }
        fn request<'a>(
            &'a self,
            action: Action,
            source: &'a Path,
            destination: Option<&'a Path>,
            signature: Option<&'a Path>,
            mode: SignatureMode,
        ) -> Request<'a> {
            Request {
                action,
                source,
                destination,
                signature,
                recipients: &self.recipients,
                signer: &self.recipients[0],
                options: Options {
                    armor: false,
                    signature_mode: mode,
                },
                password: Some("long stream test passphrase"),
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = Command::new("gpgconf")
                .arg("--homedir")
                .arg(self.directory.path().join("gpg"))
                .args(["--kill", "gpg-agent"])
                .status();
        }
    }

    fn assert_same(left: &Path, right: &Path) {
        let mut left = File::open(left).unwrap();
        let mut right = File::open(right).unwrap();
        assert_eq!(
            left.metadata().unwrap().len(),
            right.metadata().unwrap().len()
        );
        let mut a = [0; CHUNK];
        let mut b = [0; CHUNK];
        loop {
            let count = left.read(&mut a).unwrap();
            right.read_exact(&mut b[..count]).unwrap();
            assert_eq!(a[..count], b[..count]);
            if count == 0 {
                break;
            }
        }
    }

    #[test]
    fn large_stream_roundtrip_expected_signer_integrity_and_no_overwrite() {
        let fixture = Fixture::new();
        let input = fixture.path("large.bin");
        let encrypted = fixture.path("large.gpg");
        let restored = fixture.path("restored.bin");
        let mut source = File::create(&input).unwrap();
        for _ in 0..384 {
            source.write_all(&[0x9d; CHUNK]).unwrap();
        }
        drop(source);
        let bytes = AtomicU64::new(0);
        fixture
            .gpg
            .stream_file(
                fixture.request(
                    Action::EncryptSign,
                    &input,
                    Some(&encrypted),
                    None,
                    SignatureMode::Embedded,
                ),
                &Control::default(),
                |progress| {
                    bytes.fetch_max(progress.input_bytes, Ordering::Relaxed);
                },
            )
            .unwrap();
        assert_eq!(bytes.load(Ordering::Relaxed), 24 * 1024 * 1024);
        let result = fixture
            .gpg
            .stream_file(
                fixture.request(
                    Action::DecryptVerify,
                    &encrypted,
                    Some(&restored),
                    None,
                    SignatureMode::Embedded,
                ),
                &Control::default(),
                |_| {},
            )
            .unwrap();
        assert!(result.written && result.verified && result.verification.unwrap().content_released);
        assert_same(&input, &restored);
        assert!(fixture
            .gpg
            .stream_file(
                fixture.request(
                    Action::Encrypt,
                    &input,
                    Some(&restored),
                    None,
                    SignatureMode::Embedded
                ),
                &Control::default(),
                |_| {}
            )
            .is_err());
        assert_same(&input, &restored);
        let refused = fixture.path("wrong-signer.bin");
        let mut request = fixture.request(
            Action::DecryptVerify,
            &encrypted,
            Some(&refused),
            None,
            SignatureMode::Embedded,
        );
        request.signer = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
        let outcome = fixture
            .gpg
            .stream_file(request, &Control::default(), |_| {})
            .unwrap();
        assert!(!outcome.written && !outcome.verified && !refused.exists());
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&encrypted)
            .unwrap();
        file.seek(SeekFrom::End(-1)).unwrap();
        let mut last = [0];
        file.read_exact(&mut last).unwrap();
        file.seek(SeekFrom::End(-1)).unwrap();
        file.write_all(&[last[0] ^ 0xff]).unwrap();
        drop(file);
        assert!(fixture
            .gpg
            .stream_file(
                fixture.request(
                    Action::Decrypt,
                    &encrypted,
                    Some(&refused),
                    None,
                    SignatureMode::Embedded
                ),
                &Control::default(),
                |_| {}
            )
            .is_err());
        assert!(!refused.exists());
    }

    #[test]
    fn stream_signature_formats_and_incremental_utf8() {
        let fixture = Fixture::new();
        let input = fixture.path("utf8.txt");
        let mut text = vec![b'a'; CHUNK - 1];
        text.extend_from_slice("ɣ\n".as_bytes());
        std::fs::write(&input, &text).unwrap();
        for (index, mode) in [
            SignatureMode::Detached,
            SignatureMode::Embedded,
            SignatureMode::Clear,
        ]
        .into_iter()
        .enumerate()
        {
            let signed = fixture.path(&format!("signature-{index}"));
            fixture
                .gpg
                .stream_file(
                    fixture.request(Action::Sign, &input, Some(&signed), None, mode),
                    &Control::default(),
                    |_| {},
                )
                .unwrap();
            let detached = matches!(mode, SignatureMode::Detached);
            let result = fixture
                .gpg
                .stream_file(
                    fixture.request(
                        Action::Verify,
                        if detached { &input } else { &signed },
                        None,
                        detached.then_some(signed.as_path()),
                        mode,
                    ),
                    &Control::default(),
                    |_| {},
                )
                .unwrap();
            assert!(result.verified && !result.written);
            assert!(!result.verification.unwrap().content_released);
        }
        std::fs::write(&input, [0xff, 0]).unwrap();
        let rejected = fixture.path("binary-clearsign");
        assert!(fixture
            .gpg
            .stream_file(
                fixture.request(
                    Action::Sign,
                    &input,
                    Some(&rejected),
                    None,
                    SignatureMode::Clear
                ),
                &Control::default(),
                |_| {}
            )
            .is_err());
        assert!(!rejected.exists());
    }

    #[test]
    fn stream_cancellation_interrupts_and_never_publishes_staging_files() {
        let fixture = Fixture::new();
        let source = fixture.path("source.bin");
        File::create(&source)
            .unwrap()
            .set_len(24 * 1024 * 1024)
            .unwrap();
        let destination = fixture.path("cancelled.gpg");
        let before = std::fs::read_dir(fixture.directory.path()).unwrap().count();
        for at_publication in [false, true] {
            let control = Control::default();
            let callbacks = AtomicUsize::new(0);
            let result = fixture.gpg.stream_file(
                fixture.request(
                    Action::Encrypt,
                    &source,
                    Some(&destination),
                    None,
                    SignatureMode::Detached,
                ),
                &control,
                |progress| {
                    callbacks.fetch_add(1, Ordering::Relaxed);
                    if (at_publication && matches!(progress.phase, Phase::Publishing))
                        || (!at_publication && progress.input_bytes > 0)
                    {
                        control.cancel();
                    }
                },
            );
            assert!(matches!(result, Err(Error::Cancelled)));
            assert!(callbacks.load(Ordering::Relaxed) > 0);
            assert!(!destination.exists());
            assert_eq!(
                std::fs::read_dir(fixture.directory.path()).unwrap().count(),
                before
            );
        }
        let control = Control::default();
        control.cancel();
        assert!(matches!(
            fixture.gpg.stream_file(
                fixture.request(
                    Action::Encrypt,
                    &source,
                    Some(&destination),
                    None,
                    SignatureMode::Detached
                ),
                &control,
                |_| panic!("pre-cancelled job must not start")
            ),
            Err(Error::Cancelled)
        ));
    }
}
