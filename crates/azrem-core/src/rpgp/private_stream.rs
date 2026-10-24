use super::*;
use crate::files::{Control, Phase, Progress};
use std::{
    fs::File,
    io::{BufReader, Seek, SeekFrom, Write},
    path::Path,
};
struct Input<'a> {
    file: File,
    control: &'a Control,
}
impl std::fmt::Debug for Input<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("controlled encrypted input")
    }
}
impl Read for Input<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.control.is_cancelled() {
            return Err(std::io::Error::other("cancelled"));
        }
        self.file.read(buf)
    }
}
impl Rpgp {
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_stream_native(
        &self,
        source: &Path,
        output: &mut File,
        key: &str,
        password: &str,
        verify: bool,
        expected: &str,
        limit: u64,
        control: &Control,
        mut observe: impl FnMut(Progress),
    ) -> Result<Option<VerificationReport>> {
        control.check()?;
        let file = File::open(source)?;
        let total = file.metadata()?.len();
        let secret = load_secret(&self.record(key)?)?;
        let password = Password::from(password);
        let (mut message, _) = engine(Message::from_reader(BufReader::new(Input {
            file,
            control,
        })))?;
        for _ in 0..8 {
            if !message.is_compressed() {
                break;
            }
            message = engine(message.decompress())?;
        }
        if !message.is_encrypted() {
            return Err(invalid("an encrypted OpenPGP message is required"));
        }
        if !matches!(&message,Message::Encrypted{esk,..}if !esk.is_empty()&&esk.iter().all(|packet|matches!(packet,pgp::composed::Esk::PublicKeyEncryptedSessionKey(_))))
        {
            return Err(invalid(
                "SOP private decryption requires public-key recipients only",
            ));
        }
        message = engine(message.decrypt(&password, secret.key()))?;
        for _ in 0..8 {
            message = engine(message.decompress())?;
        }
        if message.is_compressed() {
            return Err(invalid("compression nesting limit exceeded"));
        }
        let mut bytes = 0u64;
        let mut buffer = Zeroizing::new([0; 65536]);
        let mut tick = std::time::Instant::now();
        loop {
            control.check()?;
            let count = message.read(&mut *buffer)?;
            if count == 0 {
                break;
            }
            bytes = bytes.checked_add(count as u64).ok_or(Error::TooLarge)?;
            if bytes > limit {
                return Err(Error::TooLarge);
            }
            output.write_all(&buffer[..count])?;
            if tick.elapsed() > std::time::Duration::from_millis(100) {
                observe(Progress {
                    input_bytes: 0,
                    total_bytes: total,
                    output_bytes: bytes,
                    phase: Phase::Reading,
                });
                tick = std::time::Instant::now();
            }
        }
        control.check()?;
        observe(Progress {
            input_bytes: total,
            total_bytes: total,
            output_bytes: bytes,
            phase: Phase::Reading,
        });
        if !verify {
            if !matches!(&message, Message::Literal { .. })
                && !matches!(&message,Message::Signed{reader,..}if reader.get_ref().is_literal())
            {
                return Err(invalid("unsupported nested OpenPGP message"));
            }
            return Ok(None);
        }
        let signatures = match &message {
            Message::Signed { reader, .. } if reader.get_ref().is_literal() => reader
                .signatures()
                .ok_or_else(|| invalid("incomplete signed message"))?
                .iter()
                .map(|p| p.signature().clone())
                .collect::<Vec<_>>(),
            Message::Literal { .. } => Vec::new(),
            _ => return Err(invalid("unsupported nested OpenPGP message")),
        };
        output.seek(SeekFrom::Start(0))?;
        let mut report = self.verify(output.try_clone()?, &signatures, expected, false, true)?;
        let checked = self
            .records(false)?
            .iter()
            .map(|record| load_public(record).map(Checked::new))
            .collect::<Result<Vec<_>>>()?;
        for (index, signature) in report.signatures.iter_mut().enumerate() {
            control.check()?;
            if signature.status != SignatureStatus::Valid {
                continue;
            }
            let matched = checked.iter().any(|certificate| {
                certificate
                    .valid_signing_capable_component_keys_at(Timestamp::now())
                    .iter()
                    .any(|verifier| {
                        signature.fingerprint.as_ref()
                            == Some(
                                &verifier
                                    .as_componentkey()
                                    .fingerprint()
                                    .to_string()
                                    .to_ascii_uppercase(),
                            )
                            && message
                                .verify_nested_explicit(index, verifier.as_componentkey())
                                .is_ok()
                    })
            });
            if !matched {
                signature.status = SignatureStatus::Invalid;
                report.all_valid = false;
            }
        }
        report.content_released = false;
        Ok(Some(report))
    }
}
