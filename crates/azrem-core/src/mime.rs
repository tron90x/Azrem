//! RFC 3156 envelopes. Signed MIME bytes are preserved, never reconstructed.
use crate::{
    openpgp::{Gpg, Options, SignatureMode},
    openpgp_report::VerificationReport,
    Error, Result, MAX_DOCUMENT, MAX_PLAINTEXT,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use mailparse::{MailHeaderMap, ParsedContentType};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::Zeroizing;
mod advanced;
pub use advanced::{
    ComposeOptions, EncryptionLayout, HeaderProtection, ProtectedHeaders, RespondKind,
    ResponseDraft,
};

const MAX_PARTS: usize = 128;
const MAX_DEPTH: usize = 16;

fn invalid(message: &str) -> Error {
    Error::Invalid(format!("MIME: {message}"))
}
fn parsed<T>(result: std::result::Result<T, mailparse::MailParseError>) -> Result<T> {
    result.map_err(|error| invalid(&error.to_string()))
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct Headers {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub cc: String,
    pub reply_to: String,
    pub date: String,
    pub message_id: String,
    pub in_reply_to: String,
    pub references: String,
}

pub struct Attachment {
    pub name: String,
    pub media_type: String,
    pub data: Zeroizing<Vec<u8>>,
    pub content_id: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentView {
    pub name: String,
    pub media_type: String,
    pub size: usize,
    pub data_base64: String,
    #[serde(default)]
    pub content_id: Option<String>,
}

#[derive(Clone, Copy, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Plain,
    Signed,
    Encrypted,
}

#[derive(Clone, Serialize)]
pub struct View {
    pub kind: Kind,
    pub headers: Headers,
    pub text: Option<String>,
    pub html_source: Option<String>,
    pub attachments: Vec<AttachmentView>,
    pub released: bool,
    pub verified: bool,
    pub verification: Option<VerificationReport>,
    pub protected_headers: Option<ProtectedHeaders>,
    pub encrypted: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    Plain,
    Sign,
    Encrypt,
    EncryptSign,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadAction {
    Inspect,
    Verify,
    Decrypt,
    DecryptVerify,
}

struct Part<'a> {
    raw: &'a [u8],
    headers: Vec<mailparse::MailHeader<'a>>,
    ctype: ParsedContentType,
    children: Vec<Part<'a>>,
}

fn check_parameters(value: &str) -> Result<()> {
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    let mut fields = Vec::new();
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted && character == '\\' {
            escaped = true;
            continue;
        }
        if character == '"' {
            quoted = !quoted;
        }
        if character == ';' && !quoted {
            fields.push(&value[start..index]);
            start = index + 1;
        }
    }
    if quoted || escaped {
        return Err(invalid("unclosed MIME parameter"));
    }
    fields.push(&value[start..]);
    let mut names = BTreeSet::new();
    for field in fields
        .into_iter()
        .skip(1)
        .filter(|field| !field.trim().is_empty())
    {
        let (name, _) = field
            .split_once('=')
            .ok_or_else(|| invalid("invalid MIME parameter"))?;
        if !names.insert(name.trim().to_ascii_lowercase()) {
            return Err(invalid("duplicate MIME parameter"));
        }
    }
    Ok(())
}

fn multipart_ranges<'a>(body: &'a [u8], boundary: &str) -> Result<Vec<&'a [u8]>> {
    if boundary.is_empty()
        || boundary.len() > 70
        || !boundary.is_ascii()
        || boundary.chars().any(char::is_control)
    {
        return Err(invalid("invalid multipart boundary"));
    }
    let marker = format!("--{boundary}");
    let mut result = Vec::new();
    let mut start = None;
    let mut offset = 0;
    let mut closed = false;
    for line in body.split_inclusive(|byte| *byte == b'\n') {
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        let trimmed = trimmed.trim_ascii_end();
        if trimmed == marker.as_bytes() || trimmed == format!("{marker}--").as_bytes() {
            if let Some(start) = start {
                let mut end = offset;
                if end >= 2 && &body[end - 2..end] == b"\r\n" {
                    end -= 2;
                } else if end > 0 && body[end - 1] == b'\n' {
                    end -= 1;
                }
                if end < start {
                    return Err(invalid("empty malformed MIME part"));
                }
                result.push(&body[start..end]);
                if result.len() > MAX_PARTS {
                    return Err(invalid("too many MIME parts"));
                }
            }
            if trimmed.ends_with(b"--") && trimmed != marker.as_bytes() {
                closed = true;
                break;
            }
            start = Some(offset + line.len());
        }
        offset += line.len();
    }
    if !closed || result.is_empty() {
        return Err(invalid("incomplete multipart body"));
    }
    Ok(result)
}

impl<'a> Part<'a> {
    fn parse(raw: &'a [u8], depth: usize, count: &mut usize) -> Result<Self> {
        *count += 1;
        if depth > MAX_DEPTH || *count > MAX_PARTS {
            return Err(invalid("MIME nesting or part limit exceeded"));
        }
        let header_end = if raw.starts_with(b"\r\n") {
            2
        } else if raw.starts_with(b"\n") {
            1
        } else {
            raw.windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
                .map(|n| n + 4)
                .into_iter()
                .chain(
                    raw.windows(2)
                        .position(|bytes| bytes == b"\n\n")
                        .map(|n| n + 2),
                )
                .min()
                .ok_or_else(|| invalid("missing header/body separator"))?
        };
        if header_end > 64 * 1024 {
            return Err(invalid("MIME headers exceed 64 KiB"));
        }
        let (headers, _) = parsed(mailparse::parse_headers(&raw[..header_end]))?;
        for name in [
            "Content-Type",
            "Content-Transfer-Encoding",
            "Content-Disposition",
            "Content-ID",
            "From",
            "To",
            "Cc",
            "Subject",
            "Reply-To",
            "Date",
            "Message-ID",
            "In-Reply-To",
            "References",
        ] {
            if headers.get_all_headers(name).len() > 1 {
                return Err(invalid("duplicate MIME structural header"));
            }
        }
        for name in ["Content-Type", "Content-Disposition"] {
            if let Some(value) = headers.get_first_value(name) {
                check_parameters(&value)?;
            }
        }
        let ctype = mailparse::parse_content_type(
            &headers
                .get_first_value("Content-Type")
                .unwrap_or_else(|| "text/plain; charset=us-ascii".into()),
        );
        let body = &raw[header_end..];
        let mut children = Vec::new();
        if ctype.mimetype.starts_with("multipart/") {
            let encoding = headers
                .get_first_value("Content-Transfer-Encoding")
                .unwrap_or_else(|| "7bit".into())
                .to_ascii_lowercase();
            if !["7bit", "8bit", "binary"].contains(&encoding.as_str()) {
                return Err(invalid("encoded multipart containers are unsupported"));
            }
            let boundary = ctype
                .params
                .get("boundary")
                .ok_or_else(|| invalid("missing multipart boundary"))?;
            for raw in multipart_ranges(body, boundary)? {
                children.push(Self::parse(raw, depth + 1, count)?);
            }
        }
        Ok(Self {
            raw,
            headers,
            ctype,
            children,
        })
    }
    fn kind(&self) -> Kind {
        match self.ctype.mimetype.as_str() {
            "multipart/signed" => Kind::Signed,
            "multipart/encrypted" => Kind::Encrypted,
            _ => Kind::Plain,
        }
    }
    fn decoded(&self) -> Result<Vec<u8>> {
        let encoding = self
            .headers
            .get_first_value("Content-Transfer-Encoding")
            .unwrap_or_else(|| "7bit".into())
            .to_ascii_lowercase();
        if !["7bit", "8bit", "binary", "base64", "quoted-printable"].contains(&encoding.as_str()) {
            return Err(invalid("unsupported content transfer encoding"));
        }
        // parse_mail is only called for a leaf: recursive limits were enforced above.
        parsed(mailparse::parse_mail(self.raw)).and_then(|part| parsed(part.get_body_raw()))
    }
    fn protocol(&self, expected: &str) -> Result<()> {
        if self.children.len() != 2
            || !self
                .ctype
                .params
                .get("protocol")
                .is_some_and(|value| value.eq_ignore_ascii_case(expected))
        {
            return Err(invalid("invalid PGP/MIME protocol or part count"));
        }
        Ok(())
    }
    fn cipher(&self) -> Result<Vec<u8>> {
        self.protocol("application/pgp-encrypted")?;
        if self.children[0].ctype.mimetype != "application/pgp-encrypted"
            || self.children[1].ctype.mimetype != "application/octet-stream"
        {
            return Err(invalid("invalid encrypted MIME part types"));
        }
        if self.children[0].decoded()?.trim_ascii() != b"Version: 1" {
            return Err(invalid("unsupported PGP/MIME version"));
        }
        self.children[1].decoded()
    }
    fn verify(&self, gpg: &Gpg, expected: &str) -> Result<VerificationReport> {
        self.protocol("application/pgp-signature")?;
        if self.children[1].ctype.mimetype != "application/pgp-signature" {
            return Err(invalid("missing PGP/MIME signature part"));
        }
        let micalg = self
            .ctype
            .params
            .get("micalg")
            .ok_or_else(|| invalid("missing micalg"))?;
        let algorithms: Vec<_> = micalg
            .split(',')
            .map(|algorithm| algorithm.trim().to_ascii_lowercase())
            .collect();
        if algorithms.is_empty()
            || algorithms.len() > 32
            || algorithms.iter().any(|algorithm| {
                ![
                    "pgp-md5",
                    "pgp-sha1",
                    "pgp-ripemd160",
                    "pgp-sha224",
                    "pgp-sha256",
                    "pgp-sha384",
                    "pgp-sha512",
                    "pgp-sha3-256",
                    "pgp-sha3-512",
                ]
                .contains(&algorithm.as_str())
            })
        {
            return Err(invalid("invalid micalg"));
        }
        let canonical = canonical_crlf(self.children[0].raw);
        let signature = self.children[1].decoded()?;
        let mut report = gpg
            .verify_report(&canonical, Some(&signature), Some(expected))?
            .report;
        for signature in &report.signatures {
            let algorithm = match signature.hash_algorithm {
                Some(1) => "pgp-md5",
                Some(2) => "pgp-sha1",
                Some(3) => "pgp-ripemd160",
                Some(8) => "pgp-sha256",
                Some(9) => "pgp-sha384",
                Some(10) => "pgp-sha512",
                Some(11) => "pgp-sha224",
                Some(12) => "pgp-sha3-256",
                Some(14) => "pgp-sha3-512",
                Some(_) => return Err(invalid("unsupported signature digest in micalg")),
                None => continue,
            };
            if !algorithms.iter().any(|candidate| candidate == algorithm) {
                return Err(invalid(
                    "micalg does not match the signature hash algorithm",
                ));
            }
        }
        report.content_released = false;
        Ok(report)
    }
}

fn canonical_crlf(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\r' => {
                output.extend_from_slice(b"\r\n");
                if bytes.get(index + 1) == Some(&b'\n') {
                    index += 1;
                }
            }
            b'\n' => output.extend_from_slice(b"\r\n"),
            byte => output.push(byte),
        }
        index += 1;
    }
    output
}

fn random_token() -> String {
    let mut bytes = [0; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn boundary() -> String {
    format!("azrem_{}", random_token())
}
fn base64_lines(bytes: &[u8]) -> String {
    let encoded = STANDARD.encode(bytes);
    encoded
        .as_bytes()
        .chunks(76)
        .map(|line| format!("{}\r\n", std::str::from_utf8(line).unwrap()))
        .collect()
}
fn encoded_words(value: &str) -> String {
    let mut chunks = Vec::new();
    let mut chunk = String::new();
    for character in value.chars() {
        if chunk.len() + character.len_utf8() > 36 {
            chunks.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(&chunk)));
            chunk.clear();
        }
        chunk.push(character);
    }
    if !chunk.is_empty() {
        chunks.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(chunk)));
    }
    chunks.join("\r\n ")
}
fn header_value(value: &str) -> Result<()> {
    if value.len() > 2048 || value.chars().any(char::is_control) {
        Err(invalid("invalid or oversized message header"))
    } else {
        Ok(())
    }
}
fn addresses(value: &str, single: bool) -> Result<String> {
    header_value(value)?;
    let addresses = parsed(mailparse::addrparse(value))?;
    if addresses.is_empty() || addresses.len() > 32 || single && addresses.len() != 1 {
        return Err(invalid("invalid address count"));
    }
    let mut values = Vec::new();
    for address in addresses.iter() {
        let mailparse::MailAddr::Single(address) = address else {
            return Err(invalid("address groups are not supported"));
        };
        let addr = &address.addr;
        if !addr.is_ascii()
            || addr
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || "<>\",;".contains(c))
            || addr.split('@').count() != 2
            || addr.starts_with('@')
            || addr.ends_with('@')
        {
            return Err(invalid("ASCII mailbox address required"));
        }
        values.push(
            match address
                .display_name
                .as_deref()
                .filter(|name| !name.is_empty())
            {
                Some(name) => {
                    header_value(name)?;
                    format!("{} <{addr}>", encoded_words(name))
                }
                None => addr.clone(),
            },
        );
    }
    Ok(values.join(",\r\n "))
}
fn percent_filename(name: &str) -> Result<String> {
    if name.is_empty()
        || name.len() > 255
        || name.chars().any(char::is_control)
        || name.contains(['/', '\\'])
        || [".", ".."].contains(&name)
    {
        return Err(invalid("invalid attachment filename"));
    }
    Ok(name
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"._-".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect())
}

fn multipart(subtype: &str, parameters: &str, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let boundary = boundary();
    let mut result = Zeroizing::new(
        format!(
            "Content-Type: multipart/{subtype};\r\n boundary=\"{boundary}\"{parameters}\r\n\r\n"
        )
        .into_bytes(),
    );
    for part in parts {
        result.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        result.extend_from_slice(part);
        result.extend_from_slice(b"\r\n");
    }
    result.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    result
}

pub struct ComposeRequest<'a> {
    pub headers: &'a Headers,
    pub text: &'a str,
    pub attachments: &'a [Attachment],
    pub protection: Protection,
    pub recipients: &'a [String],
    pub signer: &'a str,
    pub password: Option<&'a str>,
}

pub fn compose(gpg: &Gpg, request: ComposeRequest<'_>) -> Result<Zeroizing<Vec<u8>>> {
    advanced::compose(gpg, request, &ComposeOptions::default())
}
pub fn compose_with_options(
    gpg: &Gpg,
    request: ComposeRequest<'_>,
    options: &ComposeOptions,
) -> Result<Zeroizing<Vec<u8>>> {
    advanced::compose(gpg, request, options)
}

pub fn read(
    gpg: &Gpg,
    raw: &[u8],
    action: ReadAction,
    expected: &str,
    password: Option<&str>,
) -> Result<View> {
    advanced::read(gpg, raw, action, expected, password)
}

pub fn respond(
    gpg: &Gpg,
    raw: &[u8],
    kind: RespondKind,
    identity: &str,
    expected: &str,
    password: Option<&str>,
) -> Result<ResponseDraft> {
    advanced::respond(gpg, raw, kind, identity, expected, password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openpgp::Profile;
    const PASSWORD: &str = "long MIME test passphrase";
    struct Fixture {
        directory: tempfile::TempDir,
        gpg: Gpg,
        fingerprint: String,
    }
    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let gpg = Gpg::new(directory.path().join("gpg")).unwrap();
            gpg.generate(
                "Alice",
                "alice@example.invalid",
                PASSWORD,
                Profile::Curve25519,
            )
            .unwrap();
            let fingerprint = gpg.keys().unwrap()[0].fingerprint.clone();
            Self {
                directory,
                gpg,
                fingerprint,
            }
        }
        fn compose(
            &self,
            protection: Protection,
            attachments: &[Attachment],
        ) -> Zeroizing<Vec<u8>> {
            compose(
                &self.gpg,
                ComposeRequest {
                    headers: &Headers {
                        from: "Aɣurzil <alice@example.invalid>".into(),
                        to: "Bob <bob@example.invalid>".into(),
                        subject: "Azul — isekkilen ɣ".into(),
                        ..Headers::default()
                    },
                    text: "Azul fell-awen\nFrom hello\nend  \n",
                    attachments,
                    protection,
                    recipients: std::slice::from_ref(&self.fingerprint),
                    signer: &self.fingerprint,
                    password: Some(PASSWORD),
                },
            )
            .unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::process::Command::new("gpgconf")
                .arg("--homedir")
                .arg(self.directory.path().join("gpg"))
                .args(["--kill", "gpg-agent"])
                .status();
        }
    }
    fn attachment() -> Attachment {
        Attachment {
            name: "rapport ɣ.bin".into(),
            media_type: "application/octet-stream".into(),
            data: Zeroizing::new(vec![0, 0xff, b'\r', b'\n', 0x80, 42]),
            content_id: None,
        }
    }

    #[test]
    #[ignore = "manual interoperability check requiring Python 3"]
    fn python_email_parser_interoperability() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let fixture = Fixture::new();
        let raw = fixture.compose(Protection::Sign, &[attachment()]);
        let script = "import sys,json,base64\nfrom email import policy\nfrom email.parser import BytesParser\nm=BytesParser(policy=policy.default).parsebytes(sys.stdin.buffer.read())\nparts=list(m.iter_parts()); content=parts[0]; attachments=list(content.iter_attachments())\nprint(json.dumps({'type':m.get_content_type(),'protocol':m.get_param('protocol'),'subject':str(m['Subject']),'filename':attachments[0].get_filename(),'data':base64.b64encode(attachments[0].get_payload(decode=True)).decode(),'signature_type':parts[1].get_content_type()}))";
        let mut child = Command::new("python3")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&raw).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(parsed["type"], "multipart/signed");
        assert_eq!(parsed["protocol"], "application/pgp-signature");
        assert_eq!(parsed["signature_type"], "application/pgp-signature");
        assert_eq!(parsed["subject"], "Azul — isekkilen ɣ");
        assert_eq!(parsed["filename"], "rapport ɣ.bin");
        assert_eq!(parsed["data"], STANDARD.encode(&attachment().data));
    }

    #[test]
    fn mime_unicode_headers_binary_attachments_and_plain_roundtrip() {
        let fixture = Fixture::new();
        let raw = fixture.compose(Protection::Plain, &[attachment()]);
        assert!(raw.iter().all(u8::is_ascii));
        let view = read(&fixture.gpg, &raw, ReadAction::Inspect, "", None).unwrap();
        assert_eq!(view.headers.subject, "Azul — isekkilen ɣ");
        assert!(view.headers.from.contains("Aɣurzil"));
        assert_eq!(
            view.text.unwrap().replace("\r\n", "\n"),
            "Azul fell-awen\nFrom hello\nend  \n"
        );
        assert_eq!(view.attachments[0].name, "rapport ɣ.bin");
        assert_eq!(
            STANDARD.decode(&view.attachments[0].data_base64).unwrap(),
            attachment().data.as_slice()
        );
        assert!(view.released && !view.verified);
    }

    #[test]
    fn mime_signed_bytes_tampering_missing_key_and_unprotected_subject() {
        let fixture = Fixture::new();
        let raw = fixture.compose(Protection::Sign, &[attachment()]);
        let inspected = read(&fixture.gpg, &raw, ReadAction::Inspect, "", None).unwrap();
        assert!(!inspected.released && inspected.attachments.is_empty());
        let checked = read(
            &fixture.gpg,
            &raw,
            ReadAction::Verify,
            &fixture.fingerprint,
            None,
        )
        .unwrap();
        assert!(checked.verified && checked.released && checked.attachments.len() == 1);
        let receiver = Gpg::new(fixture.directory.path().join("receiver")).unwrap();
        let missing = read(&receiver, &raw, ReadAction::Verify, "", None).unwrap();
        assert!(!missing.released && missing.text.is_none() && missing.attachments.is_empty());
        receiver
            .import(
                fixture
                    .gpg
                    .export_public(&fixture.fingerprint)
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        assert!(
            read(&receiver, &raw, ReadAction::Verify, "", None)
                .unwrap()
                .verified
        );
        let mut tampered = raw.to_vec();
        let marker = b"Content-Transfer-Encoding: base64";
        let offset = tampered
            .windows(marker.len())
            .position(|bytes| bytes == marker)
            .unwrap();
        tampered[offset + marker.len() - 6] = b'B';
        let rejected = read(&fixture.gpg, &tampered, ReadAction::Verify, "", None).unwrap();
        assert!(
            !rejected.verified
                && !rejected.released
                && rejected.text.is_none()
                && rejected.attachments.is_empty()
        );
        let changed_headers = String::from_utf8(raw.to_vec())
            .unwrap()
            .replacen("Subject:", "X-Original-Subject:", 1)
            .replacen(
                "MIME-Version:",
                "Subject: attacker supplied\r\nMIME-Version:",
                1,
            );
        let result = read(
            &fixture.gpg,
            changed_headers.as_bytes(),
            ReadAction::Verify,
            "",
            None,
        )
        .unwrap();
        assert!(result.verified);
        assert_eq!(result.headers.subject, "attacker supplied");
        let wrong = read(
            &fixture.gpg,
            &raw,
            ReadAction::Verify,
            &"F".repeat(40),
            None,
        )
        .unwrap();
        assert!(!wrong.released);
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(fixture.directory.path().join("receiver"))
            .args(["--kill", "gpg-agent"])
            .status();
    }

    #[test]
    fn mime_external_style_signatures_preserve_final_crlf_and_normalize_lf() {
        let fixture = Fixture::new();
        for final_crlf in ["", "\r\n"] {
            let entity = format!("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nAzul =C9=A3{final_crlf}");
            let signature = fixture
                .gpg
                .mime_signature(&fixture.fingerprint, entity.as_bytes(), Some(PASSWORD))
                .unwrap();
            let signature = String::from_utf8(signature.to_vec())
                .unwrap()
                .replace('\n', "\r\n");
            // Independent envelope construction: the delimiter owns precisely one CRLF.
            let message = format!("From: a@example.invalid\r\nContent-Type: multipart/signed; boundary=manual;\r\n protocol=\"application/pgp-signature\"; micalg=pgp-sha256\r\n\r\n--manual\r\n{entity}\r\n--manual\r\nContent-Type: application/pgp-signature\r\n\r\n{signature}\r\n--manual--\r\n");
            assert!(
                read(
                    &fixture.gpg,
                    message.as_bytes(),
                    ReadAction::Verify,
                    "",
                    None
                )
                .unwrap()
                .verified
            );
            assert!(
                read(
                    &fixture.gpg,
                    message.replace("\r\n", "\n").as_bytes(),
                    ReadAction::Verify,
                    "",
                    None
                )
                .unwrap()
                .verified
            );
            assert!(read(
                &fixture.gpg,
                message.replace("pgp-sha256", "pgp-sha512").as_bytes(),
                ReadAction::Verify,
                "",
                None
            )
            .is_err());
        }
    }

    #[test]
    fn mime_nested_and_combined_encryption_verification_gates_all_content() {
        let fixture = Fixture::new();
        let raw = fixture.compose(Protection::EncryptSign, &[attachment()]);
        let result = read(
            &fixture.gpg,
            &raw,
            ReadAction::DecryptVerify,
            &fixture.fingerprint,
            Some(PASSWORD),
        )
        .unwrap();
        assert!(
            result.verified
                && result.released
                && result.attachments.len() == 1
                && result.verification.unwrap().decryption_ok
        );
        let unsigned = fixture.compose(Protection::Encrypt, &[attachment()]);
        let refused = read(
            &fixture.gpg,
            &unsigned,
            ReadAction::DecryptVerify,
            "",
            Some(PASSWORD),
        )
        .unwrap();
        assert!(!refused.released && refused.text.is_none() && refused.attachments.is_empty());
        let plain = read(
            &fixture.gpg,
            &unsigned,
            ReadAction::Decrypt,
            "",
            Some(PASSWORD),
        )
        .unwrap();
        assert!(plain.released && !plain.verified);
        let entity = b"Content-Type: text/plain\r\n\r\nCombined method\r\n";
        let cipher = fixture
            .gpg
            .encrypt_with_options(
                std::slice::from_ref(&fixture.fingerprint),
                entity,
                Some(&fixture.fingerprint),
                Options::default(),
                Some(PASSWORD),
            )
            .unwrap();
        let combined = multipart(
            "encrypted",
            "; protocol=\"application/pgp-encrypted\"",
            &[
                b"Content-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n",
                format!(
                    "Content-Type: application/octet-stream\r\n\r\n{}",
                    String::from_utf8_lossy(&cipher)
                )
                .as_bytes(),
            ],
        );
        let verified = read(
            &fixture.gpg,
            &combined,
            ReadAction::DecryptVerify,
            "",
            Some(PASSWORD),
        )
        .unwrap();
        assert!(verified.verified && verified.released);
        assert!(verified.text.unwrap().contains("Combined method"));
        fixture
            .gpg
            .generate("Bob", "bob@example.invalid", PASSWORD, Profile::Curve25519)
            .unwrap();
        let bob = fixture
            .gpg
            .keys()
            .unwrap()
            .into_iter()
            .find(|key| key.fingerprint != fixture.fingerprint)
            .unwrap()
            .fingerprint;
        let inner = fixture.compose(Protection::Sign, &[]);
        let cipher = fixture
            .gpg
            .encrypt_with_options(
                std::slice::from_ref(&fixture.fingerprint),
                &inner,
                Some(&bob),
                Options::default(),
                Some(PASSWORD),
            )
            .unwrap();
        let double_signed = multipart(
            "encrypted",
            "; protocol=\"application/pgp-encrypted\"",
            &[
                b"Content-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n",
                format!(
                    "Content-Type: application/octet-stream\r\n\r\n{}",
                    String::from_utf8_lossy(&cipher)
                )
                .as_bytes(),
            ],
        );
        let rejected = read(
            &fixture.gpg,
            &double_signed,
            ReadAction::DecryptVerify,
            &fixture.fingerprint,
            Some(PASSWORD),
        )
        .unwrap();
        assert!(!rejected.released && !rejected.verified);
        assert_eq!(
            rejected.verification.unwrap().expected_signer_matches,
            Some(false)
        );
        let wrong_version = String::from_utf8(raw.to_vec())
            .unwrap()
            .replace("Version: 1", "Version: 2");
        assert!(read(
            &fixture.gpg,
            wrong_version.as_bytes(),
            ReadAction::Inspect,
            "",
            None
        )
        .is_err());
    }

    #[test]
    fn protected_headers_rich_mime_and_both_encryption_layouts_roundtrip() {
        let fixture = Fixture::new();
        let headers = Headers {
            from: "Alice <alice@example.invalid>".into(),
            to: "Bob <bob@example.invalid>".into(),
            cc: "Carol <carol@example.invalid>".into(),
            reply_to: "Reply <reply@example.invalid>".into(),
            subject: "Secret ɣ subject".into(),
            message_id: "<origin@azrem.invalid>".into(),
            references: "<previous@azrem.invalid>".into(),
            ..Headers::default()
        };
        let image = Attachment {
            name: "logo.png".into(),
            media_type: "image/png".into(),
            content_id: Some("logo@azrem".into()),
            data: Zeroizing::new(vec![0, 255, 42]),
        };
        for layout in [EncryptionLayout::Nested, EncryptionLayout::Combined] {
            let options = ComposeOptions {
                protected_headers: HeaderProtection::Rfc9788,
                encryption_layout: layout,
                html: Some("<p>Azul<img src=\"cid:logo@azrem\"></p>".into()),
                ..ComposeOptions::default()
            };
            let raw = compose_with_options(
                &fixture.gpg,
                ComposeRequest {
                    headers: &headers,
                    text: "Azul plain",
                    attachments: std::slice::from_ref(&image),
                    protection: Protection::EncryptSign,
                    recipients: std::slice::from_ref(&fixture.fingerprint),
                    signer: &fixture.fingerprint,
                    password: Some(PASSWORD),
                },
                &options,
            )
            .unwrap();
            let inspected = read(&fixture.gpg, &raw, ReadAction::Inspect, "", None).unwrap();
            assert_eq!(inspected.headers.subject, "[...]");
            assert!(inspected.protected_headers.is_none());
            let clear = read(
                &fixture.gpg,
                &raw,
                ReadAction::DecryptVerify,
                &fixture.fingerprint,
                Some(PASSWORD),
            )
            .unwrap();
            assert!(clear.verified && clear.released && clear.encrypted);
            let protected = clear.protected_headers.as_ref().unwrap();
            assert!(protected.authenticated && !protected.sender_mismatch);
            assert_eq!(protected.headers.subject, headers.subject);
            assert!(protected.outer_tampering.is_empty());
            assert_eq!(clear.text.as_deref(), Some("Azul plain"));
            assert!(clear
                .html_source
                .as_ref()
                .unwrap()
                .contains("cid:logo@azrem"));
            assert_eq!(
                clear.attachments[0].content_id.as_deref(),
                Some("logo@azrem")
            );
            let unverified =
                read(&fixture.gpg, &raw, ReadAction::Decrypt, "", Some(PASSWORD)).unwrap();
            assert!(
                unverified.released
                    && !unverified.verified
                    && !unverified.protected_headers.unwrap().authenticated
            );
            let reply = respond(
                &fixture.gpg,
                &raw,
                RespondKind::ReplyAll,
                "bob@example.invalid",
                &fixture.fingerprint,
                Some(PASSWORD),
            )
            .unwrap();
            assert_eq!(reply.headers.subject, "Re: Secret ɣ subject");
            assert_eq!(
                reply.headers.to,
                "reply@example.invalid, carol@example.invalid"
            );
            assert_eq!(reply.headers.in_reply_to, "<origin@azrem.invalid>");
            assert!(reply.options.require_encryption);
            assert!(reply.attachments.is_empty());
            assert!(compose_with_options(
                &fixture.gpg,
                ComposeRequest {
                    headers: &reply.headers,
                    text: &reply.text,
                    attachments: &[],
                    protection: Protection::Plain,
                    recipients: &[],
                    signer: "",
                    password: None
                },
                &reply.options
            )
            .is_err());
            let tampered = String::from_utf8(raw.to_vec())
                .unwrap()
                .replacen(
                    "From: =?UTF-8?B?QWxpY2U=?= <alice@example.invalid>",
                    "From: Eve <eve@example.invalid>",
                    1,
                )
                .replacen("Subject: [...]", "Subject: attacker", 1);
            let checked = read(
                &fixture.gpg,
                tampered.as_bytes(),
                ReadAction::DecryptVerify,
                &fixture.fingerprint,
                Some(PASSWORD),
            )
            .unwrap();
            assert!(checked.verified);
            let protected = checked.protected_headers.unwrap();
            assert!(protected.sender_mismatch);
            assert!(protected
                .outer_tampering
                .iter()
                .any(|name| name.eq_ignore_ascii_case("Subject")));
            assert!(respond(
                &fixture.gpg,
                tampered.as_bytes(),
                RespondKind::Reply,
                "bob@example.invalid",
                &fixture.fingerprint,
                Some(PASSWORD)
            )
            .is_err());
        }
    }

    #[test]
    fn legacy_subject_only_headers_and_forged_unprotected_markers_are_distinct() {
        let fixture = Fixture::new();
        let entity=b"Subject: Private subject\r\nContent-Type: multipart/mixed; boundary=legacy; protected-headers=\"v1\"\r\n\r\n--legacy\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nprivate body\r\n--legacy--\r\n";
        let signature = fixture
            .gpg
            .mime_signature(&fixture.fingerprint, entity, Some(PASSWORD))
            .unwrap();
        let signature_part = format!(
            "Content-Type: application/pgp-signature\r\n\r\n{}",
            String::from_utf8_lossy(&signature)
        );
        let signed = multipart(
            "signed",
            "; protocol=\"application/pgp-signature\"; micalg=\"pgp-sha256, pgp-sha512\"",
            &[entity, signature_part.as_bytes()],
        );
        let mut raw=b"From: Alice <alice@example.invalid>\r\nTo: bob@example.invalid\r\nSubject: public\r\n".to_vec();
        raw.extend_from_slice(&signed);
        let view = read(
            &fixture.gpg,
            &raw,
            ReadAction::Verify,
            &fixture.fingerprint,
            None,
        )
        .unwrap();
        assert!(view.verified);
        let headers = view.protected_headers.unwrap();
        assert_eq!(headers.headers.subject, "Private subject");
        assert!(!headers.sender_mismatch && headers.fields == ["Subject"]);
        let plain = read(&fixture.gpg, entity, ReadAction::Inspect, "", None).unwrap();
        assert!(plain.protected_headers.is_none() && !plain.verified);
        let tampered = String::from_utf8(raw)
            .unwrap()
            .replace("Private subject", "Forged subject");
        let view = read(
            &fixture.gpg,
            tampered.as_bytes(),
            ReadAction::Verify,
            &fixture.fingerprint,
            None,
        )
        .unwrap();
        assert!(!view.released && view.protected_headers.is_none() && view.text.is_none());
    }

    #[test]
    fn signed_over_encrypted_and_attached_original_forwarding_are_supported() {
        let fixture = Fixture::new();
        let encrypted = fixture.compose(Protection::EncryptSign, &[attachment()]);
        let signature = fixture
            .gpg
            .mime_signature(&fixture.fingerprint, &encrypted, Some(PASSWORD))
            .unwrap();
        let signature_part = format!(
            "Content-Type: application/pgp-signature\r\n\r\n{}",
            String::from_utf8_lossy(&signature)
        );
        let signed = multipart(
            "signed",
            "; protocol=\"application/pgp-signature\"; micalg=pgp-sha256",
            &[&encrypted, signature_part.as_bytes()],
        );
        let view = read(&fixture.gpg, &signed, ReadAction::Inspect, "", None).unwrap();
        assert!(view.kind == Kind::Encrypted && !view.released);
        let verified = read(
            &fixture.gpg,
            &signed,
            ReadAction::DecryptVerify,
            &fixture.fingerprint,
            Some(PASSWORD),
        )
        .unwrap();
        assert!(verified.verified && verified.verification.unwrap().signatures.len() == 2);
        let forwarded = respond(
            &fixture.gpg,
            &encrypted,
            RespondKind::ForwardAttachment,
            "bob@example.invalid",
            &fixture.fingerprint,
            Some(PASSWORD),
        )
        .unwrap();
        assert_eq!(forwarded.attachments[0].media_type, "message/rfc822");
        assert_eq!(
            STANDARD
                .decode(&forwarded.attachments[0].data_base64)
                .unwrap(),
            encrypted.as_slice()
        );
        assert!(forwarded.options.require_encryption && forwarded.headers.to.is_empty());
        let inline = respond(
            &fixture.gpg,
            &encrypted,
            RespondKind::ForwardInline,
            "bob@example.invalid",
            &fixture.fingerprint,
            Some(PASSWORD),
        )
        .unwrap();
        assert!(
            inline
                .text
                .contains("original signature is not transferred")
                && inline.attachments.len() == 1
        );
    }

    #[test]
    fn alternative_related_flowed_and_rfc822_parts_keep_their_roles() {
        let fixture = Fixture::new();
        let raw=b"From: alice@example.invalid\r\nTo: bob@example.invalid\r\nContent-Type: multipart/related; boundary=related; start=\"<root>\"\r\n\r\n--related\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\nContent-Transfer-Encoding: base64\r\n\r\nAP8q\r\n--related\r\nContent-Type: multipart/alternative; boundary=alt\r\nContent-ID: <root>\r\n\r\n--alt\r\nContent-Type: text/plain\r\n\r\nold representation\r\n--alt\r\nContent-Type: text/plain; format=flowed; delsp=yes\r\n\r\nflowed  \r\nline\r\n--alt\r\nContent-Type: text/html\r\n\r\n<p>html<img src=\"cid:logo\"></p>\r\n--alt--\r\n--related--\r\n";
        let view = read(&fixture.gpg, raw, ReadAction::Inspect, "", None).unwrap();
        assert_eq!(view.text.as_deref(), Some("flowed line\n"));
        assert!(view.html_source.unwrap().contains("cid:logo"));
        assert_eq!(view.attachments.len(), 1);
        assert_eq!(view.attachments[0].content_id.as_deref(), Some("logo"));
        let nested=b"Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=original.eml\r\nContent-Transfer-Encoding: base64\r\n\r\nRnJvbTogYUBleGFtcGxlLmludmFsaWQNCg0Kb3JpZ2luYWw=";
        let view = read(&fixture.gpg, nested, ReadAction::Inspect, "", None).unwrap();
        assert!(view.text.is_none());
        assert_eq!(view.attachments[0].name, "original.eml");
        assert_eq!(
            STANDARD.decode(&view.attachments[0].data_base64).unwrap(),
            b"From: a@example.invalid\r\n\r\noriginal"
        );
    }

    #[test]
    fn mime_structure_limits_header_injection_and_html_source() {
        let fixture = Fixture::new();
        let html =
            b"Content-Type: text/html; charset=utf-8\n\n<script>alert(1)</script>\r\n\r\nbody";
        let view = read(&fixture.gpg, html, ReadAction::Inspect, "", None).unwrap();
        assert!(view.html_source.unwrap().contains("<script>"));
        assert!(view.text.is_none());
        for raw in [b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nunclosed".as_slice(), b"Content-Type: text/plain\r\nContent-Type: text/html\r\n\r\nambiguous"] { assert!(read(&fixture.gpg, raw, ReadAction::Inspect, "", None).is_err()); }
        let mut nested = Zeroizing::new(b"Content-Type: text/plain\r\n\r\ntext".to_vec());
        for _ in 0..18 {
            nested = multipart("mixed", "", &[&nested]);
        }
        assert!(read(&fixture.gpg, &nested, ReadAction::Inspect, "", None).is_err());
        let headers = Headers {
            from: "a@example.invalid".into(),
            to: "b@example.invalid".into(),
            subject: "hello\r\nBcc: stolen@example.invalid".into(),
            ..Headers::default()
        };
        assert!(compose(
            &fixture.gpg,
            ComposeRequest {
                headers: &headers,
                text: "text",
                attachments: &[],
                protection: Protection::Plain,
                recipients: &[],
                signer: "",
                password: None
            }
        )
        .is_err());
        let unsafe_attachment = Attachment {
            name: "../escape".into(),
            media_type: "text/plain".into(),
            data: Zeroizing::new(Vec::new()),
            content_id: None,
        };
        let mut headers = headers;
        headers.subject = "safe".into();
        assert!(compose(
            &fixture.gpg,
            ComposeRequest {
                headers: &headers,
                text: "text",
                attachments: &[unsafe_attachment],
                protection: Protection::Plain,
                recipients: &[],
                signer: "",
                password: None
            }
        )
        .is_err());
    }
}
