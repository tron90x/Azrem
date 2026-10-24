use super::{details, Certificate, Gpg, ImportReport};
use crate::{Error, Result};
use reqwest::{
    blocking::{Client, Response},
    redirect::Policy,
    Url,
};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    io::Read,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_INDEX: usize = 1024 * 1024;
const MAX_KEY: usize = 4 * 1024 * 1024;
const MAX_RESULTS: usize = 100;

pub struct Keyserver {
    base: Url,
    client: Client,
}

#[derive(Debug, Serialize)]
pub struct RemoteKey {
    pub reference: String,
    pub algorithm: Option<u32>,
    pub bits: Option<u32>,
    pub created_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub revoked: bool,
    pub expired: bool,
    pub uids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct KeyserverSearch {
    pub server: String,
    pub keys: Vec<RemoteKey>,
    pub truncated: bool,
}

#[derive(Serialize)]
pub struct KeyserverItem {
    pub fingerprint: String,
    pub success: bool,
    pub import_report: Option<ImportReport>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct KeyserverBatchReport {
    pub server: String,
    pub operation: String,
    pub items: Vec<KeyserverItem>,
}

fn invalid(message: &str) -> Error {
    Error::Invalid(message.into())
}
fn network(error: reqwest::Error) -> Error {
    Error::Network(error.without_url().to_string())
}

fn reference(value: &str) -> Result<String> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if ![16, 40, 64].contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("a full fingerprint or 16-digit key ID is required"));
    }
    Ok(value.to_ascii_uppercase())
}

fn decode(value: &str) -> Result<String> {
    let mut bytes = Vec::new();
    let mut iter = value.bytes();
    while let Some(byte) = iter.next() {
        if byte == b'%' {
            let hi = iter.next().and_then(|v| (v as char).to_digit(16));
            let lo = iter.next().and_then(|v| (v as char).to_digit(16));
            match (hi, lo) {
                (Some(hi), Some(lo)) => bytes.push((hi * 16 + lo) as u8),
                _ => return Err(invalid("invalid HKP percent encoding")),
            }
        } else {
            bytes.push(byte);
        }
    }
    String::from_utf8(bytes).map_err(|_| invalid("keyserver index is not UTF-8"))
}

fn parse_index(server: String, text: &str) -> Result<KeyserverSearch> {
    let mut keys: Vec<RemoteKey> = Vec::new();
    let mut declared = None;
    let mut total = 0;
    let mut seen = BTreeSet::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        let fields: Vec<_> = line.split(':').collect();
        let field = |index| fields.get(index).copied().unwrap_or("");
        match field(0) {
            "info" => {
                if declared.is_some() || field(1) != "1" {
                    return Err(invalid("unsupported HKP index format"));
                }
                declared = Some(
                    field(2)
                        .parse::<usize>()
                        .map_err(|_| invalid("invalid HKP index count"))?,
                );
            }
            "pub" => {
                let id = reference(field(1))?;
                total += 1;
                if total <= MAX_RESULTS {
                    if !seen.insert(id.clone()) {
                        return Err(invalid("duplicate keyserver reference"));
                    }
                    keys.push(RemoteKey {
                        reference: id,
                        algorithm: field(2).parse().ok(),
                        bits: field(3).parse().ok(),
                        created_at: field(4).parse().ok(),
                        expires_at: field(5).parse().ok(),
                        revoked: field(6).contains('r'),
                        expired: field(6).contains('e'),
                        uids: Vec::new(),
                    });
                }
            }
            "uid" if total <= MAX_RESULTS => {
                let key = keys
                    .last_mut()
                    .ok_or_else(|| invalid("HKP UID without a key"))?;
                if key.uids.len() >= 128 || field(1).len() > 8192 {
                    return Err(invalid("keyserver UID limit exceeded"));
                }
                key.uids.push(decode(field(1))?);
            }
            "uid" => {}
            _ => return Err(invalid("invalid machine-readable HKP index")),
        }
    }
    let declared = declared.ok_or_else(|| invalid("missing HKP index header"))?;
    Ok(KeyserverSearch {
        server,
        keys,
        truncated: total > MAX_RESULTS || declared > total,
    })
}

impl Keyserver {
    pub fn new(server: &str) -> Result<Self> {
        if server.len() > 2048 || server.chars().any(char::is_control) {
            return Err(invalid("invalid keyserver URL"));
        }
        let (scheme, rest) = server
            .split_once("://")
            .ok_or_else(|| invalid("invalid keyserver URL"))?;
        let server = if scheme.eq_ignore_ascii_case("hkps") {
            format!("https://{rest}")
        } else if scheme.eq_ignore_ascii_case("hkp") {
            let port = Url::parse(server)
                .map_err(|_| invalid("invalid keyserver URL"))?
                .port()
                .unwrap_or(11371);
            let mut url = Url::parse(&format!("http://{rest}"))
                .map_err(|_| invalid("invalid keyserver URL"))?;
            url.set_port(Some(port))
                .map_err(|_| invalid("invalid HKP port"))?;
            url.to_string()
        } else {
            server.to_owned()
        };
        let base = Url::parse(&server).map_err(|_| invalid("invalid keyserver URL"))?;
        if !["https", "http"].contains(&base.scheme())
            || base.host_str().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || base.path() != "/"
        {
            return Err(invalid(
                "use an HTTP(S)/HKP(S) server origin without credentials, path, query or fragment",
            ));
        }
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .user_agent("Azrem keyserver client")
            .build()
            .map_err(network)?;
        Ok(Self { base, client })
    }

    fn endpoint(&self, path: &str) -> Url {
        self.base.join(path).expect("fixed absolute HKP endpoint")
    }

    fn read(response: Response, limit: usize) -> Result<Vec<u8>> {
        if !response.status().is_success() {
            return Err(Error::Network(format!(
                "HTTP {}",
                response.status().as_u16()
            )));
        }
        if response.content_length().is_some_and(|n| n > limit as u64) {
            return Err(Error::TooLarge);
        }
        let mut data = Vec::new();
        response.take((limit + 1) as u64).read_to_end(&mut data)?;
        if data.len() > limit {
            return Err(Error::TooLarge);
        }
        Ok(data)
    }

    pub fn search(&self, query: &str) -> Result<KeyserverSearch> {
        let query = query.trim();
        if query.chars().count() < 3 || query.len() > 254 || query.chars().any(char::is_control) {
            return Err(invalid(
                "search needs at least 3 characters and at most 254 bytes without control characters",
            ));
        }
        let response = self
            .client
            .get(self.endpoint("/pks/lookup"))
            .query(&[
                ("op", "index"),
                ("options", "mr"),
                ("fingerprint", "on"),
                ("search", query),
            ])
            .send()
            .map_err(network)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(KeyserverSearch {
                server: self.base.to_string(),
                keys: Vec::new(),
                truncated: false,
            });
        }
        let bytes = Self::read(response, MAX_INDEX)?;
        parse_index(
            self.base.to_string(),
            std::str::from_utf8(&bytes).map_err(|_| invalid("keyserver index is not UTF-8"))?,
        )
    }

    fn download(&self, gpg: &Gpg, requested: &str) -> Result<(Certificate, Vec<u8>)> {
        let requested = reference(requested)?;
        let response = self
            .client
            .get(self.endpoint("/pks/lookup"))
            .query(&[
                ("op", "get"),
                ("options", "mr"),
                ("search", &format!("0x{requested}")),
            ])
            .send()
            .map_err(network)?;
        let data = Self::read(response, MAX_KEY)?;
        let output = gpg.execute(
            &[
                "--with-colons",
                "--fixed-list-mode",
                "--import-options",
                "show-only",
                "--dry-run",
                "--import",
            ],
            &data,
            None,
        )?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        let listing = String::from_utf8_lossy(&output.data);
        if listing
            .lines()
            .any(|line| line.starts_with("sec:") || line.starts_with("ssb:"))
        {
            return Err(invalid("keyservers may only supply public certificates"));
        }
        let mut certificates = details::parse(
            &listing,
            "",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        );
        if certificates.len() != 1 {
            return Err(invalid(
                "keyserver must return exactly one public certificate",
            ));
        }
        let certificate = certificates.remove(0);
        if !(certificate
            .primary
            .fingerprint
            .eq_ignore_ascii_case(&requested)
            || (requested.len() == 16
                && certificate.primary.key_id.eq_ignore_ascii_case(&requested)))
        {
            return Err(invalid(
                "downloaded primary fingerprint does not match the requested key",
            ));
        }
        Ok((certificate, data))
    }

    pub fn preview(&self, gpg: &Gpg, requested: &str) -> Result<Certificate> {
        self.download(gpg, requested)
            .map(|(certificate, _)| certificate)
    }

    pub fn import(&self, gpg: &Gpg, fingerprint: &str) -> Result<ImportReport> {
        super::validate_fingerprint(fingerprint)?;
        let (_, data) = self.download(gpg, fingerprint)?;
        gpg.import_with_password(&data, None)
    }

    pub fn batch(
        &self,
        gpg: &Gpg,
        fingerprints: &[String],
        publish: bool,
    ) -> Result<KeyserverBatchReport> {
        if fingerprints.is_empty() || fingerprints.len() > 20 {
            return Err(invalid(
                "select between 1 and 20 local primary certificates",
            ));
        }
        let certificates = gpg.certificates()?;
        let mut targets = BTreeSet::new();
        for fingerprint in fingerprints {
            super::validate_fingerprint(fingerprint)?;
            let certificate = certificates
                .iter()
                .find(|c| c.primary.fingerprint.eq_ignore_ascii_case(fingerprint))
                .ok_or_else(|| invalid("local primary certificate not found"))?;
            targets.insert(certificate.primary.fingerprint.clone());
        }
        let mut items = Vec::new();
        for fingerprint in targets {
            let result = if publish {
                gpg.export_public(&fingerprint).and_then(|public| {
                    let response = self
                        .client
                        .post(self.endpoint("/pks/add"))
                        .form(&[("keytext", public)])
                        .send()
                        .map_err(network)?;
                    Self::read(response, 64 * 1024).map(|_| None)
                })
            } else {
                self.import(gpg, &fingerprint).map(Some)
            };
            items.push(match result {
                Ok(import_report) => KeyserverItem {
                    fingerprint,
                    success: true,
                    import_report,
                    error: None,
                },
                Err(error) => KeyserverItem {
                    fingerprint,
                    success: false,
                    import_report: None,
                    error: Some(error.to_string()),
                },
            });
        }
        Ok(KeyserverBatchReport {
            server: self.base.to_string(),
            operation: if publish { "publish" } else { "refresh" }.into(),
            items,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openpgp::{Profile, SecretExport};
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    #[ignore = "manual read-only HTTPS check against a public server"]
    fn public_https_index_and_preview() {
        let directory = tempfile::tempdir().unwrap();
        let gpg = Gpg::new(directory.path().join("gpg")).unwrap();
        let server = Keyserver::new("https://keyserver.ubuntu.com").unwrap();
        let fingerprint = "F6ECB3762474EDA9D21B7022871920D1991BC93C";
        let found = server.search(fingerprint).unwrap();
        assert!(found.keys.iter().any(|key| key.reference == fingerprint));
        assert_eq!(
            server
                .preview(&gpg, fingerprint)
                .unwrap()
                .primary
                .fingerprint,
            fingerprint
        );
        assert!(gpg.keys().unwrap().is_empty());
    }

    fn reply(status: u16, body: Vec<u8>) -> (Keyserver, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Keyserver::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        listener.set_nonblocking(true).unwrap();
        let worker = thread::spawn(move || {
            let start = std::time::Instant::now();
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && start.elapsed() < Duration::from_secs(10) =>
                    {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => panic!("test server accept: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut headers = String::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                headers.push_str(&line);
            }
            let length = headers
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            let mut posted = vec![0; length];
            reader.read_exact(&mut posted).unwrap();
            write!(
                stream,
                "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            let _ = stream.write_all(&body);
            format!("{headers}\n{}", String::from_utf8_lossy(&posted))
        });
        (server, worker)
    }

    #[test]
    fn hkp_index_validation_decoding_and_bounded_results() {
        let parsed = parse_index("https://example.invalid/".into(), "info:1:1\npub:0123456789ABCDEF:22:255:100:200:re\nuid:A%C9%A3urzil%20%3Ctest%2Btag%40example.invalid%3E:100::\n").unwrap();
        assert_eq!(parsed.keys[0].uids[0], "Aɣurzil <test+tag@example.invalid>");
        assert!(parsed.keys[0].revoked && parsed.keys[0].expired);
        for text in [
            "<html>error</html>",
            "info:2:0",
            "info:1:1\npub:ABCD:1:1:::f",
            "info:1:1\nuid:orphan",
            "info:1:1\npub:0123456789ABCDEF:1:1:::\nuid:%ZZ",
        ] {
            assert!(parse_index(String::new(), text).is_err());
        }
        let text = format!(
            "info:1:101\n{}",
            (0..101)
                .map(|i| format!("pub:{i:040X}:22:255:100::\nuid:Key%20{i}\n"))
                .collect::<String>()
        );
        let parsed = parse_index(String::new(), &text).unwrap();
        assert_eq!(parsed.keys.len(), 100);
        assert!(parsed.truncated);
        for url in [
            "file:///tmp/keys",
            "https://user:password@example.invalid",
            "https://example.invalid/path",
            "https://example.invalid/?query=1",
            "https://example.invalid/#fragment",
        ] {
            assert!(Keyserver::new(url).is_err());
        }
        assert_eq!(
            Keyserver::new("hkp://example.invalid")
                .unwrap()
                .base
                .as_str(),
            "http://example.invalid:11371/"
        );
        assert_eq!(
            Keyserver::new("hkps://example.invalid")
                .unwrap()
                .base
                .as_str(),
            "https://example.invalid/"
        );
        assert_eq!(
            Keyserver::new("HKP://example.invalid:80")
                .unwrap()
                .base
                .as_str(),
            "http://example.invalid/"
        );
    }

    #[test]
    fn local_hkp_search_preview_import_refresh_and_publication() {
        let directory = tempfile::tempdir().unwrap();
        let source = Gpg::new(directory.path().join("source")).unwrap();
        let target = Gpg::new(directory.path().join("target")).unwrap();
        let password = "long keyserver test passphrase";
        source
            .generate(
                "Alice",
                "alice@example.invalid",
                password,
                Profile::Curve25519,
            )
            .unwrap();
        let fingerprint = source.keys().unwrap()[0].fingerprint.clone();
        let public = source.export_public(&fingerprint).unwrap().into_bytes();
        let (server, worker) = reply(
            200,
            format!(
                "info:1:1\npub:{}:22:255:100::\nuid:Alice%20%3Calice%40example.invalid%3E\n",
                &fingerprint[24..]
            )
            .into_bytes(),
        );
        let result = server.search("alice+tag@example.invalid").unwrap();
        assert_eq!(result.keys.len(), 1);
        assert!(worker
            .join()
            .unwrap()
            .contains("search=alice%2Btag%40example.invalid"));
        let (server, worker) = reply(200, public.clone());
        let preview = server.preview(&target, &fingerprint[24..]).unwrap();
        assert_eq!(preview.primary.fingerprint, fingerprint);
        assert!(target.keys().unwrap().is_empty());
        worker.join().unwrap();
        let (server, worker) = reply(200, public.clone());
        assert_eq!(server.import(&target, &fingerprint).unwrap().imported, 1);
        worker.join().unwrap();
        target
            .set_owner_trust(
                std::slice::from_ref(&fingerprint),
                super::super::OwnerTrust::Marginal,
            )
            .unwrap();
        source
            .manage_key(
                &fingerprint,
                super::super::ManagementAction::AddUid {
                    name: "Alice Work".into(),
                    email: "work@example.invalid".into(),
                    comment: String::new(),
                },
                Some(password),
                None,
            )
            .unwrap();
        let updated = source.export_public(&fingerprint).unwrap().into_bytes();
        let (server, worker) = reply(200, updated);
        let report = server
            .batch(&target, std::slice::from_ref(&fingerprint), false)
            .unwrap();
        assert!(report.items[0].success);
        assert_eq!(
            report.items[0].import_report.as_ref().unwrap().new_user_ids,
            1
        );
        worker.join().unwrap();
        assert_eq!(target.key_details(&fingerprint).unwrap().owner_trust, "m");
        let (server, worker) = reply(200, b"accepted".to_vec());
        assert!(
            server
                .batch(&target, std::slice::from_ref(&fingerprint), true)
                .unwrap()
                .items[0]
                .success
        );
        let request = worker.join().unwrap();
        assert!(request.starts_with("POST /pks/add "));
        let body = request.split_once("\n\n").unwrap().1;
        let parsed = Url::parse(&format!("http://test.invalid/?{body}")).unwrap();
        let keytext = parsed
            .query_pairs()
            .find(|(key, _)| key == "keytext")
            .unwrap()
            .1
            .into_owned();
        assert!(keytext.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        assert!(!keytext.contains("PRIVATE KEY"));
        let (server, worker) = reply(200, public.clone());
        assert!(server.import(&target, &"F".repeat(40)).is_err());
        worker.join().unwrap();
        assert_eq!(target.keys().unwrap().len(), 1);
        let private = source
            .export_key(&fingerprint, true, SecretExport::Full, true, Some(password))
            .unwrap();
        let (server, worker) = reply(200, private.to_vec());
        assert!(server.import(&target, &fingerprint).is_err());
        worker.join().unwrap();
        assert!(!target.keys().unwrap()[0].secret);
        target
            .import_with_password(&private, Some(password))
            .unwrap();
        source
            .manage_key(
                &fingerprint,
                super::super::ManagementAction::RevokeKey {
                    reason: 3,
                    description: "Retired".into(),
                    confirmed: true,
                },
                Some(password),
                None,
            )
            .unwrap();
        let (server, worker) = reply(
            200,
            source.export_public(&fingerprint).unwrap().into_bytes(),
        );
        let report = server
            .batch(&target, std::slice::from_ref(&fingerprint), false)
            .unwrap();
        assert!(report.items[0].success);
        let imported = report.items[0].import_report.as_ref().unwrap();
        assert!(imported.new_signatures + imported.new_revocations > 0);
        worker.join().unwrap();
        let local = &target.keys().unwrap()[0];
        assert!(local.secret && local.revoked && !local.encrypt);
        assert_eq!(local.owner_trust, "m");
        let (server, worker) = reply(503, Vec::new());
        let report = server
            .batch(&target, std::slice::from_ref(&fingerprint), false)
            .unwrap();
        assert!(!report.items[0].success);
        assert!(report.items[0].error.as_deref().unwrap().contains("503"));
        worker.join().unwrap();
        let (server, worker) = reply(404, Vec::new());
        assert!(server
            .search("absent@example.invalid")
            .unwrap()
            .keys
            .is_empty());
        worker.join().unwrap();
        let (server, worker) = reply(302, b"redirect".to_vec());
        assert!(server.search("alice@example.invalid").is_err());
        worker.join().unwrap();
        let (server, worker) = reply(200, vec![b'x'; MAX_INDEX + 1]);
        assert!(matches!(
            server.search("alice@example.invalid"),
            Err(Error::TooLarge)
        ));
        worker.join().unwrap();
        for home in ["source", "target"] {
            let _ = std::process::Command::new("gpgconf")
                .arg("--homedir")
                .arg(directory.path().join(home))
                .args(["--kill", "gpg-agent"])
                .status();
        }
    }
}
