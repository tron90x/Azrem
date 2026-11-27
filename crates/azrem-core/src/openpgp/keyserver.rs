use super::{details, Certificate, Gpg, ImportReport};
use crate::{Error, Result};
use reqwest::{
    blocking::{Client, Response},
    redirect::Policy,
    Url,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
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

#[derive(Debug, Serialize)]
pub struct WkdPreview {
    pub email: String,
    pub method: String,
    pub url: String,
    pub certificate: Certificate,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct VksAddressStatus {
    pub address: String,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct VksUploadReport {
    pub server: String,
    pub fingerprint: String,
    pub token: String,
    pub statuses: Vec<VksAddressStatus>,
}

#[derive(Debug, Serialize)]
pub struct VksVerifyReport {
    pub server: String,
    pub fingerprint: String,
    pub statuses: Vec<VksAddressStatus>,
}

#[derive(Deserialize)]
struct VksUploadResponse {
    key_fpr: String,
    token: String,
    #[serde(default)]
    status: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct VksVerifyResponse {
    key_fpr: String,
    #[serde(default)]
    status: BTreeMap<String, String>,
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

fn inspect_public_certificate(gpg: &Gpg, data: &[u8]) -> Result<Certificate> {
    let output = gpg.execute(
        &[
            "--with-colons",
            "--fixed-list-mode",
            "--import-options",
            "show-only",
            "--dry-run",
            "--import",
        ],
        data,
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
    Ok(certificates.remove(0))
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn zbase32_encode(bytes: &[u8; 20]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::with_capacity(32);
    let mut buffer: u16 = 0;
    let mut bits: u8 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1F) as usize] as char);
        }
    }
    out
}

pub fn wkd_hash(local_part: &str) -> String {
    zbase32_encode(&sha1_digest(local_part.to_lowercase().as_bytes()))
}

fn parse_wkd_email(email: &str) -> Result<(String, String)> {
    let email = email.trim();
    if email.len() < 3
        || email.len() > 254
        || email.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid("a valid email address is required for WKD lookup"));
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err(invalid("a valid email address is required for WKD lookup"));
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(invalid("a valid email address is required for WKD lookup"));
    }
    Ok((local.to_owned(), domain.to_ascii_lowercase()))
}

fn http_client(user_agent: &str) -> Result<Client> {
    Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        .user_agent(user_agent)
        .build()
        .map_err(network)
}

pub struct WkdClient {
    client: Client,
    #[cfg(test)]
    test_endpoints: Option<(Url, Url)>,
}

impl WkdClient {
    pub fn new() -> Result<Self> {
        Ok(Self {
            client: http_client("Azrem WKD client")?,
            #[cfg(test)]
            test_endpoints: None,
        })
    }

    fn candidate_urls(&self, local: &str, domain: &str) -> Result<[(&'static str, Url); 2]> {
        let hash = wkd_hash(local);
        #[cfg(test)]
        if let Some((adv, dir)) = &self.test_endpoints {
            let mut adv_url = adv
                .join(&format!("/.well-known/openpgp/hu/{domain}/{hash}"))
                .map_err(|_| invalid("invalid WKD URL"))?;
            adv_url.query_pairs_mut().append_pair("l", local);
            let mut dir_url = dir
                .join(&format!("/.well-known/openpgp/hu/{hash}"))
                .map_err(|_| invalid("invalid WKD URL"))?;
            dir_url.query_pairs_mut().append_pair("l", local);
            return Ok([("advanced", adv_url), ("direct", dir_url)]);
        }
        let mut adv = Url::parse(&format!(
            "https://openpgpkey.{domain}/.well-known/openpgp/hu/{domain}/{hash}"
        ))
        .map_err(|_| invalid("invalid WKD advanced URL"))?;
        adv.query_pairs_mut().append_pair("l", local);
        let mut dir = Url::parse(&format!(
            "https://{domain}/.well-known/openpgp/hu/{hash}"
        ))
        .map_err(|_| invalid("invalid WKD direct URL"))?;
        dir.query_pairs_mut().append_pair("l", local);
        Ok([("advanced", adv), ("direct", dir)])
    }

    fn fetch(&self, gpg: &Gpg, email: &str) -> Result<(WkdPreview, Vec<u8>)> {
        let (local, domain) = parse_wkd_email(email)?;
        let normalized = format!("{local}@{domain}");
        let mut last_error: Option<Error> = None;
        for (method, url) in self.candidate_urls(&local, &domain)? {
            let response = match self.client.get(url.clone()).send() {
                Ok(response) => response,
                Err(error) => {
                    last_error = Some(network(error));
                    continue;
                }
            };
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                last_error = Some(Error::Network("HTTP 404".into()));
                continue;
            }
            let data = Keyserver::read(response, MAX_KEY)?;
            let certificate = inspect_public_certificate(gpg, &data)?;
            return Ok((
                WkdPreview {
                    email: normalized,
                    method: method.into(),
                    url: url.to_string(),
                    certificate,
                },
                data,
            ));
        }
        Err(last_error.unwrap_or_else(|| Error::Network("WKD lookup failed".into())))
    }

    pub fn preview(&self, gpg: &Gpg, email: &str) -> Result<WkdPreview> {
        self.fetch(gpg, email).map(|(preview, _)| preview)
    }

    pub fn import(&self, gpg: &Gpg, email: &str, fingerprint: &str) -> Result<ImportReport> {
        super::validate_fingerprint(fingerprint)?;
        let (preview, data) = self.fetch(gpg, email)?;
        if !preview
            .certificate
            .primary
            .fingerprint
            .eq_ignore_ascii_case(fingerprint)
        {
            return Err(invalid(
                "downloaded WKD primary fingerprint does not match the previewed key",
            ));
        }
        gpg.import_with_password(&data, None)
    }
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
        let certificate = inspect_public_certificate(gpg, &data)?;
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

    pub fn vks_upload(&self, gpg: &Gpg, fingerprint: &str) -> Result<VksUploadReport> {
        super::validate_fingerprint(fingerprint)?;
        let public = gpg.export_public(fingerprint)?;
        let payload = serde_json::to_vec(&serde_json::json!({ "keytext": public }))?;
        let response = self
            .client
            .post(self.endpoint("/vks/v1/upload"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .map_err(network)?;
        let bytes = Self::read(response, 64 * 1024)?;
        let parsed: VksUploadResponse = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("invalid VKS upload response"))?;
        if !parsed.key_fpr.eq_ignore_ascii_case(fingerprint) {
            return Err(invalid(
                "VKS server returned a different fingerprint than the uploaded key",
            ));
        }
        if parsed.token.trim().is_empty() || parsed.token.len() > 4096 {
            return Err(invalid("invalid VKS verification token"));
        }
        let statuses = parsed
            .status
            .into_iter()
            .map(|(address, status)| VksAddressStatus { address, status })
            .collect();
        Ok(VksUploadReport {
            server: self.base.to_string(),
            fingerprint: parsed.key_fpr.to_ascii_uppercase(),
            token: parsed.token,
            statuses,
        })
    }

    pub fn vks_request_verify(
        &self,
        token: &str,
        addresses: &[String],
        locale: Option<&str>,
    ) -> Result<VksVerifyReport> {
        let token = token.trim();
        if token.is_empty() || token.len() > 4096 || token.chars().any(char::is_control) {
            return Err(invalid("invalid VKS verification token"));
        }
        if addresses.is_empty() || addresses.len() > 32 {
            return Err(invalid("select between 1 and 32 email addresses to verify"));
        }
        let mut clean_addresses = Vec::with_capacity(addresses.len());
        for address in addresses {
            let (local, domain) = parse_wkd_email(address)?;
            clean_addresses.push(format!("{local}@{domain}"));
        }
        let mut body = serde_json::json!({
            "token": token,
            "addresses": clean_addresses,
        });
        if let Some(locale) = locale.map(str::trim).filter(|s| !s.is_empty() && s.len() <= 16) {
            body["locale"] = serde_json::json!([locale]);
        }
        let payload = serde_json::to_vec(&body)?;
        let response = self
            .client
            .post(self.endpoint("/vks/v1/request-verify"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .map_err(network)?;
        let bytes = Self::read(response, 64 * 1024)?;
        let parsed: VksVerifyResponse = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("invalid VKS verification response"))?;
        let statuses = parsed
            .status
            .into_iter()
            .map(|(address, status)| VksAddressStatus { address, status })
            .collect();
        Ok(VksVerifyReport {
            server: self.base.to_string(),
            fingerprint: parsed.key_fpr.to_ascii_uppercase(),
            statuses,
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

    #[test]
    fn wkd_hash_and_email_validation_follow_spec() {
        // Official draft-koch-openpgp-webkey-service test vector: Joe.Doe@Example.ORG
        assert_eq!(wkd_hash("Joe.Doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
        assert_eq!(wkd_hash("joe.doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
        assert_eq!(
            parse_wkd_email("  Joe.Doe@Example.ORG ").unwrap(),
            ("Joe.Doe".into(), "example.org".into())
        );
        for bad in [
            "",
            "no-at-sign",
            "@example.org",
            "alice@",
            "alice@localhost",
            "alice@bad..example.org",
            "alice@example.org/path",
            "alice@ex ample.org",
            "alice\n@example.org",
        ] {
            assert!(parse_wkd_email(bad).is_err(), "should reject {bad:?}");
        }
    }

    fn serve_once(status: u16, body: Vec<u8>) -> (Url, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                }
                request.push_str(&line);
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            if content_length > 0 {
                let mut payload = vec![0u8; content_length];
                reader.read_exact(&mut payload).unwrap();
                request.push_str(&String::from_utf8_lossy(&payload));
            }
            let header = format!(
                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
            request
        });
        (url, worker)
    }

    #[test]
    fn wkd_falls_back_to_direct_previews_without_import_and_imports_verified_fingerprint() {
        let directory = tempfile::tempdir().unwrap();
        let source = Gpg::new(directory.path().join("source")).unwrap();
        let target = Gpg::new(directory.path().join("target")).unwrap();
        let password = "wkd-test-passphrase-2026";
        source
            .generate("Joe Doe", "Joe.Doe@Example.ORG", password, Profile::Curve25519)
            .unwrap();
        let fingerprint = source.keys().unwrap()[0].fingerprint.clone();
        let public = source.export_public(&fingerprint).unwrap().into_bytes();

        // Advanced returns 404 -> falls back to direct and returns preview without mutating keyring.
        let (adv_url, adv_worker) = serve_once(404, Vec::new());
        let (dir_url, dir_worker) = serve_once(200, public.clone());
        let client = WkdClient {
            client: http_client("Azrem WKD test").unwrap(),
            test_endpoints: Some((adv_url, dir_url)),
        };
        let preview = client.preview(&target, "Joe.Doe@Example.ORG").unwrap();
        assert_eq!(preview.method, "direct");
        assert_eq!(preview.certificate.primary.fingerprint, fingerprint);
        assert!(target.keys().unwrap().is_empty());
        let adv_req = adv_worker.join().unwrap();
        let dir_req = dir_worker.join().unwrap();
        assert!(adv_req.contains(
            "/.well-known/openpgp/hu/example.org/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
        ));
        assert!(dir_req.contains(
            "/.well-known/openpgp/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
        ));

        // Mismatched fingerprint on import is refused.
        let (adv_url, adv_worker) = serve_once(200, public.clone());
        let (dir_url, _) = serve_once(404, Vec::new());
        let client = WkdClient {
            client: http_client("Azrem WKD test").unwrap(),
            test_endpoints: Some((adv_url, dir_url)),
        };
        assert!(client
            .import(&target, "Joe.Doe@Example.ORG", &"A".repeat(40))
            .is_err());
        adv_worker.join().unwrap();
        assert!(target.keys().unwrap().is_empty());

        // Matching fingerprint imports cleanly.
        let (adv_url, adv_worker) = serve_once(200, public);
        let (dir_url, _) = serve_once(404, Vec::new());
        let client = WkdClient {
            client: http_client("Azrem WKD test").unwrap(),
            test_endpoints: Some((adv_url, dir_url)),
        };
        let report = client
            .import(&target, "Joe.Doe@Example.ORG", &fingerprint)
            .unwrap();
        assert_eq!(report.imported, 1);
        assert_eq!(report.secret_imported, 0);
        adv_worker.join().unwrap();
        assert_eq!(target.keys().unwrap().len(), 1);

        for home in ["source", "target"] {
            let _ = std::process::Command::new("gpgconf")
                .arg("--homedir")
                .arg(directory.path().join(home))
                .args(["--kill", "gpg-agent"])
                .status();
        }
    }

    #[test]
    fn vks_upload_and_request_verify_validate_fingerprint_and_statuses() {
        let directory = tempfile::tempdir().unwrap();
        let gpg = Gpg::new(directory.path().join("gpg")).unwrap();
        gpg.generate(
            "VKS User",
            "vks@example.org",
            "vks-test-passphrase-2026",
            Profile::Curve25519,
        )
        .unwrap();
        let fpr = gpg.keys().unwrap()[0].fingerprint.clone();

        // Successful upload
        let body = serde_json::to_vec(&serde_json::json!({
            "key_fpr": fpr,
            "token": "tok-12345",
            "status": { "vks@example.org": "unpublished" }
        }))
        .unwrap();
        let (server, worker) = reply(200, body);
        let uploaded = server.vks_upload(&gpg, &fpr).unwrap();
        let req = worker.join().unwrap();
        assert!(req.starts_with("POST /vks/v1/upload "));
        assert!(req.contains("BEGIN PGP PUBLIC KEY BLOCK"));
        assert_eq!(uploaded.fingerprint, fpr);
        assert_eq!(uploaded.token, "tok-12345");
        assert_eq!(
            uploaded.statuses,
            vec![VksAddressStatus {
                address: "vks@example.org".into(),
                status: "unpublished".into()
            }]
        );

        // Mismatched fingerprint in upload response is rejected
        let bad_body = serde_json::to_vec(&serde_json::json!({
            "key_fpr": "F".repeat(40),
            "token": "tok-bad",
            "status": {}
        }))
        .unwrap();
        let (server, worker) = reply(200, bad_body);
        assert!(server.vks_upload(&gpg, &fpr).is_err());
        worker.join().unwrap();

        // Request verify sends token, addresses and locale
        let verify_body = serde_json::to_vec(&serde_json::json!({
            "key_fpr": fpr,
            "status": { "vks@example.org": "pending" }
        }))
        .unwrap();
        let (server, worker) = reply(200, verify_body);
        let verified = server
            .vks_request_verify("tok-12345", &["vks@example.org".into()], Some("fr"))
            .unwrap();
        let req = worker.join().unwrap();
        assert!(req.starts_with("POST /vks/v1/request-verify "));
        assert!(req.contains("\"token\":\"tok-12345\""));
        assert!(req.contains("\"locale\":[\"fr\"]"));
        assert_eq!(
            verified.statuses,
            vec![VksAddressStatus {
                address: "vks@example.org".into(),
                status: "pending".into()
            }]
        );

        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(directory.path().join("gpg"))
            .args(["--kill", "gpg-agent"])
            .status();
    }
}
