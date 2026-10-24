use crate::{Error, Result, API_VERSION};
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Browser {
    Firefox,
    Chrome,
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub browser: Browser,
    pub extension_id: String,
}
impl Client {
    pub fn validate(&self) -> Result<()> {
        let id = &self.extension_id;
        let valid = match self.browser {
            Browser::Chrome => id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b)),
            Browser::Firefox => {
                let email = id
                    .split_once('@')
                    .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'))
                    && id.len() <= 254
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b));
                let guid = id.len() == 38
                    && id.starts_with('{')
                    && id.ends_with('}')
                    && id[1..37].bytes().enumerate().all(|(i, b)| {
                        if [8, 13, 18, 23].contains(&i) {
                            b == b'-'
                        } else {
                            b.is_ascii_hexdigit()
                        }
                    });
                email || guid
            }
        };
        if valid {
            Ok(())
        } else {
            Err(Error::Configuration)
        }
    }
    /// Linux launch conventions: Chrome origin; Firefox manifest path + add-on ID.
    /// The browser manifest remains the browser's allowlist, not a website claim.
    pub fn from_launch(arguments: &[String]) -> Result<Self> {
        let client = match arguments {
            [origin] => {
                let id = origin
                    .strip_prefix("chrome-extension://")
                    .ok_or(Error::Configuration)?;
                let id = id.strip_suffix('/').unwrap_or(id);
                Self {
                    browser: Browser::Chrome,
                    extension_id: id.into(),
                }
            }
            [manifest, id]
                if std::path::Path::new(manifest).is_absolute()
                    && std::path::Path::new(manifest)
                        .file_name()
                        .and_then(|s| s.to_str())
                        == Some("app.azrem.browser.json") =>
            {
                Self {
                    browser: Browser::Firefox,
                    extension_id: id.clone(),
                }
            }
            _ => return Err(Error::Configuration),
        };
        client.validate()?;
        Ok(client)
    }
}
pub fn valid_profile_id(id: &str) -> bool {
    id == "default" || id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Gnupg,
    Rpgp,
}
fn page_limit() -> u16 {
    50
}
pub const MAX_TEXT: usize = 24 * 1024;
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TextAction {
    Encrypt,
    EncryptSign,
    Sign,
    Decrypt,
    Verify,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TextRequest {
    pub profile_id: String,
    pub engine: Engine,
    pub action: TextAction,
    pub origin: String,
    pub text: String,
    pub signature: String,
    pub recipients: Vec<String>,
    pub identity: String,
    pub expected: String,
    pub require_pq: bool,
}
impl Drop for TextRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.text.zeroize();
        self.signature.zeroize();
    }
}
pub fn valid_fingerprint(value: &str) -> bool {
    [40, 64].contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit())
}
pub fn valid_ticket(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
impl TextRequest {
    pub fn validate(&self) -> std::result::Result<(), Code> {
        let fp = |s: &str| s.is_empty() || valid_fingerprint(s);
        if !valid_profile_id(&self.profile_id)
            || self.text.is_empty()
            || self.text.len() > MAX_TEXT
            || self.signature.len() > MAX_TEXT
            || self.origin.len() > 2048
            || !(self.origin.starts_with("https://") || self.origin.starts_with("http://"))
            || self.origin.chars().any(char::is_control)
            || self.recipients.len() > 32
            || !self.recipients.iter().all(|s| valid_fingerprint(s))
            || !fp(&self.identity)
            || !fp(&self.expected)
            || self.engine == Engine::Gnupg && self.require_pq
        {
            return Err(Code::InvalidRequest);
        }
        let encrypt = matches!(self.action, TextAction::Encrypt | TextAction::EncryptSign);
        let private = matches!(self.action, TextAction::Sign | TextAction::EncryptSign)
            || self.engine == Engine::Rpgp && self.action == TextAction::Decrypt;
        if encrypt == self.recipients.is_empty()
            || private == self.identity.is_empty()
            || (self.action == TextAction::Verify) == self.signature.is_empty()
            || !matches!(self.action, TextAction::Verify | TextAction::Decrypt)
                && !self.expected.is_empty()
        {
            return Err(Code::InvalidRequest);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Hello {},
    Status {},
    ListProfiles {},
    ListKeys {
        profile_id: String,
        engine: Engine,
        #[serde(default)]
        offset: u32,
        #[serde(default = "page_limit")]
        limit: u16,
    },
    ProposeText {
        request: TextRequest,
    },
    TextResult {
        ticket: String,
    },
    CancelText {
        ticket: String,
    },
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub api_version: u32,
    pub request_id: String,
    pub operation: Operation,
}
impl Request {
    pub fn validate(&self) -> std::result::Result<(), Code> {
        if self.api_version != API_VERSION {
            return Err(Code::UnsupportedVersion);
        }
        if self.request_id.is_empty()
            || self.request_id.len() > 64
            || !self
                .request_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(Code::InvalidRequest);
        }
        if let Operation::ListKeys {
            profile_id,
            offset,
            limit,
            ..
        } = &self.operation
        {
            if !valid_profile_id(profile_id) || *offset > 1_000_000 || !(1..=100).contains(limit) {
                return Err(Code::InvalidRequest);
            }
        }
        match &self.operation {
            Operation::ProposeText { request } => request.validate()?,
            Operation::TextResult { ticket } | Operation::CancelText { ticket }
                if !valid_ticket(ticket) =>
            {
                return Err(Code::InvalidRequest)
            }
            _ => {}
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    InvalidRequest,
    UnsupportedVersion,
    InvalidCredentials,
    ClientNotAuthorized,
    ProfileNotAuthorized,
    ProfileNotActive,
    VaultLocked,
    Busy,
    BackendUnavailable,
    BridgeUnavailable,
    BridgeDisabled,
    ResponseTooLarge,
    TransportError,
    ApprovalRequired,
    RequestExpired,
    RequestRejected,
    CryptoFailed,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failure {
    pub code: Code,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicProfile {
    pub id: String,
    pub name: String,
    pub active: bool,
    pub available: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    pub fingerprint: String,
    pub label: String,
    pub algorithms: Vec<String>,
    pub has_private_key: bool,
    pub can_encrypt: bool,
    pub can_sign: bool,
    pub usable: bool,
    pub revoked: bool,
    pub expired: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Data {
    Hello {
        host: String,
        app_version: String,
        operations: Vec<String>,
        max_request_bytes: usize,
        max_response_bytes: usize,
        private_operations: bool,
    },
    Status {
        active_profile_id: Option<String>,
        catalog_authorized: bool,
        locked: bool,
    },
    Profiles {
        active_profile_id: String,
        profiles: Vec<PublicProfile>,
    },
    Keys {
        profile_id: String,
        engine: Engine,
        total: usize,
        offset: u32,
        keys: Vec<PublicKey>,
    },
    TextJob {
        ticket: String,
        state: String,
        text: Option<String>,
        signature: Option<String>,
        verified: Option<bool>,
        signers: Vec<String>,
        error: Option<Code>,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub api_version: u32,
    pub request_id: Option<String>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Data>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}
impl Reply {
    pub fn success(request: &Request, result: Data) -> Self {
        Self {
            api_version: API_VERSION,
            request_id: Some(request.request_id.clone()),
            ok: true,
            result: Some(result),
            error: None,
        }
    }
    pub fn failure(request: Option<&Request>, code: Code) -> Self {
        Self {
            api_version: API_VERSION,
            request_id: request
                .filter(|r| r.validate().is_ok())
                .map(|r| r.request_id.clone()),
            ok: false,
            result: None,
            error: Some(Failure { code }),
        }
    }
    pub fn validate(&self, request: &Request) -> bool {
        self.api_version == API_VERSION
            && self.request_id.as_deref() == Some(request.request_id.as_str())
            && if self.ok {
                self.result.is_some() && self.error.is_none()
            } else {
                self.result.is_none() && self.error.is_some()
            }
    }
}
pub fn clipped(value: &str, limit: usize) -> String {
    let mut end = limit.min(value.len());
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}
