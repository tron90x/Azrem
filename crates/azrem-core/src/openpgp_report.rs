use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Valid,
    Invalid,
    MissingKey,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignatureReport {
    pub status: SignatureStatus,
    pub key_id: Option<String>,
    pub fingerprint: Option<String>,
    pub primary_fingerprint: Option<String>,
    pub identity: Option<String>,
    pub created_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub public_key_algorithm: Option<u32>,
    pub hash_algorithm: Option<u32>,
    pub trust: Option<String>,
    pub key_expired: bool,
    pub key_revoked: bool,
    pub signature_expired: bool,
    #[serde(skip)]
    pub(crate) rejected: bool,
}

impl Default for SignatureReport {
    fn default() -> Self {
        Self {
            status: SignatureStatus::Error,
            key_id: None,
            fingerprint: None,
            primary_fingerprint: None,
            identity: None,
            created_at: None,
            expires_at: None,
            public_key_algorithm: None,
            hash_algorithm: None,
            trust: None,
            key_expired: false,
            key_revoked: false,
            signature_expired: false,
            rejected: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VerificationReport {
    pub signatures: Vec<SignatureReport>,
    pub all_valid: bool,
    pub expected_signer: Option<String>,
    pub expected_signer_matches: Option<bool>,
    pub decryption_ok: bool,
    pub content_released: bool,
}

fn fingerprint(value: &str) -> Option<String> {
    ([40, 64].contains(&value.len()) && value.bytes().all(|c| c.is_ascii_hexdigit()))
        .then(|| value.to_ascii_uppercase())
}

// Decode only after splitting status records, so escaped newlines in UIDs can
// never inject another record. Status input comes from a dedicated GPG file.
fn unescape(value: &str) -> String {
    let mut bytes = Vec::new();
    let input = value.as_bytes();
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let Ok(text) = std::str::from_utf8(&input[i + 1..i + 3]) {
                if let Ok(byte) = u8::from_str_radix(text, 16) {
                    bytes.push(byte);
                    i += 3;
                    continue;
                }
            }
        }
        bytes.push(input[i]);
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn has_status(status: &str, name: &str) -> bool {
    status.lines().any(|line| {
        line.strip_prefix("[GNUPG:] ")
            .and_then(|s| s.split_whitespace().next())
            == Some(name)
    })
}

pub fn parse(status: &str, expected: Option<&str>) -> VerificationReport {
    let mut signatures = Vec::new();
    let mut current: Option<SignatureReport> = None;
    for line in status.lines() {
        let Some(record) = line.strip_prefix("[GNUPG:] ") else {
            continue;
        };
        let (name, rest) = record.split_once(' ').unwrap_or((record, ""));
        if name == "NEWSIG" {
            if let Some(signature) = current.take() {
                signatures.push(signature);
            }
            current = Some(SignatureReport::default());
            continue;
        }
        if !matches!(
            name,
            "GOODSIG"
                | "BADSIG"
                | "ERRSIG"
                | "NO_PUBKEY"
                | "VALIDSIG"
                | "EXPSIG"
                | "EXPKEYSIG"
                | "REVKEYSIG"
                | "TRUST_UNDEFINED"
                | "TRUST_NEVER"
                | "TRUST_MARGINAL"
                | "TRUST_FULLY"
                | "TRUST_ULTIMATE"
        ) {
            continue;
        }
        let signature = current.get_or_insert_with(SignatureReport::default);
        let fields: Vec<_> = rest.split_whitespace().collect();
        match name {
            "GOODSIG" | "BADSIG" | "EXPSIG" | "EXPKEYSIG" | "REVKEYSIG" => {
                signature.key_id = fields.first().map(|s| (*s).into());
                signature.identity = rest.split_once(' ').map(|(_, uid)| unescape(uid));
                if name == "BADSIG" {
                    signature.status = SignatureStatus::Invalid;
                    signature.rejected = true;
                } else if !signature.rejected {
                    signature.status = SignatureStatus::Valid;
                }
                signature.signature_expired |= name == "EXPSIG";
                signature.key_expired |= name == "EXPKEYSIG";
                signature.key_revoked |= name == "REVKEYSIG";
            }
            "ERRSIG" => {
                signature.status = SignatureStatus::Error;
                signature.rejected = true;
                signature.key_id = fields.first().map(|s| (*s).into());
                signature.public_key_algorithm = fields.get(1).and_then(|s| s.parse().ok());
                signature.hash_algorithm = fields.get(2).and_then(|s| s.parse().ok());
                signature.created_at = fields.get(4).and_then(|s| s.parse().ok());
                signature.fingerprint = fields.get(6).and_then(|s| fingerprint(s));
            }
            "NO_PUBKEY" => {
                signature.status = SignatureStatus::MissingKey;
                signature.rejected = true;
                signature.key_id = fields.first().map(|s| (*s).into());
            }
            "VALIDSIG" => {
                signature.fingerprint = fields.first().and_then(|s| fingerprint(s));
                signature.primary_fingerprint = fields
                    .get(9)
                    .and_then(|s| fingerprint(s))
                    .or_else(|| signature.fingerprint.clone());
                signature.created_at = fields.get(2).and_then(|s| s.parse().ok());
                signature.expires_at = fields
                    .get(3)
                    .and_then(|s| s.parse().ok())
                    .filter(|t| *t != 0);
                signature.public_key_algorithm = fields.get(6).and_then(|s| s.parse().ok());
                signature.hash_algorithm = fields.get(7).and_then(|s| s.parse().ok());
                // Do not let a later record turn a bad signature into a valid one.
                if !signature.rejected && signature.fingerprint.is_some() {
                    signature.status = SignatureStatus::Valid;
                }
            }
            _ => signature.trust = Some(name.trim_start_matches("TRUST_").to_ascii_lowercase()),
        }
    }
    if let Some(signature) = current {
        signatures.push(signature);
    }
    let expected = expected.filter(|s| !s.is_empty());
    let expected_matches = expected.and_then(|expected| {
        let known = signatures
            .iter()
            .any(|s| s.status == SignatureStatus::Valid && s.fingerprint.is_some());
        known.then(|| {
            signatures.iter().any(|s| {
                s.status == SignatureStatus::Valid
                    && s.primary_fingerprint
                        .as_deref()
                        .or(s.fingerprint.as_deref())
                        .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
            })
        })
    });
    let all_valid = !signatures.is_empty()
        && signatures.iter().all(|s| {
            s.status == SignatureStatus::Valid
                && s.fingerprint.is_some()
                && !s.key_expired
                && !s.key_revoked
                && !s.signature_expired
        })
        && expected_matches != Some(false);
    VerificationReport {
        signatures,
        all_valid,
        expected_signer: expected.map(str::to_owned),
        expected_signer_matches: expected_matches,
        decryption_ok: has_status(status, "DECRYPTION_OKAY"),
        content_released: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiple_signatures_missing_key_expiry_and_expected_identity() {
        let key = "A".repeat(40);
        let status = format!("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 1234 Aɣurzil%0A[GNUPG:] BADSIG fake\n[GNUPG:] VALIDSIG {key} 2026-10-15 1792022400 0 4 0 22 10 00 {key}\n[GNUPG:] TRUST_UNDEFINED 0 pgp\n");
        let report = parse(&status, Some(&key));
        assert!(report.all_valid);
        assert_eq!(report.signatures.len(), 1);
        assert_eq!(report.signatures[0].hash_algorithm, Some(10));
        assert!(report.signatures[0]
            .identity
            .as_ref()
            .unwrap()
            .contains('\n'));
        assert!(!parse(&status, Some(&"B".repeat(40))).all_valid);
        let mixed = format!("{status}[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 9999 22 10 00 1792022400 9\n[GNUPG:] NO_PUBKEY 9999\n");
        let report = parse(&mixed, None);
        assert_eq!(report.signatures.len(), 2);
        assert!(!report.all_valid);
        assert_eq!(report.signatures[1].status, SignatureStatus::MissingKey);
        assert!(!parse(&status.replace("GOODSIG", "EXPKEYSIG"), None).all_valid);
        assert!(!parse(&status.replace("GOODSIG", "REVKEYSIG"), None).all_valid);
        assert!(!parse(&status.replace("GOODSIG", "BADSIG"), None).all_valid);
        assert!(!parse("[GNUPG:] DECRYPTION_OKAY\n", None).all_valid);
        let contradictory = status.replace(
            "[GNUPG:] GOODSIG",
            "[GNUPG:] BADSIG 1234 bad\n[GNUPG:] GOODSIG",
        );
        assert!(!parse(&contradictory, None).all_valid);
        let expired_then_good = format!(
            "{}[GNUPG:] GOODSIG 1234 Alice\n",
            status.replace("GOODSIG", "EXPKEYSIG")
        );
        assert!(!parse(&expired_then_good, None).all_valid);
    }
}
