use super::{Gpg, Key, Result, SecretExport};
use crate::keys::KeyParameter;
use serde::Serialize;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Material {
    pub fingerprint: String,
    pub key_id: String,
    pub algorithm: String,
    pub algorithm_id: u32,
    pub curve: Option<String>,
    pub bits: Option<u32>,
    pub created_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub last_update: Option<u64>,
    pub usages: Vec<String>,
    pub validity: String,
    pub revoked: bool,
    pub expired: bool,
    pub disabled: bool,
    pub restricted: bool,
    pub secret_present: bool,
    pub secret_available: bool,
    pub on_card: bool,
    pub token: Option<String>,
    pub keygrip: Option<String>,
}

impl Material {
    pub fn usable(&self) -> bool {
        !self.revoked && !self.expired && !self.disabled && self.validity != "i"
    }
    pub fn local_secret(&self) -> bool {
        self.secret_available && !self.on_card && !self.restricted
    }
    pub fn has_usage(&self, usage: &str) -> bool {
        self.usages.iter().any(|s| s == usage)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Certification {
    pub signer_key_id: String,
    pub signer_fingerprint: Option<String>,
    pub identity: String,
    pub algorithm_id: Option<u32>,
    pub created_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub signature_class: String,
    pub validity: String,
    pub revoked: bool,
    pub checked: bool,
    pub revocation: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserId {
    pub photo: Option<super::Photo>,
    pub photo_error: Option<String>,
    pub hash: String,
    pub label: String,
    pub attribute: bool,
    pub primary: bool,
    pub revoked: bool,
    pub validity: String,
    pub created_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub certifications: Vec<Certification>,
    #[serde(skip)]
    pub index: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Certificate {
    pub primary: Material,
    pub user_ids: Vec<UserId>,
    pub subkeys: Vec<Material>,
    pub owner_trust: String,
    pub version: Option<u8>,
    pub certifications_checked: bool,
}

impl Certificate {
    pub fn materials(&self) -> impl Iterator<Item = &Material> {
        std::iter::once(&self.primary).chain(self.subkeys.iter())
    }
    pub fn summary(&self) -> Key {
        let usable = self.primary.usable();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let has_secret = self
            .materials()
            .any(|p| !p.restricted && (p.secret_available || p.on_card));
        let parameters = self
            .materials()
            .map(|part| KeyParameter {
                usage: ["sign", "encrypt", "authenticate", "certify", "adsk"]
                    .into_iter()
                    .find(|usage| part.has_usage(usage))
                    .unwrap_or("unknown")
                    .into(),
                algorithm: part.algorithm.clone(),
                bits: part.bits,
                public_bytes: None,
                nist_category: None,
            })
            .collect();
        Key {
            fingerprint: self.primary.fingerprint.clone(),
            label: self
                .user_ids
                .iter()
                .find(|u| u.primary)
                .or(self.user_ids.first())
                .map(|u| u.label.clone())
                .unwrap_or_else(|| self.primary.key_id.clone()),
            secret: self
                .materials()
                .any(|p| !p.restricted && (p.secret_available || p.on_card)),
            encrypt: usable
                && self
                    .materials()
                    .any(|p| p.usable() && p.has_usage("encrypt")),
            sign: usable
                && self.materials().any(|p| {
                    p.usable() && p.has_usage("sign") && (p.secret_available || p.on_card)
                }),
            parameters,
            created_at: self.primary.created_at,
            expires_at: self.primary.expires_at,
            revoked: self.primary.revoked,
            expired: self.primary.expired,
            disabled: self.primary.disabled,
            certify: self.primary.local_secret()
                && self.primary.has_usage("certify")
                && !self.primary.revoked
                && !self.primary.disabled,
            owner_trust: self.owner_trust.clone(),
            validity: self.primary.validity.clone(),
            uids: self
                .user_ids
                .iter()
                .filter(|u| !u.attribute)
                .map(|u| u.label.clone())
                .collect(),
            expiring_soon: usable
                && self.materials().any(|part| {
                    part.usable()
                        && !part.restricted
                        && part
                            .expires_at
                            .is_some_and(|t| t > now && t <= now + 30 * 86400)
                }),
            missing_primary: has_secret && !(self.primary.secret_available || self.primary.on_card),
        }
    }
}

fn field<'a>(fields: &'a [&str], index: usize) -> &'a str {
    fields.get(index).copied().unwrap_or("")
}
fn timestamp(fields: &[&str], index: usize) -> Option<u64> {
    field(fields, index).parse().ok().filter(|v| *v != 0)
}

fn material(fields: &[&str], now: u64) -> Material {
    let curve = (!field(fields, 16).is_empty()).then(|| field(fields, 16).to_owned());
    let algorithm_id = field(fields, 3).parse().unwrap_or(0);
    let algorithm = match algorithm_id {
        1..=3 => "RSA".into(),
        16 => "ElGamal".into(),
        17 => "DSA".into(),
        18 => curve.clone().unwrap_or_else(|| "ECDH".into()),
        19 => curve.clone().unwrap_or_else(|| "ECDSA".into()),
        22 => curve.clone().unwrap_or_else(|| "EdDSA".into()),
        25 => "X25519".into(),
        26 => "X448".into(),
        27 => "Ed25519".into(),
        28 => "Ed448".into(),
        _ => format!("OpenPGP #{algorithm_id}"),
    };
    let expires_at = timestamp(fields, 6);
    let capabilities = field(fields, 11);
    Material {
        key_id: field(fields, 4).into(),
        algorithm,
        algorithm_id,
        curve,
        bits: field(fields, 2).parse().ok(),
        created_at: timestamp(fields, 5),
        expires_at,
        last_update: timestamp(fields, 18),
        validity: field(fields, 1).into(),
        revoked: field(fields, 1) == "r",
        expired: field(fields, 1) == "e" || expires_at.is_some_and(|t| t <= now),
        disabled: field(fields, 1) == "d" || capabilities.contains('D'),
        restricted: capabilities.contains('r'),
        usages: [
            ('c', "certify"),
            ('s', "sign"),
            ('e', "encrypt"),
            ('a', "authenticate"),
            ('r', "adsk"),
        ]
        .into_iter()
        .filter(|(flag, _)| capabilities.contains(*flag))
        .map(|(_, text)| text.to_owned())
        .collect(),
        ..Material::default()
    }
}

pub(super) fn parse(public: &str, secret: &str, now: u64) -> Vec<Certificate> {
    let mut secrets = HashMap::new();
    let mut secret_marker: Option<String> = None;
    let mut secret_fingerprint = None;
    for line in secret.lines() {
        let fields: Vec<_> = line.split(':').collect();
        match fields[0] {
            "sec" | "ssb" => {
                secret_marker = Some(field(&fields, 14).to_owned());
                secret_fingerprint = None;
            }
            "fpr" => {
                if let Some(marker) = secret_marker.take() {
                    let fp = field(&fields, 9).to_owned();
                    secrets.insert(fp.clone(), (marker, None));
                    secret_fingerprint = Some(fp);
                }
            }
            "grp" => {
                if let Some(fp) = &secret_fingerprint {
                    if let Some((_, grip)) = secrets.get_mut(fp) {
                        *grip = Some(field(&fields, 9).to_owned());
                    }
                }
            }
            _ => (),
        }
    }
    let mut certificates: Vec<Certificate> = Vec::new();
    let mut current_material: Option<usize> = None;
    let mut current_uid = None;
    for line in public.lines() {
        let fields: Vec<_> = line.split(':').collect();
        if fields[0] == "pub" {
            certificates.push(Certificate {
                primary: material(&fields, now),
                owner_trust: field(&fields, 8).into(),
                ..Certificate::default()
            });
            current_material = Some(0);
            current_uid = None;
            continue;
        }
        let Some(cert) = certificates.last_mut() else {
            continue;
        };
        match fields[0] {
            "sub" => {
                cert.subkeys.push(material(&fields, now));
                current_material = Some(cert.subkeys.len());
                current_uid = None;
            }
            "fpr" | "grp" => {
                if let Some(index) = current_material {
                    let part = if index == 0 {
                        &mut cert.primary
                    } else {
                        &mut cert.subkeys[index - 1]
                    };
                    if fields[0] == "fpr" {
                        part.fingerprint = field(&fields, 9).into();
                        if let Some((marker, grip)) = secrets.get(&part.fingerprint) {
                            part.secret_present = true;
                            part.secret_available = marker == "+";
                            part.on_card = !marker.is_empty() && marker != "+" && marker != "#";
                            part.token = part.on_card.then(|| marker.clone());
                            part.keygrip = grip.clone();
                        }
                    } else {
                        part.keygrip = Some(field(&fields, 9).into());
                    }
                }
            }
            "uid" | "uat" => {
                current_material = None;
                let attribute = fields[0] == "uat";
                // GnuPG orders the primary text UID first in fixed-list mode.
                let primary = !attribute
                    && field(&fields, 1) != "r"
                    && !cert.user_ids.iter().any(|u| u.primary);
                cert.user_ids.push(UserId {
                    photo: None,
                    photo_error: None,
                    hash: field(&fields, 7).into(),
                    label: super::unescape_uid(field(&fields, 9)),
                    attribute,
                    primary,
                    revoked: field(&fields, 1) == "r",
                    validity: field(&fields, 1).into(),
                    created_at: timestamp(&fields, 5),
                    expires_at: timestamp(&fields, 6),
                    certifications: Vec::new(),
                    index: cert.user_ids.len() + 1,
                });
                current_uid = Some(cert.user_ids.len() - 1);
            }
            "sig" | "rev" => {
                if let Some(index) = current_uid {
                    cert.user_ids[index].certifications.push(Certification {
                        signer_key_id: field(&fields, 4).into(),
                        signer_fingerprint: (!field(&fields, 12).is_empty())
                            .then(|| field(&fields, 12).into()),
                        identity: super::unescape_uid(field(&fields, 9)),
                        algorithm_id: field(&fields, 3).parse().ok(),
                        created_at: timestamp(&fields, 5),
                        expires_at: timestamp(&fields, 6),
                        signature_class: field(&fields, 10).into(),
                        validity: field(&fields, 1).into(),
                        revoked: fields[0] == "rev",
                        checked: matches!(field(&fields, 1), "!" | "-" | "%" | "?"),
                        revocation: fields[0] == "rev",
                    });
                }
            }
            _ => (),
        }
    }
    for cert in &mut certificates {
        for uid in &mut cert.user_ids {
            let revocations: Vec<_> = uid
                .certifications
                .iter()
                .filter(|s| s.revocation)
                .map(|s| (s.signer_key_id.clone(), s.created_at.unwrap_or(0)))
                .collect();
            for signature in uid.certifications.iter_mut().filter(|s| !s.revocation) {
                signature.revoked = revocations.iter().any(|(issuer, time)| {
                    *issuer == signature.signer_key_id && *time >= signature.created_at.unwrap_or(0)
                });
            }
        }
    }
    certificates
}

impl Gpg {
    /// Bounded read-only catalog for local integrations. No secret key export or
    /// passphrase input; the secret listing reports availability metadata only.
    pub fn keys_with_control(
        &self,
        control: &crate::extensions::Control,
    ) -> Result<Vec<super::Key>> {
        let started = std::time::Instant::now();
        let list = |operation: &str| -> Result<zeroize::Zeroizing<Vec<u8>>> {
            control.check()?;
            let remaining = std::time::Duration::from_secs(6)
                .checked_sub(started.elapsed())
                .ok_or_else(|| crate::Error::Gpg("catalog deadline".into()))?;
            let mut command = std::process::Command::new("gpg");
            command
                .args(["--no-options", "--homedir"])
                .arg(self.home())
                .args([
                    "--batch",
                    "--no-tty",
                    "--display-charset",
                    "utf-8",
                    "--utf8-strings",
                    "--with-colons",
                    "--with-keygrip",
                    "--with-subkey-fingerprint",
                    "--fixed-list-mode",
                    operation,
                ])
                .env("LC_ALL", "C");
            crate::extensions::supervisor::run(command, &[], 8 * 1024 * 1024, remaining, control)
        };
        let secret = list("--list-secret-keys")?;
        let public = list("--list-keys")?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Ok(parse(
            &String::from_utf8_lossy(&public),
            &String::from_utf8_lossy(&secret),
            now,
        )
        .iter()
        .map(Certificate::summary)
        .collect())
    }
    pub fn certificates(&self) -> Result<Vec<Certificate>> {
        self.read_certificates(None, false)
    }

    fn read_certificates(
        &self,
        fingerprint: Option<&str>,
        signatures: bool,
    ) -> Result<Vec<Certificate>> {
        let mut secret_args = vec![
            "--with-colons",
            "--with-keygrip",
            "--with-subkey-fingerprint",
            "--fixed-list-mode",
            "--list-secret-keys",
        ];
        if let Some(fp) = fingerprint {
            super::validate_fingerprint(fp)?;
            secret_args.push(fp);
        }
        // A public-only certificate may have no matching secret record.
        let secret = self.execute(&secret_args, &[], None)?;
        let mut args = vec![
            "--with-colons",
            "--with-keygrip",
            "--with-subkey-fingerprint",
            "--fixed-list-mode",
            if signatures {
                "--list-sigs"
            } else {
                "--list-keys"
            },
        ];
        if let Some(fp) = fingerprint {
            args.push(fp);
        }
        let (public, _) = self.run(&args, &[])?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Ok(parse(
            &String::from_utf8_lossy(&public),
            &String::from_utf8_lossy(&secret.data),
            now,
        ))
    }

    pub fn key_details(&self, fingerprint: &str) -> Result<Certificate> {
        super::validate_fingerprint(fingerprint)?;
        let mut certificate = self
            .read_certificates(Some(fingerprint), true)?
            .into_iter()
            .find(|c| c.primary.fingerprint.eq_ignore_ascii_case(fingerprint))
            .ok_or_else(|| crate::Error::Invalid("primary certificate not found".into()))?;
        let exported = self.export_key(fingerprint, false, SecretExport::Full, false, None)?;
        certificate.version = super::packets::primary_version(&exported);
        super::advanced_keys::attach_photos(&mut certificate, &exported)?;
        Ok(certificate)
    }

    pub fn checked_key_details(&self, fingerprint: &str) -> Result<Certificate> {
        let mut certificate = self.key_details(fingerprint)?;
        let output = self.execute(
            &[
                "--with-colons",
                "--with-keygrip",
                "--with-subkey-fingerprint",
                "--fixed-list-mode",
                "--check-sigs",
                fingerprint,
            ],
            &[],
            None,
        )?;
        let checked = parse(
            &String::from_utf8_lossy(&output.data),
            "",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        )
        .into_iter()
        .find(|c| c.primary.fingerprint == certificate.primary.fingerprint)
        .ok_or_else(|| crate::Error::Gpg(output.diagnostics.clone()))?;
        let previous = certificate.user_ids;
        certificate.user_ids = checked.user_ids;
        for uid in &mut certificate.user_ids {
            if let Some(old) = previous.iter().find(|old| old.hash == uid.hash) {
                uid.photo = old.photo.clone();
                uid.photo_error = old.photo_error.clone();
            }
        }
        certificate.certifications_checked = true;
        Ok(certificate)
    }
}
