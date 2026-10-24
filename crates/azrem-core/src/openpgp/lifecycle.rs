use super::{Certificate, Gpg, ImportReport, Profile, Result, UserId};
use crate::{Error, MAX_DOCUMENT};
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteScope {
    Public,
    Secret,
    Both,
}

#[derive(Clone, Copy, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubkeyUsage {
    Sign,
    Encrypt,
    Authenticate,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagementAction {
    AddUid {
        name: String,
        email: String,
        comment: String,
    },
    SetPrimaryUid {
        uid_hash: String,
    },
    RevokeUid {
        uid_hash: String,
        confirmed: bool,
    },
    DeleteUid {
        uid_hash: String,
        confirmed: bool,
    },
    SetExpiry {
        target: Option<String>,
        expiry: String,
    },
    AddSubkey {
        algorithm: String,
        usage: SubkeyUsage,
        expiry: String,
    },
    RevokeSubkey {
        target: String,
        reason: u8,
        description: String,
        confirmed: bool,
    },
    RevokeKey {
        reason: u8,
        description: String,
        confirmed: bool,
    },
    DeleteKey {
        scope: DeleteScope,
        confirmed: bool,
    },
    ChangePassphrase {
        target: Option<String>,
    },
    DeleteSubkey {
        target: String,
        scope: DeleteScope,
        confirmed: bool,
    },
}

fn invalid(text: &str) -> Error {
    Error::Invalid(text.into())
}
fn confirm(confirmed: bool) -> Result<()> {
    if confirmed {
        Ok(())
    } else {
        Err(invalid("explicit confirmation required"))
    }
}

pub(super) fn expiry(value: &str) -> Result<()> {
    if value == "0" {
        return Ok(());
    }
    if let Some((number, unit)) = value
        .get(..value.len().saturating_sub(1))
        .zip(value.chars().last())
    {
        let max = match unit {
            'd' => 3650,
            'w' => 520,
            'm' => 120,
            'y' => 10,
            _ => 0,
        };
        if number.bytes().all(|b| b.is_ascii_digit())
            && number.parse::<u32>().is_ok_and(|n| n > 0 && n <= max)
        {
            return Ok(());
        }
    }
    let bytes = value.as_bytes();
    if bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
    {
        let year: u32 = value[..4].parse().unwrap_or(0);
        let month: u32 = value[5..7].parse().unwrap_or(0);
        let day: u32 = value[8..].parse().unwrap_or(0);
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if leap {
                    29
                } else {
                    28
                }
            }
            _ => 0,
        };
        if (2020..=2100).contains(&year) && day > 0 && day <= days {
            return Ok(());
        }
    }
    Err(invalid(
        "expiry must be 0, a bounded duration such as 1y, or YYYY-MM-DD",
    ))
}

pub(super) fn uid_string(name: &str, email: &str, comment: &str) -> Result<String> {
    let email_parts = email.split_once('@');
    if name.trim().is_empty()
        || name.chars().count() > 150
        || comment.chars().count() > 150
        || [name, email, comment]
            .iter()
            .any(|text| text.chars().any(|c| c.is_control() || "()<>".contains(c)))
        || email.len() > 254
        || !email_parts.is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
        || email.contains(char::is_whitespace)
    {
        return Err(invalid(
            "valid name, email and optional comment required; no control or delimiter characters",
        ));
    }
    Ok(if comment.trim().is_empty() {
        format!("{} <{}>", name.trim(), email.trim())
    } else {
        format!("{} ({}) <{}>", name.trim(), comment.trim(), email.trim())
    })
}

pub(super) fn owned(certificate: &Certificate) -> Result<()> {
    if !certificate.primary.local_secret()
        || !certificate.primary.has_usage("certify")
        || certificate.primary.revoked
        || certificate.primary.disabled
    {
        return Err(invalid(
            "an available local primary certification key is required",
        ));
    }
    Ok(())
}

fn uid<'a>(certificate: &'a Certificate, hash: &str) -> Result<&'a UserId> {
    certificate
        .user_ids
        .iter()
        .find(|u| u.hash == hash && !u.attribute && !u.revoked)
        .ok_or_else(|| invalid("active text UID not found on this certificate"))
}

fn validate_reason(reason: u8, description: &str) -> Result<()> {
    if reason > 3 || description.chars().count() > 500 || description.chars().any(char::is_control)
    {
        return Err(invalid("invalid revocation reason or description"));
    }
    Ok(())
}

impl Gpg {
    pub fn manage_key(
        &self,
        fingerprint: &str,
        action: ManagementAction,
        password: Option<&str>,
        new_password: Option<&str>,
    ) -> Result<Option<Certificate>> {
        let certificate = self.key_details(fingerprint)?;
        let fingerprint = certificate.primary.fingerprint.as_str();
        match action {
            ManagementAction::DeleteSubkey {
                target,
                scope,
                confirmed,
            } => {
                confirm(confirmed)?;
                self.delete_subkey(&certificate, &target, scope)?;
            }
            ManagementAction::DeleteKey { scope, confirmed } => {
                confirm(confirmed)?;
                let mut parts: Vec<&super::Material> = Vec::new();
                for part in certificate
                    .materials()
                    .filter(|p| !p.restricted && (p.secret_available || p.on_card))
                {
                    if part.keygrip.is_none() {
                        return Err(invalid("private keygrip unavailable"));
                    }
                    if !parts
                        .iter()
                        .any(|existing| existing.keygrip == part.keygrip)
                    {
                        parts.push(part);
                    }
                }
                if matches!(scope, DeleteScope::Public) && !parts.is_empty() {
                    return Err(invalid(
                        "delete the secret part first, or explicitly choose both parts",
                    ));
                }
                if matches!(scope, DeleteScope::Secret) && parts.is_empty() {
                    return Err(invalid("this certificate has no owned private part"));
                }
                if !matches!(scope, DeleteScope::Public) && !parts.is_empty() {
                    // A keygrip can be shared by distinct certificates. Never delete
                    // another certificate's local private material implicitly.
                    for other in self
                        .certificates()?
                        .iter()
                        .filter(|c| c.primary.fingerprint != fingerprint)
                    {
                        if other.materials().any(|p| {
                            !p.restricted
                                && (p.secret_available || p.on_card)
                                && parts.iter().any(|owned| owned.keygrip == p.keygrip)
                        }) {
                            return Err(invalid("private material is shared with another certificate; automatic secret deletion is refused"));
                        }
                    }
                    // GnuPG 2.4 walks every subkey when deleting by certificate,
                    // including ADSKs. The ! selector restricts each deletion to
                    // exactly this owned private part and preserves external ADSKs.
                    let mut args = vec!["--yes".to_owned(), "--delete-secret-keys".to_owned()];
                    args.extend(parts.iter().map(|p| format!("{}!", p.fingerprint)));
                    let refs: Vec<_> = args.iter().map(String::as_str).collect();
                    let output = self.execute(&refs, &[], None)?;
                    if !output.success {
                        return Err(Error::Gpg(format!(
                            "secret deletion incomplete; reload key details: {}",
                            output.diagnostics
                        )));
                    }
                }
                if matches!(scope, DeleteScope::Public | DeleteScope::Both) {
                    let output =
                        self.execute(&["--yes", "--delete-keys", fingerprint], &[], None)?;
                    if !output.success {
                        return Err(Error::Gpg(output.diagnostics));
                    }
                    return Ok(None);
                }
            }
            ManagementAction::ChangePassphrase { target } => {
                let new = new_password.ok_or_else(|| invalid("new passphrase required"))?;
                let current = password.unwrap_or("");
                if new.chars().count() < 12
                    || new.len() > 255
                    || current.len() > 255
                    || [current, new]
                        .iter()
                        .any(|s| s.contains(['\r', '\n', '\0']))
                {
                    return Err(invalid("new passphrase must have at least 12 characters, at most 255 UTF-8 bytes and no control line delimiters"));
                }
                if let Some(target) = &target {
                    super::validate_fingerprint(target)?;
                }
                let materials: Vec<_> = certificate
                    .materials()
                    .filter(|part| {
                        target
                            .as_ref()
                            .is_none_or(|target| part.fingerprint.eq_ignore_ascii_case(target))
                            && part.local_secret()
                    })
                    .collect();
                if materials.is_empty() {
                    return Err(invalid(
                        "no matching local private material; card PINs are managed on the card",
                    ));
                }
                super::agent::change(&self.home, &materials, current, new)?;
            }
            action => {
                owned(&certificate)?;
                let args: Vec<String> = match action {
                    ManagementAction::AddUid {
                        name,
                        email,
                        comment,
                    } => vec![
                        "--quick-add-uid".into(),
                        fingerprint.into(),
                        uid_string(&name, &email, &comment)?,
                    ],
                    ManagementAction::SetPrimaryUid { uid_hash } => vec![
                        "--quick-set-primary-uid".into(),
                        fingerprint.into(),
                        uid(&certificate, &uid_hash)?.label.clone(),
                    ],
                    ManagementAction::RevokeUid {
                        uid_hash,
                        confirmed,
                    } => {
                        confirm(confirmed)?;
                        if certificate
                            .user_ids
                            .iter()
                            .filter(|u| !u.revoked && !u.attribute)
                            .count()
                            <= 1
                        {
                            return Err(invalid("cannot revoke the last active text UID"));
                        }
                        vec![
                            "--quick-revoke-uid".into(),
                            fingerprint.into(),
                            uid(&certificate, &uid_hash)?.label.clone(),
                        ]
                    }
                    ManagementAction::DeleteUid {
                        uid_hash,
                        confirmed,
                    } => {
                        confirm(confirmed)?;
                        if certificate
                            .user_ids
                            .iter()
                            .filter(|u| !u.revoked && !u.attribute)
                            .count()
                            <= 1
                        {
                            return Err(invalid("cannot delete the last active text UID"));
                        }
                        let selected = uid(&certificate, &uid_hash)?;
                        self.interact(
                            &["--edit-key", fingerprint],
                            vec![
                                format!("uid {}", selected.index),
                                "deluid".into(),
                                "save".into(),
                            ],
                            None,
                            password,
                        )?;
                        Vec::new()
                    }
                    ManagementAction::SetExpiry {
                        target,
                        expiry: value,
                    } => {
                        expiry(&value)?;
                        let mut args = vec!["--quick-set-expire".into(), fingerprint.into(), value];
                        if let Some(target) = target {
                            super::validate_fingerprint(&target)?;
                            if !certificate.subkeys.iter().any(|s| {
                                s.fingerprint.eq_ignore_ascii_case(&target)
                                    && !s.revoked
                                    && !s.restricted
                            }) {
                                return Err(invalid("active subkey not found on this certificate"));
                            }
                            args.push(target);
                        }
                        args
                    }
                    ManagementAction::AddSubkey {
                        algorithm,
                        usage,
                        expiry: value,
                    } => {
                        expiry(&value)?;
                        let algorithm = if let Ok(profile) = Profile::from_id(&algorithm) {
                            let (signing, encryption) = profile.algorithms();
                            if usage == SubkeyUsage::Encrypt {
                                encryption.to_owned()
                            } else {
                                signing.to_owned()
                            }
                        } else {
                            algorithm
                        };
                        self.validate_algorithm(&algorithm, &[usage], false)?;
                        let usage = match usage {
                            SubkeyUsage::Encrypt => "encr",
                            SubkeyUsage::Sign => "sign",
                            SubkeyUsage::Authenticate => "auth",
                        };
                        vec![
                            "--quick-add-key".into(),
                            fingerprint.into(),
                            algorithm,
                            usage.into(),
                            value,
                        ]
                    }
                    ManagementAction::RevokeSubkey {
                        target,
                        reason,
                        description,
                        confirmed,
                    } => {
                        confirm(confirmed)?;
                        validate_reason(reason, &description)?;
                        super::validate_fingerprint(&target)?;
                        if !certificate
                            .subkeys
                            .iter()
                            .any(|s| s.fingerprint.eq_ignore_ascii_case(&target) && !s.revoked)
                        {
                            return Err(invalid("active subkey not found on this certificate"));
                        }
                        self.interact(
                            &["--edit-key", fingerprint],
                            vec![format!("key {target}"), "revkey".into(), "save".into()],
                            Some((reason, &description)),
                            password,
                        )?;
                        Vec::new()
                    }
                    ManagementAction::RevokeKey {
                        reason,
                        description,
                        confirmed,
                    } => {
                        confirm(confirmed)?;
                        let data = self.revocation_certificate(
                            fingerprint,
                            reason,
                            &description,
                            password,
                        )?;
                        self.import_revocation(fingerprint, &data)?;
                        Vec::new()
                    }
                    ManagementAction::DeleteKey { .. }
                    | ManagementAction::DeleteSubkey { .. }
                    | ManagementAction::ChangePassphrase { .. } => unreachable!(),
                };
                if !args.is_empty() {
                    let args: Vec<_> = args.iter().map(String::as_str).collect();
                    let output = self.execute(&args, &[], password)?;
                    if !output.success {
                        return Err(Error::Gpg(output.diagnostics));
                    }
                }
            }
        }
        self.key_details(fingerprint).map(Some)
    }

    pub fn revocation_certificate(
        &self,
        fingerprint: &str,
        reason: u8,
        description: &str,
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        validate_reason(reason, description)?;
        let certificate = self.key_details(fingerprint)?;
        owned(&certificate)?;
        let file = tempfile::NamedTempFile::new()?;
        let path = file
            .path()
            .to_str()
            .ok_or_else(|| invalid("revocation output path"))?;
        self.interact(
            &[
                "--armor",
                "--output",
                path,
                "--generate-revocation",
                fingerprint,
            ],
            Vec::new(),
            Some((reason, description)),
            password,
        )?;
        let data = Zeroizing::new(crate::read_limited(file.path(), MAX_DOCUMENT)?);
        super::packets::validate_revocation(&data, &certificate.primary.fingerprint)?;
        Ok(data)
    }

    pub fn import_revocation(&self, fingerprint: &str, data: &[u8]) -> Result<ImportReport> {
        let certificate = self.key_details(fingerprint)?;
        let data = super::packets::validate_revocation(data, &certificate.primary.fingerprint)?;
        let report = self.import_with_password(&data, None)?;
        if !self.key_details(fingerprint)?.primary.revoked {
            return Err(invalid("the selected certificate was not revoked"));
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openpgp::{Options, SecretExport};

    const PASSWORD: &str = "old test passphrase long";
    struct Fixture {
        directory: tempfile::TempDir,
        gpg: Gpg,
        fingerprint: String,
    }
    impl Fixture {
        fn new(label: &str) -> Self {
            Self::with_profile(label, Profile::Curve25519)
        }
        fn with_profile(label: &str, profile: Profile) -> Self {
            let directory = tempfile::tempdir().unwrap();
            let gpg = Gpg::new(directory.path().join("gpg")).unwrap();
            gpg.generate(label, "test@example.invalid", PASSWORD, profile)
                .unwrap();
            let fingerprint = gpg.keys().unwrap()[0].fingerprint.clone();
            Self {
                directory,
                gpg,
                fingerprint,
            }
        }
        fn manage(&self, action: ManagementAction) -> Result<Option<Certificate>> {
            self.gpg
                .manage_key(&self.fingerprint, action, Some(PASSWORD), None)
        }
        fn details(&self) -> Certificate {
            self.gpg.key_details(&self.fingerprint).unwrap()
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

    #[test]
    fn uid_expiry_subkey_lifecycle_and_invalid_targets() {
        let fixture = Fixture::new("Alice");
        let before = fixture.details();
        assert_eq!(before.version, Some(4));
        assert!(before.primary.local_secret() && before.primary.has_usage("certify"));
        assert!(before.primary.has_usage("sign"));
        assert_eq!(before.subkeys.len(), 1);
        assert!(before.subkeys[0].local_secret());
        assert!(!before.user_ids[0].certifications.is_empty());
        let original_uid = before.user_ids[0].hash.clone();
        let encryption = before.subkeys[0].fingerprint.clone();
        let certificate = fixture
            .manage(ManagementAction::SetExpiry {
                target: None,
                expiry: "0".into(),
            })
            .unwrap()
            .unwrap();
        assert!(certificate.primary.expires_at.is_none());
        let certificate = fixture
            .manage(ManagementAction::SetExpiry {
                target: None,
                expiry: "2y".into(),
            })
            .unwrap()
            .unwrap();
        assert!(certificate.primary.expires_at.unwrap() > before.primary.expires_at.unwrap());
        let certificate = fixture
            .manage(ManagementAction::SetExpiry {
                target: Some(encryption.clone()),
                expiry: "0".into(),
            })
            .unwrap()
            .unwrap();
        assert!(certificate.subkeys[0].expires_at.is_none());
        let certificate = fixture
            .manage(ManagementAction::AddUid {
                name: "Aɣurzil".into(),
                email: "work@example.invalid".into(),
                comment: "Work".into(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(certificate.user_ids.len(), 2);
        let work = certificate
            .user_ids
            .iter()
            .find(|u| u.label.contains("Aɣurzil"))
            .unwrap()
            .hash
            .clone();
        let certificate = fixture
            .manage(ManagementAction::SetPrimaryUid {
                uid_hash: work.clone(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            certificate
                .user_ids
                .iter()
                .find(|u| u.primary)
                .unwrap()
                .hash,
            work
        );
        fixture
            .manage(ManagementAction::AddUid {
                name: "Temporary".into(),
                email: "temp@example.invalid".into(),
                comment: String::new(),
            })
            .unwrap();
        let temporary = fixture
            .details()
            .user_ids
            .into_iter()
            .find(|u| u.label.starts_with("Temporary"))
            .unwrap()
            .hash;
        assert!(fixture
            .manage(ManagementAction::DeleteUid {
                uid_hash: temporary.clone(),
                confirmed: false
            })
            .is_err());
        let certificate = fixture
            .manage(ManagementAction::DeleteUid {
                uid_hash: temporary.clone(),
                confirmed: true,
            })
            .unwrap()
            .unwrap();
        assert!(!certificate.user_ids.iter().any(|u| u.hash == temporary));
        let certificate = fixture
            .manage(ManagementAction::DeleteUid {
                uid_hash: original_uid.clone(),
                confirmed: true,
            })
            .unwrap()
            .unwrap();
        assert!(!certificate.user_ids.iter().any(|u| u.hash == original_uid));
        assert!(certificate
            .user_ids
            .iter()
            .any(|u| u.hash == work && u.primary));
        fixture
            .manage(ManagementAction::AddUid {
                name: "Alice".into(),
                email: "test@example.invalid".into(),
                comment: String::new(),
            })
            .unwrap();
        let certificate = fixture
            .manage(ManagementAction::RevokeUid {
                uid_hash: original_uid.clone(),
                confirmed: true,
            })
            .unwrap()
            .unwrap();
        assert!(
            certificate
                .user_ids
                .iter()
                .find(|u| u.hash == original_uid)
                .unwrap()
                .revoked
        );
        assert!(fixture
            .manage(ManagementAction::RevokeUid {
                uid_hash: work.clone(),
                confirmed: true
            })
            .is_err());
        assert!(fixture
            .manage(ManagementAction::DeleteUid {
                uid_hash: work,
                confirmed: true
            })
            .is_err());
        let certificate = fixture
            .manage(ManagementAction::AddSubkey {
                algorithm: "curve25519".into(),
                usage: SubkeyUsage::Sign,
                expiry: "1y".into(),
            })
            .unwrap()
            .unwrap();
        assert_eq!(certificate.subkeys.len(), 2);
        assert!(certificate.subkeys[1].has_usage("sign"));
        let signing = certificate.subkeys[1].fingerprint.clone();
        let certificate = fixture
            .manage(ManagementAction::AddSubkey {
                algorithm: "curve25519".into(),
                usage: SubkeyUsage::Authenticate,
                expiry: "1y".into(),
            })
            .unwrap()
            .unwrap();
        assert!(certificate.subkeys[2].has_usage("authenticate"));
        let certificate = fixture
            .manage(ManagementAction::RevokeSubkey {
                target: encryption.clone(),
                reason: 1,
                description: "Compromised test subkey".into(),
                confirmed: true,
            })
            .unwrap()
            .unwrap();
        assert!(!certificate.primary.revoked);
        assert!(
            certificate
                .subkeys
                .iter()
                .find(|s| s.fingerprint == encryption)
                .unwrap()
                .revoked
        );
        assert!(
            !certificate
                .subkeys
                .iter()
                .find(|s| s.fingerprint == signing)
                .unwrap()
                .revoked
        );
        assert!(!fixture.gpg.keys().unwrap()[0].encrypt);
        for action in [
            ManagementAction::SetExpiry {
                target: Some(encryption),
                expiry: "2y".into(),
            },
            ManagementAction::SetExpiry {
                target: Some("0".repeat(40)),
                expiry: "1y".into(),
            },
            ManagementAction::SetExpiry {
                target: None,
                expiry: "--bad-option".into(),
            },
            ManagementAction::SetPrimaryUid {
                uid_hash: "unknown".into(),
            },
            ManagementAction::AddSubkey {
                algorithm: "rsa1024".into(),
                usage: SubkeyUsage::Sign,
                expiry: "1y".into(),
            },
            ManagementAction::AddUid {
                name: "Alice\nquit".into(),
                email: "invalid".into(),
                comment: String::new(),
            },
        ] {
            assert!(fixture.manage(action).is_err());
        }
        assert!(expiry("2032-02-29").is_ok());
        assert!(expiry("2031-02-29").is_err());
        assert!(expiry("2030-02-31").is_err());
        assert!(expiry("100y").is_err());
        let generated = fixture
            .gpg
            .execute(
                &[
                    "--faked-system-time",
                    "1577836800!",
                    "--quick-generate-key",
                    "Expired <expired@example.invalid>",
                    "ed25519",
                    "sign",
                    "1d",
                ],
                &[],
                Some(PASSWORD),
            )
            .unwrap();
        assert!(generated.success);
        let expired = generated
            .status
            .lines()
            .find_map(|line| line.strip_prefix("[GNUPG:] KEY_CREATED P "))
            .unwrap();
        assert!(fixture.gpg.key_details(expired).unwrap().primary.expired);
        let renewed = fixture
            .gpg
            .manage_key(
                expired,
                ManagementAction::SetExpiry {
                    target: None,
                    expiry: "1y".into(),
                },
                Some(PASSWORD),
                None,
            )
            .unwrap()
            .unwrap();
        assert!(!renewed.primary.expired);
    }

    #[test]
    fn revocation_certificate_binding_deletion_and_restore() {
        let alice = Fixture::new("Alice");
        let bob = Fixture::new("Bob");
        let automatic = std::fs::read(
            alice
                .gpg
                .home()
                .join("openpgp-revocs.d")
                .join(format!("{}.rev", alice.fingerprint)),
        )
        .unwrap();
        assert!(super::super::packets::validate_revocation(&automatic, &alice.fingerprint).is_ok());
        let backup_a = alice
            .gpg
            .export_key(
                &alice.fingerprint,
                true,
                SecretExport::Full,
                true,
                Some(PASSWORD),
            )
            .unwrap();
        let backup_b = bob
            .gpg
            .export_key(
                &bob.fingerprint,
                true,
                SecretExport::Full,
                true,
                Some(PASSWORD),
            )
            .unwrap();
        let revocation = alice
            .gpg
            .revocation_certificate(
                &alice.fingerprint,
                3,
                "Retired test identity",
                Some(PASSWORD),
            )
            .unwrap();
        assert!(!alice.details().primary.revoked);
        assert!(bob
            .gpg
            .import_revocation(&bob.fingerprint, &revocation)
            .is_err());
        assert!(!bob.details().primary.revoked);
        let mut invalid =
            super::super::packets::validate_revocation(&revocation, &alice.fingerprint).unwrap();
        for end in 0..invalid.len() {
            assert!(super::super::packets::validate_revocation(
                &invalid[..end],
                &alice.fingerprint
            )
            .is_err());
        }
        let last = invalid.len() - 1;
        invalid[last] ^= 1;
        assert!(alice
            .gpg
            .import_revocation(&alice.fingerprint, &invalid)
            .is_err());
        assert!(!alice.details().primary.revoked);
        alice
            .gpg
            .import_revocation(&alice.fingerprint, &revocation)
            .unwrap();
        assert!(alice.details().primary.revoked);
        assert!(!alice.gpg.keys().unwrap()[0].encrypt);
        assert!(alice
            .manage(ManagementAction::SetExpiry {
                target: None,
                expiry: "2y".into()
            })
            .is_err());
        assert!(alice
            .manage(ManagementAction::DeleteKey {
                scope: DeleteScope::Both,
                confirmed: false
            })
            .is_err());
        assert!(bob
            .manage(ManagementAction::DeleteKey {
                scope: DeleteScope::Public,
                confirmed: true
            })
            .is_err());
        let certificate = bob
            .manage(ManagementAction::DeleteKey {
                scope: DeleteScope::Secret,
                confirmed: true,
            })
            .unwrap()
            .unwrap();
        assert!(certificate.materials().all(|p| !p.secret_available));
        assert!(!bob.gpg.keys().unwrap()[0].secret);
        bob.manage(ManagementAction::DeleteKey {
            scope: DeleteScope::Public,
            confirmed: true,
        })
        .unwrap();
        assert!(bob.gpg.keys().unwrap().is_empty());
        bob.gpg
            .import_with_password(&backup_b, Some(PASSWORD))
            .unwrap();
        assert!(bob.gpg.keys().unwrap()[0].secret);
        alice
            .manage(ManagementAction::DeleteKey {
                scope: DeleteScope::Both,
                confirmed: true,
            })
            .unwrap();
        assert!(alice.gpg.keys().unwrap().is_empty());
        alice
            .gpg
            .import_with_password(&backup_a, Some(PASSWORD))
            .unwrap();
        alice
            .manage(ManagementAction::RevokeKey {
                reason: 1,
                description: String::new(),
                confirmed: true,
            })
            .unwrap();
        assert!(alice.details().primary.revoked);
    }

    #[cfg(unix)]
    #[test]
    fn all_local_and_individual_passphrase_changes_validate_old_values() {
        let fixture = Fixture::new("Alice");
        let fingerprint = &fixture.fingerprint;
        fixture
            .gpg
            .generate("Bob", "bob@example.invalid", PASSWORD, Profile::Curve25519)
            .unwrap();
        let bob = fixture
            .gpg
            .keys()
            .unwrap()
            .into_iter()
            .find(|key| key.label.starts_with("Bob "))
            .unwrap()
            .fingerprint;
        let bob_subkey = fixture.gpg.key_details(&bob).unwrap().subkeys[0]
            .fingerprint
            .clone();
        let adsk = fixture
            .gpg
            .execute(
                &["--quick-add-adsk", fingerprint, &bob_subkey],
                &[],
                Some(PASSWORD),
            )
            .unwrap();
        assert!(adsk.success);
        assert!(fixture
            .gpg
            .manage_key(
                fingerprint,
                ManagementAction::DeleteSubkey {
                    target: bob_subkey.clone(),
                    scope: DeleteScope::Both,
                    confirmed: true
                },
                None,
                None
            )
            .is_err());
        assert!(fixture
            .gpg
            .export_subkeys(
                fingerprint,
                std::slice::from_ref(&bob_subkey),
                true,
                false,
                Some(PASSWORD)
            )
            .is_err());
        assert!(fixture
            .gpg
            .manage_key(
                fingerprint,
                ManagementAction::SetExpiry {
                    target: Some(bob_subkey.clone()),
                    expiry: "2y".into()
                },
                Some(PASSWORD),
                None
            )
            .is_err());
        assert!(
            fixture
                .details()
                .subkeys
                .iter()
                .find(|part| part.fingerprint == bob_subkey)
                .unwrap()
                .restricted
        );
        let next = "Tafyirt n ɣef%2026 long";
        let third = "third test passphrase long";
        let sub_password = "subkey only passphrase long";
        let action = || ManagementAction::ChangePassphrase { target: None };
        assert!(fixture
            .gpg
            .manage_key(fingerprint, action(), Some("wrong password"), Some(next))
            .is_err());
        fixture
            .gpg
            .manage_key(fingerprint, action(), Some(PASSWORD), Some(next))
            .unwrap();
        assert!(fixture
            .gpg
            .manage_key(fingerprint, action(), Some(PASSWORD), Some(third))
            .is_err());
        fixture
            .gpg
            .manage_key(fingerprint, action(), Some(next), Some(third))
            .unwrap();
        let subkey = fixture.details().subkeys[0].fingerprint.clone();
        fixture
            .gpg
            .manage_key(
                fingerprint,
                ManagementAction::ChangePassphrase {
                    target: Some(subkey),
                },
                Some(third),
                Some(sub_password),
            )
            .unwrap();
        // A mismatch on the subkey must be detected before changing the primary.
        assert!(fixture
            .gpg
            .manage_key(
                fingerprint,
                action(),
                Some(third),
                Some("fourth test passphrase long")
            )
            .is_err());
        fixture
            .gpg
            .manage_key(
                fingerprint,
                ManagementAction::ChangePassphrase {
                    target: Some(fingerprint.clone()),
                },
                Some(third),
                Some("fourth test passphrase long"),
            )
            .unwrap();
        let ciphertext = fixture
            .gpg
            .encrypt_with_options(
                std::slice::from_ref(fingerprint),
                b"restored secret subkey",
                None,
                Options::default(),
                None,
            )
            .unwrap();
        assert_eq!(
            fixture
                .gpg
                .decrypt_with_password(&ciphertext, Some(sub_password))
                .unwrap()
                .as_slice(),
            b"restored secret subkey"
        );
        let signature = fixture
            .gpg
            .sign_with_options(
                fingerprint,
                b"new primary password",
                Options::default(),
                Some("fourth test passphrase long"),
            )
            .unwrap();
        assert!(
            fixture
                .gpg
                .verify_report(b"new primary password", Some(&signature), None)
                .unwrap()
                .report
                .all_valid
        );
        let generated = fixture
            .gpg
            .execute(
                &[
                    "--quick-generate-key",
                    "Legacy <legacy@example.invalid>",
                    "ed25519",
                    "sign",
                    "1y",
                ],
                &[],
                Some(""),
            )
            .unwrap();
        assert!(generated.success);
        let legacy = generated
            .status
            .lines()
            .find_map(|line| line.strip_prefix("[GNUPG:] KEY_CREATED P "))
            .unwrap();
        fixture
            .gpg
            .manage_key(legacy, action(), Some(""), Some(next))
            .unwrap();
        assert!(fixture
            .gpg
            .manage_key(legacy, action(), Some(""), Some(third))
            .is_err());
        // An ADSK reference must not re-protect another certificate's private key.
        fixture
            .gpg
            .manage_key(&bob, action(), Some(PASSWORD), Some(next))
            .unwrap();
        fixture
            .gpg
            .manage_key(
                fingerprint,
                ManagementAction::DeleteKey {
                    scope: DeleteScope::Both,
                    confirmed: true,
                },
                None,
                None,
            )
            .unwrap();
        assert!(fixture.gpg.key_details(&bob).unwrap().subkeys[0].secret_available);
        let bob_message = fixture
            .gpg
            .encrypt_with_options(
                std::slice::from_ref(&bob),
                b"ADSK private key preserved",
                None,
                Options::default(),
                None,
            )
            .unwrap();
        assert_eq!(
            fixture
                .gpg
                .decrypt_with_password(&bob_message, Some(next))
                .unwrap()
                .as_slice(),
            b"ADSK private key preserved"
        );
    }

    #[test]
    fn missing_private_primary_keeps_subkeys_but_cannot_certify() {
        let source = Fixture::new("Alice");
        let directory = tempfile::tempdir().unwrap();
        let subkeys = Gpg::new(directory.path().join("gpg")).unwrap();
        let exported = source
            .gpg
            .execute(
                &["--armor", "--export-secret-subkeys", &source.fingerprint],
                &[],
                Some(PASSWORD),
            )
            .unwrap();
        assert!(exported.success);
        subkeys
            .import_with_password(&exported.data, Some(PASSWORD))
            .unwrap();
        let certificate = subkeys.key_details(&source.fingerprint).unwrap();
        assert!(!certificate.primary.secret_available);
        assert!(certificate.subkeys[0].local_secret());
        let summary = certificate.summary();
        assert!(summary.secret && summary.encrypt && !summary.sign);
        assert!(subkeys
            .manage_key(
                &source.fingerprint,
                ManagementAction::AddUid {
                    name: "New UID".into(),
                    email: "new@example.invalid".into(),
                    comment: String::new()
                },
                Some(PASSWORD),
                None
            )
            .is_err());
        let encrypted = source
            .gpg
            .encrypt_with_options(
                std::slice::from_ref(&source.fingerprint),
                b"offline primary",
                None,
                Options::default(),
                None,
            )
            .unwrap();
        assert_eq!(
            subkeys
                .decrypt_with_password(&encrypted, Some(PASSWORD))
                .unwrap()
                .as_slice(),
            b"offline primary"
        );
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(subkeys.home())
            .args(["--kill", "gpg-agent"])
            .status();
    }

    #[cfg(unix)]
    #[test]
    fn default_rsa_profile_manages_expiry_passphrase_and_revocation() {
        let fixture = Fixture::with_profile("RSA lifecycle", Profile::Rsa4096);
        assert_eq!(fixture.details().primary.bits, Some(4096));
        fixture
            .manage(ManagementAction::SetExpiry {
                target: None,
                expiry: "2y".into(),
            })
            .unwrap();
        fixture
            .manage(ManagementAction::AddUid {
                name: "RSA work".into(),
                email: "rsa@example.invalid".into(),
                comment: String::new(),
            })
            .unwrap();
        let password = "new RSA lifecycle passphrase";
        fixture
            .gpg
            .manage_key(
                &fixture.fingerprint,
                ManagementAction::ChangePassphrase { target: None },
                Some(PASSWORD),
                Some(password),
            )
            .unwrap();
        let signature = fixture
            .gpg
            .sign_with_options(
                &fixture.fingerprint,
                b"RSA changed passphrase",
                Options::default(),
                Some(password),
            )
            .unwrap();
        assert!(
            fixture
                .gpg
                .verify_report(b"RSA changed passphrase", Some(&signature), None)
                .unwrap()
                .report
                .all_valid
        );
        let revocation = fixture
            .gpg
            .revocation_certificate(&fixture.fingerprint, 2, "Superseded", Some(password))
            .unwrap();
        fixture
            .gpg
            .import_revocation(&fixture.fingerprint, &revocation)
            .unwrap();
        assert!(fixture.details().primary.revoked);
    }
}
