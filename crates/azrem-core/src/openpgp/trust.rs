use super::{Certificate, Gpg, Result};
use crate::Error;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerTrust {
    Unknown,
    Never,
    Marginal,
    Full,
    Ultimate,
}

impl OwnerTrust {
    fn value(self) -> u8 {
        match self {
            Self::Unknown => 2,
            Self::Never => 3,
            Self::Marginal => 4,
            Self::Full => 5,
            Self::Ultimate => 6,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificationScope {
    Local,
    Exportable,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum TrustAction {
    SetOwnerTrust {
        fingerprints: Vec<String>,
        level: OwnerTrust,
    },
    CertifyUid {
        fingerprint: String,
        uid_hash: String,
        signer: String,
        scope: CertificationScope,
        level: u8,
        expiry: String,
    },
    RevokeCertification {
        fingerprint: String,
        uid_hash: String,
        signer: String,
        confirmed: bool,
    },
    CheckCertifications {
        fingerprint: String,
    },
}

fn invalid(text: &str) -> Error {
    Error::Invalid(text.into())
}

impl Gpg {
    pub fn set_owner_trust(&self, fingerprints: &[String], level: OwnerTrust) -> Result<()> {
        if fingerprints.is_empty() || fingerprints.len() > 1024 {
            return Err(invalid("select between 1 and 1024 primary fingerprints"));
        }
        let known = self.certificates()?;
        let mut values = BTreeSet::new();
        // Validate every target before importing any trust decision.
        for fingerprint in fingerprints {
            super::validate_fingerprint(fingerprint)?;
            let cert = known
                .iter()
                .find(|c| c.primary.fingerprint.eq_ignore_ascii_case(fingerprint))
                .ok_or_else(|| {
                    invalid("owner trust target is not a primary certificate in this keyring")
                })?;
            values.insert(cert.primary.fingerprint.clone());
        }
        let input: String = values
            .iter()
            .map(|fp| format!("{fp}:{}:\n", level.value()))
            .collect();
        self.run(&["--import-ownertrust"], input.as_bytes())?;
        self.run(&["--check-trustdb"], &[])?;
        Ok(())
    }

    pub fn manage_trust(
        &self,
        action: TrustAction,
        password: Option<&str>,
    ) -> Result<Option<Certificate>> {
        let (fingerprint, uid_hash, signer, parameters) = match action {
            TrustAction::SetOwnerTrust {
                fingerprints,
                level,
            } => {
                self.set_owner_trust(&fingerprints, level)?;
                return if fingerprints.len() == 1 {
                    self.key_details(&fingerprints[0]).map(Some)
                } else {
                    Ok(None)
                };
            }
            TrustAction::CheckCertifications { fingerprint } => {
                return self.checked_key_details(&fingerprint).map(Some)
            }
            TrustAction::CertifyUid {
                fingerprint,
                uid_hash,
                signer,
                scope,
                level,
                expiry,
            } => {
                if level > 3 {
                    return Err(invalid("certification level must be between 0 and 3"));
                }
                super::lifecycle::expiry(&expiry)?;
                (fingerprint, uid_hash, signer, Some((scope, level, expiry)))
            }
            TrustAction::RevokeCertification {
                fingerprint,
                uid_hash,
                signer,
                confirmed,
            } => {
                if !confirmed {
                    return Err(invalid("explicit confirmation required"));
                }
                (fingerprint, uid_hash, signer, None)
            }
        };
        super::validate_fingerprint(&signer)?;
        let target = self.key_details(&fingerprint)?;
        let author = self.key_details(&signer)?;
        if target.primary.fingerprint == author.primary.fingerprint {
            return Err(invalid("self-certification is managed through the UID lifecycle, not third-party certification"));
        }
        if !author.primary.local_secret()
            || !author.primary.has_usage("certify")
            || author.primary.revoked
            || author.primary.disabled
            || parameters.is_some() && author.primary.expired
        {
            return Err(invalid(
                "an available local primary certification key is required",
            ));
        }
        if !target.primary.usable() {
            return Err(invalid("target certificate is not usable"));
        }
        let uid = target
            .user_ids
            .iter()
            .find(|u| u.hash == uid_hash && !u.attribute && !u.revoked)
            .ok_or_else(|| invalid("active text UID not found on target certificate"))?;
        if target
            .user_ids
            .iter()
            .filter(|u| !u.attribute && !u.revoked && u.label == uid.label)
            .count()
            != 1
        {
            return Err(invalid("ambiguous duplicate UID labels"));
        }
        let exact_uid = format!("={}", uid.label);
        let mut args = vec![
            "--local-user".to_owned(),
            author.primary.fingerprint.clone(),
        ];
        if let Some((scope, level, expiry)) = parameters {
            args.extend([
                "--default-cert-level".into(),
                level.to_string(),
                "--default-cert-expire".into(),
                expiry,
                "--force-sign-key".into(),
                match scope {
                    CertificationScope::Local => "--quick-lsign-key",
                    CertificationScope::Exportable => "--quick-sign-key",
                }
                .into(),
                target.primary.fingerprint.clone(),
                exact_uid,
            ]);
        } else {
            if !uid.certifications.iter().any(|s| {
                !s.revoked
                    && s.signer_fingerprint
                        .as_deref()
                        .is_some_and(|fp| fp.eq_ignore_ascii_case(&signer))
            }) {
                return Err(invalid(
                    "no active certification from the selected signer on this UID",
                ));
            }
            args.extend([
                "--quick-revoke-sig".into(),
                target.primary.fingerprint.clone(),
                author.primary.fingerprint.clone(),
                exact_uid,
            ]);
        }
        let refs: Vec<_> = args.iter().map(String::as_str).collect();
        let output = self.execute(&refs, &[], password)?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        self.run(&["--check-trustdb"], &[])?;
        self.checked_key_details(&target.primary.fingerprint)
            .map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openpgp::{ManagementAction, Options, Profile};

    #[test]
    fn owner_trust_targeted_local_and_exportable_certifications() {
        let directory = tempfile::tempdir().unwrap();
        let gpg = Gpg::new(directory.path().join("gpg")).unwrap();
        let receiver = Gpg::new(directory.path().join("receiver")).unwrap();
        let password = "trust test passphrase long";
        gpg.generate(
            "Alice",
            "alice@example.invalid",
            password,
            Profile::Curve25519,
        )
        .unwrap();
        let alice = gpg.keys().unwrap()[0].fingerprint.clone();
        gpg.generate("Bob", "bob@example.invalid", password, Profile::Curve25519)
            .unwrap();
        let bob = gpg
            .keys()
            .unwrap()
            .into_iter()
            .find(|k| k.label.starts_with("Bob "))
            .unwrap()
            .fingerprint;
        let cert = gpg
            .manage_key(
                &bob,
                ManagementAction::AddUid {
                    name: "Bob Work".into(),
                    email: "work@example.invalid".into(),
                    comment: String::new(),
                },
                Some(password),
                None,
            )
            .unwrap()
            .unwrap();
        let work = cert
            .user_ids
            .iter()
            .find(|u| u.label.starts_with("Bob Work"))
            .unwrap()
            .hash
            .clone();
        let personal = cert
            .user_ids
            .iter()
            .find(|u| u.hash != work)
            .unwrap()
            .hash
            .clone();
        for (level, value) in [
            (OwnerTrust::Never, "n"),
            (OwnerTrust::Marginal, "m"),
            (OwnerTrust::Full, "f"),
            (OwnerTrust::Ultimate, "u"),
            (OwnerTrust::Unknown, "q"),
        ] {
            gpg.set_owner_trust(std::slice::from_ref(&bob), level)
                .unwrap();
            assert_eq!(gpg.key_details(&bob).unwrap().owner_trust, value);
        }
        assert!(gpg
            .set_owner_trust(&[bob.clone(), "0".repeat(40)], OwnerTrust::Ultimate)
            .is_err());
        assert_eq!(gpg.key_details(&bob).unwrap().owner_trust, "q");
        let certify = |scope| TrustAction::CertifyUid {
            fingerprint: bob.clone(),
            uid_hash: work.clone(),
            signer: alice.clone(),
            scope,
            level: 3,
            expiry: "1y".into(),
        };
        let cert = gpg
            .manage_trust(certify(CertificationScope::Local), Some(password))
            .unwrap()
            .unwrap();
        let signed = cert.user_ids.iter().find(|u| u.hash == work).unwrap();
        assert!(signed
            .certifications
            .iter()
            .any(|s| s.signer_fingerprint.as_deref() == Some(&alice)
                && s.checked
                && s.validity == "!"));
        assert!(!cert
            .user_ids
            .iter()
            .find(|u| u.hash == personal)
            .unwrap()
            .certifications
            .iter()
            .any(|s| s.signer_fingerprint.as_deref() == Some(&alice)));
        receiver
            .import(gpg.export_public(&bob).unwrap().as_bytes())
            .unwrap();
        assert!(!receiver
            .key_details(&bob)
            .unwrap()
            .user_ids
            .iter()
            .flat_map(|u| &u.certifications)
            .any(|s| s.signer_fingerprint.as_deref() == Some(&alice)));
        gpg.manage_trust(certify(CertificationScope::Exportable), Some(password))
            .unwrap();
        receiver
            .import(gpg.export_public(&bob).unwrap().as_bytes())
            .unwrap();
        assert!(receiver
            .key_details(&bob)
            .unwrap()
            .user_ids
            .iter()
            .flat_map(|u| &u.certifications)
            .any(|s| s.signer_fingerprint.as_deref() == Some(&alice)));
        let missing = receiver.checked_key_details(&bob).unwrap();
        assert!(missing
            .user_ids
            .iter()
            .flat_map(|u| &u.certifications)
            .any(|s| s.signer_fingerprint.as_deref() == Some(&alice) && s.validity == "?"));
        receiver
            .import(gpg.export_public(&alice).unwrap().as_bytes())
            .unwrap();
        let checked = receiver.checked_key_details(&bob).unwrap();
        assert!(checked
            .user_ids
            .iter()
            .flat_map(|u| &u.certifications)
            .any(|s| s.signer_fingerprint.as_deref() == Some(&alice) && s.validity == "!"));
        let revoked = gpg
            .manage_trust(
                TrustAction::RevokeCertification {
                    fingerprint: bob.clone(),
                    uid_hash: work.clone(),
                    signer: alice.clone(),
                    confirmed: true,
                },
                Some(password),
            )
            .unwrap()
            .unwrap();
        assert!(revoked
            .user_ids
            .iter()
            .find(|u| u.hash == work)
            .unwrap()
            .certifications
            .iter()
            .any(|s| s.signer_fingerprint.as_deref() == Some(&alice)
                && s.revoked
                && !s.revocation));
        assert!(gpg
            .manage_trust(
                TrustAction::CertifyUid {
                    fingerprint: alice.clone(),
                    uid_hash: work,
                    signer: alice.clone(),
                    scope: CertificationScope::Local,
                    level: 0,
                    expiry: "0".into()
                },
                Some(password)
            )
            .is_err());
        let signed = gpg
            .sign_with_options(
                &alice,
                b"message signature is distinct",
                Options::default(),
                Some(password),
            )
            .unwrap();
        assert!(
            gpg.verify_report(b"message signature is distinct", Some(&signed), None)
                .unwrap()
                .report
                .all_valid
        );
        for home in [gpg.home(), receiver.home()] {
            let _ = std::process::Command::new("gpgconf")
                .arg("--homedir")
                .arg(home)
                .args(["--kill", "gpg-agent"])
                .status();
        }
    }
}
