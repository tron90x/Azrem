use super::{Certificate, DeleteScope, Gpg, ManagementAction, SecretExport, SubkeyUsage};
use crate::{Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ripemd::{Digest, Ripemd160};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::{Cursor, Write},
    path::PathBuf,
};

pub const MAX_PHOTO: usize = 256 * 1024;
fn invalid(message: &str) -> Error {
    Error::Invalid(message.into())
}

#[derive(Clone, Serialize)]
pub struct KeyAlgorithm {
    pub id: String,
    pub bits: u32,
    pub primary: bool,
    pub usages: Vec<SubkeyUsage>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationSubkey {
    pub algorithm: String,
    pub usages: Vec<SubkeyUsage>,
    pub expiry: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdvancedGeneration {
    pub name: String,
    pub email: String,
    pub comment: String,
    pub primary_algorithm: String,
    pub primary_sign: bool,
    pub primary_expiry: String,
    pub subkeys: Vec<GenerationSubkey>,
}
#[derive(Serialize)]
pub struct GenerationOutcome {
    pub fingerprint: String,
    pub subkeys: Vec<String>,
    pub complete: bool,
    pub error: Option<String>,
}

fn validate_spec(
    catalog: &[KeyAlgorithm],
    algorithm: &str,
    usages: &[SubkeyUsage],
    primary: bool,
) -> Result<()> {
    let spec = catalog
        .iter()
        .find(|spec| spec.id == algorithm)
        .ok_or_else(|| invalid("algorithm is not announced by this GnuPG"))?;
    if primary && !spec.primary
        || !primary && usages.is_empty()
        || usages.len() > 3
        || usages
            .iter()
            .enumerate()
            .any(|(index, usage)| usages[..index].contains(usage) || !spec.usages.contains(usage))
        || !algorithm.starts_with("rsa")
            && usages.contains(&SubkeyUsage::Encrypt)
            && usages.len() > 1
    {
        return Err(invalid("invalid algorithm/usage combination"));
    }
    Ok(())
}
fn usage_string(usages: &[SubkeyUsage]) -> String {
    usages
        .iter()
        .map(|usage| match usage {
            SubkeyUsage::Sign => "sign",
            SubkeyUsage::Encrypt => "encr",
            SubkeyUsage::Authenticate => "auth",
        })
        .collect::<Vec<_>>()
        .join(",")
}
fn generation_expiry(value: &str) -> Result<()> {
    super::lifecycle::expiry(value)?;
    if value.len() == 10 && value.contains('-') {
        let today = time::OffsetDateTime::now_utc().date().to_string();
        if value <= today.as_str() {
            return Err(invalid("generation expiry date must be in the future"));
        }
    }
    Ok(())
}
impl Gpg {
    // GnuPG 2.4 can export an ADSK's secret when another certificate owning
    // that keygrip is present locally. Private exports must stay ownership-scoped.
    pub(super) fn private_export_filter(&self, fingerprint: &str) -> Result<Option<String>> {
        let certificate = self.key_details(fingerprint)?;
        if !certificate.subkeys.iter().any(|part| part.restricted) {
            return Ok(None);
        }
        let mut allowed = certificate
            .subkeys
            .iter()
            .filter(|part| !part.restricted)
            .map(|part| part.fingerprint.as_str())
            .collect::<Vec<_>>();
        if allowed.len() > 256 {
            return Err(invalid("private export subkey limit"));
        }
        if allowed.is_empty() {
            allowed.push(&certificate.primary.fingerprint);
        }
        Ok(Some(format!(
            "drop-subkey={}",
            allowed
                .iter()
                .map(|fp| format!("fpr <> {fp}"))
                .collect::<Vec<_>>()
                .join(" && ")
        )))
    }
    pub fn key_algorithms(&self) -> Result<Vec<KeyAlgorithm>> {
        let (output, _) = self.run(&["--with-colons", "--list-config", "curve"], &[])?;
        let output = String::from_utf8_lossy(&output);
        let curves: BTreeSet<_> = output
            .lines()
            .filter_map(|line| line.strip_prefix("cfg:curve:"))
            .flat_map(|line| line.split(';'))
            .collect();
        let mut result = Vec::new();
        for (id, bits) in [
            ("rsa3072", 3072),
            ("rsa4096", 4096),
            ("ed25519", 255),
            ("cv25519", 255),
            ("ed448", 448),
            ("cv448", 448),
            ("nistp256", 256),
            ("nistp384", 384),
            ("nistp521", 521),
            ("brainpoolP256r1", 256),
            ("brainpoolP384r1", 384),
            ("brainpoolP512r1", 512),
            ("secp256k1", 256),
        ] {
            if !id.starts_with("rsa") && !curves.contains(id) {
                continue;
            }
            let encryption_only = id.starts_with("cv");
            let usages = if encryption_only {
                vec![SubkeyUsage::Encrypt]
            } else if id.starts_with("ed") {
                vec![SubkeyUsage::Sign, SubkeyUsage::Authenticate]
            } else {
                vec![
                    SubkeyUsage::Sign,
                    SubkeyUsage::Encrypt,
                    SubkeyUsage::Authenticate,
                ]
            };
            result.push(KeyAlgorithm {
                id: id.into(),
                bits,
                primary: !encryption_only,
                usages,
            });
        }
        Ok(result)
    }
    pub(super) fn validate_algorithm(
        &self,
        algorithm: &str,
        usages: &[SubkeyUsage],
        primary: bool,
    ) -> Result<()> {
        validate_spec(&self.key_algorithms()?, algorithm, usages, primary)
    }
    pub fn supported_generation_profiles(&self) -> Result<Vec<crate::keys::GenerationProfile>> {
        let catalog = self.key_algorithms()?;
        Ok(super::generation_profiles()
            .into_iter()
            .filter(|profile| {
                super::Profile::from_id(&profile.id).is_ok_and(|profile| {
                    let (signing, encryption) = profile.algorithms();
                    catalog.iter().any(|spec| spec.id == signing)
                        && catalog.iter().any(|spec| spec.id == encryption)
                })
            })
            .collect())
    }
    pub fn generate_advanced(
        &self,
        plan: &AdvancedGeneration,
        password: &str,
    ) -> Result<GenerationOutcome> {
        let uid = super::lifecycle::uid_string(&plan.name, &plan.email, &plan.comment)?;
        if password.chars().count() < 12
            || password.len() > 255
            || password.contains(['\r', '\n', '\0'])
            || plan.subkeys.len() > 8
        {
            return Err(invalid(
                "12+ character passphrase (at most 255 UTF-8 bytes) and at most 8 subkeys required",
            ));
        }
        let catalog = self.key_algorithms()?;
        validate_spec(
            &catalog,
            &plan.primary_algorithm,
            if plan.primary_sign {
                &[SubkeyUsage::Sign]
            } else {
                &[]
            },
            true,
        )?;
        generation_expiry(&plan.primary_expiry)?;
        for subkey in &plan.subkeys {
            validate_spec(&catalog, &subkey.algorithm, &subkey.usages, false)?;
            generation_expiry(&subkey.expiry)?;
        }
        let primary = self.execute(
            &[
                "--quick-generate-key",
                &uid,
                &plan.primary_algorithm,
                if plan.primary_sign {
                    "cert,sign"
                } else {
                    "cert"
                },
                &plan.primary_expiry,
            ],
            &[],
            Some(password),
        )?;
        let fingerprint = primary
            .status
            .lines()
            .find_map(|line| line.strip_prefix("[GNUPG:] KEY_CREATED P "))
            .map(str::to_owned)
            .ok_or_else(|| Error::Gpg(primary.diagnostics.clone()))?;
        super::validate_fingerprint(&fingerprint)?;
        let mut outcome = GenerationOutcome {
            fingerprint,
            subkeys: Vec::new(),
            complete: primary.success,
            error: (!primary.success).then_some(primary.diagnostics),
        };
        if !outcome.complete {
            return Ok(outcome);
        }
        for subkey in &plan.subkeys {
            let result = self.execute(
                &[
                    "--quick-add-key",
                    &outcome.fingerprint,
                    &subkey.algorithm,
                    &usage_string(&subkey.usages),
                    &subkey.expiry,
                ],
                &[],
                Some(password),
            );
            match result {
                Ok(output) if output.success => {
                    if let Some(fp) = output
                        .status
                        .lines()
                        .find_map(|line| line.strip_prefix("[GNUPG:] KEY_CREATED S "))
                    {
                        super::validate_fingerprint(fp)?;
                        outcome.subkeys.push(fp.to_owned());
                    } else {
                        outcome.complete = false;
                        outcome.error=Some("subkey creation did not return its fingerprint; reload the certificate".into());
                        break;
                    }
                }
                result => {
                    outcome.complete = false;
                    outcome.error = Some(match result {
                        Ok(output) => output.diagnostics,
                        Err(error) => error.to_string(),
                    });
                    break;
                }
            }
        }
        Ok(outcome)
    }

    pub fn export_subkeys(
        &self,
        fingerprint: &str,
        targets: &[String],
        private: bool,
        armor: bool,
        password: Option<&str>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let certificate = self.key_details(fingerprint)?;
        if targets.is_empty() || targets.len() > 16 {
            return Err(invalid("select 1–16 subkeys"));
        }
        let mut selected = BTreeSet::new();
        for target in targets {
            super::validate_fingerprint(target)?;
            let target = target.to_ascii_uppercase();
            if !selected.insert(target.clone()) {
                return Err(invalid("duplicate subkey selection"));
            }
            let part = certificate
                .subkeys
                .iter()
                .find(|part| part.fingerprint == target && !part.restricted)
                .ok_or_else(|| {
                    invalid("subkey does not belong to this certificate or is restricted")
                })?;
            if private && !part.local_secret() {
                return Err(invalid("selected private subkey is not available locally"));
            }
        }
        // GnuPG's != compares numbers; fingerprints require the exact string
        // operator <> (numeric coercion depends on the first fingerprint digit).
        let filter = selected
            .iter()
            .map(|fp| format!("fpr <> {fp}"))
            .collect::<Vec<_>>()
            .join(" && ");
        let mut args = vec![
            "--export-filter".to_owned(),
            format!("drop-subkey={filter}"),
        ];
        if armor {
            args.push("--armor".into());
        }
        args.push(if private {
            "--export-secret-subkeys".into()
        } else {
            "--export".into()
        });
        args.push(certificate.primary.fingerprint);
        let output = self.execute(
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            &[],
            password,
        )?;
        if !output.success || output.data.is_empty() {
            return Err(Error::Gpg(output.diagnostics));
        }
        Ok(output.data)
    }

    pub(super) fn delete_subkey(
        &self,
        certificate: &Certificate,
        target: &str,
        scope: DeleteScope,
    ) -> Result<()> {
        super::validate_fingerprint(target)?;
        let part = certificate
            .subkeys
            .iter()
            .find(|part| {
                part.fingerprint.eq_ignore_ascii_case(target) && !part.restricted && !part.on_card
            })
            .ok_or_else(|| invalid("select a local, non-restricted subkey on this certificate"))?;
        if matches!(scope, DeleteScope::Public) && part.secret_available {
            return Err(invalid(
                "delete the private subkey first, or explicitly choose both parts",
            ));
        }
        if matches!(scope, DeleteScope::Secret) && !part.secret_available {
            return Err(invalid("selected subkey has no local private material"));
        }
        if !matches!(scope, DeleteScope::Public) && part.secret_available {
            let grip = part
                .keygrip
                .as_ref()
                .ok_or_else(|| invalid("subkey keygrip unavailable"))?;
            for other in self.certificates()? {
                for material in other.materials() {
                    if material.keygrip.as_ref() == Some(grip)
                        && (other.primary.fingerprint != certificate.primary.fingerprint
                            || material.fingerprint != part.fingerprint)
                        && !material.restricted
                        && (material.secret_available || material.on_card)
                    {
                        return Err(invalid(
                            "private keygrip is shared; automatic deletion refused",
                        ));
                    }
                }
            }
            let output = self.execute(
                &[
                    "--yes",
                    "--delete-secret-keys",
                    &format!("{}!", part.fingerprint),
                ],
                &[],
                None,
            )?;
            if !output.success {
                return Err(Error::Gpg(output.diagnostics));
            }
        }
        if !matches!(scope, DeleteScope::Secret) {
            self.interact(
                &["--edit-key", &certificate.primary.fingerprint],
                vec![
                    format!("key {}", part.fingerprint),
                    "delkey".into(),
                    "save".into(),
                ],
                None,
                None,
            )?;
            if self
                .key_details(&certificate.primary.fingerprint)?
                .subkeys
                .iter()
                .any(|subkey| subkey.fingerprint == part.fingerprint)
            {
                return Err(invalid("subkey deletion did not complete; reload details"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Photo {
    pub jpeg_base64: String,
    pub width: u16,
    pub height: u16,
}
fn validate_jpeg(data: &[u8]) -> Result<(u16, u16)> {
    if data.len() > MAX_PHOTO || !data.starts_with(&[0xff, 0xd8]) {
        return Err(invalid("select a JPEG at most 256 KiB"));
    }
    let mut decoder = jpeg_decoder::Decoder::new(Cursor::new(data));
    decoder.set_max_decoding_buffer_size(8 * 1024 * 1024);
    decoder.read_info().map_err(|_| invalid("invalid JPEG"))?;
    let info = decoder
        .info()
        .ok_or_else(|| invalid("JPEG metadata missing"))?;
    if info.width == 0 || info.height == 0 || info.width > 1024 || info.height > 1024 {
        return Err(invalid("photo dimensions must be within 1024 × 1024"));
    }
    decoder
        .decode()
        .map_err(|_| invalid("JPEG decoding failed"))?;
    Ok((info.width, info.height))
}
fn image_from_attribute(mut body: &[u8]) -> Result<Photo> {
    let mut image = None;
    while !body.is_empty() {
        let first = body[0] as usize;
        body = &body[1..];
        let size = match first {
            0..=191 => first,
            192..=254 => {
                let next = *body.first().ok_or_else(|| invalid("attribute length"))? as usize;
                body = &body[1..];
                (first - 192) * 256 + next + 192
            }
            255 => {
                let length = body.get(..4).ok_or_else(|| invalid("attribute length"))?;
                body = &body[4..];
                u32::from_be_bytes(length.try_into().unwrap()) as usize
            }
            _ => unreachable!(),
        };
        let packet = body
            .get(..size)
            .ok_or_else(|| invalid("attribute bounds"))?;
        body = &body[size..];
        if packet.first() != Some(&1) {
            continue;
        }
        if image.is_some() {
            return Err(invalid(
                "multiple images in one user attribute are not previewed",
            ));
        }
        let value = packet.get(1..).ok_or_else(|| invalid("image header"))?;
        let length = value
            .get(..2)
            .map(|value| u16::from_le_bytes(value.try_into().unwrap()) as usize)
            .ok_or_else(|| invalid("image header"))?;
        if length != 16 || value.get(2..4) != Some(&[1, 1]) {
            return Err(invalid("unsupported OpenPGP image attribute"));
        }
        let jpeg = value
            .get(length..)
            .ok_or_else(|| invalid("image header bounds"))?;
        let (width, height) = validate_jpeg(jpeg)?;
        image = Some(Photo {
            jpeg_base64: STANDARD.encode(jpeg),
            width,
            height,
        });
    }
    image.ok_or_else(|| invalid("user attribute contains no supported JPEG"))
}
pub(super) fn attach_photos(certificate: &mut Certificate, exported: &[u8]) -> Result<()> {
    let mut count = 0;
    for (tag, body) in super::packets::packets(exported)? {
        if tag != 17 {
            continue;
        }
        let hash = format!("{:X}", Ripemd160::digest(body));
        if let Some(uid) = certificate
            .user_ids
            .iter_mut()
            .find(|uid| uid.attribute && uid.hash == hash)
        {
            count += 1;
            if count > 16 {
                uid.photo_error = Some("photo preview limit (16)".into());
                continue;
            }
            match image_from_attribute(body) {
                Ok(photo) => uid.photo = Some(photo),
                Err(error) => uid.photo_error = Some(error.to_string()),
            }
        }
    }
    Ok(())
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhotoAction {
    Revoke,
    Delete,
}
impl Gpg {
    pub fn add_photo(
        &self,
        fingerprint: &str,
        data: &[u8],
        password: Option<&str>,
    ) -> Result<Certificate> {
        validate_jpeg(data)?;
        let certificate = self.key_details(fingerprint)?;
        super::lifecycle::owned(&certificate)?;
        if certificate
            .user_ids
            .iter()
            .filter(|uid| uid.attribute)
            .count()
            >= 16
        {
            return Err(invalid("at most 16 photo attributes"));
        }
        let mut temporary = tempfile::Builder::new()
            .prefix("azrem-photo-")
            .suffix(".jpg")
            .tempfile()?;
        temporary.write_all(data)?;
        temporary.flush()?;
        let path = temporary
            .path()
            .to_str()
            .ok_or_else(|| invalid("UTF-8 photo path"))?;
        self.interact_photo(
            &[
                "--photo-viewer",
                "/bin/true",
                "--edit-key",
                &certificate.primary.fingerprint,
            ],
            vec!["addphoto".into(), "save".into()],
            password,
            path,
        )?;
        self.key_details(&certificate.primary.fingerprint)
    }
    pub fn manage_photo(
        &self,
        fingerprint: &str,
        uid_hash: &str,
        action: PhotoAction,
        confirmed: bool,
        password: Option<&str>,
    ) -> Result<Certificate> {
        if !confirmed {
            return Err(invalid("explicit confirmation required"));
        }
        let certificate = self.key_details(fingerprint)?;
        super::lifecycle::owned(&certificate)?;
        let uid = certificate
            .user_ids
            .iter()
            .find(|uid| uid.attribute && uid.hash == uid_hash)
            .ok_or_else(|| invalid("photo attribute not found on this certificate"))?;
        if matches!(action, PhotoAction::Revoke) && uid.revoked {
            return Err(invalid("photo already revoked"));
        }
        let commands = vec![
            format!("uid {}", uid.index),
            if matches!(action, PhotoAction::Revoke) {
                "revuid".into()
            } else {
                "deluid".into()
            },
            "save".into(),
        ];
        self.interact(
            &["--edit-key", &certificate.primary.fingerprint],
            commands,
            if matches!(action, PhotoAction::Revoke) {
                Some((0, ""))
            } else {
                None
            },
            password,
        )?;
        self.key_details(&certificate.primary.fingerprint)
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyBatchAction {
    Export {
        fingerprints: Vec<String>,
        directory: PathBuf,
        private: bool,
        armor: bool,
        mode: SecretExport,
    },
    SetExpiry {
        fingerprints: Vec<String>,
        expiry: String,
        include_subkeys: bool,
    },
}
#[derive(Serialize)]
pub struct KeyBatchItem {
    pub fingerprint: String,
    pub success: bool,
    pub path: Option<PathBuf>,
    pub changed_targets: Vec<String>,
    pub error: Option<String>,
}
#[derive(Serialize)]
pub struct KeyBatchReport {
    pub items: Vec<KeyBatchItem>,
    pub succeeded: usize,
    pub failed: usize,
}
impl Gpg {
    pub fn key_batch(
        &self,
        action: KeyBatchAction,
        password: Option<&str>,
    ) -> Result<KeyBatchReport> {
        let fingerprints = match &action {
            KeyBatchAction::Export { fingerprints, .. }
            | KeyBatchAction::SetExpiry { fingerprints, .. } => fingerprints,
        };
        if fingerprints.is_empty() || fingerprints.len() > 128 {
            return Err(invalid("select 1–128 primary keys"));
        }
        let mut unique = BTreeSet::new();
        for fp in fingerprints {
            super::validate_fingerprint(fp)?;
            if !unique.insert(fp.to_ascii_uppercase()) {
                return Err(invalid("duplicate primary key"));
            }
        }
        match &action {
            KeyBatchAction::Export { directory, .. } => {
                if !directory.symlink_metadata()?.is_dir() {
                    return Err(invalid("select an existing, real export directory"));
                }
            }
            KeyBatchAction::SetExpiry { expiry, .. } => super::lifecycle::expiry(expiry)?,
        }
        let mut items = Vec::new();
        for fingerprint in unique {
            let mut item = KeyBatchItem {
                fingerprint: fingerprint.clone(),
                success: false,
                path: None,
                changed_targets: Vec::new(),
                error: None,
            };
            let result =
                (|| -> Result<()> {
                    match &action {
                        KeyBatchAction::Export {
                            directory,
                            private,
                            armor,
                            mode,
                            ..
                        } => {
                            self.key_details(&fingerprint)?;
                            let data =
                                self.export_key(&fingerprint, *private, *mode, *armor, password)?;
                            let path = directory.join(format!(
                                "{fingerprint}.{}.{}",
                                if *private { "secret" } else { "public" },
                                if *armor { "asc" } else { "gpg" }
                            ));
                            crate::write_new(&path, &data)?;
                            item.path = Some(path);
                        }
                        KeyBatchAction::SetExpiry {
                            expiry,
                            include_subkeys,
                            ..
                        } => {
                            let certificate = self.key_details(&fingerprint)?;
                            super::lifecycle::owned(&certificate)?;
                            self.manage_key(
                                &fingerprint,
                                ManagementAction::SetExpiry {
                                    target: None,
                                    expiry: expiry.clone(),
                                },
                                password,
                                None,
                            )?;
                            item.changed_targets.push(fingerprint.clone());
                            if *include_subkeys {
                                for part in certificate.subkeys.iter().filter(|part| {
                                    !part.revoked && !part.restricted && !part.on_card
                                }) {
                                    self.manage_key(
                                        &fingerprint,
                                        ManagementAction::SetExpiry {
                                            target: Some(part.fingerprint.clone()),
                                            expiry: expiry.clone(),
                                        },
                                        password,
                                        None,
                                    )?;
                                    item.changed_targets.push(part.fingerprint.clone());
                                }
                            }
                        }
                    }
                    Ok(())
                })();
            match result {
                Ok(()) => item.success = true,
                Err(error) => item.error = Some(error.to_string()),
            }
            items.push(item);
        }
        let succeeded = items.iter().filter(|item| item.success).count();
        let failed = items.len() - succeeded;
        Ok(KeyBatchReport {
            items,
            succeeded,
            failed,
        })
    }
}

#[cfg(test)]
mod tests;
