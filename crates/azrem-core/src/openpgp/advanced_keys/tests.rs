use super::*;
use crate::openpgp::{Options, Profile, SignatureMode};
const PASSWORD: &str = "advanced key test passphrase";
struct Fixture {
    directory: tempfile::TempDir,
    gpg: Gpg,
}
impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let gpg = Gpg::new(directory.path().join("gnupg")).unwrap();
        Self { directory, gpg }
    }
    fn plan() -> AdvancedGeneration {
        AdvancedGeneration {
            name: "Advanced User".into(),
            email: "advanced@example.invalid".into(),
            comment: "test".into(),
            primary_algorithm: "ed25519".into(),
            primary_sign: false,
            primary_expiry: "2y".into(),
            subkeys: vec![
                GenerationSubkey {
                    algorithm: "cv25519".into(),
                    usages: vec![SubkeyUsage::Encrypt],
                    expiry: "1y".into(),
                },
                GenerationSubkey {
                    algorithm: "ed25519".into(),
                    usages: vec![SubkeyUsage::Sign],
                    expiry: "3m".into(),
                },
                GenerationSubkey {
                    algorithm: "ed25519".into(),
                    usages: vec![SubkeyUsage::Authenticate],
                    expiry: "0".into(),
                },
            ],
        }
    }
    fn generate(&self) -> String {
        let generated = self.gpg.generate_advanced(&Self::plan(), PASSWORD).unwrap();
        assert!(generated.complete && generated.subkeys.len() == 3);
        generated.fingerprint
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for entry in std::fs::read_dir(self.directory.path())
            .unwrap()
            .flatten()
            .filter(|entry| entry.path().is_dir())
        {
            let _ = std::process::Command::new("gpgconf")
                .arg("--homedir")
                .arg(entry.path())
                .args(["--kill", "all"])
                .status();
        }
    }
}
fn jpeg() -> Vec<u8> {
    // Original 2×2 RGB test image, generated locally with Pillow; no personal image.
    STANDARD.decode("/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQFxQYGBcUFhYaHSUfGhsjHBYWICwgIyYnKSopGR8tMC0oMCUoKSj/2wBDAQcHBwoIChMKChMoGhYaKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCj/wAARCAACAAIDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDnqKKK4D8sP//Z").unwrap()
}
#[test]
fn private_exports_never_include_another_certificates_adsk_secret() {
    let fixture = Fixture::new();
    let alice = fixture.generate();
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
    assert!(
        fixture
            .gpg
            .execute(
                &["--quick-add-adsk", &alice, &bob_subkey],
                &[],
                Some(PASSWORD)
            )
            .unwrap()
            .success
    );
    let data = fixture
        .gpg
        .export_key(&alice, true, SecretExport::Full, false, Some(PASSWORD))
        .unwrap();
    let restored = Gpg::new(fixture.directory.path().join("verify-owned-private")).unwrap();
    restored
        .import_with_password(&data, Some(PASSWORD))
        .unwrap();
    let private = restored.key_details(&alice).unwrap();
    assert!(
        private.primary.secret_available
            && !private
                .subkeys
                .iter()
                .any(|part| part.fingerprint == bob_subkey)
    );
    let public = fixture
        .gpg
        .export_key(&alice, false, SecretExport::Full, false, None)
        .unwrap();
    restored.import(&public).unwrap();
    let merged = restored.key_details(&alice).unwrap();
    assert!(
        !merged
            .subkeys
            .iter()
            .find(|part| part.fingerprint == bob_subkey)
            .unwrap()
            .secret_available
    );
    let backup = fixture
        .gpg
        .backup_certificate(&alice, true, Some(PASSWORD))
        .unwrap();
    let restored = Gpg::new(fixture.directory.path().join("verify-owned-backup")).unwrap();
    restored
        .import_with_password(&backup, Some(PASSWORD))
        .unwrap();
    assert!(!restored
        .key_details(&alice)
        .unwrap()
        .subkeys
        .iter()
        .any(|part| part.fingerprint == bob_subkey));
    assert!(fixture.gpg.key_details(&bob).unwrap().subkeys[0].secret_available);
}

#[test]
fn advanced_generation_validates_before_creation_and_separates_roles_and_expiries() {
    let fixture = Fixture::new();
    let mut bad = Fixture::plan();
    bad.subkeys[0].algorithm = "nistp256".into();
    bad.subkeys[0].usages = vec![SubkeyUsage::Encrypt, SubkeyUsage::Sign];
    assert!(fixture.gpg.generate_advanced(&bad, PASSWORD).is_err());
    assert!(fixture.gpg.keys().unwrap().is_empty());
    bad = Fixture::plan();
    bad.primary_expiry = "2020-01-01".into();
    assert!(fixture.gpg.generate_advanced(&bad, PASSWORD).is_err());
    assert!(fixture.gpg.keys().unwrap().is_empty());
    let fp = fixture.generate();
    let details = fixture.gpg.key_details(&fp).unwrap();
    assert!(details.primary.has_usage("certify") && !details.primary.has_usage("sign"));
    assert!(
        details.subkeys[0].has_usage("encrypt")
            && details.subkeys[1].has_usage("sign")
            && details.subkeys[2].has_usage("authenticate")
    );
    assert!(
        details.subkeys[0].expires_at.is_some()
            && details.subkeys[1].expires_at < details.subkeys[0].expires_at
            && details.subkeys[2].expires_at.is_none()
    );
    let cipher = fixture
        .gpg
        .encrypt(std::slice::from_ref(&fp), b"advanced roundtrip")
        .unwrap();
    assert_eq!(
        fixture
            .gpg
            .decrypt_with_password(&cipher, Some(PASSWORD))
            .unwrap()
            .as_slice(),
        b"advanced roundtrip"
    );
    let signature = fixture
        .gpg
        .sign_with_options(
            &fp,
            b"signed by subkey",
            Options {
                armor: true,
                signature_mode: SignatureMode::Detached,
            },
            Some(PASSWORD),
        )
        .unwrap();
    let verified = fixture
        .gpg
        .verify_report(b"signed by subkey", Some(&signature), Some(&fp))
        .unwrap();
    assert!(verified.report.all_valid);
    assert_eq!(
        verified.report.signatures[0].fingerprint.as_deref(),
        Some(details.subkeys[1].fingerprint.as_str())
    );
}
#[test]
fn advertised_additional_curves_generate_sign_and_encrypt_with_real_gnupg() {
    let fixture = Fixture::new();
    let profiles = fixture.gpg.supported_generation_profiles().unwrap();
    assert!(profiles.iter().any(|profile| profile.id == "nistp256"));
    for profile in profiles
        .into_iter()
        .filter(|profile| !["rsa3072", "rsa4096", "curve25519"].contains(&profile.id.as_str()))
    {
        let plan = AdvancedGeneration {
            name: format!("Curve {}", profile.id),
            email: "curve@example.invalid".into(),
            comment: String::new(),
            primary_algorithm: Profile::from_id(&profile.id).unwrap().algorithms().0.into(),
            primary_sign: true,
            primary_expiry: "1y".into(),
            subkeys: vec![GenerationSubkey {
                algorithm: Profile::from_id(&profile.id).unwrap().algorithms().1.into(),
                usages: vec![SubkeyUsage::Encrypt],
                expiry: "1y".into(),
            }],
        };
        let generated = fixture.gpg.generate_advanced(&plan, PASSWORD).unwrap();
        assert!(generated.complete, "{}: {:?}", profile.id, generated.error);
        let cipher = fixture
            .gpg
            .encrypt_with_options(
                std::slice::from_ref(&generated.fingerprint),
                b"curve interoperability",
                Some(&generated.fingerprint),
                Options::default(),
                Some(PASSWORD),
            )
            .unwrap();
        let result = fixture
            .gpg
            .decrypt_verify(&cipher, Some(&generated.fingerprint), Some(PASSWORD))
            .unwrap();
        assert!(result.report.all_valid);
        assert_eq!(result.data.as_slice(), b"curve interoperability");
    }
}
#[test]
fn subset_exports_restore_only_selected_subkeys_and_physical_deletion_keeps_the_primary() {
    let fixture = Fixture::new();
    let fp = fixture.generate();
    let details = fixture.gpg.key_details(&fp).unwrap();
    let encryption = details.subkeys[0].fingerprint.clone();
    let signing = details.subkeys[1].fingerprint.clone();
    let data = fixture
        .gpg
        .export_subkeys(
            &fp,
            &[encryption.clone(), signing.clone()],
            true,
            false,
            Some(PASSWORD),
        )
        .unwrap();
    let restored = Gpg::new(fixture.directory.path().join("verify-secret")).unwrap();
    restored
        .import_with_password(&data, Some(PASSWORD))
        .unwrap();
    let selected = restored.key_details(&fp).unwrap();
    assert!(
        !selected.primary.secret_available
            && selected.subkeys.len() == 2
            && selected.subkeys.iter().all(|part| part.secret_available),
        "restored subset metadata: {selected:?}"
    );
    assert!(restored
        .manage_key(
            &fp,
            ManagementAction::AddUid {
                name: "Cannot certify".into(),
                email: "no@example.invalid".into(),
                comment: String::new()
            },
            Some(PASSWORD),
            None
        )
        .is_err());
    let public = fixture
        .gpg
        .export_subkeys(&fp, std::slice::from_ref(&encryption), false, false, None)
        .unwrap();
    let public_home = Gpg::new(fixture.directory.path().join("verify-public")).unwrap();
    public_home.import(&public).unwrap();
    let selected = public_home.key_details(&fp).unwrap();
    assert_eq!(selected.subkeys.len(), 1);
    assert!(!selected.summary().secret);
    assert!(fixture
        .gpg
        .export_subkeys(&fp, std::slice::from_ref(&fp), true, false, Some(PASSWORD))
        .is_err());
    assert!(fixture
        .gpg
        .manage_key(
            &fp,
            ManagementAction::DeleteSubkey {
                target: encryption.clone(),
                scope: DeleteScope::Both,
                confirmed: false
            },
            None,
            None
        )
        .is_err());
    fixture
        .gpg
        .manage_key(
            &fp,
            ManagementAction::DeleteSubkey {
                target: encryption.clone(),
                scope: DeleteScope::Secret,
                confirmed: true,
            },
            None,
            None,
        )
        .unwrap();
    assert!(!fixture.gpg.key_details(&fp).unwrap().subkeys[0].secret_available);
    assert!(
        fixture
            .gpg
            .key_details(&fp)
            .unwrap()
            .primary
            .secret_available
    );
    fixture
        .gpg
        .import_with_password(&data, Some(PASSWORD))
        .unwrap();
    let grip = fixture.gpg.key_details(&fp).unwrap().subkeys[0]
        .keygrip
        .clone()
        .unwrap();
    fixture
        .gpg
        .manage_key(
            &fp,
            ManagementAction::DeleteSubkey {
                target: encryption.clone(),
                scope: DeleteScope::Both,
                confirmed: true,
            },
            None,
            None,
        )
        .unwrap();
    let current = fixture.gpg.key_details(&fp).unwrap();
    assert!(
        current.primary.secret_available
            && !current
                .subkeys
                .iter()
                .any(|part| part.fingerprint == encryption)
            && current
                .subkeys
                .iter()
                .any(|part| part.fingerprint == signing)
    );
    assert!(!fixture
        .directory
        .path()
        .join("gnupg/private-keys-v1.d")
        .join(format!("{grip}.key"))
        .exists());
    public_home
        .manage_key(
            &fp,
            ManagementAction::DeleteSubkey {
                target: encryption,
                scope: DeleteScope::Public,
                confirmed: true,
            },
            None,
            None,
        )
        .unwrap();
    assert!(public_home.key_details(&fp).unwrap().subkeys.is_empty());
}
#[test]
fn photo_attribute_hash_preview_export_revoke_and_delete_preserve_text_uid() {
    let fixture = Fixture::new();
    let fp = fixture.generate();
    let before = fixture.gpg.key_details(&fp).unwrap();
    let text_hash = before.user_ids[0].hash.clone();
    let image = jpeg();
    assert!(fixture
        .gpg
        .add_photo(&fp, b"<svg>not a JPEG</svg>", Some(PASSWORD))
        .is_err());
    let added = fixture.gpg.add_photo(&fp, &image, Some(PASSWORD)).unwrap();
    let attribute = added.user_ids.iter().find(|uid| uid.attribute).unwrap();
    let hash = attribute.hash.clone();
    assert_eq!(attribute.photo.as_ref().unwrap().width, 2);
    assert_eq!(
        STANDARD
            .decode(&attribute.photo.as_ref().unwrap().jpeg_base64)
            .unwrap(),
        image
    );
    let public = fixture
        .gpg
        .export_key(&fp, false, SecretExport::Full, false, None)
        .unwrap();
    let other = Gpg::new(fixture.directory.path().join("verify-photo")).unwrap();
    other.import(&public).unwrap();
    assert_eq!(
        other
            .key_details(&fp)
            .unwrap()
            .user_ids
            .iter()
            .find(|uid| uid.hash == hash)
            .unwrap()
            .photo
            .as_ref()
            .unwrap()
            .height,
        2
    );
    assert!(fixture
        .gpg
        .manage_photo(&fp, &hash, PhotoAction::Delete, false, Some(PASSWORD))
        .is_err());
    let revoked = fixture
        .gpg
        .manage_photo(&fp, &hash, PhotoAction::Revoke, true, Some(PASSWORD))
        .unwrap();
    assert!(revoked
        .user_ids
        .iter()
        .any(|uid| uid.hash == hash && uid.revoked));
    let deleted = fixture
        .gpg
        .manage_photo(&fp, &hash, PhotoAction::Delete, true, Some(PASSWORD))
        .unwrap();
    assert!(!deleted.user_ids.iter().any(|uid| uid.hash == hash));
    assert!(deleted
        .user_ids
        .iter()
        .any(|uid| uid.hash == text_hash && !uid.revoked && uid.primary));
}
#[test]
fn collective_exports_never_overwrite_and_expiry_reports_private_and_public_failures() {
    let fixture = Fixture::new();
    let fp = fixture.generate();
    let peer = Gpg::new(fixture.directory.path().join("verify-peer")).unwrap();
    peer.generate(
        "Public peer",
        "public@example.invalid",
        PASSWORD,
        Profile::Curve25519,
    )
    .unwrap();
    let public_fp = peer.keys().unwrap()[0].fingerprint.clone();
    fixture
        .gpg
        .import(
            &peer
                .export_key(&public_fp, false, SecretExport::Full, false, None)
                .unwrap(),
        )
        .unwrap();
    let report = fixture
        .gpg
        .key_batch(
            KeyBatchAction::SetExpiry {
                fingerprints: vec![fp.clone(), public_fp.clone()],
                expiry: "5y".into(),
                include_subkeys: true,
            },
            Some(PASSWORD),
        )
        .unwrap();
    assert_eq!((report.succeeded, report.failed), (1, 1));
    assert_eq!(
        report
            .items
            .iter()
            .find(|item| item.fingerprint == fp)
            .unwrap()
            .changed_targets
            .len(),
        4
    );
    let folder = fixture.directory.path().join("exports");
    std::fs::create_dir(&folder).unwrap();
    let export = || KeyBatchAction::Export {
        fingerprints: vec![fp.clone(), public_fp.clone()],
        directory: folder.clone(),
        private: false,
        armor: true,
        mode: SecretExport::Full,
    };
    let report = fixture.gpg.key_batch(export(), None).unwrap();
    assert_eq!(report.succeeded, 2);
    let preserved = std::fs::read(report.items[0].path.as_ref().unwrap()).unwrap();
    let report = fixture.gpg.key_batch(export(), None).unwrap();
    assert_eq!(report.failed, 2);
    assert_eq!(
        std::fs::read(folder.join(format!("{}.public.asc", report.items[0].fingerprint))).unwrap(),
        preserved
    );
    let report = fixture
        .gpg
        .key_batch(
            KeyBatchAction::Export {
                fingerprints: vec![fp, public_fp],
                directory: folder,
                private: true,
                armor: false,
                mode: SecretExport::Full,
            },
            Some(PASSWORD),
        )
        .unwrap();
    assert_eq!((report.succeeded, report.failed), (1, 1));
}
