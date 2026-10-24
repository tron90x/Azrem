use super::*;
use crate::{
    openpgp::{CertificationScope, OwnerTrust, Profile, TrustAction},
    organization::{KeyMode, Member, OrganizationAction},
};
const KEY_PASSWORD: &str = "private key backup passphrase";
const ARCHIVE_PASSWORD: &str = "archive protection passphrase";
fn empty_payload() -> Payload {
    Payload {
        application: None,
        kind: "azrem-profile-backup".into(),
        version: 1,
        name: "Test".into(),
        created_at: 1,
        includes_private: false,
        openpgp: Vec::new(),
        owner_trust: String::new(),
        pq: Vec::new(),
        organization: Organization::default(),
        revocations: Vec::new(),
        unavailable_private_parts: 0,
        rpgp: Vec::new(),
    }
}

#[test]
fn archive_password_tampering_and_schema_are_authenticated() {
    let payload = empty_payload();
    let bytes = seal(&payload, ARCHIVE_PASSWORD).unwrap();
    let (restored, digest) = open(&bytes, ARCHIVE_PASSWORD).unwrap();
    assert_eq!(restored.name, "Test");
    assert_eq!(digest.len(), 64);
    let destination = tempfile::tempdir().unwrap();
    restore(&restored, destination.path(), None).unwrap();
    assert!(Gpg::new(destination.path().join("gnupg"))
        .unwrap()
        .keys()
        .unwrap()
        .is_empty());
    assert!(matches!(
        open(&bytes, "incorrect passphrase"),
        Err(Error::Authentication)
    ));
    let mut archive: Archive = serde_json::from_slice(&bytes).unwrap();
    let mut cipher = B64.decode(&archive.ciphertext).unwrap();
    cipher[0] ^= 1;
    archive.ciphertext = B64.encode(cipher);
    assert!(matches!(
        open(&serde_json::to_vec(&archive).unwrap(), ARCHIVE_PASSWORD),
        Err(Error::Authentication)
    ));
    archive.version = 2;
    assert!(open(&serde_json::to_vec(&archive).unwrap(), ARCHIVE_PASSWORD).is_err());
    assert!(seal(&payload, "too short").is_err());
    let mut value = serde_json::to_value(&archive).unwrap();
    value["unrecognized"] = true.into();
    assert!(open(&serde_json::to_vec(&value).unwrap(), ARCHIVE_PASSWORD).is_err());
}

#[test]
fn collective_backup_restores_secrets_local_certifications_trust_pq_and_organization() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source");
    crate::private_directory(&source.join("pq")).unwrap();
    let gpg = Gpg::new(source.join("gnupg")).unwrap();
    for name in ["Alice", "Bob"] {
        gpg.generate(
            name,
            &format!("{}@example.invalid", name.to_lowercase()),
            KEY_PASSWORD,
            Profile::Curve25519,
        )
        .unwrap();
    }
    let keys = gpg.keys().unwrap();
    let alice = keys
        .iter()
        .find(|key| key.label.starts_with("Alice"))
        .unwrap()
        .fingerprint
        .clone();
    let bob = keys
        .iter()
        .find(|key| key.label.starts_with("Bob"))
        .unwrap()
        .fingerprint
        .clone();
    gpg.set_owner_trust(std::slice::from_ref(&bob), OwnerTrust::Marginal)
        .unwrap();
    let uid_hash = gpg.key_details(&bob).unwrap().user_ids[0].hash.clone();
    gpg.manage_trust(
        TrustAction::CertifyUid {
            fingerprint: bob.clone(),
            uid_hash,
            signer: alice.clone(),
            scope: CertificationScope::Local,
            level: 2,
            expiry: "1y".into(),
        },
        Some(KEY_PASSWORD),
    )
    .unwrap();
    let identity = pq::generate_with_profile("PQ backup", pq::Profile::Standard).unwrap();
    let fp = &identity.public.fingerprint;
    crate::write_new(
        &source.join("pq").join(format!("{fp}.azpub")),
        &serde_json::to_vec(&identity.public).unwrap(),
    )
    .unwrap();
    crate::write_new(
        &source.join("pq").join(format!("{fp}.azkey")),
        pq::seal(&identity, KEY_PASSWORD).unwrap().as_bytes(),
    )
    .unwrap();
    organization::mutate(
        &source.join("organization.json"),
        0,
        OrganizationAction::PutGroup {
            id: None,
            name: "Team".into(),
            email: String::new(),
            comment: String::new(),
            members: vec![
                Member::Key {
                    fingerprint: alice.clone(),
                },
                Member::Key {
                    fingerprint: bob.clone(),
                },
            ],
        },
        &keys,
        std::slice::from_ref(fp),
    )
    .unwrap();
    organization::mutate(
        &source.join("organization.json"),
        1,
        OrganizationAction::PutCategory {
            id: None,
            mode: KeyMode::Pq,
            name: "PQ work".into(),
            color: "#44aa99".into(),
            fingerprints: vec![fp.clone()],
        },
        &keys,
        std::slice::from_ref(fp),
    )
    .unwrap();
    let payload = collect(&source, "Full profile", true, Some(KEY_PASSWORD)).unwrap();
    let summary = payload.summary(String::new());
    assert_eq!(summary.openpgp_private, 2);
    assert_eq!(summary.pq_private, 1);
    assert_eq!(summary.revocations, 2);
    let bytes = seal(&payload, ARCHIVE_PASSWORD).unwrap();
    std::fs::remove_file(source.join("pq").join(format!("{fp}.azpub"))).unwrap();
    let recovered = collect(&source, "Recoverable vault", true, Some(KEY_PASSWORD)).unwrap();
    assert_eq!(recovered.summary(String::new()).pq_private, 1);
    assert!(!String::from_utf8_lossy(&bytes).contains(&alice));
    assert!(!String::from_utf8_lossy(&bytes).contains("Full profile"));
    let (payload, _) = open(&bytes, ARCHIVE_PASSWORD).unwrap();
    let restored_root = directory.path().join("restored");
    crate::private_directory(&restored_root).unwrap();
    restore(&payload, &restored_root, Some(KEY_PASSWORD)).unwrap();
    let restored = Gpg::new(restored_root.join("gnupg")).unwrap();
    let restored_keys = restored.keys().unwrap();
    assert_eq!(restored_keys.len(), 2);
    assert!(restored_keys.iter().all(|key| key.secret));
    assert_eq!(restored.key_details(&bob).unwrap().owner_trust, "m");
    assert!(restored.checked_key_details(&bob).unwrap().user_ids[0]
        .certifications
        .iter()
        .any(
            |signature| signature.signer_fingerprint.as_deref() == Some(&alice)
                && signature.checked
                && signature.validity == "!"
        ));
    let encrypted = restored
        .encrypt(std::slice::from_ref(&alice), b"restored private key")
        .unwrap();
    assert_eq!(
        restored
            .decrypt_with_password(&encrypted, Some(KEY_PASSWORD))
            .unwrap()
            .as_slice(),
        b"restored private key"
    );
    let locked =
        std::fs::read_to_string(restored_root.join("pq").join(format!("{fp}.azkey"))).unwrap();
    let unlocked = pq::unlock(&locked, KEY_PASSWORD).unwrap();
    let ciphertext = pq::encrypt(&identity.public, b"PQ restored").unwrap();
    assert_eq!(
        pq::decrypt(&unlocked, &ciphertext).unwrap().as_slice(),
        b"PQ restored"
    );
    let organization = organization::load(&restored_root.join("organization.json")).unwrap();
    assert_eq!(organization.categories[0].name, "PQ work");
    assert!(organization.group_states(&restored_keys)[0].enabled);
    let _ = std::process::Command::new("gpgconf")
        .arg("--homedir")
        .arg(source.join("gnupg"))
        .args(["--kill", "all"])
        .status();
    let _ = std::process::Command::new("gpgconf")
        .arg("--homedir")
        .arg(restored_root.join("gnupg"))
        .args(["--kill", "all"])
        .status();
}

#[test]
fn public_only_backup_and_invalid_bindings_do_not_claim_private_restore() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source");
    crate::private_directory(&source.join("pq")).unwrap();
    let gpg = Gpg::new(source.join("gnupg")).unwrap();
    gpg.generate(
        "Public",
        "public@example.invalid",
        KEY_PASSWORD,
        Profile::Curve25519,
    )
    .unwrap();
    let known: BTreeSet<_> = gpg
        .keys()
        .unwrap()
        .iter()
        .map(|key| key.fingerprint.clone())
        .collect();
    let fp = known.iter().next().unwrap();
    gpg.restore_owner_trust(&format!("{fp}:132:\n"), &known)
        .unwrap();
    assert!(gpg.keys().unwrap()[0].disabled);
    let mut payload = collect(&source, "Public only", false, None).unwrap();
    assert_eq!(payload.summary(String::new()).openpgp_private, 0);
    assert!(payload.revocations.is_empty());
    let restored = directory.path().join("restored");
    crate::private_directory(&restored).unwrap();
    restore(&payload, &restored, None).unwrap();
    let restored_keys = Gpg::new(restored.join("gnupg")).unwrap().keys().unwrap();
    assert!(!restored_keys[0].secret && restored_keys[0].disabled && !restored_keys[0].encrypt);
    payload.openpgp[0].fingerprint = "F".repeat(40);
    payload.owner_trust.clear();
    let rejected = directory.path().join("rejected");
    crate::private_directory(&rejected).unwrap();
    assert!(restore(&payload, &rejected, None).is_err());
    assert!(!rejected.join("organization.json").exists());
    assert_eq!(gpg.keys().unwrap().len(), 1);
    let original_fp = gpg.keys().unwrap()[0].fingerprint.clone();
    payload.openpgp[0].fingerprint = original_fp.clone();
    payload.openpgp[0].public = B64.encode(
        gpg.backup_certificate(&original_fp, true, Some(KEY_PASSWORD))
            .unwrap(),
    );
    let mixed = directory.path().join("mixed");
    crate::private_directory(&mixed).unwrap();
    assert!(restore(&payload, &mixed, Some(KEY_PASSWORD)).is_err());
    assert!(!mixed.join("organization.json").exists());
    let _ = std::process::Command::new("gpgconf")
        .arg("--homedir")
        .arg(source.join("gnupg"))
        .args(["--kill", "all"])
        .status();
}
