use super::*;
const PASSWORD: &str = "native engine test passphrase";

#[test]
#[ignore = "official fixtures: run python3 scripts/fetch-rfc9980-vectors.py first"]
fn official_rfc9980_composite_vectors() {
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/interop/rfc9980");
    let directory = tempfile::tempdir().unwrap();
    let native = Rpgp::new(directory.path().join("native")).unwrap();
    for (suite, expected) in [
        (
            3,
            "A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F",
        ),
        (
            4,
            "0D7A8BE1410CD68EED4845AB487B4B4CFAECD8EBAD1A1166A84230499200EE20",
        ),
    ] {
        let public = std::fs::read(fixtures.join(format!("a{suite}-public.asc"))).unwrap();
        let secret = std::fs::read(fixtures.join(format!("a{suite}-secret.asc"))).unwrap();
        let fingerprint = native.import(&public, None).unwrap();
        assert_eq!(fingerprint, expected);
        assert_eq!(native.import(&secret, Some(PASSWORD)).unwrap(), fingerprint);
        let signature = std::fs::read(fixtures.join(format!("a{suite}-signature.asc"))).unwrap();
        let signed = native
            .operate(request(
                Action::Verify,
                b"Testing\n",
                &signature,
                &[],
                &fingerprint,
            ))
            .unwrap();
        assert!(signed.verification.unwrap().all_valid);
        let message = std::fs::read(fixtures.join(format!("a{suite}-message.asc"))).unwrap();
        let decrypted = native
            .operate(request(
                Action::DecryptVerify,
                &message,
                &[],
                &[],
                &fingerprint,
            ))
            .unwrap();
        assert_eq!(decrypted.data.as_slice(), b"Testing\n");
        assert!(decrypted.pq);
    }
}
fn request<'a>(
    action: Action,
    input: &'a [u8],
    signature: &'a [u8],
    recipients: &'a [String],
    identity: &'a str,
) -> Operation<'a> {
    Operation {
        action,
        input,
        signature,
        recipients,
        private_key: identity,
        expected: identity,
        password: Some(PASSWORD),
        armor: false,
        require_pq: true,
    }
}

#[test]
fn composite_suites_require_both_signatures_and_release_only_verified_plaintext() {
    let directory = tempfile::tempdir().unwrap();
    let native = Rpgp::new(directory.path().join("native")).unwrap();
    for (profile, expected_algorithms, sig_size, ecc_size) in [
        ("rfc9980-cat3", [30, 35], 3309, 64),
        ("rfc9980-cat5", [31, 36], 4627, 114),
    ] {
        let id = native
            .generate(profile, "Native <native@example.invalid>", PASSWORD)
            .unwrap();
        let recipients = vec![id.clone()];
        let info = native
            .keys()
            .unwrap()
            .into_iter()
            .find(|key| key.fingerprint == id)
            .unwrap();
        assert_eq!(
            info.algorithms
                .iter()
                .map(|algorithm| algorithm.id)
                .collect::<Vec<_>>(),
            expected_algorithms
        );
        assert!(info
            .algorithms
            .iter()
            .all(|algorithm| algorithm.version == 6));
        let data = b"binary RFC 9980 message\0\xff";
        let encrypted = native
            .operate(request(Action::EncryptSign, data, &[], &recipients, &id))
            .unwrap();
        assert!(encrypted.pq);
        let decrypted = native
            .operate(request(
                Action::DecryptVerify,
                &encrypted.data,
                &[],
                &[],
                &id,
            ))
            .unwrap();
        assert_eq!(decrypted.data.as_slice(), data);
        assert!(decrypted.verification.unwrap().content_released);
        let signed = native
            .operate(request(Action::Sign, data, &[], &[], &id))
            .unwrap();
        assert!(
            native
                .operate(request(Action::Verify, data, &signed.data, &[], &id))
                .unwrap()
                .verification
                .unwrap()
                .all_valid
        );
        for offset in [
            signed.data.len() - 1,
            signed.data.len() - sig_size - ecc_size,
        ] {
            let mut modified = signed.data.to_vec();
            modified[offset] ^= 1;
            assert!(
                !native
                    .operate(request(Action::Verify, data, &modified, &[], &id))
                    .unwrap()
                    .verification
                    .unwrap()
                    .all_valid
            );
        }
        let mut wrong = request(Action::DecryptVerify, &encrypted.data, &[], &[], &id);
        wrong.expected = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
        let result = native.operate(wrong).unwrap();
        assert!(result.data.is_empty() && !result.verification.unwrap().content_released);
        let mut modified = encrypted.data.to_vec();
        *modified.last_mut().unwrap() ^= 1;
        assert!(native
            .operate(request(Action::DecryptVerify, &modified, &[], &[], &id))
            .is_err());
    }
}

#[test]
fn gnupg_classical_interop_and_public_revocation_update_preserve_private_storage() {
    let directory = tempfile::tempdir().unwrap();
    let native = Rpgp::new(directory.path().join("native")).unwrap();
    let id = native
        .generate(
            "openpgp-v4-curve25519",
            "Interop <interop@example.invalid>",
            PASSWORD,
        )
        .unwrap();
    let gpg = crate::openpgp::Gpg::new(directory.path().join("gpg")).unwrap();
    gpg.import_with_password(&native.export(&id, true, false).unwrap(), Some(PASSWORD))
        .unwrap();
    let data = b"Independent interoperability\0\xff";
    let mut operation = request(Action::Sign, data, &[], &[], &id);
    operation.require_pq = false;
    let signature = native.operate(operation).unwrap();
    assert!(
        gpg.verify_report(data, Some(&signature.data), Some(&id))
            .unwrap()
            .report
            .all_valid
    );
    let signature = gpg
        .sign_with_options(
            &id,
            data,
            crate::openpgp::Options::default(),
            Some(PASSWORD),
        )
        .unwrap();
    let mut operation = request(Action::Verify, data, &signature, &[], &id);
    operation.require_pq = false;
    assert!(
        native
            .operate(operation)
            .unwrap()
            .verification
            .unwrap()
            .all_valid
    );
    let encrypted = gpg
        .encrypt_with_options(
            std::slice::from_ref(&id),
            data,
            Some(&id),
            crate::openpgp::Options::default(),
            Some(PASSWORD),
        )
        .unwrap();
    let mut operation = request(Action::DecryptVerify, &encrypted, &[], &[], &id);
    operation.require_pq = false;
    assert_eq!(native.operate(operation).unwrap().data.as_slice(), data);
    assert!(native
        .operate(request(Action::DecryptVerify, &encrypted, &[], &[], &id))
        .is_err());
    gpg.manage_key(
        &id,
        crate::openpgp::ManagementAction::RevokeKey {
            reason: 3,
            description: "Retired".into(),
            confirmed: true,
        },
        Some(PASSWORD),
        None,
    )
    .unwrap();
    native
        .import(gpg.export_public(&id).unwrap().as_bytes(), None)
        .unwrap();
    let key = &native.keys().unwrap()[0];
    assert!(key.revoked && key.secret && !key.sign && !key.encrypt);
    let mut operation = request(Action::Sign, data, &[], &[], &id);
    operation.require_pq = false;
    assert!(native.operate(operation).is_err());
    let _ = std::process::Command::new("gpgconf")
        .arg("--homedir")
        .arg(directory.path().join("gpg"))
        .args(["--kill", "all"])
        .status();
}

#[test]
fn native_keys_are_included_in_profile_archives_and_mixed_recipients_cannot_claim_pq() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("profile");
    crate::private_directory(&root.join("pq")).unwrap();
    let native = Rpgp::new(root.join("rpgp")).unwrap();
    let pq = native.generate("rfc9980-cat3", "PQ", PASSWORD).unwrap();
    let classical = native
        .generate("openpgp-v4-curve25519", "Classic", PASSWORD)
        .unwrap();
    let mut forged_public = native.record(&pq).unwrap();
    forged_public.public = forged_public.secret.take().unwrap();
    assert!(
        validate_record(&forged_public).is_err(),
        "a public record must never expose secret packets to a provider"
    );
    let recipients = vec![pq.clone(), classical];
    assert!(native
        .operate(request(Action::Encrypt, b"mixed", &[], &recipients, &pq))
        .is_err());
    let mut operation = request(Action::Encrypt, b"mixed", &[], &recipients, &pq);
    operation.require_pq = false;
    let mixed = native.operate(operation).unwrap();
    assert!(!mixed.pq);
    assert!(native
        .operate(request(Action::Decrypt, &mixed.data, &[], &[], &pq))
        .is_err());
    let payload = crate::backup::collect(&root, "Native profile", true, None).unwrap();
    assert_eq!(payload.summary(String::new()).rpgp_private, 2);
    let archive = crate::backup::seal(&payload, PASSWORD).unwrap();
    let (payload, _) = crate::backup::open(&archive, PASSWORD).unwrap();
    let restored = directory.path().join("restored");
    crate::private_directory(&restored).unwrap();
    crate::backup::restore(&payload, &restored, None).unwrap();
    let restored = Rpgp::new(restored.join("rpgp")).unwrap();
    let signature = restored
        .operate(request(Action::Sign, b"restored", &[], &[], &pq))
        .unwrap();
    assert!(
        restored
            .operate(request(
                Action::Verify,
                b"restored",
                &signature.data,
                &[],
                &pq
            ))
            .unwrap()
            .verification
            .unwrap()
            .all_valid
    );
}
