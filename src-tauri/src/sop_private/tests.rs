use super::*;
use azrem_core::extensions::{PrivateAccess, Registry};
use std::{path::Path, sync::Mutex};
#[test]
fn private_sop_text_requires_identity_and_key_permission_and_checks_real_gnupg_results() {
    let directory = tempfile::tempdir().unwrap();
    azrem_core::private_directory(&directory.path().join("pq")).unwrap();
    let store = Store {
        root: directory.path().to_owned(),
        application: Mutex::new(Default::default()),
        unlocked: Mutex::new(None),
        operations: Mutex::new(()),
    };
    let native = Rpgp::new(store.root.join("rpgp")).unwrap();
    let phrase = "private SOP interoperability phrase";
    let fp = native
        .generate("openpgp-v4-curve25519", "Private SOP", phrase)
        .unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../packaging/extensions/gnupg-sop.py")
        .canonicalize()
        .unwrap();
    let mut provider = Provider::probe(
        "Private GnuPG fixture".into(),
        "/usr/bin/python3".into(),
        vec![script.to_string_lossy().into_owned()],
    )
    .unwrap();
    provider.enabled = true;
    let mut settings = Settings {
        engine: provider.id.clone(),
        provider_binding: Some(provider.binding().unwrap()),
        action: Action::Sign,
        recipients: vec![fp.clone()],
        private_key: fp.clone(),
        expected: fp.clone(),
        armor: true,
        require_pq: false,
    };
    let input = b"private operations fixture";
    assert!(store
        .private_text(
            &provider,
            &native,
            &settings,
            input,
            Some(phrase),
            &Control::default()
        )
        .is_err());
    provider.private_access = Some(PrivateAccess {
        binding: provider.binding().unwrap(),
        keys: vec![fp.clone()],
    });
    assert!(store
        .private_text(
            &provider,
            &native,
            &settings,
            input,
            Some("wrong phrase"),
            &Control::default()
        )
        .is_err());
    let signed = store
        .private_text(
            &provider,
            &native,
            &settings,
            input,
            Some(phrase),
            &Control::default(),
        )
        .unwrap();
    assert!(signed.verification.unwrap().all_valid);
    settings.action = Action::EncryptSign;
    let cipher = store
        .private_text(
            &provider,
            &native,
            &settings,
            input,
            Some(phrase),
            &Control::default(),
        )
        .unwrap();
    settings.action = Action::DecryptVerify;
    let decrypted = store
        .private_text(
            &provider,
            &native,
            &settings,
            &cipher.data,
            Some(phrase),
            &Control::default(),
        )
        .unwrap();
    assert_eq!(decrypted.data.as_slice(), input);
    assert!(decrypted.verification.unwrap().content_released);
    settings.action = Action::Decrypt;
    let decrypted = store
        .private_text(
            &provider,
            &native,
            &settings,
            &cipher.data,
            Some(phrase),
            &Control::default(),
        )
        .unwrap();
    assert_eq!(decrypted.data.as_slice(), input);
    let unsigned = native
        .operate(Operation {
            action: Action::Encrypt,
            input,
            signature: &[],
            recipients: std::slice::from_ref(&fp),
            private_key: "",
            expected: "",
            password: None,
            armor: false,
            require_pq: false,
        })
        .unwrap();
    settings.action = Action::DecryptVerify;
    let refused = store
        .private_text(
            &provider,
            &native,
            &settings,
            &unsigned.data,
            Some(phrase),
            &Control::default(),
        )
        .unwrap();
    assert!(refused.data.is_empty());
    assert!(!refused.verification.unwrap().all_valid);
    provider.private_access.as_mut().unwrap().binding = "f".repeat(64);
    assert!(provider.check_private(&fp).is_err());
    let mut registry = Registry::load(&store.root.join("extensions.json")).unwrap();
    provider.private_access = None;
    let provider_id = provider.id.clone();
    let binding = provider.binding().unwrap();
    registry.providers.push(provider);
    registry.save(&store.root.join("extensions.json")).unwrap();
    assert_eq!(registry.version, 3);
    let command = |binding: String| {
        serde_json::from_value(serde_json::json!({"op":"private_access","id":provider_id,"binding":binding,"keys":[fp],"expected_revision":1})).unwrap()
    };
    assert!(store.engines(command("0".repeat(64))).is_err());
    store.engines(command(binding)).unwrap();
    let recheck = serde_json::from_value(
        serde_json::json!({"op":"recheck","id":provider_id,"expected_revision":2}),
    )
    .unwrap();
    store.engines(recheck).unwrap();
    let registry = Registry::load(&store.root.join("extensions.json")).unwrap();
    assert!(registry.providers[0].private_access.is_none());
    assert!(!registry.providers[0].enabled);
}

#[test]
fn untrusted_private_output_is_not_released_or_accepted_as_a_signature() {
    let directory = tempfile::tempdir().unwrap();
    let native = Rpgp::new(directory.path().join("rpgp")).unwrap();
    let phrase = "invalid result fixture phrase";
    let fp = native
        .generate("openpgp-v4-curve25519", "Invalid provider", phrase)
        .unwrap();
    azrem_core::private_directory(&directory.path().join("pq")).unwrap();
    let store = Store {
        root: directory.path().into(),
        application: Mutex::new(Default::default()),
        unlocked: Mutex::new(None),
        operations: Mutex::new(()),
    };
    let mut provider=Provider::probe("Lying provider".into(),"/usr/bin/python3".into(),vec!["-c".into(),"import sys; print('encrypt verify sign decrypt fixture') if sys.argv[1]=='version' or '--help' in sys.argv else (sys.stdin.buffer.read(),sys.stdout.buffer.write(b'forged output'))".into()]).unwrap();
    provider.enabled = true;
    provider.private_access = Some(PrivateAccess {
        binding: provider.binding().unwrap(),
        keys: vec![fp.clone()],
    });
    let mut settings = Settings {
        engine: provider.id.clone(),
        provider_binding: Some(provider.binding().unwrap()),
        action: Action::Sign,
        recipients: vec![fp.clone()],
        private_key: fp.clone(),
        expected: fp.clone(),
        armor: false,
        require_pq: false,
    };
    assert!(store
        .private_text(
            &provider,
            &native,
            &settings,
            b"original",
            Some(phrase),
            &Control::default()
        )
        .is_err());
    let cipher = native
        .operate(Operation {
            action: Action::Encrypt,
            input: b"original",
            signature: &[],
            recipients: std::slice::from_ref(&fp),
            private_key: "",
            expected: "",
            password: None,
            armor: false,
            require_pq: false,
        })
        .unwrap();
    settings.action = Action::Decrypt;
    assert!(store
        .private_text(
            &provider,
            &native,
            &settings,
            &cipher.data,
            Some(phrase),
            &Control::default()
        )
        .is_err());
}
mod files;
