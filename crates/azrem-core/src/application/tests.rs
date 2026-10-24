use super::*;
fn session() -> Session {
    Session {
        version: 1,
        active_id: 7,
        mode: "openpgp".into(),
        tab: "text".into(),
        documents: vec![Document {
            provider_binding: None,
            id: 7,
            mode: "openpgp".into(),
            kind: "text".into(),
            engine: "gnupg".into(),
            title: "private draft".into(),
            dirty: true,
            input: "secret editor input".into(),
            output: "decrypted output".into(),
            signature: String::new(),
            recipients: Vec::new(),
            groups: Vec::new(),
            signer: String::new(),
            signature_mode: "detached".into(),
            require_pq: true,
            private_key: String::new(),
            im: false,
            mail: None,
        }],
    }
}
#[test]
fn sop_document_references_roundtrip_with_key_identifiers_and_reject_im_or_mail_modes() {
    let root = tempfile::tempdir().unwrap();
    let mut live = LiveVault::default();
    let mut value = session();
    value.documents[0].engine = format!("sop:{}", "a".repeat(32));
    value.documents[0].provider_binding = Some("b".repeat(64));
    value.validate().unwrap();
    live.create(
        root.path(),
        "SOP session test phrase",
        ApplicationData {
            session: Some(value.clone()),
            ..ApplicationData::default()
        },
    )
    .unwrap();
    live.lock();
    live.unlock(root.path(), "SOP session test phrase").unwrap();
    let (_, data) = live.read(root.path()).unwrap();
    let restored = data.session.as_ref().unwrap();
    assert_eq!(restored.documents[0].engine, value.documents[0].engine);
    assert_eq!(
        restored.documents[0].provider_binding,
        value.documents[0].provider_binding
    );
    value.documents[0].im = true;
    assert!(value.validate().is_err());
    value.documents[0].im = false;
    value.documents[0].private_key = "A".repeat(40);
    value.validate().unwrap();
    value.documents[0].private_key.clear();
    value.documents[0].kind = "mail".into();
    assert!(value.validate().is_err());
    value.documents[0].kind = "text".into();
    value.documents[0].engine = "sop:../../program".into();
    assert!(value.validate().is_err());
}
#[test]
fn live_vault_restart_phrase_change_and_atomic_revisions_keep_state_encrypted() {
    let root = tempfile::tempdir().unwrap();
    let mut live = LiveVault::default();
    let prefs = Preferences {
        language: "en".into(),
        auto_lock_minutes: 1,
        ..Preferences::default()
    };
    live.preferences(root.path(), prefs.clone(), 0).unwrap();
    assert_eq!(live.status(root.path()).unwrap().revision, 1);
    live.create(
        root.path(),
        "first vault test phrase",
        ApplicationData {
            preferences: prefs,
            session: Some(session()),
            entries: Vec::new(),
            version: 1,
        },
    )
    .unwrap();
    live.put_entry(
        root.path(),
        None,
        "secret note name".into(),
        "note".into(),
        "classified note content".into(),
        1,
    )
    .unwrap();
    let bytes = std::fs::read(root.path().join(VAULT)).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    for secret in [
        "classified note content",
        "secret editor input",
        "decrypted output",
        "first vault test phrase",
        "secret note name",
    ] {
        assert!(!text.contains(secret));
    }
    assert!(!root.path().join(PREFS).exists());
    assert!(live.save_session(root.path(), None, 1).is_err());
    assert_eq!(std::fs::read(root.path().join(VAULT)).unwrap(), bytes);
    live.lock();
    assert!(live.read(root.path()).is_err());
    assert!(live.unlock(root.path(), "wrong phrase").is_err());
    let mut restarted = LiveVault::default();
    restarted
        .unlock(root.path(), "first vault test phrase")
        .unwrap();
    let (_, data) = restarted.read(root.path()).unwrap();
    assert_eq!(
        data.session.as_ref().unwrap().documents[0].output,
        "decrypted output"
    );
    assert_eq!(data.entries[0].content, "classified note content");
    restarted
        .change_phrase(
            root.path(),
            "first vault test phrase",
            "second vault test phrase",
            2,
        )
        .unwrap();
    restarted.lock();
    assert!(restarted
        .unlock(root.path(), "first vault test phrase")
        .is_err());
    restarted
        .unlock(root.path(), "second vault test phrase")
        .unwrap();
    assert_eq!(
        restarted.status(root.path()).unwrap().preferences.language,
        "en"
    );
    restarted.last_activity = Some(Instant::now() - std::time::Duration::from_secs(61));
    assert!(restarted.expire());
    assert!(restarted.locked(root.path()).unwrap());
}
#[test]
fn sessions_reject_password_and_trust_fields_and_corrupt_vaults_are_not_overwritten() {
    let mut value = serde_json::to_value(session()).unwrap();
    value["documents"][0]["password"] = "never store".into();
    assert!(serde_json::from_value::<Session>(value).is_err());
    let mut value = serde_json::to_value(session()).unwrap();
    value["documents"][0]["verification"] = serde_json::json!({"all_valid":true});
    assert!(serde_json::from_value::<Session>(value).is_err());
    let root = tempfile::tempdir().unwrap();
    let mut live = LiveVault::default();
    live.create(
        root.path(),
        "vault authentication phrase",
        ApplicationData::default(),
    )
    .unwrap();
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.path().join(VAULT)).unwrap()).unwrap();
    value["revision"] = 99.into();
    std::fs::write(root.path().join(VAULT), serde_json::to_vec(&value).unwrap()).unwrap();
    live.lock();
    assert!(live
        .unlock(root.path(), "vault authentication phrase")
        .is_err());
    let unchanged = std::fs::read(root.path().join(VAULT)).unwrap();
    assert!(live
        .create(
            root.path(),
            "new test phrase long",
            ApplicationData::default()
        )
        .is_err());
    assert_eq!(std::fs::read(root.path().join(VAULT)).unwrap(), unchanged);
}
#[test]
fn profile_preferences_and_keys_do_not_cross_roots() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let mut a = LiveVault::default();
    let mut b = LiveVault::default();
    let mut data = ApplicationData::default();
    data.preferences.default_engine = "rpgp".into();
    a.create(first.path(), "profile A test phrase", data)
        .unwrap();
    b.create(
        second.path(),
        "profile B test phrase",
        ApplicationData::default(),
    )
    .unwrap();
    assert_eq!(
        a.status(first.path()).unwrap().preferences.default_engine,
        "rpgp"
    );
    assert_eq!(
        b.status(second.path()).unwrap().preferences.default_engine,
        "gnupg"
    );
    assert!(a.read(second.path()).is_err());
    b.lock();
    assert!(b.unlock(second.path(), "profile A test phrase").is_err());
}
