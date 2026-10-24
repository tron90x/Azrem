use super::*;
use azrem_core::application::Preferences;
fn request(value: Value) -> super::super::Request {
    serde_json::from_value(value).unwrap()
}
#[test]
fn gfp_and_keypackage_roundtrip_keys_application_data_and_profile_isolation() {
    let root = tempfile::tempdir().unwrap();
    let profiles = Profiles::open(root.path().join("profiles-root"), false, None).unwrap();
    let jobs = Jobs::default();
    let store = profiles.active().unwrap();
    let key_phrase = "interchange key test phrase";
    store
        .gpg()
        .unwrap()
        .generate(
            "Interop",
            "interop@example.invalid",
            key_phrase,
            azrem_core::openpgp::Profile::Curve25519,
        )
        .unwrap();
    let fp = store.gpg().unwrap().keys().unwrap()[0].fingerprint.clone();
    let app = |operation| {
        store.handle(
            serde_json::from_value(
                json!({"kind":"application","profile_id":"default","operation":operation}),
            )
            .unwrap(),
        )
    };
    app(json!({"op":"create","password":"original vault test phrase","preferences":Preferences::default(),"session":null,"expected_revision":0})).unwrap();
    app(json!({"op":"put_note","id":null,"name":"Interchange note","content":"secret portable note","expected_revision":1})).unwrap();
    let gfp = root.path().join("profile with spaces.gfp");
    let phase = "portable profile test phrase";
    let exported=profiles.handle(request(json!({"op":"interchange","operation":{"op":"export_gfp","path":gfp,"password":phase,"include_private":true,"include_application":true,"key_password":key_phrase}})),&jobs).unwrap();
    assert_eq!(exported["format"], "gfprofile-v2");
    let preview=profiles.handle(request(json!({"op":"interchange","operation":{"op":"inspect_gfp","path":gfp,"password":phase,"key_password":key_phrase}})),&jobs).unwrap();
    assert_eq!(preview["openpgp"], 1);
    assert_eq!(preview["application"], true);
    let revision = profiles.metadata().unwrap()["revision"].as_u64().unwrap();
    let imported=profiles.handle(request(json!({"op":"interchange","operation":{"op":"import_gfp","path":gfp,"password":phase,"key_password":key_phrase,"vault_password":"new destination vault phrase","expected_digest":preview["digest"],"name":"Imported GFP","parent":null,"expected_revision":revision}})),&jobs).unwrap();
    let id = imported["restored_profile"].as_str().unwrap().to_owned();
    let native_backup = root.path().join("workspace.azbackup");
    profiles.handle(request(json!({"op":"backup","path":native_backup,"include_private":true,"include_application":true,"password":"native backup test phrase","key_password":key_phrase})),&jobs).unwrap();
    let native_preview=profiles.handle(request(json!({"op":"inspect_backup","path":native_backup,"password":"native backup test phrase"})),&jobs).unwrap();
    assert_eq!(native_preview["application"], true);
    let native_revision = profiles.metadata().unwrap()["revision"].as_u64().unwrap();
    let native_restored=profiles.handle(request(json!({"op":"restore","path":native_backup,"password":"native backup test phrase","key_password":key_phrase,"vault_password":"restored native vault phrase","expected_digest":native_preview["digest"],"name":"Imported native backup","parent":null,"expected_revision":native_revision})),&jobs).unwrap();
    assert!(native_restored["restored_profile"].as_str().is_some());
    let package = root.path().join("keys.gfpack");
    let companion = root.path().join("keys.key");
    profiles.handle(request(json!({"op":"interchange","operation":{"op":"export_key_package","path":package,"key_path":companion,"pin":"123456","fingerprints":[fp],"private":true,"key_password":key_phrase}})),&jobs).unwrap();
    let package_preview=profiles.handle(request(json!({"op":"interchange","operation":{"op":"inspect_key_package","path":package,"key_path":companion,"pin":"123456"}})),&jobs).unwrap();
    assert_eq!(package_preview["keys"][0]["fingerprint"], fp);
    assert_eq!(package_preview["keys"][0]["secret"], true);
    assert!(profiles.handle(request(json!({"op":"interchange","operation":{"op":"inspect_key_package","path":package,"key_path":companion,"pin":"wrong PIN"}})),&jobs).is_err());
    let revision = profiles.metadata().unwrap()["revision"].as_u64().unwrap();
    profiles
        .handle(
            request(json!({"op":"switch","id":id,"expected_revision":revision})),
            &jobs,
        )
        .unwrap();
    let destination = profiles.active().unwrap();
    assert!(destination.application_locked().unwrap());
    assert!(store.application_locked().unwrap());
    destination.handle(serde_json::from_value(json!({"kind":"application","profile_id":id,"operation":{"op":"unlock","password":"new destination vault phrase"}})).unwrap()).unwrap();
    let status = destination
        .handle(
            serde_json::from_value(
                json!({"kind":"application","profile_id":id,"operation":{"op":"status"}}),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(status["entries"][0]["name"], "Interchange note");
    let cipher = destination
        .gpg()
        .unwrap()
        .encrypt(std::slice::from_ref(&fp), b"restored private key")
        .unwrap();
    assert_eq!(
        destination
            .gpg()
            .unwrap()
            .decrypt_with_password(&cipher, Some(key_phrase))
            .unwrap()
            .as_slice(),
        b"restored private key"
    );
    profiles.handle(request(json!({"op":"interchange","operation":{"op":"import_key_package","path":package,"key_path":companion,"pin":"123456","expected_digest":package_preview["digest"],"key_password":key_phrase}})),&jobs).unwrap();
    for home in [store.root.join("gnupg"), destination.root.join("gnupg")] {
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(home)
            .args(["--kill", "all"])
            .output();
    }
}
