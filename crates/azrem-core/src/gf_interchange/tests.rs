use super::*;
#[test]
fn gfsec2_key_packages_authenticate_both_files_and_data_objects_bind_names() {
    let (package, key) = key_package(b"OpenPGP package fixture", "test PIN").unwrap();
    assert_eq!(
        open_key_package(&package, &key, "test PIN")
            .unwrap()
            .as_slice(),
        b"OpenPGP package fixture"
    );
    assert!(open_key_package(&package, &key, "wrong PIN").is_err());
    let mut corrupt = package;
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(open_key_package(&corrupt, &key, "test PIN").is_err());
    let root = [42; 256];
    let (reference, object) =
        data_object(&root, "key_database_list", &json!({"key_databases":[]})).unwrap();
    assert_eq!(reference.len(), 64);
    let clear = open_data_object(&root, "key_database_list", &object).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&clear).unwrap(),
        json!({"key_databases":[]})
    );
    assert!(open_data_object(&root, "another-name", &object).is_err());
}
#[test]
fn gfp_v2_roundtrip_rejects_header_edits_truncation_and_trailing_data() {
    let mut files = BTreeMap::new();
    files.insert(
        "profile/profile.json".into(),
        Zeroizing::new(br#"{"schema_version":3,"min_reader_version":3}"#.to_vec()),
    );
    files.insert(
        "profile/config/config.ini".into(),
        Zeroizing::new(b"[basic]\n".to_vec()),
    );
    let bytes = write_profile(
        files,
        json!({"schema_version":3,"min_reader_version":3}),
        "gfp test passphrase",
    )
    .unwrap();
    let read = read_profile(&bytes, "gfp test passphrase").unwrap();
    assert_eq!(
        read.files["profile/config/config.ini"].as_slice(),
        b"[basic]\n"
    );
    assert!(read_profile(&bytes, "wrong passphrase").is_err());
    assert!(read_profile(&bytes[..bytes.len() - 1], "gfp test passphrase").is_err());
    let mut modified = bytes.clone();
    let offset = modified
        .windows(5)
        .position(|bytes| bytes == b"Azrem")
        .unwrap();
    modified[offset] = b'B';
    assert!(read_profile(&modified, "gfp test passphrase").is_err());
    let mut appended = bytes;
    appended.push(0);
    assert!(read_profile(&appended, "gfp test passphrase").is_err());
}
