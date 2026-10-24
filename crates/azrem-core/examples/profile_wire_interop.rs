//! Reproducible wire-format fixtures, checked separately with system libsodium.
use azrem_core::{gf_interchange as gf, Result};
use serde_json::json;
use std::{collections::BTreeMap, path::PathBuf};
use zeroize::Zeroizing;
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let root = PathBuf::from(args.get(1).expect("generate/check DIRECTORY"));
    azrem_core::private_directory(&root)?;
    let phrase = "interop profile test phrase";
    if args[0] == "generate" {
        let (package, key) = gf::key_package(b"OpenPGP wire fixture\0\xff", phrase)?;
        azrem_core::write_new(&root.join("rust.gfpack"), &package)?;
        azrem_core::write_new(&root.join("rust.key"), &key)?;
        let mut files = BTreeMap::new();
        files.insert(
            "profile/profile.json".into(),
            Zeroizing::new(br#"{"schema_version":3,"min_reader_version":3}"#.to_vec()),
        );
        files.insert(
            "profile/config/config.ini".into(),
            Zeroizing::new(b"reference config\n".to_vec()),
        );
        azrem_core::write_new(
            &root.join("rust.gfp"),
            &gf::write_profile(
                files,
                json!({"display_name":"Reference","schema_version":3,"min_reader_version":3}),
                phrase,
            )?,
        )?;
        let (_, object) =
            gf::data_object(&[7; 256], "key_database_list", &json!({"key_databases":[]}))?;
        azrem_core::write_new(&root.join("rust-object.bin"), &object)?;
    } else {
        assert_eq!(
            gf::open_key_package(
                &std::fs::read(root.join("python.gfpack"))?,
                &std::fs::read(root.join("python.key"))?,
                phrase
            )?
            .as_slice(),
            b"OpenPGP wire fixture\0\xff"
        );
        for name in ["python-v1.gfp", "python-v2.gfp", "python-plain.gfp"] {
            let package = gf::read_profile(&std::fs::read(root.join(name))?, phrase)?;
            assert_eq!(
                package.files["profile/config/config.ini"].as_slice(),
                b"reference config\n"
            );
            assert_eq!(package.manifest["display_name"], "Reference");
        }
        let clear = gf::open_data_object(
            &[7; 256],
            "key_database_list",
            &std::fs::read(root.join("python-object.bin"))?,
        )?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&clear)?,
            json!({"key_databases":[]})
        );
        println!("libsodium GFSEC2, gfpack/key, gfp v1/v2/plain and data objects accepted");
    }
    Ok(())
}
