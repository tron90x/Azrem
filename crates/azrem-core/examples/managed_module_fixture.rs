//! Native UI setup with disposable signing material and two retained versions.
use azrem_core::{
    extensions::Control,
    modules::{
        packages::{self, Publishers},
        Registry,
    },
    Result,
};
use rand::{rngs::OsRng, RngCore};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;
fn main() -> Result<()> {
    let root = PathBuf::from(std::env::args_os().nth(1).expect("temporary fixture root"));
    azrem_core::private_directory(&root.join("pq"))?;
    let mut seed = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *seed);
    let reference =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/extensions/text-tools");
    let mut registry = Registry::load(&root.join("application-modules.json"))?;
    assert!(registry.modules.is_empty());
    let mut publishers = Publishers::load(&root.join("module-publishers.json"))?;
    for (sequence, version) in [(1, "1.0.0"), (2, "1.1.0")] {
        let directory = tempfile::tempdir()?;
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(reference.join("module.json"))?)?;
        manifest["version"] = version.into();
        std::fs::write(
            directory.path().join("module.json"),
            serde_json::to_vec_pretty(&manifest)?,
        )?;
        let script = std::fs::read_to_string(reference.join("module.py"))?
            .replace("version=\"1.0.0\"", &format!("version={version:?}"));
        std::fs::write(directory.path().join("module.py"), script)?;
        let package = root
            .parent()
            .unwrap()
            .join(format!("fixture-{sequence}.azmod"));
        azrem_core::write_new(
            &package,
            &packages::build(directory.path(), sequence, &seed)?,
        )?;
        let preview = packages::inspect(&package)?;
        if sequence == 1 {
            publishers.authorize(
                preview.publisher_key,
                &preview.publisher_fingerprint,
                "Native package fixture".into(),
                true,
            )?;
            publishers.save(&root.join("module-publishers.json"))?;
        }
        packages::install(
            &root,
            &package,
            &preview.package_sha256,
            &mut registry,
            &publishers,
            &Control::default(),
        )?;
    }
    println!(
        "{}",
        serde_json::json!({"managed_fixture":true,"retained_versions":2})
    );
    Ok(())
}
