//! Isolated public-provider/native-key fixture for desktop regression checks.
use azrem_core::{
    extensions::{Provider, Registry},
    openpgp::{Gpg, Profile, SecretExport},
    rpgp::Rpgp,
    Result,
};
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let root = std::path::PathBuf::from(args.next().expect("fixture root"));
    if root.join("extensions.json").exists() {
        return Err(azrem_core::Error::Invalid(
            "fixture registry already exists".into(),
        ));
    }
    azrem_core::private_directory(&root.join("pq"))?;
    let gpg = Gpg::new(root.join("fixture-gnupg"))?;
    gpg.generate(
        "Native stream fixture",
        "fixture@example.invalid",
        "public native stream fixture phrase",
        Profile::Curve25519,
    )?;
    let fingerprint = gpg.keys()?[0].fingerprint.clone();
    let native = Rpgp::new(root.join("rpgp"))?;
    native.import(
        &gpg.export_key(&fingerprint, false, SecretExport::Full, false, None)?,
        None,
    )?;
    let program = std::path::PathBuf::from(args.next().expect("provider program"));
    let provider = Provider::probe("Native stream provider".into(), program, args.collect())?;
    let id = provider.id.clone();
    let binding = provider.binding()?;
    let mut registry = Registry::load(&root.join("extensions.json"))?;
    registry.providers.push(provider);
    registry.save(&root.join("extensions.json"))?;
    println!(
        "{}",
        serde_json::json!({"provider_id":id,"binding":binding,"fingerprint":fingerprint})
    );
    Ok(())
}
