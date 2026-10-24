//! Protected, disposable keys for native private-SOP regression checks.
use azrem_core::{
    extensions::{Provider, Registry},
    rpgp::Rpgp,
    Result,
};
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let root = std::path::PathBuf::from(args.next().expect("fixture root"));
    if root.join("extensions.json").exists() {
        return Err(azrem_core::Error::Invalid("fixture exists".into()));
    }
    azrem_core::private_directory(&root.join("pq"))?;
    let native = Rpgp::new(root.join("rpgp"))?;
    let fp = native.generate(
        "openpgp-v4-curve25519",
        "Native private fixture",
        "public native private fixture phrase",
    )?;
    let provider = Provider::probe(
        "Native private provider".into(),
        std::path::PathBuf::from(args.next().expect("program")),
        args.collect(),
    )?;
    let id = provider.id.clone();
    let mut registry = Registry::load(&root.join("extensions.json"))?;
    registry.providers.push(provider);
    registry.save(&root.join("extensions.json"))?;
    println!("{}", serde_json::json!({"provider_id":id,"fingerprint":fp}));
    Ok(())
}
