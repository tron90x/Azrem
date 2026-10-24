//! Explicit public-provider probe for isolated native UI fixtures.
use azrem_core::{
    extensions::{Provider, Registry},
    Result,
};
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let path = std::path::PathBuf::from(args.next().expect("registry path"));
    let program = std::path::PathBuf::from(args.next().expect("provider program"));
    if path.exists() {
        return Err(azrem_core::Error::Invalid(
            "fixture registry already exists".into(),
        ));
    }
    azrem_core::private_directory(path.parent().expect("registry parent"))?;
    let provider = Provider::probe("Native SOP fixture".into(), program, args.collect())?;
    let mut registry = Registry::load(&path)?;
    registry.providers.push(provider);
    registry.save(&path)?;
    println!(
        "{}",
        serde_json::to_string(&registry.providers[0].report())?
    );
    Ok(())
}
