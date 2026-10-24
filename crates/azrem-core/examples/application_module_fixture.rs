//! Isolated native QA setup; registration negotiates but grants no permissions.
use azrem_core::{
    extensions::Control,
    modules::{Entry, Registry},
};
fn main() -> azrem_core::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let root = std::path::PathBuf::from(args.next().expect("temporary data root"));
    let manifest = std::path::PathBuf::from(args.next().expect("module manifest"));
    azrem_core::private_directory(&root)?;
    let path = root.join("application-modules.json");
    if path.exists() {
        return Err(azrem_core::Error::Invalid(
            "fixture registry already exists".into(),
        ));
    }
    let mut registry = Registry::load(&path)?;
    registry
        .modules
        .push(Entry::probe(&manifest, &Control::default())?);
    registry.save(&path)
}
