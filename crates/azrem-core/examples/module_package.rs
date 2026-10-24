//! Offline SDK: owner-only signing seeds, deterministic signed payloads, no shell.
use azrem_core::{modules::packages, Error, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::{rngs::OsRng, RngCore};
use std::path::PathBuf;
use zeroize::Zeroizing;
fn fail() -> Error {
    Error::Invalid(
        "usage: module_package keygen KEY | pack KEY DIRECTORY RELEASE OUTPUT | inspect PACKAGE"
            .into(),
    )
}
fn main() -> Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let command = args.first().and_then(|a| a.to_str()).ok_or_else(fail)?;
    match (command, args.len()) {
        ("keygen", 2) => {
            let path = PathBuf::from(&args[1]);
            let mut seed = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *seed);
            azrem_core::write_new(&path, &*seed)?;
            let key = ed25519_dalek::SigningKey::from_bytes(&seed);
            let public = B64.encode(key.verifying_key().as_bytes());
            println!(
                "{}",
                serde_json::json!({"publisher_key":public,"fingerprint":packages::publisher_fingerprint(&public)?})
            );
        }
        ("pack", 5) => {
            let key_path = PathBuf::from(&args[1]).canonicalize()?;
            let directory = PathBuf::from(&args[2]).canonicalize()?;
            if key_path.starts_with(&directory) {
                return Err(Error::Invalid(
                    "keep the signing key outside the module source directory".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if key_path.metadata()?.permissions().mode() & 0o077 != 0 {
                    return Err(Error::Invalid("signing key must be owner-only".into()));
                }
            }
            let bytes = Zeroizing::new(azrem_core::read_limited(&key_path, 32)?);
            let seed = Zeroizing::new(<[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| fail())?);
            let release = args[3]
                .to_str()
                .and_then(|s| s.parse().ok())
                .ok_or_else(fail)?;
            let output = PathBuf::from(&args[4]);
            let package = packages::build(&directory, release, &seed)?;
            azrem_core::write_new(&output, &package)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&packages::inspect(&output)?)?
            );
        }
        ("inspect", 2) => println!(
            "{}",
            serde_json::to_string_pretty(&packages::inspect(&PathBuf::from(&args[1]))?)?
        ),
        _ => return Err(fail()),
    }
    Ok(())
}
