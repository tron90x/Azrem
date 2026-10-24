use super::{invalid, Store};
use azrem_core::{
    openpgp::{AdvancedGeneration, KeyBatchAction, PhotoAction},
    Error, Result,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Generate {
        plan: Box<AdvancedGeneration>,
        password: String,
    },
    AddPhoto {
        fingerprint: String,
        path: PathBuf,
        #[serde(default)]
        password: Option<String>,
    },
    ManagePhoto {
        fingerprint: String,
        uid_hash: String,
        action: PhotoAction,
        confirmed: bool,
        #[serde(default)]
        password: Option<String>,
    },
    ExportPhoto {
        fingerprint: String,
        uid_hash: String,
        path: PathBuf,
    },
    ExportSubkeys {
        fingerprint: String,
        targets: Vec<String>,
        private: bool,
        armor: bool,
        path: PathBuf,
        #[serde(default)]
        password: Option<String>,
    },
    Batch {
        action: KeyBatchAction,
        #[serde(default)]
        password: Option<String>,
    },
}
impl Store {
    pub(super) fn advanced_keys(&self, request: Request) -> Result<Value> {
        let gpg = self.gpg()?;
        match request {
            Request::Generate { plan, password } => {
                let password = Zeroizing::new(password);
                let report = gpg.generate_advanced(&plan, &password)?;
                let mut value = self.snapshot()?;
                value["details"] = serde_json::to_value(gpg.key_details(&report.fingerprint)?)?;
                value["managed_fingerprint"] = report.fingerprint.clone().into();
                value["generation_report"] = serde_json::to_value(report)?;
                Ok(value)
            }
            Request::AddPhoto {
                fingerprint,
                path,
                password,
            } => {
                if !path.symlink_metadata()?.is_file() {
                    return Err(invalid("select a regular JPEG file"));
                }
                let data = azrem_core::read_limited(&path, 256 * 1024)?;
                let password = password.map(Zeroizing::new);
                let details =
                    gpg.add_photo(&fingerprint, &data, password.as_deref().map(String::as_str))?;
                let mut value = self.snapshot()?;
                value["details"] = serde_json::to_value(details)?;
                value["managed_fingerprint"] = fingerprint.into();
                Ok(value)
            }
            Request::ManagePhoto {
                fingerprint,
                uid_hash,
                action,
                confirmed,
                password,
            } => {
                let password = password.map(Zeroizing::new);
                let details = gpg.manage_photo(
                    &fingerprint,
                    &uid_hash,
                    action,
                    confirmed,
                    password.as_deref().map(String::as_str),
                )?;
                let mut value = self.snapshot()?;
                value["details"] = serde_json::to_value(details)?;
                value["managed_fingerprint"] = fingerprint.into();
                Ok(value)
            }
            Request::ExportPhoto {
                fingerprint,
                uid_hash,
                path,
            } => {
                let details = gpg.key_details(&fingerprint)?;
                let photo = details
                    .user_ids
                    .iter()
                    .find(|uid| uid.hash == uid_hash && uid.attribute)
                    .and_then(|uid| uid.photo.as_ref())
                    .ok_or_else(|| invalid("supported photo not found"))?;
                let data = STANDARD
                    .decode(&photo.jpeg_base64)
                    .map_err(|_| invalid("invalid photo encoding"))?;
                azrem_core::write_new(&path, &data)?;
                Ok(json!({"path":path}))
            }
            Request::ExportSubkeys {
                fingerprint,
                targets,
                private,
                armor,
                path,
                password,
            } => {
                let password = password.map(Zeroizing::new);
                let data = gpg.export_subkeys(
                    &fingerprint,
                    &targets,
                    private,
                    armor,
                    password.as_deref().map(String::as_str),
                )?;
                if data.len() > azrem_core::MAX_DOCUMENT {
                    return Err(Error::TooLarge);
                }
                azrem_core::write_new(&path, &data)?;
                Ok(json!({"path":path}))
            }
            Request::Batch { action, password } => {
                let password = password.map(Zeroizing::new);
                let report = gpg.key_batch(action, password.as_deref().map(String::as_str))?;
                let mut value = self.snapshot()?;
                value["key_batch_report"] = serde_json::to_value(report)?;
                Ok(value)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    #[test]
    fn advanced_key_json_photo_subset_export_and_collective_reports_roundtrip() {
        let directory = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&directory.path().join("pq")).unwrap();
        let store = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let password = "advanced JSON key passphrase";
        let call = |operation| {
            store.handle(
                serde_json::from_value(json!({"kind":"keys","operation":operation})).unwrap(),
            )
        };
        let generated=call(json!({"op":"generate","password":password,"plan":{"name":"Advanced IPC","email":"ipc@example.invalid","comment":"test","primary_algorithm":"ed25519","primary_sign":false,"primary_expiry":"2y","subkeys":[{"algorithm":"cv25519","usages":["encrypt"],"expiry":"1y"},{"algorithm":"ed25519","usages":["sign"],"expiry":"3m"}]}})).unwrap();
        assert_eq!(generated["generation_report"]["complete"], true);
        let fp = generated["managed_fingerprint"].as_str().unwrap();
        let subkey = generated["details"]["subkeys"][0]["fingerprint"]
            .as_str()
            .unwrap();
        let image = STANDARD
            .decode(include_str!("../../crates/azrem-core/tests/fixtures/photo-2x2.b64").trim())
            .unwrap();
        let path = directory.path().join("photo with spaces.jpg");
        std::fs::write(&path, &image).unwrap();
        let photo =
            call(json!({"op":"add_photo","fingerprint":fp,"path":path,"password":password}))
                .unwrap();
        let uid = photo["details"]["user_ids"]
            .as_array()
            .unwrap()
            .iter()
            .find(|uid| uid["attribute"] == true)
            .unwrap();
        assert_eq!(uid["photo"]["width"], 2);
        let output = directory.path().join("photo-export.jpg");
        call(json!({"op":"export_photo","fingerprint":fp,"uid_hash":uid["hash"],"path":output}))
            .unwrap();
        assert_eq!(std::fs::read(output).unwrap(), image);
        let output = directory.path().join("subkey.asc");
        call(json!({"op":"export_subkeys","fingerprint":fp,"targets":[subkey],"private":true,"armor":true,"path":output,"password":password})).unwrap();
        assert!(output.exists());
        assert!(call(json!({"op":"export_subkeys","fingerprint":fp,"targets":[subkey],"private":true,"armor":true,"path":output,"password":password})).is_err());
        let folder = directory.path().join("exports");
        std::fs::create_dir(&folder).unwrap();
        let report=call(json!({"op":"batch","action":{"op":"export","fingerprints":[fp,"F".repeat(40)],"directory":folder,"private":false,"armor":true,"mode":"full"}})).unwrap();
        assert_eq!(report["key_batch_report"]["succeeded"], 1);
        assert_eq!(report["key_batch_report"]["failed"], 1);
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(directory.path().join("gnupg"))
            .args(["--kill", "all"])
            .status();
    }
}
