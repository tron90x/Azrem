use super::{invalid, Store};
use azrem_core::{
    application::{ApplicationData, Preferences, Session},
    Result,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Status,
    LockStatus,
    Touch,
    LoadSession,
    Create {
        password: String,
        preferences: Preferences,
        session: Option<Box<Session>>,
        expected_revision: u64,
    },
    Unlock {
        password: String,
    },
    Lock,
    Preferences {
        preferences: Preferences,
        expected_revision: u64,
    },
    SaveSession {
        session: Option<Box<Session>>,
        expected_revision: u64,
    },
    PutNote {
        id: Option<String>,
        name: String,
        content: String,
        expected_revision: u64,
    },
    PutFile {
        path: PathBuf,
        expected_revision: u64,
    },
    ReadEntry {
        id: String,
    },
    ExportEntry {
        id: String,
        path: PathBuf,
    },
    DeleteEntry {
        id: String,
        expected_revision: u64,
    },
    ChangePhrase {
        current: String,
        password: String,
        expected_revision: u64,
    },
}
impl Store {
    pub(super) fn application_locked(&self) -> Result<bool> {
        self.application
            .lock()
            .map_err(|_| invalid("application lock"))?
            .locked(&self.root)
    }
    pub(super) fn expire_application(&self) -> Result<bool> {
        let expired = self
            .application
            .lock()
            .map_err(|_| invalid("application lock"))?
            .expire();
        if expired {
            *self
                .unlocked
                .lock()
                .map_err(|_| invalid("PQ session lock"))? = None;
            self.stop_agent();
        }
        Ok(expired)
    }
    fn stop_agent(&self) {
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.root.join("gnupg"))
            .args(["--kill", "gpg-agent"])
            .output();
    }
    pub(super) fn application(&self, request: Request) -> Result<Value> {
        if matches!(request, Request::Lock) {
            self.application
                .lock()
                .map_err(|_| invalid("application lock"))?
                .lock();
            *self
                .unlocked
                .lock()
                .map_err(|_| invalid("PQ session lock"))? = None;
            self.stop_agent();
        } else {
            let mut live = self
                .application
                .lock()
                .map_err(|_| invalid("application lock"))?;
            match request {
                Request::Status => {}
                Request::LockStatus => return Ok(json!({"locked":live.locked(&self.root)?})),
                Request::Touch => {
                    live.touch();
                    return Ok(json!({"locked":live.locked(&self.root)?}));
                }
                Request::LoadSession => {
                    let (revision, data) = live.read(&self.root)?;
                    return Ok(json!({"revision":revision,"session":data.session}));
                }
                Request::Create {
                    password,
                    preferences,
                    session,
                    expected_revision,
                } => {
                    let password = Zeroizing::new(password);
                    if live.status(&self.root)?.revision != expected_revision {
                        return Err(invalid("stale application state"));
                    }
                    live.create(
                        &self.root,
                        &password,
                        ApplicationData {
                            preferences,
                            session: session.map(|session| *session),
                            ..ApplicationData::default()
                        },
                    )?;
                }
                Request::Unlock { password } => {
                    let password = Zeroizing::new(password);
                    live.unlock(&self.root, &password)?;
                }
                Request::Preferences {
                    preferences,
                    expected_revision,
                } => live.preferences(&self.root, preferences, expected_revision)?,
                Request::SaveSession {
                    session,
                    expected_revision,
                } => live.save_session(
                    &self.root,
                    session.map(|session| *session),
                    expected_revision,
                )?,
                Request::PutNote {
                    id,
                    name,
                    content,
                    expected_revision,
                } => {
                    live.put_entry(
                        &self.root,
                        id,
                        name,
                        "note".into(),
                        content,
                        expected_revision,
                    )?;
                }
                Request::PutFile {
                    path,
                    expected_revision,
                } => {
                    let bytes =
                        Zeroizing::new(azrem_core::application::regular(&path, 16 * 1024 * 1024)?);
                    let name = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .ok_or_else(|| invalid("UTF-8 file name"))?
                        .to_owned();
                    live.put_entry(
                        &self.root,
                        None,
                        name,
                        "file".into(),
                        B64.encode(&bytes),
                        expected_revision,
                    )?;
                }
                Request::ReadEntry { id } => {
                    let (revision, data) = live.read(&self.root)?;
                    let entry = data
                        .entries
                        .iter()
                        .find(|entry| entry.id == id)
                        .ok_or_else(|| invalid("vault item missing"))?;
                    return Ok(json!({"revision":revision,"entry":entry}));
                }
                Request::ExportEntry { id, path } => {
                    let (_, data) = live.read(&self.root)?;
                    let entry = data
                        .entries
                        .iter()
                        .find(|entry| entry.id == id)
                        .ok_or_else(|| invalid("vault item missing"))?;
                    let bytes = if entry.kind == "file" {
                        Zeroizing::new(
                            B64.decode(&entry.content)
                                .map_err(|_| invalid("vault item encoding"))?,
                        )
                    } else {
                        Zeroizing::new(entry.content.as_bytes().to_vec())
                    };
                    azrem_core::write_new(&path, &bytes)?;
                    return Ok(json!({"path":path}));
                }
                Request::DeleteEntry {
                    id,
                    expected_revision,
                } => live.delete_entry(&self.root, &id, expected_revision)?,
                Request::ChangePhrase {
                    current,
                    password,
                    expected_revision,
                } => {
                    let current = Zeroizing::new(current);
                    let password = Zeroizing::new(password);
                    live.change_phrase(&self.root, &current, &password, expected_revision)?;
                }
                Request::Lock => unreachable!(),
            }
        }
        Ok(serde_json::to_value(
            self.application
                .lock()
                .map_err(|_| invalid("application lock"))?
                .status(&self.root)?,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    #[test]
    fn application_json_lock_blocks_operations_and_restart_does_not_keep_a_key() {
        let root = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&root.path().join("pq")).unwrap();
        let store = Store {
            root: root.path().to_owned(),
            application: Mutex::new(Default::default()),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let call = |operation| {
            store.handle(
                serde_json::from_value(
                    json!({"kind":"application","profile_id":"default","operation":operation}),
                )
                .unwrap(),
            )
        };
        let created=call(json!({"op":"create","password":"application JSON test phrase","preferences":Preferences::default(),"session":null,"expected_revision":0})).unwrap();
        assert_eq!(created["configured"], true);
        call(json!({"op":"put_note","id":null,"name":"Private note","content":"JSON secret note","expected_revision":1})).unwrap();
        call(json!({"op":"lock"})).unwrap();
        assert_eq!(
            store.handle(super::super::Request::Bootstrap).unwrap()["application"]["locked"],
            true
        );
        assert!(store.handle(serde_json::from_value(json!({"kind":"text","mode":"openpgp","action":"encrypt","input":"plaintext","signature":"","recipients":[],"signer":""})).unwrap()).is_err());
        assert!(call(json!({"op":"unlock","password":"wrong phrase"})).is_err());
        call(json!({"op":"unlock","password":"application JSON test phrase"})).unwrap();
        let status = call(json!({"op":"status"})).unwrap();
        assert_eq!(status["entries"][0]["name"], "Private note");
        let id = status["entries"][0]["id"].as_str().unwrap();
        assert_eq!(
            call(json!({"op":"read_entry","id":id})).unwrap()["entry"]["content"],
            "JSON secret note"
        );
        // Heartbeats must not read/decrypt the (potentially 96 MiB) container.
        // Even an unreadable JSON payload is irrelevant to the in-memory lock probe.
        let vault = root.path().join("application-vault.json");
        let original = std::fs::read(&vault).unwrap();
        std::fs::write(&vault, b"invalid payload for lightweight probe test").unwrap();
        assert_eq!(
            call(json!({"op":"lock_status"})).unwrap(),
            json!({"locked":false})
        );
        assert_eq!(
            call(json!({"op":"touch"})).unwrap(),
            json!({"locked":false})
        );
        assert!(call(json!({"op":"status"})).is_err());
        std::fs::write(vault, original).unwrap();
        let restarted = Store {
            root: root.path().to_owned(),
            application: Mutex::new(Default::default()),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        assert!(restarted.application_locked().unwrap());
    }
}
