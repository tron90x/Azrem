use super::{invalid, Store};
use azrem_core::{
    mime::{self, Attachment, Headers, Protection, ReadAction},
    organization, Error, Result, MAX_DOCUMENT, MAX_PLAINTEXT,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum AttachmentInput {
    File {
        path: PathBuf,
        #[serde(default)]
        content_id: Option<String>,
        #[serde(default)]
        media_type: Option<String>,
    },
    Data {
        name: String,
        media_type: String,
        data_base64: String,
        #[serde(default)]
        content_id: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Open {
        path: PathBuf,
    },
    Compose {
        headers: Box<Headers>,
        text: String,
        attachments: Vec<AttachmentInput>,
        protection: Protection,
        recipients: Vec<String>,
        #[serde(default)]
        groups: Vec<String>,
        signer: String,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        options: mime::ComposeOptions,
    },
    Respond {
        eml_base64: String,
        response: mime::RespondKind,
        identity: String,
        expected: String,
        #[serde(default)]
        password: Option<String>,
    },
    Process {
        eml_base64: String,
        action: ReadAction,
        expected: String,
        #[serde(default)]
        password: Option<String>,
    },
    SaveEml {
        eml_base64: String,
        path: PathBuf,
    },
    SaveAttachment {
        data_base64: String,
        path: PathBuf,
    },
    OpenText {
        path: PathBuf,
    },
    SaveText {
        text: String,
        path: PathBuf,
    },
}

fn decode(value: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    if value.len() > limit.div_ceil(3) * 4 {
        return Err(Error::TooLarge);
    }
    let bytes = Zeroizing::new(
        STANDARD
            .decode(value)
            .map_err(|_| invalid("invalid base64 document"))?,
    );
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}

fn read(path: &std::path::Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !path.metadata()?.is_file() {
        return Err(invalid("select a regular file"));
    }
    Ok(Zeroizing::new(azrem_core::read_limited(path, limit)?))
}

impl Store {
    pub(super) fn mail(&self, operation: Request) -> Result<Value> {
        match operation {
            Request::Open { path } => {
                let bytes = read(&path, MAX_DOCUMENT)?;
                let view = mime::read(&self.gpg()?, &bytes, ReadAction::Inspect, "", None)?;
                Ok(json!({ "eml_base64": STANDARD.encode(&bytes), "view": view }))
            }
            Request::Process {
                eml_base64,
                action,
                expected,
                password,
            } => {
                let bytes = decode(&eml_base64, MAX_DOCUMENT)?;
                let password = password.map(Zeroizing::new);
                Ok(serde_json::to_value(mime::read(
                    &self.gpg()?,
                    &bytes,
                    action,
                    &expected,
                    password.as_deref().map(String::as_str),
                )?)?)
            }
            Request::Respond {
                eml_base64,
                response,
                identity,
                expected,
                password,
            } => {
                let bytes = decode(&eml_base64, MAX_DOCUMENT)?;
                let password = password.map(Zeroizing::new);
                Ok(serde_json::to_value(mime::respond(
                    &self.gpg()?,
                    &bytes,
                    response,
                    &identity,
                    &expected,
                    password.as_deref().map(String::as_str),
                )?)?)
            }
            Request::Compose {
                headers,
                text,
                attachments,
                protection,
                recipients,
                groups,
                signer,
                password,
                options,
            } => {
                let password = password.map(Zeroizing::new);
                if attachments.len() > 32 {
                    return Err(invalid("at most 32 attachments"));
                }
                let mut loaded = Vec::new();
                let mut total = text
                    .len()
                    .checked_add(options.html.as_ref().map_or(0, String::len))
                    .ok_or(Error::TooLarge)?;
                for attachment in attachments {
                    let attachment = match attachment {
                        AttachmentInput::File {
                            path,
                            content_id,
                            media_type,
                        } => Attachment {
                            name: path
                                .file_name()
                                .and_then(|name| name.to_str())
                                .ok_or_else(|| invalid("UTF-8 attachment filename required"))?
                                .to_owned(),
                            media_type: media_type
                                .unwrap_or_else(|| "application/octet-stream".into()),
                            data: read(&path, MAX_PLAINTEXT)?,
                            content_id,
                        },
                        AttachmentInput::Data {
                            name,
                            media_type,
                            data_base64,
                            content_id,
                        } => Attachment {
                            name,
                            media_type,
                            data: decode(&data_base64, MAX_PLAINTEXT)?,
                            content_id,
                        },
                    };
                    total = total
                        .checked_add(attachment.data.len())
                        .ok_or(Error::TooLarge)?;
                    if total > MAX_PLAINTEXT {
                        return Err(Error::TooLarge);
                    }
                    loaded.push(attachment);
                }
                let gpg = self.gpg()?;
                let recipients =
                    if matches!(protection, Protection::Encrypt | Protection::EncryptSign) {
                        organization::load(&self.root.join("organization.json"))?.recipients(
                            &recipients,
                            &groups,
                            &gpg.keys()?,
                        )?
                    } else {
                        recipients
                    };
                let bytes = mime::compose_with_options(
                    &gpg,
                    mime::ComposeRequest {
                        headers: &headers,
                        text: &text,
                        attachments: &loaded,
                        protection,
                        recipients: &recipients,
                        signer: &signer,
                        password: password.as_deref().map(String::as_str),
                    },
                    &options,
                )?;
                let view = mime::read(&gpg, &bytes, ReadAction::Inspect, "", None)?;
                Ok(json!({ "eml_base64": STANDARD.encode(&bytes), "view": view }))
            }
            Request::SaveEml { eml_base64, path } => {
                let bytes = decode(&eml_base64, MAX_DOCUMENT)?;
                mime::read(&self.gpg()?, &bytes, ReadAction::Inspect, "", None)?;
                azrem_core::write_new(&path, &bytes)?;
                Ok(json!({ "path": path }))
            }
            Request::SaveAttachment { data_base64, path } => {
                let bytes = decode(&data_base64, MAX_PLAINTEXT)?;
                azrem_core::write_new(&path, &bytes)?;
                Ok(json!({ "path": path }))
            }
            Request::OpenText { path } => {
                let bytes = read(&path, MAX_PLAINTEXT)?;
                let text =
                    std::str::from_utf8(&bytes).map_err(|_| invalid("UTF-8 text required"))?;
                Ok(json!({ "text": text }))
            }
            Request::SaveText { text, path } => {
                if text.len() > MAX_PLAINTEXT {
                    return Err(Error::TooLarge);
                }
                azrem_core::write_new(&path, text.as_bytes())?;
                Ok(json!({ "path": path }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azrem_core::openpgp::Profile;
    use std::sync::Mutex;

    #[test]
    fn protected_mail_json_responds_from_reverified_source_and_keeps_encryption() {
        let directory = tempfile::tempdir().unwrap();
        azrem_core::private_directory(&directory.path().join("pq")).unwrap();
        let store = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let password = "advanced mail IPC passphrase";
        store
            .gpg()
            .unwrap()
            .generate(
                "Alice",
                "alice@example.invalid",
                password,
                Profile::Curve25519,
            )
            .unwrap();
        let fp = store.gpg().unwrap().keys().unwrap()[0].fingerprint.clone();
        let call = |operation| {
            store.handle(
                serde_json::from_value(json!({"kind":"mail","operation":operation})).unwrap(),
            )
        };
        let source=call(json!({"op":"compose","headers":{"from":"alice@example.invalid","to":"bob@example.invalid","subject":"private subject","reply_to":"trusted@example.invalid","message_id":"<original@example.invalid>"},"text":"private body","attachments":[],"protection":"encrypt_sign","recipients":[fp],"signer":fp,"password":password,"options":{"protected_headers":"rfc9788","encryption_layout":"combined","html":"<p>private body</p>"}})).unwrap();
        assert_eq!(source["view"]["headers"]["subject"], "[...]");
        assert_eq!(source["view"]["protected_headers"], serde_json::Value::Null);
        let response=call(json!({"op":"respond","eml_base64":source["eml_base64"],"response":"reply","identity":"bob@example.invalid","expected":fp,"password":password})).unwrap();
        assert_eq!(response["headers"]["to"], "trusted@example.invalid");
        assert_eq!(response["headers"]["subject"], "Re: private subject");
        assert_eq!(
            response["headers"]["in_reply_to"],
            "<original@example.invalid>"
        );
        assert_eq!(response["options"]["require_encryption"], true);
        assert!(call(json!({"op":"compose","headers":response["headers"],"text":response["text"],"attachments":[],"protection":"plain","recipients":[],"signer":"","options":response["options"]})).is_err());
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(directory.path().join("gnupg"))
            .args(["--kill", "all"])
            .status();
    }

    #[test]
    fn mail_json_compose_open_verify_export_and_attachment_roundtrip() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store {
            application: Mutex::new(Default::default()),
            root: directory.path().to_owned(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        };
        let gpg = store.gpg().unwrap();
        let password = "long mail IPC test passphrase";
        gpg.generate(
            "Alice",
            "alice@example.invalid",
            password,
            Profile::Curve25519,
        )
        .unwrap();
        let fingerprint = gpg.keys().unwrap()[0].fingerprint.clone();
        let attachment = directory.path().join("attachment.bin");
        std::fs::write(&attachment, [0, 0xff, 42, 13, 10]).unwrap();
        let call = |operation| {
            store.handle(
                serde_json::from_value(json!({ "kind": "mail", "operation": operation })).unwrap(),
            )
        };
        let composed = call(json!({ "op": "compose", "headers": { "from": "Alice <alice@example.invalid>", "to": "bob@example.invalid", "subject": "Azul" }, "text": "Hello from MIME", "attachments": [{ "kind": "file", "path": attachment }], "protection": "encrypt_sign", "recipients": [fingerprint], "groups": [], "signer": fingerprint, "password": password })).unwrap();
        assert_eq!(composed["view"]["released"], false);
        let path = directory.path().join("message.eml");
        call(json!({ "op": "save_eml", "eml_base64": composed["eml_base64"], "path": path }))
            .unwrap();
        assert!(call(
            json!({ "op": "save_eml", "eml_base64": composed["eml_base64"], "path": path })
        )
        .is_err());
        let opened = call(json!({ "op": "open", "path": path })).unwrap();
        assert_eq!(opened["eml_base64"], composed["eml_base64"]);
        let view = call(json!({ "op": "process", "eml_base64": opened["eml_base64"], "action": "decrypt_verify", "expected": fingerprint, "password": password })).unwrap();
        assert_eq!(view["verified"], true);
        assert_eq!(view["released"], true);
        assert!(view["text"].as_str().unwrap().contains("Hello from MIME"));
        let destination = directory.path().join("extracted.bin");
        call(json!({ "op": "save_attachment", "data_base64": view["attachments"][0]["data_base64"], "path": destination })).unwrap();
        assert_eq!(std::fs::read(destination).unwrap(), [0, 0xff, 42, 13, 10]);
        let text = directory.path().join("document.txt");
        call(json!({ "op": "save_text", "text": "Azul ɣ", "path": text })).unwrap();
        assert_eq!(
            call(json!({ "op": "open_text", "path": text })).unwrap()["text"],
            "Azul ɣ"
        );
        assert!(call(json!({ "op": "save_text", "text": "overwrite", "path": text })).is_err());
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(directory.path().join("gnupg"))
            .args(["--kill", "gpg-agent"])
            .status();
    }
}
