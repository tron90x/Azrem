use super::{validate_fingerprint, Gpg};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CardSlot {
    pub slot: u8,
    pub role: String,
    pub fingerprint: Option<String>,
    pub created_at: Option<u64>,
    pub keygrip: Option<String>,
    pub attributes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CardStatus {
    pub present: bool,
    pub reader: Option<String>,
    pub serial: Option<String>,
    pub application_type: Option<String>,
    pub application_version: Option<String>,
    pub manufacturer: Option<String>,
    pub cardholder_name: Option<String>,
    pub language: Option<String>,
    pub url: Option<String>,
    pub login: Option<String>,
    pub force_signature_pin: bool,
    pub pin_retries: [u32; 3],
    pub signature_counter: u64,
    pub slots: Vec<CardSlot>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PinTarget {
    User,
    Unblock,
    Admin,
    ResetCode,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CardAction {
    Status,
    FetchPublicKey,
    ChangePin {
        target: PinTarget,
    },
    SetMetadata {
        #[serde(default)]
        surname: Option<String>,
        #[serde(default)]
        given_name: Option<String>,
        #[serde(default)]
        language: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        login: Option<String>,
        #[serde(default)]
        force_signature_pin: Option<bool>,
    },
    KeyToCard {
        primary_fingerprint: String,
        subkey_fingerprint: String,
        slot: u8,
        confirmed: bool,
        #[serde(default)]
        password: Option<String>,
    },
    FactoryReset {
        confirmed: bool,
    },
}

fn empty_slots() -> Vec<CardSlot> {
    vec![
        CardSlot {
            slot: 1,
            role: "sign".into(),
            fingerprint: None,
            created_at: None,
            keygrip: None,
            attributes: None,
        },
        CardSlot {
            slot: 2,
            role: "encrypt".into(),
            fingerprint: None,
            created_at: None,
            keygrip: None,
            attributes: None,
        },
        CardSlot {
            slot: 3,
            role: "authenticate".into(),
            fingerprint: None,
            created_at: None,
            keygrip: None,
            attributes: None,
        },
    ]
}

fn absent_status(message: Option<String>) -> CardStatus {
    CardStatus {
        present: false,
        reader: None,
        serial: None,
        application_type: None,
        application_version: None,
        manufacturer: None,
        cardholder_name: None,
        language: None,
        url: None,
        login: None,
        force_signature_pin: false,
        pin_retries: [0, 0, 0],
        signature_counter: 0,
        slots: empty_slots(),
        message,
    }
}

fn non_empty(field: &str) -> Option<String> {
    let trimmed = field.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn sanitize_single_line(label: &str, value: &str, max_len: usize) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.len() > max_len || trimmed.chars().any(char::is_control) {
        return Err(Error::Invalid(format!(
            "invalid {label}: must be single-line and at most {max_len} bytes"
        )));
    }
    Ok(trimmed.to_owned())
}

pub fn parse_card_status(colons: &str) -> CardStatus {
    let mut status = CardStatus {
        present: false,
        reader: None,
        serial: None,
        application_type: None,
        application_version: None,
        manufacturer: None,
        cardholder_name: None,
        language: None,
        url: None,
        login: None,
        force_signature_pin: false,
        pin_retries: [0, 0, 0],
        signature_counter: 0,
        slots: empty_slots(),
        message: None,
    };

    for line in colons.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let field = |index: usize| fields.get(index).copied().unwrap_or("");
        match field(0) {
            "Reader" | "reader" => {
                status.reader = line.split_once(':').and_then(|(_, rest)| non_empty(rest));
            }
            "serial" => {
                if let Some(serial) = non_empty(field(1)) {
                    status.serial = Some(serial);
                    status.present = true;
                }
            }
            "apptype" => {
                status.application_type = non_empty(field(1));
                if status.application_type.is_some() {
                    status.present = true;
                }
            }
            "appversion" => status.application_version = non_empty(field(1)),
            "manufacturer" => {
                status.manufacturer = non_empty(field(2)).or_else(|| non_empty(field(1)));
            }
            "name" => {
                let surname = field(1).trim();
                let given = field(2).trim();
                let combined = match (given.is_empty(), surname.is_empty()) {
                    (false, false) => format!("{given} {surname}"),
                    (false, true) => given.to_owned(),
                    (true, false) => surname.to_owned(),
                    (true, true) => String::new(),
                };
                status.cardholder_name = non_empty(&combined);
            }
            "lang" => status.language = non_empty(field(1)),
            "url" => {
                status.url = line
                    .split_once(':')
                    .and_then(|(_, rest)| non_empty(&rest.replace("%3a", ":").replace("%3A", ":")));
            }
            "login" => status.login = non_empty(field(1)),
            "forcepin" => status.force_signature_pin = field(1).trim() == "1",
            "pinretry" => {
                status.pin_retries = [
                    field(1).trim().parse().unwrap_or(0),
                    field(2).trim().parse().unwrap_or(0),
                    field(3).trim().parse().unwrap_or(0),
                ];
            }
            "sigcount" => {
                status.signature_counter = field(1).trim().parse().unwrap_or(0);
            }
            "fpr" => {
                for (index, slot) in status.slots.iter_mut().enumerate() {
                    slot.fingerprint = non_empty(field(index + 1));
                }
            }
            "fprtime" => {
                for (index, slot) in status.slots.iter_mut().enumerate() {
                    slot.created_at = field(index + 1)
                        .trim()
                        .parse::<u64>()
                        .ok()
                        .filter(|&t| t > 0);
                }
            }
            "grp" => {
                for (index, slot) in status.slots.iter_mut().enumerate() {
                    slot.keygrip = non_empty(field(index + 1));
                }
            }
            "keyattr" => {
                if let Ok(slot_num) = field(1).trim().parse::<usize>() {
                    if (1..=3).contains(&slot_num) {
                        let attr = [field(2), field(3)]
                            .into_iter()
                            .filter(|s| !s.trim().is_empty())
                            .collect::<Vec<_>>()
                            .join(" ");
                        status.slots[slot_num - 1].attributes = non_empty(&attr);
                    }
                }
            }
            _ => {}
        }
    }

    status
}

impl Gpg {
    pub fn card_status(&self) -> Result<CardStatus> {
        let output = self.execute(&["--card-status", "--with-colons"], &[], None)?;
        if !output.success {
            let diagnostics = output.diagnostics.trim().to_owned();
            let lower = diagnostics.to_ascii_lowercase();
            if lower.contains("card")
                || lower.contains("no such device")
                || lower.contains("not available")
                || lower.contains("not supported")
            {
                return Ok(absent_status(if diagnostics.is_empty() {
                    None
                } else {
                    Some(diagnostics)
                }));
            }
            return Err(Error::Gpg(diagnostics));
        }
        let raw = String::from_utf8_lossy(&output.data);
        Ok(parse_card_status(&raw))
    }

    pub fn manage_card(&self, action: CardAction) -> Result<CardStatus> {
        match action {
            CardAction::Status => self.card_status(),
            CardAction::FetchPublicKey => {
                self.interact(
                    &["--card-edit"],
                    vec!["fetch".into(), "quit".into()],
                    None,
                    None,
                )?;
                self.card_status()
            }
            CardAction::ChangePin { target } => {
                let choice = match target {
                    PinTarget::User => "1",
                    PinTarget::Unblock => "2",
                    PinTarget::Admin => "3",
                    PinTarget::ResetCode => "4",
                };
                self.interact(
                    &["--change-pin"],
                    vec![choice.into(), "q".into()],
                    None,
                    None,
                )?;
                self.card_status()
            }
            CardAction::SetMetadata {
                surname,
                given_name,
                language,
                url,
                login,
                force_signature_pin,
            } => {
                let mut commands = vec!["admin".into()];
                let current = self.card_status()?;
                if surname.is_some() || given_name.is_some() {
                    let s = sanitize_single_line("surname", surname.as_deref().unwrap_or(""), 39)?;
                    let g =
                        sanitize_single_line("given name", given_name.as_deref().unwrap_or(""), 39)?;
                    commands.push("name".into());
                    commands.push(s);
                    commands.push(g);
                }
                if let Some(lang) = language {
                    let lang = sanitize_single_line("language", &lang, 8)?;
                    commands.push("lang".into());
                    commands.push(lang);
                }
                if let Some(url) = url {
                    let url = sanitize_single_line("url", &url, 254)?;
                    if !(url.is_empty()
                        || url.starts_with("https://")
                        || url.starts_with("http://"))
                    {
                        return Err(Error::Invalid(
                            "card public key URL must start with https:// or http://".into(),
                        ));
                    }
                    commands.push("url".into());
                    commands.push(url);
                }
                if let Some(login) = login {
                    let login = sanitize_single_line("login", &login, 64)?;
                    commands.push("login".into());
                    commands.push(login);
                }
                if let Some(force) = force_signature_pin {
                    if force != current.force_signature_pin {
                        commands.push("forcesig".into());
                    }
                }
                if commands.len() == 1 {
                    return Ok(current);
                }
                commands.push("quit".into());
                self.interact(&["--card-edit"], commands, None, None)?;
                self.card_status()
            }
            CardAction::KeyToCard {
                primary_fingerprint,
                subkey_fingerprint,
                slot,
                confirmed,
                password,
            } => {
                if !confirmed {
                    return Err(Error::Invalid(
                        "explicit confirmation is required before moving a key to a smartcard"
                            .into(),
                    ));
                }
                if !(1..=3).contains(&slot) {
                    return Err(Error::Invalid(
                        "smartcard slot must be 1 (sign), 2 (encrypt), or 3 (authenticate)".into(),
                    ));
                }
                validate_fingerprint(&primary_fingerprint)?;
                validate_fingerprint(&subkey_fingerprint)?;
                let details = self.key_details(&primary_fingerprint)?;
                let mut commands = Vec::new();
                if details
                    .primary
                    .fingerprint
                    .eq_ignore_ascii_case(&subkey_fingerprint)
                {
                    if !details.primary.secret_available || details.primary.on_card {
                        return Err(Error::Invalid(
                            "selected primary key has no local transferable secret material".into(),
                        ));
                    }
                } else {
                    let index = details
                        .subkeys
                        .iter()
                        .position(|sub| {
                            sub.fingerprint.eq_ignore_ascii_case(&subkey_fingerprint)
                                && sub.secret_available
                                && !sub.on_card
                                && !sub.restricted
                        })
                        .ok_or_else(|| {
                            Error::Invalid(
                                "selected subkey has no local transferable secret material".into(),
                            )
                        })?;
                    commands.push(format!("key {}", index + 1));
                }
                commands.push("keytocard".into());
                commands.push(slot.to_string());
                commands.push("save".into());
                self.interact(
                    &["--edit-key", &primary_fingerprint],
                    commands,
                    None,
                    password.as_deref(),
                )?;
                self.card_status()
            }
            CardAction::FactoryReset { confirmed } => {
                if !confirmed {
                    return Err(Error::Invalid(
                        "explicit confirmation is required before factory-resetting a smartcard"
                            .into(),
                    ));
                }
                self.interact(
                    &["--card-edit"],
                    vec![
                        "admin".into(),
                        "factory-reset".into(),
                        "y".into(),
                        "yes".into(),
                        "quit".into(),
                    ],
                    None,
                    None,
                )?;
                self.card_status()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_yubikey_card_status_colons() {
        let sample = "\
Reader:Yubico YubiKey OTP+FIDO+CCID 00 00
serial:D2760001240103040006123456780000
apptype:OPENPGP
appversion:0304
manufacturer:0006:Yubico
name:Doe:Jane
lang:fr
url:https://example.org/jane.asc
login:jane
forcepin:1
pinretry:3:0:3
sigcount:42
keyattr:1:22:ed25519
keyattr:2:18:cv25519
keyattr:3:22:ed25519
fpr:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:
fprtime:1700000000:1700000001:0
grp:1111111111111111111111111111111111111111:2222222222222222222222222222222222222222:
";
        let status = parse_card_status(sample);
        assert!(status.present);
        assert_eq!(status.reader.as_deref(), Some("Yubico YubiKey OTP+FIDO+CCID 00 00"));
        assert_eq!(status.serial.as_deref(), Some("D2760001240103040006123456780000"));
        assert_eq!(status.application_type.as_deref(), Some("OPENPGP"));
        assert_eq!(status.application_version.as_deref(), Some("0304"));
        assert_eq!(status.manufacturer.as_deref(), Some("Yubico"));
        assert_eq!(status.cardholder_name.as_deref(), Some("Jane Doe"));
        assert_eq!(status.language.as_deref(), Some("fr"));
        assert_eq!(status.url.as_deref(), Some("https://example.org/jane.asc"));
        assert_eq!(status.login.as_deref(), Some("jane"));
        assert!(status.force_signature_pin);
        assert_eq!(status.pin_retries, [3, 0, 3]);
        assert_eq!(status.signature_counter, 42);
        assert_eq!(status.slots.len(), 3);
        assert_eq!(status.slots[0].fingerprint.as_deref(), Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        assert_eq!(status.slots[0].attributes.as_deref(), Some("22 ed25519"));
        assert_eq!(status.slots[1].fingerprint.as_deref(), Some("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"));
        assert_eq!(status.slots[1].created_at, Some(1700000001));
        assert_eq!(status.slots[2].fingerprint, None);
        assert_eq!(status.slots[2].created_at, None);
    }

    #[test]
    fn parse_empty_status_marks_card_absent() {
        let status = parse_card_status("");
        assert!(!status.present);
        assert_eq!(status.slots.len(), 3);
        assert!(status.slots.iter().all(|s| s.fingerprint.is_none()));
    }

    #[test]
    fn key_to_card_and_factory_reset_require_confirmation_and_valid_slot() {
        let dir = tempfile::tempdir().unwrap();
        let gpg = Gpg::new(dir.path().join("gpg")).unwrap();
        assert!(gpg
            .manage_card(CardAction::FactoryReset { confirmed: false })
            .is_err());
        assert!(gpg
            .manage_card(CardAction::KeyToCard {
                primary_fingerprint: "A".repeat(40),
                subkey_fingerprint: "A".repeat(40),
                slot: 1,
                confirmed: false,
                password: None,
            })
            .is_err());
        assert!(gpg
            .manage_card(CardAction::KeyToCard {
                primary_fingerprint: "A".repeat(40),
                subkey_fingerprint: "A".repeat(40),
                slot: 4,
                confirmed: true,
                password: None,
            })
            .is_err());
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(dir.path().join("gpg"))
            .args(["--kill", "gpg-agent"])
            .status();
    }
}
