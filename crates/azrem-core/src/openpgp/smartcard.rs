use super::{validate_fingerprint, Gpg};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CardSlot {
    pub slot: u8,
    pub role: String,
    pub fingerprint: Option<String>,
    pub created_at: Option<u64>,
    pub keygrip: Option<String>,
    pub attributes: Option<String>,
    pub touch_policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CardStatus {
    pub present: bool,
    pub reader: Option<String>,
    pub serial: Option<String>,
    pub available_serials: Vec<String>,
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

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TouchPolicy {
    Off,
    On,
    Fixed,
    Cached,
    CachedFixed,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CardAction {
    Status,
    SelectCard {
        serial: String,
    },
    FetchPublicKey,
    ChangePin {
        target: PinTarget,
    },
    SetTouchPolicy {
        slot: u8,
        policy: TouchPolicy,
        #[serde(default)]
        confirmed: bool,
    },
    GenerateOnCard {
        name: String,
        email: String,
        #[serde(default)]
        comment: String,
        #[serde(default)]
        expiry: String,
        #[serde(default)]
        backup_encryption_key: bool,
        confirmed: bool,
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
            touch_policy: None,
        },
        CardSlot {
            slot: 2,
            role: "encrypt".into(),
            fingerprint: None,
            created_at: None,
            keygrip: None,
            attributes: None,
            touch_policy: None,
        },
        CardSlot {
            slot: 3,
            role: "authenticate".into(),
            fingerprint: None,
            created_at: None,
            keygrip: None,
            attributes: None,
            touch_policy: None,
        },
    ]
}

fn absent_status(message: Option<String>) -> CardStatus {
    CardStatus {
        present: false,
        reader: None,
        serial: None,
        available_serials: Vec::new(),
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

fn validate_serial(serial: &str) -> Result<String> {
    let trimmed = serial.trim().to_ascii_uppercase();
    if !(8..=64).contains(&trimmed.len()) || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Invalid("invalid smartcard serial number".into()));
    }
    Ok(trimmed)
}

pub fn parse_card_list(output: &str) -> Vec<String> {
    let mut serials = Vec::new();
    for line in output.lines() {
        let rest = line
            .strip_prefix("S CARD_LIST ")
            .or_else(|| line.strip_prefix("D "));
        if let Some(rest) = rest {
            for token in rest.split_whitespace() {
                if let Ok(serial) = validate_serial(token) {
                    if !serials.contains(&serial) {
                        serials.push(serial);
                    }
                }
            }
        }
    }
    serials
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
        available_serials: Vec::new(),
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
            "uif" => {
                if let Ok(slot_num) = field(1).trim().parse::<usize>() {
                    if (1..=3).contains(&slot_num) {
                        status.slots[slot_num - 1].touch_policy = non_empty(field(2));
                    }
                }
            }
            _ => {}
        }
    }

    status
}

impl Gpg {
    fn agent_command(&self, command: &str) -> Result<String> {
        let output = Command::new("gpg-connect-agent")
            .arg("--homedir")
            .arg(&self.home)
            .arg(command)
            .arg("/bye")
            .env("LC_ALL", "C")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        if !output.status.success() || stdout.lines().any(|line| line.starts_with("ERR ")) {
            let err = stdout
                .lines()
                .find(|line| line.starts_with("ERR "))
                .map(str::to_owned)
                .unwrap_or_else(|| String::from_utf8_lossy(&output.stderr).trim().to_owned());
            return Err(Error::Gpg(err));
        }
        Ok(stdout)
    }

    pub fn card_status(&self) -> Result<CardStatus> {
        let available_serials = self
            .agent_command("SCD GETINFO card_list")
            .map(|out| parse_card_list(&out))
            .unwrap_or_default();
        let output = self.execute(&["--card-status", "--with-colons"], &[], None)?;
        if !output.success {
            let diagnostics = output.diagnostics.trim().to_owned();
            let lower = diagnostics.to_ascii_lowercase();
            if lower.contains("card")
                || lower.contains("no such device")
                || lower.contains("not available")
                || lower.contains("not supported")
            {
                let mut status = absent_status(if diagnostics.is_empty() {
                    None
                } else {
                    Some(diagnostics)
                });
                status.available_serials = available_serials;
                return Ok(status);
            }
            return Err(Error::Gpg(diagnostics));
        }
        let raw = String::from_utf8_lossy(&output.data);
        let mut status = parse_card_status(&raw);
        status.available_serials = if available_serials.is_empty() {
            status.serial.clone().into_iter().collect()
        } else {
            available_serials
        };
        Ok(status)
    }

    pub fn manage_card(&self, action: CardAction) -> Result<CardStatus> {
        match action {
            CardAction::Status => self.card_status(),
            CardAction::SelectCard { serial } => {
                let serial = validate_serial(&serial)?;
                self.agent_command(&format!("SCD SWITCHCARD {serial}"))?;
                self.card_status()
            }
            CardAction::SetTouchPolicy {
                slot,
                policy,
                confirmed,
            } => {
                if !(1..=3).contains(&slot) {
                    return Err(Error::Invalid(
                        "smartcard slot must be 1 (sign), 2 (encrypt), or 3 (authenticate)".into(),
                    ));
                }
                if matches!(policy, TouchPolicy::Fixed | TouchPolicy::CachedFixed) && !confirmed {
                    return Err(Error::Invalid(
                        "explicit confirmation is required for permanent fixed touch policies"
                            .into(),
                    ));
                }
                let code = match policy {
                    TouchPolicy::Off => "0",
                    TouchPolicy::On => "1",
                    TouchPolicy::Fixed => "2",
                    TouchPolicy::Cached => "3",
                    TouchPolicy::CachedFixed => "4",
                };
                self.agent_command(&format!("SCD SETATTR UIF-{slot} {code}"))?;
                self.card_status()
            }
            CardAction::GenerateOnCard {
                name,
                email,
                comment,
                expiry,
                backup_encryption_key,
                confirmed,
            } => {
                if !confirmed {
                    return Err(Error::Invalid(
                        "explicit confirmation is required before generating keys on the smartcard"
                            .into(),
                    ));
                }
                let name = sanitize_single_line("name", &name, 150)?;
                let email = sanitize_single_line("email", &email, 254)?;
                let comment = sanitize_single_line("comment", &comment, 150)?;
                if name.is_empty() || !email.contains('@') {
                    return Err(Error::Invalid(
                        "name and valid email are required for on-card key generation".into(),
                    ));
                }
                let expiry = if expiry.trim().is_empty() {
                    "2y"
                } else {
                    expiry.trim()
                };
                if !["0", "1y", "2y", "3y", "5y"].contains(&expiry) {
                    return Err(Error::Invalid(
                        "expiry must be one of: 0, 1y, 2y, 3y, 5y".into(),
                    ));
                }
                self.interact(
                    &["--card-edit"],
                    vec![
                        "admin".into(),
                        "generate".into(),
                        if backup_encryption_key { "y" } else { "n" }.into(),
                        expiry.into(),
                        name,
                        email,
                        comment,
                        "O".into(),
                        "quit".into(),
                    ],
                    None,
                    None,
                )?;
                self.card_status()
            }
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
uif:1:on:button
uif:2:cached:button
uif:3:off:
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
        assert_eq!(status.slots[0].touch_policy.as_deref(), Some("on"));
        assert_eq!(status.slots[1].touch_policy.as_deref(), Some("cached"));
        assert_eq!(status.slots[2].touch_policy.as_deref(), Some("off"));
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

    #[test]
    fn multi_card_list_touch_policy_and_on_card_keygen_validations() {
        let parsed = parse_card_list(
            "S CARD_LIST D2760001240103040006123456780000 D2760001240103040006876543210000\nOK\n",
        );
        assert_eq!(
            parsed,
            vec![
                "D2760001240103040006123456780000",
                "D2760001240103040006876543210000",
            ]
        );
        let dir = tempfile::tempdir().unwrap();
        let gpg = Gpg::new(dir.path().join("gpg")).unwrap();
        assert!(gpg
            .manage_card(CardAction::SelectCard {
                serial: "not-hex!".into(),
            })
            .is_err());
        assert!(gpg
            .manage_card(CardAction::SetTouchPolicy {
                slot: 4,
                policy: TouchPolicy::On,
                confirmed: true,
            })
            .is_err());
        assert!(gpg
            .manage_card(CardAction::SetTouchPolicy {
                slot: 1,
                policy: TouchPolicy::Fixed,
                confirmed: false,
            })
            .is_err());
        assert!(gpg
            .manage_card(CardAction::GenerateOnCard {
                name: "Jane".into(),
                email: "jane@example.org".into(),
                comment: String::new(),
                expiry: "2y".into(),
                backup_encryption_key: false,
                confirmed: false,
            })
            .is_err());
        assert!(gpg
            .manage_card(CardAction::GenerateOnCard {
                name: "Jane".into(),
                email: "jane@example.org".into(),
                comment: String::new(),
                expiry: "99y".into(),
                backup_encryption_key: false,
                confirmed: true,
            })
            .is_err());
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(dir.path().join("gpg"))
            .args(["--kill", "gpg-agent"])
            .status();
    }
}
