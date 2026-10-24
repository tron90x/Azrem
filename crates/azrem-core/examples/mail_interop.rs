//! Generates isolated, disposable interoperability mail and keys; never uses ~/.gnupg.
use azrem_core::{
    mime::{
        self, Attachment, ComposeOptions, ComposeRequest, EncryptionLayout, HeaderProtection,
        Headers, Protection, ReadAction,
    },
    openpgp::{Gpg, Profile, SecretExport},
    Result,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;
const PASSWORD: &str = "Azrem mail interoperability only";
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let action = args.next().unwrap_or_else(|| "generate".into());
    let directory = PathBuf::from(args.next().expect("provide a disposable output directory"));
    azrem_core::private_directory(&directory)?;
    let home = tempfile::tempdir()?;
    let gpg = Gpg::new(home.path().join("gnupg"))?;
    let result = if action == "generate" {
        generate(&gpg, &directory)
    } else {
        check(&gpg, &directory)
    };
    let _ = std::process::Command::new("gpgconf")
        .arg("--homedir")
        .arg(home.path().join("gnupg"))
        .args(["--kill", "all"])
        .status();
    result
}
fn generate(gpg: &Gpg, directory: &Path) -> Result<()> {
    gpg.generate(
        "Azrem Interop",
        "interop@example.invalid",
        PASSWORD,
        Profile::Curve25519,
    )?;
    let fingerprint = gpg.keys()?[0].fingerprint.clone();
    azrem_core::write_new(
        &directory.join("public.asc"),
        &gpg.export_key(&fingerprint, false, SecretExport::Full, true, None)?,
    )?;
    azrem_core::write_new(
        &directory.join("private.asc"),
        &gpg.export_key(&fingerprint, true, SecretExport::Full, true, Some(PASSWORD))?,
    )?;
    let headers = Headers {
        from: "Azrem Interop <interop@example.invalid>".into(),
        to: "interop@example.invalid".into(),
        subject: "AZREM SECRET SUBJECT ɣ".into(),
        ..Headers::default()
    };
    let attachments = [
        Attachment {
            name: "logo.png".into(),
            media_type: "image/png".into(),
            content_id: Some("logo@azrem".into()),
            data: Zeroizing::new(STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNg+M/wHwAEAQH/cetH5QAAAABJRU5ErkJggg==").unwrap()),
        },
        Attachment {
            name: "binary ɣ.bin".into(),
            media_type: "application/octet-stream".into(),
            content_id: None,
            data: Zeroizing::new(vec![0, 255, 42]),
        },
    ];
    let cases = [
        (
            "plain-rich.eml",
            Protection::Plain,
            HeaderProtection::None,
            EncryptionLayout::Nested,
        ),
        (
            "signed-rfc9788.eml",
            Protection::Sign,
            HeaderProtection::Rfc9788,
            EncryptionLayout::Nested,
        ),
        (
            "encrypted-rfc9788-nested.eml",
            Protection::EncryptSign,
            HeaderProtection::Rfc9788,
            EncryptionLayout::Nested,
        ),
        (
            "encrypted-rfc9788-combined.eml",
            Protection::EncryptSign,
            HeaderProtection::Rfc9788,
            EncryptionLayout::Combined,
        ),
        (
            "encrypted-legacy-v1.eml",
            Protection::EncryptSign,
            HeaderProtection::LegacyV1,
            EncryptionLayout::Nested,
        ),
        (
            "signed-no-hp.eml",
            Protection::Sign,
            HeaderProtection::None,
            EncryptionLayout::Nested,
        ),
    ];
    let mut manifest = Vec::new();
    for (name, protection, hp, layout) in cases {
        let raw = mime::compose_with_options(
            gpg,
            ComposeRequest {
                headers: &headers,
                text: "AZREM INTEROP plain body",
                attachments: &attachments,
                protection,
                recipients: std::slice::from_ref(&fingerprint),
                signer: &fingerprint,
                password: Some(PASSWORD),
            },
            &ComposeOptions {
                protected_headers: hp,
                encryption_layout: layout,
                html: Some("<p>AZREM INTEROP html body<img src=\"cid:logo@azrem\"></p>".into()),
                ..ComposeOptions::default()
            },
        )?;
        azrem_core::write_new(&directory.join(name), &raw)?;
        if name == "signed-rfc9788.eml" {
            let mut bad = raw.to_vec();
            let encoded = STANDARD.encode(b"AZREM INTEROP plain body");
            let position = bad
                .windows(encoded.len())
                .position(|window| window == encoded.as_bytes())
                .unwrap();
            bad[position] ^= 1;
            azrem_core::write_new(&directory.join("bad-signature.eml"), &bad)?;
        }
        let inspected = mime::read(gpg, &raw, ReadAction::Inspect, "", None)?;
        let read_action = match inspected.kind {
            mime::Kind::Plain => ReadAction::Inspect,
            mime::Kind::Signed => ReadAction::Verify,
            mime::Kind::Encrypted => ReadAction::DecryptVerify,
        };
        let view = mime::read(gpg, &raw, read_action, &fingerprint, Some(PASSWORD))?;
        assert!(view.released && view.text.as_deref() == Some("AZREM INTEROP plain body"));
        manifest.push(serde_json::json!({ "name":name,"verified":view.verified,"encrypted":view.encrypted,"protected_headers":hp,"attachments":view.attachments.len() }));
    }
    azrem_core::write_new(
        &directory.join("manifest.json"),
        &serde_json::to_vec_pretty(
            &serde_json::json!({"fingerprint":fingerprint,"test_passphrase":PASSWORD,"cases":manifest}),
        )?,
    )?;
    println!("{}", directory.display());
    Ok(())
}
fn check(gpg: &Gpg, directory: &Path) -> Result<()> {
    gpg.import_with_password(
        &std::fs::read(directory.join("private.asc"))?,
        Some(PASSWORD),
    )?;
    let fingerprint = gpg.keys()?[0].fingerprint.clone();
    let mut checked = 0;
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if !path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("incoming-"))
            || path.extension().is_none_or(|extension| extension != "eml")
        {
            continue;
        }
        let raw = std::fs::read(&path)?;
        let inspected = mime::read(gpg, &raw, ReadAction::Inspect, "", None)?;
        let action = match inspected.kind {
            mime::Kind::Encrypted => ReadAction::DecryptVerify,
            mime::Kind::Signed => ReadAction::Verify,
            mime::Kind::Plain => ReadAction::Inspect,
        };
        let view = mime::read(gpg, &raw, action, &fingerprint, Some(PASSWORD))?;
        assert!(
            view.released && view.verified,
            "client output must be signed and accepted: {}",
            path.display()
        );
        checked += 1;
        azrem_core::write_new(
            &path.with_extension("report.json"),
            &serde_json::to_vec_pretty(&view)?,
        )?;
        println!("{}: accepted, encrypted={}", path.display(), view.encrypted);
    }
    if checked == 0 {
        return Err(azrem_core::Error::Invalid(
            "no incoming-*.eml client messages to validate".into(),
        ));
    }
    Ok(())
}
