use super::*;
use crate::jobs::{
    BatchRequest, FileItem, Jobs, ProviderSelection, Settings as FileSettings, State, Task,
};
use azrem_core::{
    files,
    openpgp::{Options, SignatureMode},
};
use std::{
    io::Write,
    sync::Arc,
    time::{Duration, Instant},
};
#[test]
fn private_sop_file_batches_stream_sign_decrypt_and_withhold_unsigned_plaintext() {
    let directory = tempfile::tempdir().unwrap();
    azrem_core::private_directory(&directory.path().join("pq")).unwrap();
    let store = Arc::new(Store {
        root: directory.path().to_owned(),
        application: Mutex::new(Default::default()),
        unlocked: Mutex::new(None),
        operations: Mutex::new(()),
    });
    let native = Rpgp::new(store.root.join("rpgp")).unwrap();
    let phrase = "private file batch test phrase";
    let fp = native
        .generate("openpgp-v4-curve25519", "Private file", phrase)
        .unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../packaging/extensions/gnupg-sop.py")
        .canonicalize()
        .unwrap();
    let mut provider = Provider::probe(
        "Files".into(),
        "/usr/bin/python3".into(),
        vec![script.to_string_lossy().into_owned()],
    )
    .unwrap();
    provider.enabled = true;
    provider.private_access = Some(PrivateAccess {
        binding: provider.binding().unwrap(),
        keys: vec![fp.clone()],
    });
    let selection = ProviderSelection {
        id: provider.id.clone(),
        binding: provider.binding().unwrap(),
        require_pq: false,
        private_key: fp.clone(),
    };
    let mut registry = Registry::load(&store.root.join("extensions.json")).unwrap();
    registry.providers.push(provider);
    registry.save(&store.root.join("extensions.json")).unwrap();
    let source = directory.path().join("large.bin");
    let mut file = std::fs::File::create(&source).unwrap();
    for _ in 0..320 {
        file.write_all(&[0xA5; 65536]).unwrap();
    }
    drop(file);
    let jobs = Jobs::default();
    let batch =
        |action, source: &Path, destination: &Path, password: Option<String>| BatchRequest {
            operation: FileSettings {
                provider: Some(selection.clone()),
                task: Task::Crypto,
                mode: crate::Mode::Openpgp,
                action,
                recipients: vec![fp.clone()],
                groups: vec![],
                signer: fp.clone(),
                signers: vec![],
                options: Options {
                    armor: false,
                    signature_mode: SignatureMode::Detached,
                },
            },
            files: vec![FileItem {
                source: source.into(),
                destination: Some(destination.into()),
                signature: None,
            }],
            password,
            output_root: None,
            directories: vec![],
            source_roots: vec![],
        };
    let finish = |id| {
        let start = Instant::now();
        loop {
            let snapshot = jobs.status(id).unwrap();
            if snapshot.state.finished() {
                break snapshot;
            }
            assert!(start.elapsed() < Duration::from_secs(120));
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let signature = directory.path().join("large.sig");
    let job = jobs
        .start(
            store.clone(),
            batch(
                files::Action::Sign,
                &source,
                &signature,
                Some(phrase.into()),
            ),
        )
        .unwrap();
    let done = finish(job.id);
    assert!(
        matches!(done.state, State::Completed),
        "{:?}",
        done.files[0].error
    );
    assert!(done.files[0].outcome.as_ref().unwrap().verified);
    let cipher = directory.path().join("large.pgp");
    let job = jobs
        .start(
            store.clone(),
            batch(
                files::Action::EncryptSign,
                &source,
                &cipher,
                Some(phrase.into()),
            ),
        )
        .unwrap();
    let done = finish(job.id);
    assert!(
        matches!(done.state, State::Completed),
        "{:?}",
        done.files[0].error
    );
    let clear = directory.path().join("clear.bin");
    let job = jobs
        .start(
            store.clone(),
            batch(
                files::Action::DecryptVerify,
                &cipher,
                &clear,
                Some(phrase.into()),
            ),
        )
        .unwrap();
    let done = finish(job.id);
    assert!(
        matches!(done.state, State::Completed),
        "{:?}",
        done.files[0].error
    );
    assert!(
        done.files[0]
            .outcome
            .as_ref()
            .unwrap()
            .verification
            .as_ref()
            .unwrap()
            .content_released
    );
    assert_eq!(
        azrem_core::trees::fingerprint(&source, &files::Control::default()).unwrap(),
        azrem_core::trees::fingerprint(&clear, &files::Control::default()).unwrap()
    );
    let unchecked = directory.path().join("unchecked-clear.bin");
    let job = jobs
        .start(
            store.clone(),
            batch(
                files::Action::Decrypt,
                &cipher,
                &unchecked,
                Some(phrase.into()),
            ),
        )
        .unwrap();
    let done = finish(job.id);
    assert!(
        matches!(done.state, State::Completed),
        "{:?}",
        done.files[0].error
    );
    assert!(done.files[0]
        .outcome
        .as_ref()
        .unwrap()
        .verification
        .is_none());
    assert_eq!(
        azrem_core::trees::fingerprint(&source, &files::Control::default()).unwrap(),
        azrem_core::trees::fingerprint(&unchecked, &files::Control::default()).unwrap()
    );
    let journal = std::fs::read_to_string(store.root.join("file-job.json")).unwrap();
    assert!(!journal.contains(phrase));
    let unsigned = directory.path().join("unsigned.pgp");
    let job = jobs
        .start(
            store.clone(),
            batch(files::Action::Encrypt, &source, &unsigned, None),
        )
        .unwrap();
    assert!(matches!(finish(job.id).state, State::Completed));
    let refused = directory.path().join("refused.bin");
    let job = jobs
        .start(
            store.clone(),
            batch(
                files::Action::DecryptVerify,
                &unsigned,
                &refused,
                Some(phrase.into()),
            ),
        )
        .unwrap();
    assert!(matches!(finish(job.id).state, State::CompletedWithErrors));
    assert!(!refused.exists());
    registry = Registry::load(&store.root.join("extensions.json")).unwrap();
    registry.providers[0].private_access = None;
    registry.save(&store.root.join("extensions.json")).unwrap();
    assert!(jobs
        .start(
            store.clone(),
            batch(
                files::Action::Decrypt,
                &cipher,
                &directory.path().join("denied.bin"),
                Some(phrase.into())
            )
        )
        .is_err());
}
