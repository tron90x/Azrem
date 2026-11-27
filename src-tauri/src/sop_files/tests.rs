use super::*;
use crate::jobs::{Jobs, State};
use azrem_core::openpgp::{Options, Profile};
use std::{
    io::{Seek, Write},
    sync::{Arc, Mutex},
    time::Instant,
};
struct Fixture {
    directory: tempfile::TempDir,
    store: Arc<Store>,
    fingerprint: String,
    provider: ProviderSelection,
    script: std::path::PathBuf,
}
impl Fixture {
    fn new(code: Option<&str>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("data");
        azrem_core::private_directory(&root.join("pq")).unwrap();
        let store = Arc::new(Store {
            root,
            application: Mutex::new(Default::default()),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        });
        let gpg = store.gpg().unwrap();
        gpg.generate(
            "SOP files",
            "sop@example.invalid",
            "native file test phrase",
            Profile::Curve25519,
        )
        .unwrap();
        let fingerprint = gpg.keys().unwrap()[0].fingerprint.clone();
        Rpgp::new(store.root.join("rpgp"))
            .unwrap()
            .import(
                &gpg.export_key(
                    &fingerprint,
                    false,
                    azrem_core::openpgp::SecretExport::Full,
                    false,
                    None,
                )
                .unwrap(),
                None,
            )
            .unwrap();
        let script = directory.path().join("provider.py");
        if let Some(code) = code {
            std::fs::write(&script, code).unwrap();
        } else {
            std::fs::copy(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../packaging/extensions/gnupg-sop.py"),
                &script,
            )
            .unwrap();
        }
        let mut provider = Provider::probe(
            "File provider".into(),
            "/usr/bin/python3".into(),
            vec![script.to_string_lossy().into_owned()],
        )
        .unwrap();
        provider.enabled = true;
        let selection = ProviderSelection {
            private_key: String::new(),
            id: provider.id.clone(),
            binding: provider.binding().unwrap(),
            require_pq: false,
        };
        let mut registry = Registry::load(&store.root.join("extensions.json")).unwrap();
        registry.providers.push(provider);
        registry.save(&store.root.join("extensions.json")).unwrap();
        Self {
            directory,
            store,
            fingerprint,
            provider: selection,
            script,
        }
    }
    fn batch(&self, action: Action, files: Vec<FileItem>) -> BatchRequest {
        BatchRequest {
            operation: Settings {
                provider: Some(self.provider.clone()),
                task: Task::Crypto,
                mode: Mode::Openpgp,
                action,
                recipients: if matches!(action, Action::Encrypt) {
                    vec![self.fingerprint.clone()]
                } else {
                    vec![]
                },
                groups: vec![],
                signer: self.fingerprint.clone(),
                signers: vec![],
                options: Options {
                    armor: false,
                    signature_mode: SignatureMode::Detached,
                },
            },
            files,
            password: None,
            output_root: None,
            directories: vec![],
            source_roots: vec![],
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.store.root.join("gnupg"))
            .args(["--kill", "all"])
            .status();
    }
}
fn wait(jobs: &Jobs, id: u64) -> crate::jobs::Snapshot {
    let start = Instant::now();
    loop {
        let snapshot = jobs.status(id).unwrap();
        if snapshot.state.finished() {
            return snapshot;
        }
        assert!(start.elapsed() < Duration::from_secs(120));
        std::thread::sleep(Duration::from_millis(20));
    }
}
#[test]
fn large_sop_batches_roundtrip_and_double_verify_without_buffering_or_provider_fallback() {
    let f = Fixture::new(None);
    let dir = f.directory.path();
    let source = dir.join("large.bin");
    let cipher = dir.join("large.pgp");
    let mut file = File::create(&source).unwrap();
    for _ in 0..320 {
        file.write_all(&[0xA5; 65536]).unwrap();
    }
    drop(file);
    assert!(source.metadata().unwrap().len() > azrem_core::MAX_PLAINTEXT as u64);
    let jobs = Jobs::default();
    let started = jobs
        .start(
            f.store.clone(),
            f.batch(
                Action::Encrypt,
                vec![FileItem {
                    source: source.clone(),
                    destination: Some(cipher.clone()),
                    signature: None,
                }],
            ),
        )
        .unwrap();
    let done = wait(&jobs, started.id);
    assert!(
        matches!(done.state, State::Completed),
        "{:?}",
        done.files[0].error
    );
    let cipher_fingerprint = azrem_core::trees::fingerprint(&cipher, &Control::default()).unwrap();
    let decrypted = dir.join("decrypted.bin");
    f.store
        .gpg()
        .unwrap()
        .stream_file(
            files::Request {
                action: Action::Decrypt,
                source: &cipher,
                destination: Some(&decrypted),
                signature: None,
                recipients: &[],
                signer: "",
                options: Options::default(),
                password: Some("native file test phrase"),
            },
            &Control::default(),
            |_| {},
        )
        .unwrap();
    assert_eq!(
        azrem_core::trees::fingerprint(&source, &Control::default()).unwrap(),
        azrem_core::trees::fingerprint(&decrypted, &Control::default()).unwrap()
    );
    let signature = dir.join("large.sig");
    f.store
        .gpg()
        .unwrap()
        .stream_file(
            files::Request {
                action: Action::Sign,
                source: &source,
                destination: Some(&signature),
                signature: None,
                recipients: &[],
                signer: &f.fingerprint,
                options: Options::default(),
                password: Some("native file test phrase"),
            },
            &Control::default(),
            |_| {},
        )
        .unwrap();
    let altered = dir.join("altered.bin");
    std::fs::copy(&source, &altered).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&altered)
        .unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(&[0xA4]).unwrap();
    drop(file);
    let started = jobs
        .start(
            f.store.clone(),
            f.batch(
                Action::Verify,
                vec![
                    FileItem {
                        source: source.clone(),
                        destination: None,
                        signature: Some(signature.clone()),
                    },
                    FileItem {
                        source: altered,
                        destination: None,
                        signature: Some(signature),
                    },
                ],
            ),
        )
        .unwrap();
    let done = wait(&jobs, started.id);
    assert!(matches!(done.state, State::CompletedWithErrors));
    assert!(done.files[0].outcome.as_ref().unwrap().verified);
    assert!(matches!(done.files[1].state, State::Unverified));
    let journal: serde_json::Value =
        serde_json::from_slice(&std::fs::read(f.store.root.join("file-job.json")).unwrap())
            .unwrap();
    assert_eq!(journal["version"], 2);
    assert_eq!(
        journal["batch"]["operation"]["provider"]["binding"],
        f.provider.binding
    );
    std::fs::OpenOptions::new()
        .append(true)
        .open(&f.script)
        .unwrap()
        .write_all(b"\n# modified after verification\n")
        .unwrap();
    assert!(jobs.resume(f.store.clone(), started.id, None).is_err());
    assert_eq!(
        azrem_core::trees::fingerprint(&cipher, &Control::default()).unwrap(),
        cipher_fingerprint
    );
}
#[test]
fn sop_batch_cancel_preserves_completed_files_and_removes_unpublished_staging() {
    let f=Fixture::new(Some("import sys,time,pathlib\nop=sys.argv[1]\nif op=='version' or '--help' in sys.argv: print('encrypt verify fixture')\nelse:\n first=sys.stdin.buffer.read(1)\n if first==b'a':\n  sys.stdin.buffer.read();sys.stdout.buffer.write(b'fixture published output')\n else:\n  flag=pathlib.Path(__file__).with_suffix('.started')\n  if not flag.exists():\n   flag.write_text('first attempt');sys.stdout.buffer.write(b'partial unpublished output');sys.stdout.buffer.flush();time.sleep(60)\n  else:\n   sys.stdin.buffer.read();sys.stdout.buffer.write(b'fixture resumed output')\n"));
    let dir = f.directory.path();
    let first = dir.join("first");
    let second = dir.join("second");
    std::fs::write(&first, b"a first fixture").unwrap();
    std::fs::write(&second, b"b second fixture").unwrap();
    let out1 = dir.join("first.pgp");
    let out2 = dir.join("second.pgp");
    let jobs = Jobs::default();
    let batch = f.batch(
        Action::Encrypt,
        vec![
            FileItem {
                source: first,
                destination: Some(out1.clone()),
                signature: None,
            },
            FileItem {
                source: second,
                destination: Some(out2.clone()),
                signature: None,
            },
        ],
    );
    let started = jobs.start(f.store.clone(), batch).unwrap();
    let start = Instant::now();
    while jobs.status(started.id).unwrap().files[1]
        .progress
        .output_bytes
        == 0
    {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }
    let time = Instant::now();
    jobs.cancel(started.id).unwrap();
    let done = wait(&jobs, started.id);
    assert!(time.elapsed() < Duration::from_secs(3));
    assert!(matches!(done.state, State::Cancelled));
    assert_eq!(std::fs::read(&out1).unwrap(), b"fixture published output");
    assert!(!out2.exists());
    assert!(!std::fs::read_dir(dir).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".azrem-stage-")));
    let resumed = jobs.resume(f.store.clone(), started.id, None).unwrap();
    let completed = wait(&jobs, resumed.id);
    assert!(matches!(completed.state, State::Completed));
    assert_eq!(std::fs::read(&out1).unwrap(), b"fixture published output");
    assert_eq!(std::fs::read(&out2).unwrap(), b"fixture resumed output");
    let mut invalid = f.batch(Action::Sign, vec![]);
    assert!(f.store.validate_provider_batch(&invalid).is_err());
    invalid.operation.action = Action::Encrypt;
    invalid.operation.provider.as_mut().unwrap().require_pq = true;
    assert!(f.store.validate_provider_batch(&invalid).is_err());
}
