use super::*;
use std::{sync::Arc, time::Instant};

#[test]
fn private_fd_channels_are_inherited_without_exposing_password_in_arguments() {
    use std::{io::Write, process::Stdio};
    let root = tempfile::tempdir().unwrap();
    let native = crate::rpgp::Rpgp::new(root.path().join("native")).unwrap();
    let phrase = "FD interoperability test phrase";
    let fp = native
        .generate("openpgp-v4-curve25519", "FD fixture", phrase)
        .unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/extensions/gnupg-sop.py")
        .canonicalize()
        .unwrap();
    let mut provider = Provider::probe(
        "FD fixture".into(),
        "/usr/bin/python3".into(),
        vec![script.to_string_lossy().into_owned()],
    )
    .unwrap();
    provider.enabled = true;
    provider.private_access = Some(PrivateAccess {
        binding: provider.binding().unwrap(),
        keys: vec![fp.clone()],
    });
    let material = native.export(&fp, true, false).unwrap();
    let channels = PrivateChannels::new(&fp, &material, phrase, false).unwrap();
    let args = vec![
        "sign".into(),
        channels.password_option(),
        "--".into(),
        channels.key_designator(),
    ];
    assert!(!args.iter().any(|arg| arg.contains(phrase)));
    let home = tempfile::tempdir().unwrap();
    let mut command = provider
        .private_command(&args, home.path(), &channels)
        .unwrap();
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"FD fixture data")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        native
            .operate(crate::rpgp::Operation {
                action: crate::rpgp::Action::Verify,
                input: b"FD fixture data",
                signature: &output.stdout,
                recipients: &[],
                private_key: "",
                expected: &fp,
                password: None,
                armor: false,
                require_pq: false
            })
            .unwrap()
            .verification
            .unwrap()
            .all_valid
    );
}

#[test]
fn sop_diagnostic_cross_checks_real_gnupg_and_preserves_public_only_contract() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/extensions/gnupg-sop.py")
        .canonicalize()
        .unwrap();
    let mut provider = Provider::probe(
        "GnuPG SOP example".into(),
        "/usr/bin/python3".into(),
        vec![script.to_string_lossy().into_owned()],
    )
    .unwrap();
    assert!(!provider.enabled);
    assert!(matches!(
        provider.capabilities.encrypt,
        Capability::Detected
    ));
    let diagnostic = provider.diagnose(&Control::default()).unwrap();
    assert!(diagnostic.encrypt && diagnostic.verify && diagnostic.rejects_tampering);
    assert!(!provider.enabled);
    assert!(matches!(provider.capabilities.verify, Capability::Verified));
    provider.enabled = true;
    for op in ["sign", "decrypt", "generate-key"] {
        assert!(provider.run(&[op.into()], b"secret").is_err());
    }
    let report = provider.report().to_string();
    assert!(!report.contains("native/") && !report.contains("password"));
}

#[test]
fn registry_v1_migrates_without_execution_and_changed_argument_files_require_recheck() {
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("provider.py");
    std::fs::write(
        &script,
        "import sys\nprint('encrypt verify version fixture')\n",
    )
    .unwrap();
    let provider = Provider::probe(
        "Fixture".into(),
        "/usr/bin/python3".into(),
        vec![script.to_string_lossy().into_owned()],
    )
    .unwrap();
    let mut legacy = serde_json::to_value(&provider).unwrap();
    for key in ["identity", "capabilities", "diagnostic", "timeout_seconds"] {
        legacy.as_object_mut().unwrap().remove(key);
    }
    let path = directory.path().join("extensions.json");
    std::fs::write(&path,serde_json::to_vec(&serde_json::json!({"kind":"azrem-sop-extensions","version":1,"revision":7,"providers":[legacy]})).unwrap()).unwrap();
    let mut registry = Registry::load(&path).unwrap();
    assert_eq!(registry.providers[0].health(), "needs_recheck");
    let checked = registry.providers[0].recheck(&Control::default()).unwrap();
    assert_eq!(checked.id, provider.id);
    registry.providers[0] = checked;
    registry.save(&path).unwrap();
    assert_eq!(registry.version, 3);
    assert_eq!(registry.revision, 8);
    std::fs::write(
        &script,
        "import sys\nprint('changed executable arguments')\n",
    )
    .unwrap();
    assert_eq!(registry.providers[0].health(), "changed");
    assert!(registry.providers[0].verify_identity().is_err());
    let reset = registry.providers[0].recheck(&Control::default()).unwrap();
    assert!(!reset.enabled);
    assert!(reset.diagnostic.is_none());
    std::fs::write(&path, b"corrupt registry").unwrap();
    assert!(Registry::load(&path).is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"corrupt registry");
}

#[test]
fn cancellation_deadlines_overflow_and_descendant_pipes_are_bounded() {
    let overflow = Provider::probe(
        "Overflow".into(),
        "/usr/bin/python3".into(),
        vec!["-c".into(), "print('x'*5000)".into()],
    );
    assert!(matches!(overflow, Err(crate::Error::TooLarge)));
    let mut provider=Provider::probe("Sleeping".into(),"/usr/bin/python3".into(),vec!["-c".into(),"import sys,time; print('encrypt verify SOP') if sys.argv[1]=='version' or '--help' in sys.argv else time.sleep(60)".into()]).unwrap();
    provider.enabled = true;
    let control = Arc::new(Control::default());
    let worker_control = control.clone();
    let instance = provider.clone();
    let start = Instant::now();
    let worker = std::thread::spawn(move || {
        instance.run_controlled(&["encrypt".into()], &vec![0; 1024 * 1024], &worker_control)
    });
    std::thread::sleep(Duration::from_millis(100));
    assert!(control.cancel());
    assert!(worker.join().unwrap().is_err());
    assert!(start.elapsed() < Duration::from_secs(3));
    let start = Instant::now();
    assert!(provider
        .run_unchecked(
            &["encrypt".into()],
            b"",
            4096,
            Duration::from_millis(100),
            &Control::default()
        )
        .is_err());
    assert!(start.elapsed() < Duration::from_secs(3));
    let child = Provider::probe(
        "Descendant".into(),
        "/usr/bin/python3".into(),
        vec![
            "-c".into(),
            "import os,time; child=os.fork(); time.sleep(60) if child==0 else print('SOP fixture')"
                .into(),
        ],
    )
    .unwrap();
    assert_eq!(child.version, "SOP fixture");
    assert!(provider.run(&["sign".into()], b"").is_err());
}

#[test]
fn commit_and_cancel_cannot_publish_a_cancelled_result() {
    let control = Control::default();
    assert!(control.cancel());
    assert!(control.commit(|| Ok(1)).is_err());
    let control = Control::default();
    assert_eq!(control.commit(|| Ok(2)).unwrap(), 2);
    assert!(!control.cancel());
    assert!(!control.cancelled());
}
#[test]
fn sealed_channels_block_modification_and_do_not_put_secret_bytes_in_environment() {
    let code="import sys,os,json,hashlib\nif sys.argv[1]=='version' or '--help' in sys.argv: print('encrypt verify sign decrypt fixture')\nelse:\n sys.stdin.buffer.read()\n k=int(next(a[4:] for a in sys.argv if a.startswith('@FD:')))\n p=int(next(a.split('@FD:')[1] for a in sys.argv if a.startswith('--with-key-password=')))\n key=os.read(k,4096);pw=os.read(p,4096)\n try:\n  os.write(k,b'x');blocked=False\n except OSError:blocked=True\n print(json.dumps({'blocked':blocked,'argv_leak':any(pw.decode() in a for a in sys.argv),'env_leak':any(pw.decode() in v for v in os.environ.values()),'key_hash':hashlib.sha256(key).hexdigest()}))\n";
    let mut provider = Provider::probe(
        "Channels".into(),
        "/usr/bin/python3".into(),
        vec!["-c".into(), code.into()],
    )
    .unwrap();
    provider.enabled = true;
    let fp = "A".repeat(40);
    provider.private_access = Some(PrivateAccess {
        binding: provider.binding().unwrap(),
        keys: vec![fp.clone()],
    });
    let channels = PrivateChannels::new(
        &fp,
        b"protected TSK fixture bytes",
        "unique-private-channel-sentinel",
        false,
    )
    .unwrap();
    let args = vec![
        "sign".into(),
        channels.password_option(),
        "--".into(),
        channels.key_designator(),
    ];
    assert!(provider.run(&args, b"fixture").is_err());
    let data = provider
        .run_private(&args, b"fixture", &channels, &Control::default())
        .unwrap();
    let record: serde_json::Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(record["blocked"], true);
    assert_eq!(record["argv_leak"], false);
    assert_eq!(record["env_leak"], false);
    #[cfg(unix)]
    {
        let fd: i32 = channels.key_designator()[4..].parse().unwrap();
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }
    provider.private_access = None;
    assert!(provider.check_private(&fp).is_err());
}
