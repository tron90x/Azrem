use super::*;
fn source(version: &str, script: Option<&str>) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let reference =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/extensions/text-tools");
    let mut manifest: Value =
        serde_json::from_slice(&std::fs::read(reference.join("module.json")).unwrap()).unwrap();
    manifest["version"] = version.into();
    std::fs::write(
        root.path().join("module.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let program = script.map(str::to_owned).unwrap_or_else(|| {
        std::fs::read_to_string(reference.join("module.py"))
            .unwrap()
            .replace("version=\"1.0.0\"", &format!("version={version:?}"))
    });
    std::fs::write(root.path().join("module.py"), program).unwrap();
    root
}
fn package(root: &Path, source: &Path, sequence: u64) -> PathBuf {
    let path = root.join(format!("{sequence}.azmod"));
    std::fs::write(&path, build(source, sequence, &[7; 32]).unwrap()).unwrap();
    path
}
fn trust(root: &Path, p: &Path) -> Publishers {
    let preview = inspect(p).unwrap();
    let mut trust = Publishers::load(&root.join("module-publishers.json")).unwrap();
    trust
        .authorize(
            preview.publisher_key,
            &preview.publisher_fingerprint,
            "Fixture".into(),
            true,
        )
        .unwrap();
    trust
}
#[test]
fn signed_inspection_rejects_tampering_and_never_executes() {
    let root = tempfile::tempdir().unwrap();
    let source = source(
        "1.0.0",
        Some("raise RuntimeError('inspection must not execute')\n"),
    );
    let path = package(root.path(), source.path(), 1);
    let preview = inspect(&path).unwrap();
    assert_eq!(preview.module_version, "1.0.0");
    let mut package: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    package["payload"]["release"] = 2.into();
    std::fs::write(&path, serde_json::to_vec(&package).unwrap()).unwrap();
    assert!(inspect(&path).is_err());
}
#[test]
fn installation_update_rollback_and_publisher_revocation_are_explicit() {
    let root = tempfile::tempdir().unwrap();
    let one = source("1.0.0", None);
    let first = package(root.path(), one.path(), 1);
    let first_digest = inspect(&first).unwrap().package_sha256;
    let mut publishers = trust(root.path(), &first);
    let mut registry = Registry::load(&root.path().join("application-modules.json")).unwrap();
    assert!(install(
        root.path(),
        &first,
        &"0".repeat(64),
        &mut registry,
        &publishers,
        &Control::default()
    )
    .is_err());
    install(
        root.path(),
        &first,
        &first_digest,
        &mut registry,
        &publishers,
        &Control::default(),
    )
    .unwrap();
    assert!(!registry.modules[0].enabled);
    assert_eq!(registry.modules[0].isolation, Isolation::Bubblewrap);
    assert!(registry.modules[0].grants.is_empty());
    registry.modules[0].enabled = true;
    registry.modules[0].grants = vec![Capability::DocumentRead];
    let context = Context {
        profile_id: "default".into(),
        profile_name: String::new(),
        document: Some(Document {
            id: 1,
            text: "boxed text".into(),
        }),
        selection: vec![],
    };
    registry.modules[0]
        .invoke("transform", &Map::new(), context, &Control::default())
        .unwrap();
    let two = source("1.1.0", None);
    let second = package(root.path(), two.path(), 2);
    let second_digest = inspect(&second).unwrap().package_sha256;
    install(
        root.path(),
        &second,
        &second_digest,
        &mut registry,
        &publishers,
        &Control::default(),
    )
    .unwrap();
    assert!(!registry.modules[0].enabled);
    assert!(registry.modules[0].grants.is_empty());
    let binding = registry.modules[0].binding().unwrap();
    rollback(
        root.path(),
        "azrem.example.text-tools",
        &binding,
        &mut registry,
        &publishers,
        &Control::default(),
    )
    .unwrap();
    assert_eq!(registry.modules[0].manifest.version, "1.0.0");
    assert_eq!(
        registry.modules[0]
            .installation
            .as_ref()
            .unwrap()
            .highest_release,
        2
    );
    assert!(install(
        root.path(),
        &second,
        &second_digest,
        &mut registry,
        &publishers,
        &Control::default()
    )
    .is_err());
    let publisher = publishers.publishers[0].clone();
    publishers
        .authorize(
            publisher.key.clone(),
            &publisher.fingerprint,
            publisher.label.clone(),
            false,
        )
        .unwrap();
    assert!(!publishers.permits(registry.modules[0].installation.as_ref().unwrap()));
    publishers
        .authorize(publisher.key, &publisher.fingerprint, publisher.label, true)
        .unwrap();
    assert!(!publishers.permits(registry.modules[0].installation.as_ref().unwrap()));
    assert_eq!(
        cleanup(root.path(), &registry, &Control::default()).unwrap(),
        0
    );
    registry.modules.clear();
    assert_eq!(
        cleanup(root.path(), &registry, &Control::default()).unwrap(),
        2
    );
    assert!(install(
        root.path(),
        &first,
        &first_digest,
        &mut registry,
        &publishers,
        &Control::default()
    )
    .is_err());
    install(
        root.path(),
        &second,
        &second_digest,
        &mut registry,
        &publishers,
        &Control::default(),
    )
    .unwrap();
}
#[test]
fn failed_upgrade_and_modified_installed_files_never_replace_the_active_release() {
    let root = tempfile::tempdir().unwrap();
    let good = source("1.0.0", None);
    let first = package(root.path(), good.path(), 1);
    let publishers = trust(root.path(), &first);
    let mut registry = Registry::load(&root.path().join("application-modules.json")).unwrap();
    install(
        root.path(),
        &first,
        &inspect(&first).unwrap().package_sha256,
        &mut registry,
        &publishers,
        &Control::default(),
    )
    .unwrap();
    let binding = registry.modules[0].binding().unwrap();
    let revision = registry.revision;
    let mut unboxed = registry.modules[0].clone();
    unboxed.isolation = Isolation::None;
    assert!(unboxed
        .verify()
        .unwrap_err()
        .to_string()
        .contains("managed_module_requires_isolation"));
    let mut stale_runtime = registry.modules[0].clone();
    stale_runtime.identity.invocation.executable.sha256 = "0".repeat(64);
    stale_runtime.enabled = true;
    stale_runtime.grants = vec![Capability::DocumentRead];
    assert!(stale_runtime.verify().is_err());
    let refreshed = stale_runtime.recheck(&Control::default()).unwrap();
    assert!(!refreshed.enabled);
    assert!(refreshed.grants.is_empty());
    refreshed.verify().unwrap();
    let bad = source("1.1.0", Some("raise RuntimeError('broken release')\n"));
    let second = package(root.path(), bad.path(), 2);
    assert!(install(
        root.path(),
        &second,
        &inspect(&second).unwrap().package_sha256,
        &mut registry,
        &publishers,
        &Control::default()
    )
    .is_err());
    assert_eq!(registry.modules[0].binding().unwrap(), binding);
    assert_eq!(
        Registry::load(&root.path().join("application-modules.json"))
            .unwrap()
            .revision,
        revision
    );
    assert_eq!(
        registry.package_watermarks["azrem.example.text-tools"].sequence,
        1
    );
    let script = registry.modules[0]
        .manifest_path
        .parent()
        .unwrap()
        .join("module.py");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        script,
        "raise RuntimeError('must not execute changed code')\n",
    )
    .unwrap();
    assert!(registry.modules[0]
        .verify()
        .unwrap_err()
        .to_string()
        .contains("installed_resource_changed"));
    registry.modules.clear();
    assert_eq!(
        cleanup(root.path(), &registry, &Control::default()).unwrap(),
        1
    );
}
#[test]
fn untrusted_publishers_and_cancelled_installs_do_not_register_code() {
    let root = tempfile::tempdir().unwrap();
    let source = source("1.0.0", None);
    let path = package(root.path(), source.path(), 1);
    let preview = inspect(&path).unwrap();
    let mut registry = Registry::load(&root.path().join("application-modules.json")).unwrap();
    let publishers = Publishers::load(&root.path().join("module-publishers.json")).unwrap();
    assert!(install(
        root.path(),
        &path,
        &preview.package_sha256,
        &mut registry,
        &publishers,
        &Control::default()
    )
    .is_err());
    assert!(!root.path().join("module-packages").exists());
    let control = Control::default();
    control.cancel();
    assert!(install(
        root.path(),
        &path,
        &preview.package_sha256,
        &mut registry,
        &trust(root.path(), &path),
        &control
    )
    .is_err());
    assert!(!root.path().join("application-modules.json").exists());
}
#[test]
fn relocated_managed_profiles_rebind_only_signed_code_and_clear_permissions() {
    let temporary = tempfile::tempdir().unwrap();
    let old = temporary.path().join("old");
    std::fs::create_dir(&old).unwrap();
    let source = source("1.0.0", None);
    let path = package(temporary.path(), source.path(), 1);
    let publishers = trust(&old, &path);
    let mut registry = Registry::load(&old.join("application-modules.json")).unwrap();
    install(
        &old,
        &path,
        &inspect(&path).unwrap().package_sha256,
        &mut registry,
        &publishers,
        &Control::default(),
    )
    .unwrap();
    registry.modules[0].enabled = true;
    registry.modules[0].grants = vec![Capability::DocumentRead];
    registry
        .save(&old.join("application-modules.json"))
        .unwrap();
    let previous = registry.modules[0].binding().unwrap();
    let relocated = temporary.path().join("relocated profile");
    std::fs::rename(&old, &relocated).unwrap();
    let registry = Registry::load(&relocated.join("application-modules.json")).unwrap();
    let entry = &registry.modules[0];
    assert!(entry.manifest_path.starts_with(&relocated));
    assert!(!entry.enabled);
    assert!(entry.grants.is_empty());
    assert_ne!(previous, entry.binding().unwrap());
    entry.verify().unwrap();
}
#[test]
fn signed_traversal_and_missing_resources_are_rejected() {
    let source = source("1.0.0", None);
    let mut package: Package =
        serde_json::from_slice(&build(source.path(), 1, &[7; 32]).unwrap()).unwrap();
    package.payload.files[0].path = "../outside".into();
    package.signature = B64.encode(
        SigningKey::from_bytes(&[7; 32])
            .sign(&signing_bytes(&package.payload).unwrap())
            .to_bytes(),
    );
    assert!(verify(serde_json::to_vec(&package).unwrap()).is_err());
    assert!(relative("/absolute").is_err());
    assert!(relative("a/../../outside").is_err());
    assert!(relative(".azrem-package.json").is_err());
}
#[test]
fn real_sandbox_hides_home_blocks_writes_network_and_cleans_descendants() {
    let root = tempfile::tempdir().unwrap();
    let sentinel = root.path().join("secret");
    std::fs::write(&sentinel, "must not be readable").unwrap();
    let script = format!(
        r#"import json,sys,os,socket,subprocess
assert not os.path.exists({sentinel:?})
assert not os.path.exists('/home')
try:
 open('/usr/azrem-forbidden','w').write('x')
 raise AssertionError('system writable')
except OSError:pass
s=socket.socket();s.settimeout(.2)
assert s.connect_ex(('1.1.1.1',443))!=0
hello=json.loads(sys.stdin.readline())
print(json.dumps(dict(type='hello',api_version=1,module_id=hello['module_id'],version='1.0.0',actions=['transform','keys','profile'])),flush=True)
for line in sys.stdin:
 subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'])
 print(json.dumps(dict(type='result',request_id='invoke',output=dict(panels=[]))),flush=True)
"#,
        sentinel = sentinel.to_str().unwrap()
    );
    let source = source("1.0.0", Some(&script));
    let path = package(root.path(), source.path(), 1);
    let mut registry = Registry::load(&root.path().join("application-modules.json")).unwrap();
    install(
        root.path(),
        &path,
        &inspect(&path).unwrap().package_sha256,
        &mut registry,
        &trust(root.path(), &path),
        &Control::default(),
    )
    .unwrap();
    let entry = &mut registry.modules[0];
    entry.enabled = true;
    entry.grants = vec![Capability::ProfileInfo];
    let started = std::time::Instant::now();
    entry
        .invoke(
            "profile",
            &Map::new(),
            Context {
                profile_id: "default".into(),
                profile_name: String::new(),
                document: None,
                selection: vec![],
            },
            &Control::default(),
        )
        .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
}
