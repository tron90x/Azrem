use super::*;
use crate::{
    jobs::{BatchRequest, FileItem, Settings},
    Action, Mode,
};
use azrem_core::openpgp::Profile;
use std::{
    io::Write,
    time::{Duration, Instant},
};

fn revision(profiles: &Profiles) -> u64 {
    profiles.metadata().unwrap()["revision"].as_u64().unwrap()
}
fn request(value: Value) -> Request {
    serde_json::from_value(value).unwrap()
}
fn stop(home: &Path) {
    let _ = std::process::Command::new("gpgconf")
        .arg("--homedir")
        .arg(home)
        .args(["--kill", "all"])
        .status();
}

#[test]
fn legacy_profiles_external_registration_locks_and_relocated_managed_data() {
    let directory = tempfile::tempdir().unwrap();
    let base = directory.path().join("data");
    azrem_core::private_directory(&base.join("pq")).unwrap();
    let legacy = azrem_core::openpgp::Gpg::new(base.join("gnupg")).unwrap();
    legacy
        .generate(
            "Legacy",
            "legacy@example.invalid",
            "profile key passphrase",
            Profile::Curve25519,
        )
        .unwrap();
    let fp = legacy.keys().unwrap()[0].fingerprint.clone();
    let jobs = Jobs::default();
    let profiles = Profiles::open(base.clone(), false, None).unwrap();
    assert_eq!(
        profiles.active().unwrap().root,
        base.canonicalize().unwrap()
    );
    assert!(Profiles::open(base.clone(), false, None).is_err());
    assert_eq!(
        profiles.snapshot().unwrap()["openpgp"][0]["fingerprint"],
        fp
    );
    let created = profiles
        .handle(
            Request::Create {
                name: "Work".into(),
                parent: None,
                expected_revision: revision(&profiles),
            },
            &jobs,
        )
        .unwrap();
    let work = created["created_profile"].as_str().unwrap().to_owned();
    let external_parent = directory.path().join("external");
    std::fs::create_dir(&external_parent).unwrap();
    let created = profiles
        .handle(
            Request::Create {
                name: "External".into(),
                parent: Some(external_parent),
                expected_revision: revision(&profiles),
            },
            &jobs,
        )
        .unwrap();
    let external = created["created_profile"].as_str().unwrap().to_owned();
    let meta = profiles.metadata().unwrap();
    let external_path = PathBuf::from(
        meta["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == external)
            .unwrap()["directory"]
            .as_str()
            .unwrap(),
    );
    profiles
        .handle(
            Request::Remove {
                id: external.clone(),
                expected_revision: revision(&profiles),
            },
            &jobs,
        )
        .unwrap();
    assert!(external_path.join("azrem-profile.json").exists());
    profiles
        .handle(
            Request::Attach {
                name: "Reattached".into(),
                directory: external_path,
                expected_revision: revision(&profiles),
            },
            &jobs,
        )
        .unwrap();
    let old = profiles.active().unwrap();
    *old.unlocked.lock().unwrap() = Some(
        azrem_core::pq::generate_with_profile("session", azrem_core::pq::Profile::Standard)
            .unwrap(),
    );
    profiles
        .handle(
            Request::Switch {
                id: work.clone(),
                expected_revision: revision(&profiles),
            },
            &jobs,
        )
        .unwrap();
    assert!(old.unlocked.lock().unwrap().is_none());
    assert!(profiles
        .active()
        .unwrap()
        .gpg()
        .unwrap()
        .keys()
        .unwrap()
        .is_empty());
    assert!(profiles
        .handle(
            Request::Rename {
                id: work.clone(),
                name: "Default".into(),
                expected_revision: revision(&profiles)
            },
            &jobs
        )
        .is_err());
    assert!(profiles
        .handle(
            Request::Remove {
                id: work.clone(),
                expected_revision: revision(&profiles)
            },
            &jobs
        )
        .is_err());
    assert!(profiles
        .handle(
            Request::Rename {
                id: work.clone(),
                name: "New name".into(),
                expected_revision: 0
            },
            &jobs
        )
        .is_err());
    drop(profiles);
    let reopened = Profiles::open(base.clone(), true, None).unwrap();
    assert_eq!(reopened.metadata().unwrap()["active_id"], work);
    drop(reopened);
    stop(&base.join("gnupg"));
    stop(&base.join("profiles").join(&work).join("gnupg"));
    let moved = directory.path().join("moved-data");
    std::fs::rename(&base, &moved).unwrap();
    let moved_profiles = Profiles::open(moved.clone(), true, Some("default")).unwrap();
    assert_eq!(
        moved_profiles.snapshot().unwrap()["openpgp"][0]["fingerprint"],
        fp
    );
    let meta = moved_profiles.metadata().unwrap();
    let work_root = meta["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == work)
        .unwrap()["directory"]
        .as_str()
        .unwrap();
    assert!(Path::new(work_root).starts_with(&moved));
    stop(&moved.join("gnupg"));
}

#[test]
fn encrypted_restore_is_new_profile_validates_preview_rolls_back_and_blocks_running_jobs() {
    let directory = tempfile::tempdir().unwrap();
    let base = directory.path().join("data");
    let profiles = Profiles::open(base.clone(), false, None).unwrap();
    let jobs = Jobs::default();
    let store = profiles.active().unwrap();
    let password = "archive test passphrase";
    let key_password = "profile secret passphrase";
    store
        .gpg()
        .unwrap()
        .generate(
            "Backup",
            "backup@example.invalid",
            key_password,
            Profile::Curve25519,
        )
        .unwrap();
    let fp = store.gpg().unwrap().keys().unwrap()[0].fingerprint.clone();
    let path = directory.path().join("profile.azbackup");
    profiles.handle(request(json!({ "op": "backup", "path": path, "include_private": true, "password": password, "key_password": key_password })), &jobs).unwrap();
    assert!(profiles.handle(request(json!({ "op": "backup", "path": path, "include_private": false, "password": password })), &jobs).is_err());
    let summary = profiles
        .handle(
            request(json!({ "op": "inspect_backup", "path": path, "password": password })),
            &jobs,
        )
        .unwrap();
    assert_eq!(summary["openpgp_private"], 1);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"\n")
        .unwrap();
    assert!(profiles.handle(request(json!({ "op": "restore", "path": path, "password": password, "key_password": key_password, "expected_digest": summary["digest"], "name": "Restored", "parent": null, "expected_revision": revision(&profiles) })), &jobs).is_err());
    assert_eq!(
        profiles.metadata().unwrap()["profiles"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let mut payload =
        serde_json::to_value(backup::collect(&store.root, "Invalid", false, None).unwrap())
            .unwrap();
    payload["openpgp"][0]["fingerprint"] = "F".repeat(40).into();
    payload["owner_trust"] = "".into();
    let invalid_payload: backup::Payload = serde_json::from_value(payload).unwrap();
    let invalid = directory.path().join("invalid.azbackup");
    azrem_core::write_new(&invalid, &backup::seal(&invalid_payload, password).unwrap()).unwrap();
    let summary = profiles
        .handle(
            request(json!({ "op": "inspect_backup", "path": invalid, "password": password })),
            &jobs,
        )
        .unwrap();
    assert!(profiles.handle(request(json!({ "op": "restore", "path": invalid, "password": password, "expected_digest": summary["digest"], "name": "Invalid", "parent": null, "expected_revision": revision(&profiles) })), &jobs).is_err());
    assert_eq!(std::fs::read_dir(base.join("profiles")).unwrap().count(), 0);
    assert_eq!(store.gpg().unwrap().keys().unwrap()[0].fingerprint, fp);
    let summary = profiles
        .handle(
            request(json!({ "op": "inspect_backup", "path": path, "password": password })),
            &jobs,
        )
        .unwrap();
    let restored = profiles.handle(request(json!({ "op": "restore", "path": path, "password": password, "key_password": key_password, "expected_digest": summary["digest"], "name": "Restored", "parent": null, "expected_revision": revision(&profiles) })), &jobs).unwrap();
    let restored_id = restored["restored_profile"].as_str().unwrap().to_owned();
    assert_eq!(restored["workspace"]["active_id"], "default");
    let source = directory.path().join("input");
    std::fs::write(&source, b"source").unwrap();
    let guard = store.operations.lock().unwrap();
    let started = jobs
        .start(
            Arc::clone(&store),
            BatchRequest {
                output_root: None,
                directories: Vec::new(),
                source_roots: Vec::new(),
                operation: Settings {
                    provider: None,
                    task: crate::jobs::Task::Crypto,
                    mode: Mode::Openpgp,
                    action: Action::Encrypt,
                    recipients: vec![fp.clone()],
                    groups: Vec::new(),
                    signer: String::new(),
                    signers: Vec::new(),
                    options: Default::default(),
                },
                files: vec![FileItem {
                    source,
                    destination: Some(directory.path().join("output")),
                    signature: None,
                }],
                password: None,
            },
        )
        .unwrap();
    assert!(profiles
        .handle(
            Request::Switch {
                id: restored_id.clone(),
                expected_revision: revision(&profiles)
            },
            &jobs
        )
        .is_err());
    jobs.cancel(started.id).unwrap();
    let start = Instant::now();
    while !jobs.status(started.id).unwrap().state.finished() {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(guard);
    profiles
        .handle(
            Request::Switch {
                id: restored_id,
                expected_revision: revision(&profiles),
            },
            &jobs,
        )
        .unwrap();
    assert!(jobs.current().is_none());
    let restored_store = profiles.active().unwrap();
    assert!(restored_store.gpg().unwrap().keys().unwrap()[0].secret);
    let data = restored_store
        .gpg()
        .unwrap()
        .encrypt(std::slice::from_ref(&fp), b"restored")
        .unwrap();
    assert_eq!(
        restored_store
            .gpg()
            .unwrap()
            .decrypt_with_password(&data, Some(key_password))
            .unwrap()
            .as_slice(),
        b"restored"
    );
    stop(&restored_store.root.join("gnupg"));
    stop(&store.root.join("gnupg"));
}

#[test]
fn launch_flags_and_invalid_catalog_preserve_existing_files() {
    assert_eq!(
        Launch::portable_executable(
            PathBuf::from("/tmp/mount/usr/bin/azrem"),
            Some(PathBuf::from("/tmp/mount")),
            Some(PathBuf::from("/media/Azrem.AppImage"))
        ),
        PathBuf::from("/media/Azrem.AppImage")
    );
    assert_eq!(
        Launch::portable_executable(
            PathBuf::from("/opt/azrem"),
            Some(PathBuf::from("/tmp/other-app")),
            Some(PathBuf::from("/media/Other.AppImage"))
        ),
        PathBuf::from("/opt/azrem")
    );
    let launch = Launch::parse(
        [
            "--portable",
            "--data-dir",
            "folder with spaces",
            "--profile=default",
            "--software-rendering",
            "--diagnostics",
        ]
        .into_iter()
        .map(OsString::from),
    )
    .unwrap();
    assert!(launch.portable);
    assert!(launch.software_rendering);
    assert!(launch.diagnostics);
    let defaults = Launch::parse([]).unwrap();
    assert!(!defaults.software_rendering && !defaults.diagnostics);
    assert_eq!(
        launch.data_dir.unwrap(),
        PathBuf::from("folder with spaces")
    );
    assert_eq!(launch.profile.as_deref(), Some("default"));
    assert!(Launch::parse([OsString::from("--data-dir")]).is_err());
    assert!(Launch::parse([OsString::from("--data-dir=")]).is_err());
    assert!(Launch::parse([OsString::from("--unknown")]).is_err());
    let directory = tempfile::tempdir().unwrap();
    let arbitrary = directory.path().join("unrelated");
    std::fs::create_dir(&arbitrary).unwrap();
    std::fs::write(arbitrary.join("user.txt"), b"preserve").unwrap();
    assert!(Profiles::open(arbitrary.clone(), false, None).is_err());
    assert_eq!(
        std::fs::read(arbitrary.join("user.txt")).unwrap(),
        b"preserve"
    );
    let base = directory.path().join("data");
    drop(Profiles::open(base.clone(), false, None).unwrap());
    let original = std::fs::read(base.join("profiles.json")).unwrap();
    let mut catalog: Value = serde_json::from_slice(&original).unwrap();
    catalog["version"] = 99.into();
    let corrupt = serde_json::to_vec(&catalog).unwrap();
    std::fs::write(base.join("profiles.json"), &corrupt).unwrap();
    assert!(Profiles::open(base.clone(), false, None).is_err());
    assert_eq!(std::fs::read(base.join("profiles.json")).unwrap(), corrupt);
}
