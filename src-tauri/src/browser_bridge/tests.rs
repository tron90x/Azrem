use super::*;
use azrem_browser_bridge::{Browser, Endpoint, MAX_REQUEST, MAX_RESPONSE};
use std::{
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};
pub(super) fn fixture() -> (tempfile::TempDir, Arc<Bridge>) {
    let root = tempfile::tempdir().unwrap();
    let profiles =
        Arc::new(profiles::Profiles::open(root.path().join("data"), false, None).unwrap());
    let bridge = Bridge::start(
        profiles,
        Arc::new(Jobs::default()),
        Arc::new(extension_tasks::Tasks::default()),
    );
    (root, bridge)
}
pub(super) fn client() -> Client {
    Client {
        browser: Browser::Firefox,
        extension_id: "catalog-fixture@example.invalid".into(),
    }
}
fn request(operation: Operation) -> wire::Request {
    wire::Request {
        api_version: 1,
        request_id: "catalog-test".into(),
        operation,
    }
}
pub(super) fn authorize(bridge: &Bridge, profile: &str, revision: u64) {
    bridge
        .handle(Request::Configure {
            profile_id: profile.into(),
            clients: vec![client()],
            expected_revision: revision,
        })
        .unwrap();
}
pub(super) fn call(bridge: &Bridge, operation: Operation) -> Reply {
    wire::forward(
        &bridge.root.join(wire::ENDPOINT_FILE),
        &client(),
        &request(operation),
    )
    .unwrap()
}
#[test]
fn real_socket_returns_only_authorized_public_metadata_and_refuses_locked_vaults() {
    let (_root, bridge) = fixture();
    assert!(!bridge.root.join(wire::ENDPOINT_FILE).exists());
    assert!(bridge.snapshot().unwrap()["policy"]["grants"]
        .as_array()
        .unwrap()
        .is_empty());
    authorize(&bridge, "default", 0);
    let hello = call(&bridge, Operation::Hello {});
    assert!(matches!(
        hello.result,
        Some(Data::Hello {
            private_operations: true,
            ..
        })
    ));
    let profiles = call(&bridge, Operation::ListProfiles {});
    match profiles.result.unwrap() {
        Data::Profiles { profiles, .. } => {
            assert_eq!(profiles.len(), 1);
            assert_eq!(profiles[0].id, "default");
        }
        _ => panic!("profile response"),
    }
    let store = bridge.profiles.active().unwrap();
    store
        .gpg()
        .unwrap()
        .generate(
            "Browser fixture",
            "browser-fixture@example.invalid",
            "browser fixture key phrase",
            azrem_core::openpgp::Profile::Curve25519,
        )
        .unwrap();
    let keys = call(
        &bridge,
        Operation::ListKeys {
            profile_id: "default".into(),
            engine: Engine::Gnupg,
            offset: 0,
            limit: 1,
        },
    );
    assert!(keys.ok);
    match keys.result.as_ref().unwrap() {
        Data::Keys { keys, total, .. } => {
            assert_eq!(*total, 1);
            assert!(keys[0].has_private_key);
            assert!(keys[0].can_encrypt);
            assert!(keys[0].can_sign);
        }
        _ => panic!("keys response"),
    }
    let serialized = serde_json::to_string(&keys).unwrap();
    for private in [
        "BEGIN PGP",
        "browser fixture key phrase",
        store.root.to_str().unwrap(),
        "private-keys-v1.d",
        "owner_trust",
    ] {
        assert!(!serialized.contains(private));
    }
    let empty = call(
        &bridge,
        Operation::ListKeys {
            profile_id: "default".into(),
            engine: Engine::Gnupg,
            offset: 1,
            limit: 1,
        },
    );
    assert!(matches!(empty.result,Some(Data::Keys{keys,..})if keys.is_empty()));
    let native = azrem_core::rpgp::Rpgp::new(store.root.join("rpgp")).unwrap();
    let fingerprint = native
        .generate(
            "openpgp-v4-curve25519",
            "Browser rPGP fixture",
            "browser rpgp fixture phrase",
        )
        .unwrap();
    let native_keys = call(
        &bridge,
        Operation::ListKeys {
            profile_id: "default".into(),
            engine: Engine::Rpgp,
            offset: 0,
            limit: 1,
        },
    );
    assert!(
        matches!(native_keys.result.as_ref(),Some(Data::Keys{keys,..})if keys[0].fingerprint==fingerprint&&keys[0].has_private_key)
    );
    let serialized = serde_json::to_string(&native_keys).unwrap();
    assert!(!serialized.contains("browser rpgp fixture phrase"));
    assert!(!serialized.contains("BEGIN PGP"));
    let cancelled = azrem_core::extensions::Control::default();
    cancelled.cancel();
    assert!(store.gpg().unwrap().keys_with_control(&cancelled).is_err());
    {
        let _operation = store.operations.lock().unwrap();
        assert_eq!(
            call(
                &bridge,
                Operation::ListKeys {
                    profile_id: "default".into(),
                    engine: Engine::Gnupg,
                    offset: 0,
                    limit: 1
                }
            )
            .error
            .unwrap()
            .code,
            Code::Busy
        );
    }
    store.application(serde_json::from_value(serde_json::json!({"op":"create","password":"browser fixture vault phrase","preferences":azrem_core::application::Preferences::default(),"session":null,"expected_revision":0})).unwrap()).unwrap();
    store
        .application(serde_json::from_value(serde_json::json!({"op":"lock"})).unwrap())
        .unwrap();
    assert_eq!(
        call(&bridge, Operation::ListProfiles {})
            .error
            .unwrap()
            .code,
        Code::VaultLocked
    );
    assert_eq!(
        call(
            &bridge,
            Operation::ListKeys {
                profile_id: "default".into(),
                engine: Engine::Rpgp,
                offset: 0,
                limit: 10
            }
        )
        .error
        .unwrap()
        .code,
        Code::VaultLocked
    );
    let status = call(&bridge, Operation::Status {});
    assert!(matches!(
        status.result,
        Some(Data::Status {
            locked: true,
            catalog_authorized: false,
            ..
        })
    ));
    bridge.shutdown();
}
#[test]
fn profile_switching_requires_explicit_grants_and_never_switches_from_a_browser_request() {
    let (_root, bridge) = fixture();
    authorize(&bridge, "default", 0);
    let outcome = bridge
        .profiles
        .handle(
            profiles::Request::Create {
                name: "Work".into(),
                parent: None,
                expected_revision: 0,
            },
            &bridge.jobs,
        )
        .unwrap();
    let id = outcome["created_profile"].as_str().unwrap().to_owned();
    let rev = bridge.profiles.metadata().unwrap()["revision"]
        .as_u64()
        .unwrap();
    bridge
        .profiles
        .handle(
            profiles::Request::Switch {
                id: id.clone(),
                expected_revision: rev,
            },
            &bridge.jobs,
        )
        .unwrap();
    assert_eq!(
        call(&bridge, Operation::ListProfiles {})
            .error
            .unwrap()
            .code,
        Code::ProfileNotAuthorized
    );
    let status = call(&bridge, Operation::Status {});
    assert!(matches!(
        status.result,
        Some(Data::Status {
            active_profile_id: None,
            catalog_authorized: false,
            ..
        })
    ));
    authorize(&bridge, &id, 1);
    let profiles = call(&bridge, Operation::ListProfiles {});
    assert!(matches!(profiles.result,Some(Data::Profiles{profiles,..})if profiles.len()==2));
    assert_eq!(
        call(
            &bridge,
            Operation::ListKeys {
                profile_id: "default".into(),
                engine: Engine::Rpgp,
                offset: 0,
                limit: 1
            }
        )
        .error
        .unwrap()
        .code,
        Code::ProfileNotActive
    );
    assert_eq!(bridge.profiles.metadata().unwrap()["active_id"], id);
    let wrong = Client {
        browser: Browser::Chrome,
        extension_id: "b".repeat(32),
    };
    assert_eq!(
        wire::forward(
            &bridge.root.join(wire::ENDPOINT_FILE),
            &wrong,
            &request(Operation::Hello {})
        )
        .unwrap()
        .error
        .unwrap()
        .code,
        Code::ClientNotAuthorized
    );
    bridge.shutdown();
}
#[test]
fn revocation_bypasses_busy_profile_access_and_closes_existing_authorizations() {
    let (_root, bridge) = fixture();
    authorize(&bridge, "default", 0);
    let endpoint: Endpoint =
        wire::read_private_json(&bridge.root.join(wire::ENDPOINT_FILE), 4096).unwrap();
    let _access = bridge.profiles.access.lock().unwrap();
    let started = Instant::now();
    bridge
        .handle(Request::RevokeAll {
            expected_revision: 1,
        })
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(!bridge.root.join(wire::ENDPOINT_FILE).exists());
    let mut socket = UnixStream::connect(&endpoint.socket).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    wire::write_frame(&mut socket,&serde_json::json!({"token":endpoint.token,"client":client(),"request":request(Operation::Hello{})}),MAX_REQUEST+1024).unwrap();
    let reply: Reply = wire::read_frame(&mut socket, MAX_RESPONSE)
        .unwrap()
        .unwrap();
    assert_eq!(reply.error.unwrap().code, Code::BridgeDisabled);
    assert!(Policy::load(&bridge.root.join(wire::POLICY_FILE))
        .unwrap()
        .grants
        .is_empty());
    drop(_access);
    bridge.shutdown();
}
