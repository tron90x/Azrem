use super::*;
use serde_json::json;
use std::io::{Cursor, Read};
fn client() -> Client {
    Client {
        browser: Browser::Firefox,
        extension_id: "bridge-fixture@example.invalid".into(),
    }
}
fn request() -> Request {
    Request {
        api_version: 1,
        request_id: "fixture-1".into(),
        operation: Operation::Hello {},
    }
}
#[test]
fn native_frames_use_utf8_byte_lengths_and_support_fragmented_multiple_messages() {
    let mut data = Vec::new();
    let value = json!({"text":"ɣɛḍṭ taskint"});
    write_frame(&mut data, &value, MAX_RESPONSE).unwrap();
    assert_eq!(
        u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize,
        serde_json::to_vec(&value).unwrap().len()
    );
    write_frame(&mut data, &value, MAX_RESPONSE).unwrap();
    struct Fragment(Cursor<Vec<u8>>);
    impl Read for Fragment {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let n = b.len().min(1);
            self.0.read(&mut b[..n])
        }
    }
    let mut reader = Fragment(Cursor::new(data));
    assert_eq!(
        read_frame::<serde_json::Value>(&mut reader, MAX_RESPONSE).unwrap(),
        Some(value.clone())
    );
    assert_eq!(
        read_frame::<serde_json::Value>(&mut reader, MAX_RESPONSE).unwrap(),
        Some(value)
    );
    assert!(read_frame::<serde_json::Value>(&mut reader, MAX_RESPONSE)
        .unwrap()
        .is_none());
}
#[test]
fn truncated_empty_malformed_and_oversize_frames_fail_closed() {
    for data in [
        vec![1, 0],
        vec![0, 0, 0, 0],
        {
            let mut b = 4u32.to_ne_bytes().to_vec();
            b.push(b'{');
            b
        },
        {
            let mut b = 1u32.to_ne_bytes().to_vec();
            b.push(0xff);
            b
        },
        (MAX_REQUEST as u32 + 1).to_ne_bytes().to_vec(),
    ] {
        assert!(read_frame::<Request>(&mut Cursor::new(data), MAX_REQUEST).is_err());
    }
    let mut output = Vec::new();
    assert!(write_frame(&mut output, &"too large", 3).is_err());
    assert!(output.is_empty());
}
#[test]
fn browser_launch_identity_is_not_taken_from_payloads() {
    assert_eq!(
        Client::from_launch(&[format!("chrome-extension://{}/", "a".repeat(32))])
            .unwrap()
            .browser,
        Browser::Chrome
    );
    assert_eq!(
        Client::from_launch(&[
            "/tmp/host/app.azrem.browser.json".into(),
            client().extension_id
        ])
        .unwrap()
        .browser,
        Browser::Firefox
    );
    for args in [
        vec!["https://example.invalid".into()],
        vec!["chrome-extension://*".into()],
        vec![format!("chrome-extension://{}/page", "a".repeat(32))],
        vec!["relative.json".into(), "a@example.invalid".into()],
        vec!["/tmp/app.azrem.browser.json".into(), "*".into()],
    ] {
        assert!(Client::from_launch(&args).is_err());
    }
    let mut payload = serde_json::to_value(request()).unwrap();
    payload["client"] = json!({"browser":"chrome","extension_id":"a".repeat(32)});
    assert!(serde_json::from_value::<Request>(payload).is_err());
}
#[test]
fn private_operations_paths_and_unknown_fields_are_not_in_the_api() {
    for op in [
        "sign",
        "decrypt",
        "decrypt_verify",
        "unlock",
        "export_private",
        "import",
        "file",
        "engines",
        "bootstrap",
        "workspace",
    ] {
        assert!(serde_json::from_value::<Request>(
            json!({"api_version":1,"request_id":"one","operation":{"op":op}})
        )
        .is_err());
    }
    for extra in [
        "path",
        "password",
        "private_key",
        "program",
        "request",
        "url",
        "origin",
    ] {
        let mut value = serde_json::to_value(request()).unwrap();
        value["operation"][extra] = "forbidden".into();
        assert!(serde_json::from_value::<Request>(value).is_err());
    }
    let page = Request {
        operation: Operation::ListKeys {
            profile_id: "default".into(),
            engine: Engine::Gnupg,
            offset: 0,
            limit: 101,
        },
        ..request()
    };
    assert_eq!(page.validate(), Err(Code::InvalidRequest));
    let version = Request {
        api_version: 2,
        ..request()
    };
    assert_eq!(version.validate(), Err(Code::UnsupportedVersion));
    assert_eq!(clipped("ɛɣab", 3), "ɛ");
}
#[test]
fn policy_is_opt_in_profile_scoped_revision_checked_and_revocable() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(POLICY_FILE);
    let mut policy = Policy::load(&path).unwrap();
    assert!(!policy.permits_client(&client()));
    policy
        .replace_profile("default", vec![client()], 0)
        .unwrap();
    assert!(policy.permits(&client(), "default"));
    assert!(!policy.permits(&client(), &"a".repeat(32)));
    assert!(policy
        .replace_profile("default", vec![client(), client()], 1)
        .is_err());
    assert!(policy.revoke_all(0).is_err());
    policy.save(&path).unwrap();
    let mut loaded = Policy::load(&path).unwrap();
    loaded.revoke_all(1).unwrap();
    loaded.save(&path).unwrap();
    assert!(!Policy::load(&path).unwrap().permits_client(&client()));
}
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        os::unix::{
            fs::{MetadataExt, PermissionsExt},
            net::UnixStream,
        },
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        time::Duration,
    };
    fn server(root: &std::path::Path, count: Arc<AtomicUsize>) -> Server {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        Server::start(
            root,
            Arc::new(move |_, r| {
                count.fetch_add(1, Ordering::Relaxed);
                Reply::success(
                    r,
                    Data::Hello {
                        host: HOST_NAME.into(),
                        app_version: "fixture".into(),
                        operations: vec!["hello".into()],
                        max_request_bytes: MAX_REQUEST,
                        max_response_bytes: MAX_RESPONSE,
                        private_operations: false,
                    },
                )
            }),
        )
        .unwrap()
    }
    #[test]
    fn endpoint_and_socket_are_private_and_disappear_on_shutdown() {
        let root = tempfile::tempdir().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let mut server = server(root.path(), count.clone());
        assert!(!server.endpoint_file().exists());
        server.publish().unwrap();
        let endpoint: Endpoint = read_private_json(server.endpoint_file(), 4096).unwrap();
        assert_eq!(
            server
                .endpoint_file()
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            endpoint.socket.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(endpoint.socket.metadata().unwrap().uid(), unsafe {
            libc::geteuid()
        });
        let response = forward(server.endpoint_file(), &client(), &request()).unwrap();
        assert!(response.ok);
        assert_eq!(count.load(Ordering::Relaxed), 1);
        server.shutdown();
        assert!(!server.endpoint_file().exists());
        assert!(forward(server.endpoint_file(), &client(), &request()).is_err());
    }
    #[test]
    fn invalid_credentials_are_rejected_before_the_desktop_callback() {
        let root = tempfile::tempdir().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let server = server(root.path(), count.clone());
        server.publish().unwrap();
        let mut endpoint: Endpoint = read_private_json(server.endpoint_file(), 4096).unwrap();
        endpoint.token = "0".repeat(64);
        write_private_json(server.endpoint_file(), &endpoint, 4096).unwrap();
        let result = forward(server.endpoint_file(), &client(), &request()).unwrap();
        assert_eq!(result.error.unwrap().code, Code::InvalidCredentials);
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }
    #[test]
    fn permissive_and_symlinked_configuration_files_are_refused() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.json");
        write_private_json(&path, &json!({"data":"public"}), 4096).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_json::<serde_json::Value>(&path, 4096).is_err());
        let link = root.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_private_json::<serde_json::Value>(&link, 4096).is_err());
    }
    #[test]
    fn incomplete_socket_frame_is_bounded_without_holding_the_desktop() {
        let root = tempfile::tempdir().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let server = server(root.path(), count.clone());
        server.publish().unwrap();
        let endpoint: Endpoint = read_private_json(server.endpoint_file(), 4096).unwrap();
        let mut socket = UnixStream::connect(&endpoint.socket).unwrap();
        use std::io::Write;
        socket.write_all(&100u32.to_ne_bytes()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let started = std::time::Instant::now();
        let response: Reply = read_frame(&mut socket, MAX_RESPONSE).unwrap().unwrap();
        assert_eq!(response.error.unwrap().code, Code::InvalidRequest);
        assert!(started.elapsed() < Duration::from_secs(7));
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }
}
