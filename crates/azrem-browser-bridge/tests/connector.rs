#![cfg(target_os = "linux")]
use azrem_browser_bridge::*;
use serde_json::json;
use std::{
    io::Cursor,
    process::{Command, Stdio},
    sync::Arc,
};
#[test]
fn actual_host_keeps_stdout_framed_and_handles_both_launch_conventions() {
    let root = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let server = Server::start(
        root.path(),
        Arc::new(|_, r| {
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
    .unwrap();
    server.publish().unwrap();
    let config = root.path().join("host.json");
    write_private_json(
        &config,
        &json!({"kind":"azrem-native-host","version":1,"endpoint_file":server.endpoint_file()}),
        4096,
    )
    .unwrap();
    for arguments in [
        vec![format!("chrome-extension://{}/", "a".repeat(32))],
        vec![
            "/tmp/native-host/app.azrem.browser.json".into(),
            "fixture@example.invalid".into(),
        ],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_azrem-native-host"))
            .arg("--config")
            .arg(&config)
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        for id in ["one", "two"] {
            write_frame(
                &mut input,
                &Request {
                    api_version: 1,
                    request_id: id.into(),
                    operation: Operation::Hello {},
                },
                MAX_REQUEST,
            )
            .unwrap();
        }
        drop(input);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let mut reader = Cursor::new(output.stdout);
        for id in ["one", "two"] {
            let r: Reply = read_frame(&mut reader, MAX_RESPONSE).unwrap().unwrap();
            assert!(r.ok);
            assert_eq!(r.request_id.as_deref(), Some(id));
        }
        assert!(read_frame::<Reply>(&mut reader, MAX_RESPONSE)
            .unwrap()
            .is_none());
    }
}
#[test]
fn actual_host_rejects_private_requests_without_contacting_the_application() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("host.json");
    write_private_json(&config,&json!({"kind":"azrem-native-host","version":1,"endpoint_file":root.path().join(ENDPOINT_FILE)}),4096).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_azrem-native-host"))
        .arg("--config")
        .arg(config)
        .arg(format!("chrome-extension://{}/", "a".repeat(32)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    write_frame(&mut input,&json!({"api_version":1,"request_id":"private","operation":{"op":"decrypt","password":"must not echo"}}),MAX_REQUEST).unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let mut cursor = Cursor::new(&output.stdout);
    let reply: Reply = read_frame(&mut cursor, MAX_RESPONSE).unwrap().unwrap();
    assert_eq!(reply.error.unwrap().code, Code::InvalidRequest);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("must not echo"));
}
