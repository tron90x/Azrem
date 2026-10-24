//! Real signed-package + Bubblewrap acceptance; network uses loopback fixtures only.
use azrem_core::{
    extensions::Control,
    modules::{
        packages::{self, Publishers},
        Capability, Context, Document, Panel, Registry,
    },
    Result,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Map};
use std::{
    io::{Read, Write},
    path::PathBuf,
    time::{Duration, Instant},
};
fn server(body: String, expected: &str) -> (String, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let expected = expected.to_owned();
    let worker = std::thread::spawn(move || {
        let start = Instant::now();
        loop {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    socket
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut data = [0; 8192];
                    let n = socket.read(&mut data).unwrap();
                    let request = String::from_utf8_lossy(&data[..n]);
                    assert!(request.contains(&expected), "unexpected local request");
                    assert!(!request.contains("private_document"));
                    write!(
                        socket,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .unwrap();
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(start.elapsed() < Duration::from_secs(20));
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        }
    });
    (format!("http://{address}"), worker)
}
fn context(text: String) -> Context {
    Context {
        profile_id: "fixture".into(),
        profile_name: String::new(),
        document: Some(Document { id: 1, text }),
        selection: vec![],
    }
}
fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let output = PathBuf::from(args.next().expect("package directory"));
    let root = tempfile::tempdir()?;
    let mut registry = Registry::load(&root.path().join("application-modules.json"))?;
    let mut publishers = Publishers::load(&root.path().join("module-publishers.json"))?;
    for role in [
        "email",
        "gpg-info",
        "im",
        "key-server-sync",
        "pgp-inspect",
        "ver-check",
    ] {
        let path = output.join(format!("azrem.adapter.{role}_1.0.0_1.azmod"));
        let preview = packages::inspect(&path)?;
        if !publishers.trusted(&preview.publisher_fingerprint) {
            publishers.authorize(
                preview.publisher_key,
                &preview.publisher_fingerprint,
                "Adapter acceptance fixture".into(),
                true,
            )?;
        }
        packages::install(
            root.path(),
            &path,
            &preview.package_sha256,
            &mut registry,
            &publishers,
            &Control::default(),
        )?;
        let entry = registry
            .modules
            .iter_mut()
            .find(|e| e.manifest.id == format!("azrem.adapter.{role}"))
            .unwrap();
        entry.enabled = true;
        entry.grants = entry.manifest.capabilities.clone();
        let action = entry.manifest.actions[0].id.clone();
        let mut values = Map::new();
        let mut data = "private_document".to_owned();
        let mut network = None;
        match role{
            "email"=>data="From: fixture@example.invalid\r\nTo: reader@example.invalid\r\nSubject: <script>metadata</script>\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhello\r\n--x--\r\n".into(),
            "pgp-inspect"=>data=B64.encode([0xc6,6,6,0,0,0,0,30]),
            "im"=>data=B64.encode([0xcb,8,b'b',0,0,0,0,0,b'h',b'i']),
            "key-server-sync"=>{let(url,worker)=server(format!("info:1:1\npub:{}:1:4096:1790000000::\nuid:Adapter%20Fixture::::\n","A".repeat(40)),"search=fixture+query");values=json!({"server":url,"query":"fixture query"}).as_object().unwrap().clone();network=Some(worker);},
            "ver-check"=>{let(url,worker)=server(json!({"tag_name":"v2.2.4","published_at":"2026-10-21","html_url":"https://example.invalid/release"}).to_string(),"GET /release");values=json!({"url":format!("{url}/release"),"reference":"2.2.3"}).as_object().unwrap().clone();network=Some(worker);},_=>{}
        }
        if entry.grants.contains(&Capability::Network) {
            entry.grants.clear();
            assert!(entry
                .invoke(&action, &values, context(data.clone()), &Control::default())
                .is_err());
            entry.grants = vec![Capability::Network];
        }
        let result = entry.invoke(&action, &values, context(data.clone()), &Control::default())?;
        if let Some(worker) = network {
            worker.join().unwrap();
        }
        let serialized = serde_json::to_string(&result)?;
        match role {
            "email" => assert!(serialized.contains("<script>metadata</script>")),
            "gpg-info" => assert!(serialized.contains("GnuPG")),
            "pgp-inspect" => assert!(serialized.contains("ML-DSA-65+Ed25519")),
            "key-server-sync" => assert!(serialized.contains("Adapter Fixture")),
            "ver-check" => assert!(serialized.contains("v2.2.4")),
            "im" => {
                let token = match &result.output.panels[0] {
                    Panel::Text { text, .. } => text.clone(),
                    _ => panic!("expected token"),
                };
                let decoded = entry.invoke(
                    &action,
                    json!({"operation":"decode"}).as_object().unwrap(),
                    context(token.clone()),
                    &Control::default(),
                )?;
                let armored = match &decoded.output.panels[0] {
                    Panel::Text { text, .. } => text,
                    _ => panic!("expected OpenPGP armor"),
                };
                assert!(armored.contains("BEGIN PGP MESSAGE"));
                let native = azrem_core::im::decode(&token, "")?;
                assert_eq!(B64.encode(&*native), data);
            }
            _ => {}
        }
        println!(
            "{}",
            json!({"adapter":role,"signed_package":true,"bubblewrap":true,"real_action":true,"loopback_network_only":true})
        );
    }
    // Exercise malformed and truncated packet framing through the actual adapter.
    let inspector = registry
        .modules
        .iter()
        .find(|e| e.manifest.id == "azrem.adapter.pgp-inspect")
        .unwrap();
    for bytes in [vec![0xc6, 255, 0], vec![0], vec![0xcb, 224]] {
        assert!(inspector
            .invoke(
                "inspect",
                &Map::new(),
                context(B64.encode(bytes)),
                &Control::default()
            )
            .is_err());
    }
    Ok(())
}
