use super::tests::{authorize, call, client, fixture};
use super::*;
use wire::{TextAction, TextRequest};
fn proposed(bridge: &Bridge, request: TextRequest) -> String {
    match call(bridge, Operation::ProposeText { request })
        .result
        .unwrap()
    {
        Data::TextJob { ticket, state, .. } => {
            assert_eq!(state, "awaiting_approval");
            ticket
        }
        _ => panic!("proposal"),
    }
}
fn resolve(bridge: &Bridge, request: TextRequest, password: &str) -> Data {
    let ticket = proposed(bridge, request);
    assert!(
        matches!(call(bridge,Operation::TextResult{ticket:ticket.clone()}).result,Some(Data::TextJob{state,text:None,..})if state=="awaiting_approval")
    );
    bridge
        .handle(Request::ResolveText {
            ticket: ticket.clone(),
            approve: true,
            password: password.into(),
        })
        .unwrap();
    let output = call(
        bridge,
        Operation::TextResult {
            ticket: ticket.clone(),
        },
    )
    .result
    .unwrap();
    assert_eq!(
        call(bridge, Operation::TextResult { ticket })
            .error
            .unwrap()
            .code,
        Code::RequestExpired
    );
    output
}
fn success(data: Data) -> (Option<String>, Option<String>, Option<bool>) {
    match data {
        Data::TextJob {
            state,
            text,
            signature,
            verified,
            error,
            ..
        } => {
            assert_eq!(state, "done", "{error:?}");
            assert!(error.is_none());
            (text, signature, verified)
        }
        _ => panic!("result"),
    }
}
#[test]
fn browser_crypto_requires_native_approval_and_checks_both_engines_before_release() {
    let (_root, bridge) = fixture();
    authorize(&bridge, "default", 0);
    let store = bridge.profiles.active().unwrap();
    let password = "browser action fixture phrase";
    store
        .gpg()
        .unwrap()
        .generate(
            "Browser actions",
            "actions@example.invalid",
            password,
            azrem_core::openpgp::Profile::Curve25519,
        )
        .unwrap();
    let gpg_fp = store.gpg().unwrap().keys().unwrap()[0].fingerprint.clone();
    let native_fp = azrem_core::rpgp::Rpgp::new(store.root.join("rpgp"))
        .unwrap()
        .generate("openpgp-v4-curve25519", "Browser rPGP actions", password)
        .unwrap();
    for (engine, fp) in [(Engine::Gnupg, gpg_fp), (Engine::Rpgp, native_fp)] {
        let text = "Browser field <script>not HTML</script> · é ⵣ";
        let base = TextRequest {
            profile_id: "default".into(),
            engine,
            action: TextAction::Encrypt,
            origin: "https://fixture.example.invalid".into(),
            text: text.into(),
            signature: String::new(),
            recipients: vec![fp.clone()],
            identity: String::new(),
            expected: String::new(),
            require_pq: false,
        };
        let encrypted = success(resolve(&bridge, base.clone(), "")).0.unwrap();
        assert!(encrypted.contains("BEGIN PGP MESSAGE"));
        let mut decrypt = base.clone();
        decrypt.action = TextAction::Decrypt;
        decrypt.text = encrypted;
        decrypt.recipients.clear();
        if engine == Engine::Rpgp {
            decrypt.identity = fp.clone();
        }
        let plain = success(resolve(&bridge, decrypt.clone(), password));
        assert_eq!(plain.0.as_deref(), Some(text));
        assert_eq!(plain.2, None);
        let mut signed = base.clone();
        signed.action = TextAction::EncryptSign;
        signed.identity = fp.clone();
        decrypt.text = success(resolve(&bridge, signed, password)).0.unwrap();
        decrypt.expected = fp.clone();
        let plain = success(resolve(&bridge, decrypt.clone(), password));
        assert_eq!(plain.0.as_deref(), Some(text));
        assert_eq!(plain.2, Some(true));
        decrypt.expected = "F".repeat(40);
        assert!(matches!(
            resolve(&bridge, decrypt, password),
            Data::TextJob {
                text: None,
                signature: None,
                error: Some(Code::CryptoFailed),
                ..
            }
        ));
        let mut sign = base.clone();
        sign.action = TextAction::Sign;
        sign.recipients.clear();
        sign.identity = fp.clone();
        let signature = success(resolve(&bridge, sign, password)).1.unwrap();
        assert!(signature.contains("BEGIN PGP SIGNATURE"));
        let mut verify = base.clone();
        verify.action = TextAction::Verify;
        verify.recipients.clear();
        verify.signature = signature;
        verify.expected = fp;
        assert_eq!(success(resolve(&bridge, verify.clone(), "")).2, Some(true));
        verify.text.push('!');
        assert!(matches!(
            resolve(&bridge, verify, ""),
            Data::TextJob {
                text: None,
                signature: None,
                error: Some(Code::CryptoFailed),
                ..
            }
        ));
        let ticket = proposed(&bridge, base.clone());
        bridge
            .handle(Request::ResolveText {
                ticket: ticket.clone(),
                approve: false,
                password: String::new(),
            })
            .unwrap();
        assert!(matches!(
            call(&bridge, Operation::TextResult { ticket }).result,
            Some(Data::TextJob {
                text: None,
                error: Some(Code::RequestRejected),
                ..
            })
        ));
        let ticket = proposed(&bridge, base);
        assert!(
            call(
                &bridge,
                Operation::CancelText {
                    ticket: ticket.clone()
                }
            )
            .ok
        );
        assert!(bridge
            .handle(Request::ResolveText {
                ticket,
                approve: true,
                password: password.into()
            })
            .is_err());
    }
    let _ = std::process::Command::new("gpgconf")
        .arg("--homedir")
        .arg(store.root.join("gnupg"))
        .args(["--kill", "all"])
        .status();
    bridge.shutdown();
}
#[test]
fn browser_ticket_is_bound_to_client_revision_and_profile_and_revoke_removes_content() {
    let (_root, bridge) = fixture();
    authorize(&bridge, "default", 0);
    let request = TextRequest {
        profile_id: "default".into(),
        engine: Engine::Gnupg,
        action: TextAction::Encrypt,
        origin: "https://example.invalid".into(),
        text: "must be erased on revocation".into(),
        signature: String::new(),
        recipients: vec!["A".repeat(40)],
        identity: String::new(),
        expected: String::new(),
        require_pq: false,
    };
    let ticket = proposed(&bridge, request.clone());
    let mut other = client();
    other.extension_id = "other@example.invalid".into();
    assert!(bridge
        .text_result(&other, &ticket, "default", 1, false)
        .is_err());
    assert!(bridge
        .text_result(&client(), &ticket, "default", 2, false)
        .is_err());
    assert!(bridge
        .text_result(&client(), &ticket, &"A".repeat(32), 1, false)
        .is_err());
    assert_eq!(
        call(&bridge, Operation::ProposeText { request })
            .error
            .unwrap()
            .code,
        Code::Busy
    );
    bridge
        .handle(Request::RevokeAll {
            expected_revision: 1,
        })
        .unwrap();
    assert!(bridge
        .pending_snapshot()
        .unwrap()
        .as_array()
        .unwrap()
        .is_empty());
    assert!(bridge
        .handle(Request::ResolveText {
            ticket,
            approve: true,
            password: String::new()
        })
        .is_err());
    bridge.shutdown();
}
