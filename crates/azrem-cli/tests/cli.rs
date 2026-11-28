use azrem_core::{openpgp::Gpg, pq};
use std::{
    fs,
    path::Path,
    process::Command,
};

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_azrem-cli")
}

fn setup_pq_identity(data_dir: &Path, label: &str, pass: &str) -> String {
    let pq_dir = data_dir.join("pq");
    azrem_core::private_directory(&pq_dir).unwrap();
    let id = pq::generate(label).unwrap();
    let pub_text = serde_json::to_string_pretty(&id.public).unwrap();
    let sealed = pq::seal(&id, pass).unwrap();
    fs::write(pq_dir.join(format!("{}.azpub", id.public.fingerprint)), pub_text).unwrap();
    fs::write(pq_dir.join(format!("{}.azkey", id.public.fingerprint)), sealed).unwrap();
    id.public.fingerprint
}

#[test]
fn pq_v2_multi_recipient_text_stream_and_sign_verify() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("azrem-data");
    let pass_a = "passphrase-alice-1234";
    let pass_b = "passphrase-bob-567890";
    let fp_a = setup_pq_identity(&data_dir, "Alice", pass_a);
    let fp_b = setup_pq_identity(&data_dir, "Bob", pass_b);

    // List keys in JSON
    let out = Command::new(cli_bin())
        .args(["--data-dir", data_dir.to_str().unwrap(), "--json", "keys", "--pq"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let keys: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(keys.as_array().unwrap().len(), 2);

    // Multi-recipient PQ v2 text encrypt & decrypt by Bob
    let plain_path = tmp.path().join("msg.txt");
    let enc_path = tmp.path().join("msg.azenc");
    let dec_path = tmp.path().join("msg.dec.txt");
    fs::write(&plain_path, b"Azul seg azrem-cli PQ v2!").unwrap();

    let status = Command::new(cli_bin())
        .args([
            "--data-dir", data_dir.to_str().unwrap(),
            "pq", "encrypt",
            "-r", &fp_a,
            "-r", &fp_b,
            "-i", plain_path.to_str().unwrap(),
            "-o", enc_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let status = Command::new(cli_bin())
        .env("AZREM_PASSPHRASE", pass_b)
        .args([
            "--data-dir", data_dir.to_str().unwrap(),
            "pq", "decrypt",
            "-k", &fp_b,
            "-i", enc_path.to_str().unwrap(),
            "-o", dec_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read(&dec_path).unwrap(), b"Azul seg azrem-cli PQ v2!");

    // Streaming file PQ v2 encrypt & decrypt
    let stream_enc = tmp.path().join("stream.azpq");
    let stream_dec = tmp.path().join("stream.dec.txt");
    let status = Command::new(cli_bin())
        .args([
            "--data-dir", data_dir.to_str().unwrap(),
            "pq", "encrypt", "--stream",
            "-r", &fp_a, "-r", &fp_b,
            "-i", plain_path.to_str().unwrap(),
            "-o", stream_enc.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let status = Command::new(cli_bin())
        .env("AZREM_PASSPHRASE", pass_a)
        .args([
            "--data-dir", data_dir.to_str().unwrap(),
            "pq", "decrypt", "--stream",
            "-k", &fp_a,
            "-i", stream_enc.to_str().unwrap(),
            "-o", stream_dec.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read(&stream_dec).unwrap(), b"Azul seg azrem-cli PQ v2!");

    // PQ sign & verify (+ tampered rejection)
    let sig_path = tmp.path().join("msg.azsig");
    let status = Command::new(cli_bin())
        .env("AZREM_PASSPHRASE", pass_a)
        .args([
            "--data-dir", data_dir.to_str().unwrap(),
            "pq", "sign",
            "-k", &fp_a,
            "-i", plain_path.to_str().unwrap(),
            "-o", sig_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let verify_ok = Command::new(cli_bin())
        .args([
            "--data-dir", data_dir.to_str().unwrap(),
            "--json", "pq", "verify",
            "-k", &fp_a,
            "-s", sig_path.to_str().unwrap(),
            "-i", plain_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(verify_ok.status.success());
    let report: serde_json::Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert_eq!(report["valid"], true);

    fs::write(&plain_path, b"Tampered!").unwrap();
    let verify_bad = Command::new(cli_bin())
        .args([
            "--data-dir", data_dir.to_str().unwrap(),
            "pq", "verify",
            "-k", &fp_a,
            "-s", sig_path.to_str().unwrap(),
            "-i", plain_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(!verify_bad.success());
}

#[test]
fn git_setup_signs_and_verifies_real_git_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("azrem-data");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();

    // Create an OpenPGP key in Azrem's isolated keyring (12+ char passphrase)
    let pass = "git-test-passphrase-1234";
    let pass_file = tmp.path().join("pass.txt");
    fs::write(&pass_file, pass).unwrap();
    let gpg = Gpg::new(data_dir.join("gnupg")).unwrap();
    gpg.generate("Azrem Git", "git@example.invalid", pass, azrem_core::openpgp::Profile::Curve25519)
        .unwrap();
    let fp = gpg.keys().unwrap().remove(0).fingerprint;

    // Initialize a real Git repo
    assert!(Command::new("git").current_dir(&repo_dir).arg("init").status().unwrap().success());
    assert!(Command::new("git").current_dir(&repo_dir).args(["config", "user.name", "Azrem Git"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&repo_dir).args(["config", "user.email", "git@example.invalid"]).status().unwrap().success());

    // Configure Git via `azrem-cli git setup --local`
    let setup = Command::new(cli_bin())
        .current_dir(&repo_dir)
        .args([
            "--data-dir", data_dir.to_str().unwrap(),
            "--json",
            "git", "setup", "--local", "--key", &fp,
        ])
        .output()
        .unwrap();
    assert!(setup.status.success(), "{}", String::from_utf8_lossy(&setup.stderr));

    // Verify `git status` command reports key_in_profile: true
    let status_out = Command::new(cli_bin())
        .current_dir(&repo_dir)
        .args(["--data-dir", data_dir.to_str().unwrap(), "--json", "git", "status"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let st: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(st["key_in_profile"], true);

    // Create a signed commit and verify it with `git verify-commit HEAD`
    fs::write(repo_dir.join("hello.txt"), "hello signed git\n").unwrap();
    assert!(Command::new("git").current_dir(&repo_dir).args(["add", "hello.txt"]).status().unwrap().success());
    let commit = Command::new("git")
        .current_dir(&repo_dir)
        .env("AZREM_PASSPHRASE_FILE", &pass_file)
        .args(["commit", "-S", "-m", "Signed commit via azrem-cli"])
        .output()
        .unwrap();
    assert!(commit.status.success(), "commit failed: {}", String::from_utf8_lossy(&commit.stderr));

    let verify = Command::new("git")
        .current_dir(&repo_dir)
        .args(["verify-commit", "HEAD"])
        .output()
        .unwrap();
    assert!(verify.status.success(), "verify-commit failed: {}", String::from_utf8_lossy(&verify.stderr));
}
