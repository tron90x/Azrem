use azrem_core::{
    openpgp::{Gpg, Options as PgpOptions, SignatureMode},
    pq, Error, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    env,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};
use zeroize::Zeroizing;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Deserialize, Serialize)]
struct ProfileEntry {
    id: String,
    name: String,
    directory: Option<PathBuf>,
}

#[derive(Deserialize)]
struct ProfileCatalog {
    last_active: String,
    profiles: Vec<ProfileEntry>,
}

struct GlobalOpts {
    data_dir: Option<PathBuf>,
    profile: Option<String>,
    json: bool,
}

fn default_data_dir() -> Result<PathBuf> {
    if let Some(dir) = env::var_os("AZREM_DATA_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("azrem"));
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home).join(".local/share/azrem"));
    }
    Err(Error::Invalid(
        "cannot determine Azrem data directory; pass --data-dir or set AZREM_DATA_DIR".into(),
    ))
}

fn load_catalog(base: &Path) -> Result<ProfileCatalog> {
    let path = base.join("profiles.json");
    if !path.exists() {
        return Ok(ProfileCatalog {
            last_active: "default".into(),
            profiles: vec![ProfileEntry {
                id: "default".into(),
                name: "Default".into(),
                directory: None,
            }],
        });
    }
    let bytes = azrem_core::read_limited(&path, 1024 * 1024)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn profile_root(base: &Path, entry: &ProfileEntry) -> PathBuf {
    if let Some(dir) = &entry.directory {
        return dir.clone();
    }
    if entry.id == "default" {
        base.to_path_buf()
    } else {
        base.join("profiles").join(&entry.id)
    }
}

fn resolve_profile(opts: &GlobalOpts) -> Result<(PathBuf, ProfileEntry, PathBuf)> {
    let base = match &opts.data_dir {
        Some(dir) => dir.clone(),
        None => default_data_dir()?,
    };
    let catalog = load_catalog(&base)?;
    let selector = opts.profile.as_deref().unwrap_or(&catalog.last_active);
    let entry = catalog
        .profiles
        .iter()
        .find(|p| p.id == selector || p.name.eq_ignore_ascii_case(selector))
        .cloned()
        .ok_or_else(|| Error::Invalid(format!("profile not found: {selector}")))?;
    let root = profile_root(&base, &entry);
    Ok((base, entry, root))
}

fn load_pq_public(profile_dir: &Path, selector: &str) -> Result<pq::PublicIdentity> {
    let needle = selector.trim().to_ascii_uppercase();
    let pq_dir = profile_dir.join("pq");
    if !pq_dir.is_dir() {
        return Err(Error::Invalid("PQ keyring directory does not exist".into()));
    }
    let mut matches = Vec::new();
    for entry in fs::read_dir(&pq_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("azpub") {
            continue;
        }
        let text = fs::read_to_string(&path)?;
        let public: pq::PublicIdentity = pq::parse(&text)?;
        if public.fingerprint.to_ascii_uppercase() == needle
            || public.fingerprint.to_ascii_uppercase().starts_with(&needle)
            || public.label.eq_ignore_ascii_case(selector.trim())
        {
            matches.push(public);
        }
    }
    match matches.len() {
        0 => Err(Error::Invalid(format!("PQ public key not found: {selector}"))),
        1 => Ok(matches.remove(0)),
        _ => Err(Error::Invalid(format!(
            "ambiguous PQ key selector '{selector}'; use full fingerprint"
        ))),
    }
}

fn load_pq_identity(
    profile_dir: &Path,
    selector: &str,
    passphrase: &str,
) -> Result<pq::Identity> {
    let public = load_pq_public(profile_dir, selector)?;
    let key_path = profile_dir
        .join("pq")
        .join(format!("{}.azkey", public.fingerprint));
    if !key_path.exists() {
        return Err(Error::Invalid(format!(
            "PQ private key not found for {}",
            public.fingerprint
        )));
    }
    let text = fs::read_to_string(&key_path)?;
    pq::unlock(&text, passphrase)
}

fn list_pq_keys(profile_dir: &Path) -> Result<Vec<serde_json::Value>> {
    let pq_dir = profile_dir.join("pq");
    if !pq_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&pq_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("azpub") {
            continue;
        }
        let text = fs::read_to_string(&path)?;
        let public: pq::PublicIdentity = pq::parse(&text)?;
        let has_secret = pq_dir.join(format!("{}.azkey", public.fingerprint)).exists();
        out.push(json!({
            "mode": "pq",
            "fingerprint": public.fingerprint,
            "label": public.label,
            "secret": has_secret,
            "profile": public.suite,
        }));
    }
    Ok(out)
}

fn read_input(path: Option<&Path>) -> Result<Vec<u8>> {
    match path {
        Some(p) => azrem_core::read_limited(p, azrem_core::MAX_DOCUMENT),
        None => {
            let mut buf = Vec::new();
            io::stdin()
                .take((azrem_core::MAX_DOCUMENT + 1) as u64)
                .read_to_end(&mut buf)?;
            if buf.len() > azrem_core::MAX_DOCUMENT {
                return Err(Error::TooLarge);
            }
            Ok(buf)
        }
    }
}

fn write_output(path: Option<&Path>, bytes: &[u8]) -> Result<()> {
    match path {
        Some(p) => {
            let mut f = File::create(p)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            Ok(())
        }
        None => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(bytes)?;
            stdout.flush()?;
            Ok(())
        }
    }
}

fn read_passphrase(env_var: Option<&str>, file_path: Option<&Path>) -> Result<Option<Zeroizing<String>>> {
    if let Some(path) = file_path {
        let raw = fs::read_to_string(path)?;
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
        return Ok(Some(Zeroizing::new(trimmed)));
    }
    let var_name = env_var.unwrap_or("AZREM_PASSPHRASE");
    if let Ok(val) = env::var(var_name) {
        if !val.is_empty() {
            return Ok(Some(Zeroizing::new(val)));
        }
    }
    Ok(None)
}

fn print_help() {
    println!(
        "azrem-cli {VERSION} — Azrem CLI & Git signing integration\n\
         \n\
         USAGE:\n\
           azrem-cli [GLOBAL OPTIONS] <COMMAND> [ARGS]\n\
         \n\
         GLOBAL OPTIONS:\n\
           --data-dir <PATH>      Azrem data directory (default: $AZREM_DATA_DIR or ~/.local/share/azrem)\n\
           --profile <ID|NAME>    Profile ID or name (default: active profile)\n\
           --json                 Output structured JSON where applicable\n\
           -V, --version          Print version\n\
           -h, --help             Print this help\n\
         \n\
         COMMANDS:\n\
           profiles               List Azrem profiles\n\
           keys [--openpgp|--pq]  List keys in the selected profile\n\
           pq <subcommand>        Post-Quantum (AZREM PQ v2) operations:\n\
             encrypt -r <FP>... [-i <IN>] [-o <OUT>] [--stream]\n\
             decrypt -k <FP> [-i <IN>] [-o <OUT>] [--stream] [--passphrase-env VAR | --passphrase-file FILE]\n\
             sign    -k <FP> [-i <IN>] [-o <OUT>] [--passphrase-env VAR | --passphrase-file FILE]\n\
             verify  -k <FP> -s <SIG_FILE> [-i <IN>]\n\
           pgp <subcommand>       OpenPGP operations using the profile's isolated keyring:\n\
             encrypt -r <FP>... [-i <IN>] [-o <OUT>]\n\
             decrypt [-i <IN>] [-o <OUT>] [--passphrase-env VAR | --passphrase-file FILE]\n\
             sign    -k <FP> [-i <IN>] [-o <OUT>] [--passphrase-env VAR | --passphrase-file FILE]\n\
             verify  -s <SIG_FILE> [-i <IN>]\n\
           git setup [--global|--local] [--key <FP>]   Configure Git to sign commits/tags with Azrem\n\
           git status                                  Show Git signing configuration & key status\n\
           git-gpg [GPG_ARGS...]                       Drop-in gpg.program wrapper for Git"
    );
}

fn run_git_gpg(profile_dir: &Path, gpg_args: &[String]) -> Result<i32> {
    let gnupg_home = profile_dir.join("gnupg");
    if !gnupg_home.is_dir() {
        return Err(Error::Invalid(format!(
            "Azrem OpenPGP keyring not found at {}",
            gnupg_home.display()
        )));
    }
    let mut cmd = Command::new("gpg");
    cmd.env("GNUPGHOME", &gnupg_home);
    if let Some(pass_file) = env::var_os("AZREM_PASSPHRASE_FILE").filter(|v| !v.is_empty()) {
        cmd.arg("--pinentry-mode")
            .arg("loopback")
            .arg("--passphrase-file")
            .arg(pass_file);
    }
    let status = cmd.args(gpg_args).status()?;
    Ok(status.code().unwrap_or(1))
}

fn run_git_setup(
    base: &Path,
    entry: &ProfileEntry,
    profile_dir: &Path,
    args: &[String],
    json_out: bool,
) -> Result<()> {
    let mut scope = "--local";
    let mut key_fp: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--global" => scope = "--global",
            "--local" => scope = "--local",
            "--key" | "-k" => {
                i += 1;
                key_fp = Some(
                    args.get(i)
                        .ok_or_else(|| Error::Invalid("--key requires a fingerprint".into()))?
                        .clone(),
                );
            }
            other => return Err(Error::Invalid(format!("unknown git setup flag: {other}"))),
        }
        i += 1;
    }

    let gpg = Gpg::new(profile_dir.join("gnupg"))?;
    let keys = gpg.keys()?;
    let chosen_key = match key_fp {
        Some(fp) => {
            let upper = fp.to_ascii_uppercase();
            keys.iter()
                .find(|k| k.secret && k.sign && (k.fingerprint == upper || k.fingerprint.ends_with(&upper)))
                .ok_or_else(|| {
                    Error::Invalid(format!(
                        "signing private key not found in profile '{}': {fp}",
                        entry.name
                    ))
                })?
                .fingerprint
                .clone()
        }
        None => keys
            .iter()
            .find(|k| k.secret && k.sign)
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "no OpenPGP private signing key found in profile '{}'",
                    entry.name
                ))
            })?
            .fingerprint
            .clone(),
    };

    let bin_dir = base.join("bin");
    azrem_core::private_directory(&bin_dir)?;
    let wrapper_path = bin_dir.join("azrem-git-gpg");
    let exe = env::current_exe()?;
    let script = format!(
        "#!/bin/sh\nexec \"{}\" --data-dir \"{}\" --profile \"{}\" git-gpg \"$@\"\n",
        exe.display(),
        base.display(),
        entry.id
    );
    fs::write(&wrapper_path, script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o700))?;
    }

    let configs = [
        ("gpg.format", "openpgp"),
        ("gpg.program", wrapper_path.to_str().unwrap_or("")),
        ("user.signingkey", &chosen_key),
        ("commit.gpgsign", "true"),
        ("tag.gpgsign", "true"),
    ];
    for (k, v) in configs {
        let status = Command::new("git").args(["config", scope, k, v]).status()?;
        if !status.success() {
            return Err(Error::Invalid(format!(
                "git config {scope} {k} failed (are you inside a git repository for --local?)"
            )));
        }
    }

    if json_out {
        println!(
            "{}",
            json!({
                "scope": scope,
                "profile": entry.id,
                "signing_key": chosen_key,
                "wrapper": wrapper_path,
            })
        );
    } else {
        println!("Git configured ({scope}) to sign commits and tags with Azrem:");
        println!("  Profile:     {} ({})", entry.name, entry.id);
        println!("  Signing key: {chosen_key}");
        println!("  gpg.program: {}", wrapper_path.display());
    }
    Ok(())
}

fn run_git_status(entry: &ProfileEntry, profile_dir: &Path, json_out: bool) -> Result<()> {
    let git_get = |key: &str| -> String {
        Command::new("git")
            .args(["config", "--get", key])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };
    let program = git_get("gpg.program");
    let signing_key = git_get("user.signingkey");
    let commit_sign = git_get("commit.gpgsign");
    let tag_sign = git_get("tag.gpgsign");

    let key_in_profile = if !signing_key.is_empty() && profile_dir.join("gnupg").is_dir() {
        Gpg::new(profile_dir.join("gnupg"))
            .and_then(|g| g.keys())
            .map(|keys| {
                keys.iter()
                    .any(|k| k.secret && k.sign && k.fingerprint.eq_ignore_ascii_case(&signing_key))
            })
            .unwrap_or(false)
    } else {
        false
    };

    if json_out {
        println!(
            "{}",
            json!({
                "profile": entry.id,
                "gpg_program": program,
                "signing_key": signing_key,
                "commit_gpgsign": commit_sign,
                "tag_gpgsign": tag_sign,
                "key_in_profile": key_in_profile,
            })
        );
    } else {
        println!("Azrem Git signing status (profile: {}):", entry.name);
        println!("  gpg.program:     {}", if program.is_empty() { "(unset)" } else { &program });
        println!("  user.signingkey: {}", if signing_key.is_empty() { "(unset)" } else { &signing_key });
        println!("  commit.gpgsign:  {}", if commit_sign.is_empty() { "(unset)" } else { &commit_sign });
        println!("  tag.gpgsign:     {}", if tag_sign.is_empty() { "(unset)" } else { &tag_sign });
        println!("  Key in profile:  {}", if key_in_profile { "yes" } else { "no" });
    }
    Ok(())
}

fn run_pq(profile_dir: &Path, args: &[String], json_out: bool) -> Result<i32> {
    let sub = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| Error::Invalid("pq requires a subcommand: encrypt, decrypt, sign, verify".into()))?;
    let mut recipients: Vec<String> = Vec::new();
    let mut key: Option<String> = None;
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut sig_file: Option<PathBuf> = None;
    let mut pass_env: Option<String> = None;
    let mut pass_file: Option<PathBuf> = None;
    let mut stream = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-r" | "--recipient" => {
                i += 1;
                recipients.push(args.get(i).ok_or_else(|| Error::Invalid("-r requires a fingerprint".into()))?.clone());
            }
            "-k" | "--key" => {
                i += 1;
                key = Some(args.get(i).ok_or_else(|| Error::Invalid("-k requires a fingerprint".into()))?.clone());
            }
            "-i" | "--input" => {
                i += 1;
                input = Some(PathBuf::from(args.get(i).ok_or_else(|| Error::Invalid("-i requires a path".into()))?));
            }
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or_else(|| Error::Invalid("-o requires a path".into()))?));
            }
            "-s" | "--signature" => {
                i += 1;
                sig_file = Some(PathBuf::from(args.get(i).ok_or_else(|| Error::Invalid("-s requires a path".into()))?));
            }
            "--passphrase-env" => {
                i += 1;
                pass_env = Some(args.get(i).ok_or_else(|| Error::Invalid("--passphrase-env requires a variable name".into()))?.clone());
            }
            "--passphrase-file" => {
                i += 1;
                pass_file = Some(PathBuf::from(args.get(i).ok_or_else(|| Error::Invalid("--passphrase-file requires a path".into()))?));
            }
            "--stream" => stream = true,
            other => return Err(Error::Invalid(format!("unknown pq option: {other}"))),
        }
        i += 1;
    }

    match sub {
        "encrypt" => {
            if recipients.is_empty() {
                return Err(Error::Invalid("pq encrypt requires at least one -r <FINGERPRINT>".into()));
            }
            let pubs: Vec<pq::PublicIdentity> = recipients
                .iter()
                .map(|r| load_pq_public(profile_dir, r))
                .collect::<Result<Vec<_>>>()?;
            let refs: Vec<&pq::PublicIdentity> = pubs.iter().collect();
            if stream {
                let src = input.as_deref().ok_or_else(|| Error::Invalid("--stream requires -i <IN>".into()))?;
                let dst = output.as_deref().ok_or_else(|| Error::Invalid("--stream requires -o <OUT>".into()))?;
                let ctrl = azrem_core::files::Control::default();
                pq::encrypt_file_stream(&refs, src, dst, &ctrl, |_| {})?;
                if json_out {
                    println!("{}", json!({ "status": "ok", "output": dst, "recipients": pubs.len() }));
                }
            } else {
                let data = read_input(input.as_deref())?;
                let ciphertext = pq::encrypt_many(&refs, &data)?;
                write_output(output.as_deref(), ciphertext.as_bytes())?;
            }
            Ok(0)
        }
        "decrypt" => {
            let selector = key.as_deref().ok_or_else(|| Error::Invalid("pq decrypt requires -k <FINGERPRINT>".into()))?;
            let pass = read_passphrase(pass_env.as_deref(), pass_file.as_deref())?
                .ok_or_else(|| Error::Invalid("passphrase required via AZREM_PASSPHRASE, --passphrase-env, or --passphrase-file".into()))?;
            let identity = load_pq_identity(profile_dir, selector, &pass)?;
            if stream {
                let src = input.as_deref().ok_or_else(|| Error::Invalid("--stream requires -i <IN>".into()))?;
                let dst = output.as_deref().ok_or_else(|| Error::Invalid("--stream requires -o <OUT>".into()))?;
                let ctrl = azrem_core::files::Control::default();
                pq::decrypt_file_stream(&identity, src, dst, &ctrl, |_| {})?;
                if json_out {
                    println!("{}", json!({ "status": "ok", "output": dst }));
                }
            } else {
                let raw = read_input(input.as_deref())?;
                let text = String::from_utf8(raw).map_err(|_| Error::Invalid("ciphertext must be UTF-8".into()))?;
                let plain = pq::decrypt(&identity, &text)?;
                write_output(output.as_deref(), &plain)?;
            }
            Ok(0)
        }
        "sign" => {
            let selector = key.as_deref().ok_or_else(|| Error::Invalid("pq sign requires -k <FINGERPRINT>".into()))?;
            let pass = read_passphrase(pass_env.as_deref(), pass_file.as_deref())?
                .ok_or_else(|| Error::Invalid("passphrase required via AZREM_PASSPHRASE, --passphrase-env, or --passphrase-file".into()))?;
            let identity = load_pq_identity(profile_dir, selector, &pass)?;
            let data = read_input(input.as_deref())?;
            let sig = pq::sign(&identity, &data)?;
            write_output(output.as_deref(), sig.as_bytes())?;
            Ok(0)
        }
        "verify" => {
            let selector = key.as_deref().ok_or_else(|| Error::Invalid("pq verify requires -k <FINGERPRINT>".into()))?;
            let sig_path = sig_file.as_deref().ok_or_else(|| Error::Invalid("pq verify requires -s <SIG_FILE>".into()))?;
            let public = load_pq_public(profile_dir, selector)?;
            let data = read_input(input.as_deref())?;
            let sig_text = fs::read_to_string(sig_path)?;
            match pq::verify(&public, &data, &sig_text) {
                Ok(()) => {
                    if json_out {
                        println!("{}", json!({ "valid": true, "fingerprint": public.fingerprint }));
                    } else {
                        println!("Valid PQ signature from {} ({})", public.label, public.fingerprint);
                    }
                    Ok(0)
                }
                Err(err) => {
                    if json_out {
                        println!("{}", json!({ "valid": false, "error": err.to_string() }));
                    } else {
                        eprintln!("Invalid PQ signature: {err}");
                    }
                    Ok(1)
                }
            }
        }
        other => Err(Error::Invalid(format!("unknown pq subcommand: {other}"))),
    }
}

fn run_pgp(profile_dir: &Path, args: &[String], json_out: bool) -> Result<i32> {
    let sub = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| Error::Invalid("pgp requires a subcommand: encrypt, decrypt, sign, verify".into()))?;
    let mut recipients: Vec<String> = Vec::new();
    let mut key: Option<String> = None;
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut sig_file: Option<PathBuf> = None;
    let mut pass_env: Option<String> = None;
    let mut pass_file: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-r" | "--recipient" => {
                i += 1;
                recipients.push(args.get(i).ok_or_else(|| Error::Invalid("-r requires a fingerprint".into()))?.clone());
            }
            "-k" | "--key" => {
                i += 1;
                key = Some(args.get(i).ok_or_else(|| Error::Invalid("-k requires a fingerprint".into()))?.clone());
            }
            "-i" | "--input" => {
                i += 1;
                input = Some(PathBuf::from(args.get(i).ok_or_else(|| Error::Invalid("-i requires a path".into()))?));
            }
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or_else(|| Error::Invalid("-o requires a path".into()))?));
            }
            "-s" | "--signature" => {
                i += 1;
                sig_file = Some(PathBuf::from(args.get(i).ok_or_else(|| Error::Invalid("-s requires a path".into()))?));
            }
            "--passphrase-env" => {
                i += 1;
                pass_env = Some(args.get(i).ok_or_else(|| Error::Invalid("--passphrase-env requires a variable name".into()))?.clone());
            }
            "--passphrase-file" => {
                i += 1;
                pass_file = Some(PathBuf::from(args.get(i).ok_or_else(|| Error::Invalid("--passphrase-file requires a path".into()))?));
            }
            other => return Err(Error::Invalid(format!("unknown pgp option: {other}"))),
        }
        i += 1;
    }

    let gpg = Gpg::new(profile_dir.join("gnupg"))?;
    let pass = read_passphrase(pass_env.as_deref(), pass_file.as_deref())?;
    let pass_ref = pass.as_deref().map(String::as_str);

    match sub {
        "encrypt" => {
            if recipients.is_empty() {
                return Err(Error::Invalid("pgp encrypt requires at least one -r <FINGERPRINT>".into()));
            }
            let data = read_input(input.as_deref())?;
            let out = gpg.encrypt_with_options(
                &recipients,
                &data,
                None,
                PgpOptions { armor: true, signature_mode: SignatureMode::Detached },
                None,
            )?;
            write_output(output.as_deref(), &out)?;
            Ok(0)
        }
        "decrypt" => {
            let data = read_input(input.as_deref())?;
            let plain = gpg.decrypt_with_password(&data, pass_ref)?;
            write_output(output.as_deref(), &plain)?;
            Ok(0)
        }
        "sign" => {
            let fp = key.as_deref().ok_or_else(|| Error::Invalid("pgp sign requires -k <FINGERPRINT>".into()))?;
            let data = read_input(input.as_deref())?;
            let sig = gpg.sign_with_options(
                fp,
                &data,
                PgpOptions { armor: true, signature_mode: SignatureMode::Detached },
                pass_ref,
            )?;
            write_output(output.as_deref(), &sig)?;
            Ok(0)
        }
        "verify" => {
            let sig_path = sig_file.as_deref().ok_or_else(|| Error::Invalid("pgp verify requires -s <SIG_FILE>".into()))?;
            let data = read_input(input.as_deref())?;
            let sig = azrem_core::read_limited(sig_path, azrem_core::MAX_DOCUMENT)?;
            match gpg.verify(&data, &sig) {
                Ok(fp) => {
                    if json_out {
                        println!("{}", json!({ "valid": true, "fingerprint": fp }));
                    } else {
                        println!("Valid OpenPGP signature. Fingerprint: {fp}");
                    }
                    Ok(0)
                }
                Err(err) => {
                    if json_out {
                        println!("{}", json!({ "valid": false, "error": err.to_string() }));
                    } else {
                        eprintln!("Invalid OpenPGP signature: {err}");
                    }
                    Ok(1)
                }
            }
        }
        other => Err(Error::Invalid(format!("unknown pgp subcommand: {other}"))),
    }
}

fn dispatch() -> Result<i32> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let mut opts = GlobalOpts {
        data_dir: None,
        profile: None,
        json: false,
    };
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(0);
            }
            "-V" | "--version" => {
                println!("azrem-cli {VERSION}");
                return Ok(0);
            }
            "--json" => {
                opts.json = true;
                i += 1;
            }
            "--data-dir" => {
                i += 1;
                opts.data_dir = Some(PathBuf::from(
                    raw_args
                        .get(i)
                        .ok_or_else(|| Error::Invalid("--data-dir requires a path".into()))?,
                ));
                i += 1;
            }
            "--profile" => {
                i += 1;
                opts.profile = Some(
                    raw_args
                        .get(i)
                        .ok_or_else(|| Error::Invalid("--profile requires an ID or name".into()))?
                        .clone(),
                );
                i += 1;
            }
            _ => break,
        }
    }

    if i >= raw_args.len() {
        print_help();
        return Ok(0);
    }

    let cmd = raw_args[i].as_str();
    let rest = &raw_args[i + 1..];
    let (base, entry, profile_dir) = resolve_profile(&opts)?;

    match cmd {
        "profiles" => {
            let catalog = load_catalog(&base)?;
            if opts.json {
                let list: Vec<_> = catalog
                    .profiles
                    .iter()
                    .map(|p| {
                        json!({
                            "id": p.id,
                            "name": p.name,
                            "active": p.id == catalog.last_active,
                            "directory": profile_root(&base, p),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                for p in &catalog.profiles {
                    let mark = if p.id == catalog.last_active { "*" } else { " " };
                    println!("{mark} {:<16} {:<20} {}", p.id, p.name, profile_root(&base, p).display());
                }
            }
            Ok(0)
        }
        "keys" => {
            let only_pq = rest.iter().any(|a| a == "--pq");
            let only_pgp = rest.iter().any(|a| a == "--openpgp");
            let mut list = Vec::new();
            if !only_pq && profile_dir.join("gnupg").is_dir() {
                let gpg = Gpg::new(profile_dir.join("gnupg"))?;
                for k in gpg.keys()? {
                    list.push(json!({
                        "mode": "openpgp",
                        "fingerprint": k.fingerprint,
                        "label": k.label,
                        "secret": k.secret,
                        "sign": k.sign,
                        "encrypt": k.encrypt,
                    }));
                }
            }
            if !only_pgp {
                list.extend(list_pq_keys(&profile_dir)?);
            }
            if opts.json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("No keys found in profile '{}'.", entry.name);
            } else {
                for item in &list {
                    println!(
                        "[{}] {} {} ({})",
                        item["mode"].as_str().unwrap_or(""),
                        if item["secret"].as_bool().unwrap_or(false) { "sec" } else { "pub" },
                        item["fingerprint"].as_str().unwrap_or(""),
                        item["label"].as_str().unwrap_or(""),
                    );
                }
            }
            Ok(0)
        }
        "pq" => run_pq(&profile_dir, rest, opts.json),
        "pgp" => run_pgp(&profile_dir, rest, opts.json),
        "git-gpg" => run_git_gpg(&profile_dir, rest),
        "git" => match rest.first().map(String::as_str) {
            Some("setup") => {
                run_git_setup(&base, &entry, &profile_dir, &rest[1..], opts.json)?;
                Ok(0)
            }
            Some("status") => {
                run_git_status(&entry, &profile_dir, opts.json)?;
                Ok(0)
            }
            _ => Err(Error::Invalid("git requires a subcommand: setup or status".into())),
        },
        other => Err(Error::Invalid(format!("unknown command: {other}; use --help"))),
    }
}

fn main() -> ExitCode {
    match dispatch() {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("azrem-cli: {err}");
            ExitCode::from(1)
        }
    }
}
