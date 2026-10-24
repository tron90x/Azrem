use azrem_browser_bridge::{
    self as bridge, Client, Code, Error, Reply, Request, Result, API_VERSION, ENDPOINT_FILE,
    MAX_REQUEST, MAX_RESPONSE,
};
use serde::Deserialize;
use std::{
    io::{self, Write},
    path::PathBuf,
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    kind: String,
    version: u32,
    endpoint_file: PathBuf,
}
fn run() -> Result<()> {
    let mut arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments == ["--version"] {
        println!(
            "azrem-native-host {} API {}",
            env!("CARGO_PKG_VERSION"),
            API_VERSION
        );
        return Ok(());
    }
    let configuration = if arguments.first().is_some_and(|a| a == "--config") {
        if arguments.len() < 3 {
            return Err(Error::Configuration);
        }
        let path = PathBuf::from(arguments.remove(1));
        arguments.remove(0);
        path
    } else {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))
            .ok_or(Error::Configuration)?;
        base.join("azrem/native-messaging.json")
    };
    let client = Client::from_launch(&arguments)?;
    let config: Configuration = bridge::read_private_json(&configuration, 4096)?;
    if config.kind != "azrem-native-host"
        || config.version != 1
        || !config.endpoint_file.is_absolute()
        || config.endpoint_file.file_name().and_then(|s| s.to_str()) != Some(ENDPOINT_FILE)
    {
        return Err(Error::Configuration);
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    loop {
        let request = match bridge::read_frame::<Request>(&mut input, MAX_REQUEST) {
            Ok(Some(request)) => request,
            Ok(None) => break,
            Err(_) => {
                bridge::write_frame(
                    &mut output,
                    &Reply::failure(None, Code::InvalidRequest),
                    MAX_RESPONSE,
                )?;
                break;
            }
        };
        let reply = if let Err(code) = request.validate() {
            Reply::failure(Some(&request), code)
        } else {
            #[cfg(target_os = "linux")]
            {
                bridge::forward(&config.endpoint_file, &client, &request)
                    .unwrap_or_else(|_| Reply::failure(Some(&request), Code::BridgeUnavailable))
            }
            #[cfg(not(target_os = "linux"))]
            {
                Reply::failure(Some(&request), Code::BridgeUnavailable)
            }
        };
        bridge::write_frame(&mut output, &reply, MAX_RESPONSE)?;
    }
    output.flush()?;
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("azrem-native-host: configuration, launch or transport error");
        std::process::exit(2);
    }
}
