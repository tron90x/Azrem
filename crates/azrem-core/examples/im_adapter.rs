//! Minimal process adapter around the existing, vector-tested IM v3 codec.
use azrem_core::{im, Error, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::io::Read;
fn main() -> Result<()> {
    let mut bytes = String::new();
    std::io::stdin().take(65537).read_to_string(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(Error::TooLarge);
    }
    let value: serde_json::Value = serde_json::from_str(&bytes)?;
    let result = match value["operation"].as_str() {
        Some("encode") => {
            let payload = B64
                .decode(
                    value["payload_base64"]
                        .as_str()
                        .ok_or_else(|| Error::Invalid("missing payload".into()))?,
                )
                .map_err(|_| Error::Invalid("invalid base64".into()))?;
            serde_json::json!({"token":im::encode(&payload,"")?})
        }
        Some("decode") => {
            serde_json::json!({"payload_base64":B64.encode(&*im::decode(value["token"].as_str().ok_or_else(||Error::Invalid("missing token".into()))?,"")?)})
        }
        _ => return Err(Error::Invalid("invalid transport operation".into())),
    };
    println!("{result}");
    Ok(())
}
