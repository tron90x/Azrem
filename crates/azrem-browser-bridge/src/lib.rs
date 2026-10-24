//! Browser bridge v1: bounded Native Messaging, no generic Tauri dispatch.
mod framing;
#[cfg(target_os = "linux")]
mod local;
mod policy;
mod protocol;
mod secure_file;
pub use framing::{read_frame, write_frame};
#[cfg(target_os = "linux")]
pub use local::{forward, Endpoint, Server};
pub use policy::{Grant, Policy};
pub use protocol::*;
pub use secure_file::{read_private_json, write_private_json};
pub const API_VERSION: u32 = 1;
pub const HOST_NAME: &str = "app.azrem.browser";
pub const ENDPOINT_FILE: &str = "browser-bridge-endpoint.json";
pub const POLICY_FILE: &str = "browser-bridge.json";
pub const MAX_REQUEST: usize = 64 * 1024;
pub const MAX_RESPONSE: usize = 1024 * 1024 - 4;
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid Native Messaging frame")]
    Frame,
    #[error("message exceeds the bridge limit")]
    TooLarge,
    #[error("invalid bridge configuration")]
    Configuration,
    #[error("bridge file ownership or permissions invalid")]
    Permissions,
    #[error("stale bridge policy revision")]
    Revision,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
pub type Result<T> = std::result::Result<T, Error>;
#[cfg(test)]
mod tests;
