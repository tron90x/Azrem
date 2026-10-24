use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct KeyParameter {
    pub usage: String,
    pub algorithm: String,
    pub bits: Option<u32>,
    pub public_bytes: Option<usize>,
    pub nist_category: Option<u8>,
}

#[derive(Serialize)]
pub struct GenerationProfile {
    pub id: String,
    pub default: bool,
    pub parameters: Vec<KeyParameter>,
}
