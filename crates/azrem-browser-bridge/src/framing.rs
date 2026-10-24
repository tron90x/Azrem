use crate::{Error, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::io::{Read, Write};
pub fn read_frame<T: DeserializeOwned>(
    reader: &mut impl Read,
    maximum: usize,
) -> Result<Option<T>> {
    let mut header = [0u8; 4];
    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    reader
        .read_exact(&mut header[1..])
        .map_err(|_| Error::Frame)?;
    let size = u32::from_ne_bytes(header) as usize;
    if size == 0 {
        return Err(Error::Frame);
    }
    if size > maximum {
        return Err(Error::TooLarge);
    }
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes).map_err(|_| Error::Frame)?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}
pub fn write_frame<T: Serialize>(
    writer: &mut impl Write,
    message: &T,
    maximum: usize,
) -> Result<()> {
    let bytes = serde_json::to_vec(message)?;
    if bytes.is_empty() || bytes.len() > maximum || bytes.len() > u32::MAX as usize {
        return Err(Error::TooLarge);
    }
    writer.write_all(&(bytes.len() as u32).to_ne_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}
