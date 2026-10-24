use crate::{Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};

fn invalid() -> Error {
    Error::Invalid("invalid or unsupported revocation certificate".into())
}

fn size(data: &[u8], cursor: &mut usize, count: usize) -> Result<usize> {
    let bytes = data
        .get(*cursor..cursor.checked_add(count).ok_or_else(invalid)?)
        .ok_or_else(invalid)?;
    *cursor += count;
    Ok(bytes
        .iter()
        .fold(0usize, |value, byte| (value << 8) | *byte as usize))
}

fn length(data: &[u8], cursor: &mut usize) -> Result<usize> {
    let first = size(data, cursor, 1)?;
    match first {
        0..=191 => Ok(first),
        192..=223 => Ok(((first - 192) << 8) + size(data, cursor, 1)? + 192),
        255 => size(data, cursor, 4),
        _ => Err(invalid()), // Partial packets aren't used for generated key revocations.
    }
}

pub(super) fn packets(data: &[u8]) -> Result<Vec<(u8, &[u8])>> {
    let mut result = Vec::new();
    let mut cursor = 0;
    while cursor < data.len() {
        let header = size(data, &mut cursor, 1)? as u8;
        if header & 0x80 == 0 {
            return Err(invalid());
        }
        let (tag, len) = if header & 0x40 != 0 {
            (header & 0x3f, length(data, &mut cursor)?)
        } else {
            let len = match header & 3 {
                0 => size(data, &mut cursor, 1)?,
                1 => size(data, &mut cursor, 2)?,
                2 => size(data, &mut cursor, 4)?,
                _ => data.len() - cursor,
            };
            ((header >> 2) & 15, len)
        };
        let end = cursor.checked_add(len).ok_or_else(invalid)?;
        result.push((tag, data.get(cursor..end).ok_or_else(invalid)?));
        cursor = end;
    }
    Ok(result)
}

pub(super) fn primary_version(data: &[u8]) -> Option<u8> {
    packets(data)
        .ok()?
        .iter()
        .find(|(tag, _)| *tag == 6)?
        .1
        .first()
        .copied()
        .filter(|v| matches!(v, 4..=6))
}

// Accept a bare binary signature or a GnuPG .rev/armored block. Only hashed
// issuer fingerprints are used; short/unhashed key IDs are insufficient.
pub(super) fn validate_revocation(data: &[u8], expected: &str) -> Result<Vec<u8>> {
    let binary = if let Ok(text) = std::str::from_utf8(data) {
        if let Some(start) = text.find("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
            let text = &text[start..];
            let end = text
                .find("-----END PGP PUBLIC KEY BLOCK-----")
                .ok_or_else(invalid)?;
            let mut body = String::new();
            let mut started = false;
            for line in text[..end].lines().skip(1) {
                let line = line.trim();
                if line.is_empty() {
                    started = true;
                    continue;
                }
                if !started && line.contains(':') {
                    continue;
                }
                if line.starts_with('=') {
                    continue;
                }
                started = true;
                body.push_str(line);
            }
            STANDARD.decode(body).map_err(|_| invalid())?
        } else {
            data.to_vec()
        }
    } else {
        data.to_vec()
    };
    let records = packets(&binary)?;
    if records.is_empty() {
        return Err(invalid());
    }
    for (tag, body) in records {
        if tag != 2 || body.get(1) != Some(&0x20) {
            return Err(invalid());
        }
        let version = *body.first().ok_or_else(invalid)?;
        let mut cursor = 4;
        let len = match version {
            4 => size(body, &mut cursor, 2)?,
            6 => size(body, &mut cursor, 4)?,
            _ => return Err(invalid()),
        };
        let hashed = body
            .get(cursor..cursor.checked_add(len).ok_or_else(invalid)?)
            .ok_or_else(invalid)?;
        let mut position = 0;
        let mut found = false;
        while position < hashed.len() {
            let len = length(hashed, &mut position)?;
            let end = position.checked_add(len).ok_or_else(invalid)?;
            let packet = hashed.get(position..end).ok_or_else(invalid)?;
            if packet.first().is_some_and(|tag| tag & 0x7f == 33) {
                let fingerprint = packet
                    .get(2..)
                    .ok_or_else(invalid)?
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<String>();
                if !fingerprint.eq_ignore_ascii_case(expected) {
                    return Err(Error::Invalid(
                        "revocation certificate belongs to another primary key".into(),
                    ));
                }
                found = true;
            }
            position = end;
        }
        if !found {
            return Err(Error::Invalid(
                "revocation certificate has no hashed issuer fingerprint".into(),
            ));
        }
    }
    Ok(binary)
}
