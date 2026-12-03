//! Zero-dependency strict RFC 4648 standard Base64 encoder & decoder.
//!
//! Designed for adversarial inputs:
//! - Rejects non-base64 characters, embedded whitespace, malformed padding,
//!   and non-zero trailing pad bits (RFC 4648 §3.5).
//! - Enforces caller-supplied `max_decoded_bytes` before allocating output memory.

const ENCODE_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode arbitrary bytes to standard RFC 4648 Base64 with `=` padding.
pub fn encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let out_len = input.len().div_ceil(3) * 4;
    let mut out = Vec::with_capacity(out_len);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ENCODE_TABLE[((triple >> 18) & 0x3F) as usize]);
        out.push(ENCODE_TABLE[((triple >> 12) & 0x3F) as usize]);
        if chunk.len() > 1 {
            out.push(ENCODE_TABLE[((triple >> 6) & 0x3F) as usize]);
        } else {
            out.push(b'=');
        }
        if chunk.len() > 2 {
            out.push(ENCODE_TABLE[(triple & 0x3F) as usize]);
        } else {
            out.push(b'=');
        }
    }
    // SAFETY: ENCODE_TABLE and '=' are pure ASCII.
    unsafe { String::from_utf8_unchecked(out) }
}

#[inline]
fn decode_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decode standard RFC 4648 Base64, rejecting malformed padding,
/// invalid characters, non-canonical trailing bits, and payloads exceeding
/// `max_decoded_bytes`.
pub fn decode(input: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length (must be a multiple of 4)".into());
    }
    let pad = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    let decoded_len = (bytes.len() / 4)
        .checked_mul(3)
        .and_then(|n| n.checked_sub(pad))
        .ok_or_else(|| "base64 length overflow".to_string())?;
    if decoded_len > max_decoded_bytes {
        return Err(format!(
            "base64 decoded size ({decoded_len} bytes) exceeds limit ({max_decoded_bytes} bytes)"
        ));
    }

    let mut out = Vec::with_capacity(decoded_len);
    let num_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == num_chunks;
        let v0 = decode_val(chunk[0])
            .ok_or_else(|| format!("invalid base64 byte 0x{:02x}", chunk[0]))?;
        let v1 = decode_val(chunk[1])
            .ok_or_else(|| format!("invalid base64 byte 0x{:02x}", chunk[1]))?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("malformed base64 padding".into());
            }
            // Canonical RFC 4648 check: lower 4 bits of v1 must be 0.
            if (v1 & 0x0F) != 0 {
                return Err("non-canonical base64 padding bits".into());
            }
            out.push((v0 << 2) | (v1 >> 4));
            break;
        }
        let v2 = decode_val(chunk[2])
            .ok_or_else(|| format!("invalid base64 byte 0x{:02x}", chunk[2]))?;

        if chunk[3] == b'=' {
            if !is_last {
                return Err("malformed base64 padding".into());
            }
            // Canonical RFC 4648 check: lower 2 bits of v2 must be 0.
            if (v2 & 0x03) != 0 {
                return Err("non-canonical base64 padding bits".into());
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
            break;
        }
        let v3 = decode_val(chunk[3])
            .ok_or_else(|| format!("invalid base64 byte 0x{:02x}", chunk[3]))?;

        out.push((v0 << 2) | (v1 >> 4));
        out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
        out.push(((v2 & 0x03) << 6) | v3);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors_and_adversarial_rejections() {
        for (plain, b64) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (&[0u8, 1, 2, 253, 254, 255], "AAEC/f7/"),
        ] {
            assert_eq!(encode(plain), b64);
            assert_eq!(decode(b64, 1024).unwrap(), plain);
        }
        // Reject malformed inputs
        for bad in [
            "Zg=",      // wrong length
            "====",     // leading padding
            "Zg=a",     // bad second pad
            "Zg==Zg==", // mid-stream padding
            "Zh==",     // non-canonical trailing bits (0x66 vs 0x67)
            "Zm9=",     // non-canonical trailing bits
            "Zm 9v",    // embedded whitespace
            "Zm\n9v",   // embedded newline
            "Zm-_",     // url-safe alphabet rejected in strict standard codec
        ] {
            assert!(decode(bad, 1024).is_err(), "expected error for {bad:?}");
        }
        // Cap enforcement
        assert!(decode("Zm9vYmFy", 5).is_err());
        assert_eq!(decode("Zm9vYmFy", 6).unwrap(), b"foobar");
    }
}
