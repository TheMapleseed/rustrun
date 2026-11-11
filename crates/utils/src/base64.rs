//! Base64 decode (C `base64_decode` / mailutils-adapted table).

fn b64_input(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Faithful port of C `base64_decode`.
///
/// Returns `(bytes_consumed, bytes_written)`. Non-alphabet bytes other than
/// `=` are skipped (whitespace). Incomplete trailing blocks return early with
/// `consumed` rewound by the partial quartet (C behavior).
#[allow(clippy::result_unit_err)] // C returns int 0/-1; keep unit Err for faithful API
pub fn base64_decode(iptr: &[u8], optr: &mut [u8]) -> Result<(usize, usize), ()> {
    let mut i = 0usize;
    let mut pad = 0usize;
    let mut data = [0u8; 4];
    let mut consumed = 0usize;
    let mut nbytes = 0usize;
    let isize = iptr.len();
    let osize = optr.len();

    while consumed < isize && nbytes + 3 < osize {
        while i < 4 && consumed < isize {
            let c = iptr[consumed];
            consumed += 1;
            if let Some(v) = b64_input(c) {
                if pad > 0 {
                    return Err(());
                }
                data[i] = v;
                i += 1;
            } else if c == b'=' {
                data[i] = 0;
                i += 1;
                pad += 1;
            }
        }

        if i == 4 {
            if pad > 2 {
                return Err(());
            }
            optr[nbytes] = (data[0] << 2) | ((data[1] & 0x30) >> 4);
            optr[nbytes + 1] = ((data[1] & 0xf) << 4) | ((data[2] & 0x3c) >> 2);
            optr[nbytes + 2] = ((data[2] & 0x3) << 6) | data[3];
            nbytes += 3 - pad;
            // C resets `i` but keeps `pad` so trailing alphabet after `=` fails.
            i = 0;
        } else {
            consumed = consumed.saturating_sub(i);
            return Ok((consumed, nbytes));
        }
    }
    Ok((consumed, nbytes))
}

/// Decode a full base64 string (C test `decode_b64` helper).
///
/// Requires the decoder to consume the entire input in one shot with no
/// leftover alphabet after a padded block (rejects `Zg==Zm9v`).
#[allow(clippy::result_unit_err)] // matches C test helper success/failure
pub fn decode_b64(input: &str) -> Result<Vec<u8>, ()> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; bytes.len().saturating_add(4)];
    let (consumed, nbytes) = base64_decode(bytes, &mut buf)?;
    if consumed != bytes.len() {
        return Err(());
    }
    // Trailing garbage after a complete decode is already covered by consumed
    // check; also reject when padding was followed by more alphabet in-stream
    // (handled by pad>0 + alphabet → Err in base64_decode).
    buf.truncate(nbytes);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_vectors() {
        let cases = [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg==", "foob"),
            ("Zm9vYmE=", "fooba"),
            ("Zm9vYmFy", "foobar"),
            ("Zm9v\nYmFy", "foobar"),
        ];
        for (inp, exp) in cases {
            let out = decode_b64(inp).unwrap();
            assert_eq!(out, exp.as_bytes(), "input `{inp}`");
        }
    }

    #[test]
    fn invalid_vectors() {
        for inp in [
            "====", "A===", "Zg===", "Zg=v", "Zg==Zm9v", "Zg======", "Zm9",
        ] {
            assert!(decode_b64(inp).is_err(), "expected fail for `{inp}`");
        }
    }
}
