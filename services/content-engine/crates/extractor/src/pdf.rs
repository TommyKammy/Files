use crate::{check_cancelled, read_bounded, ExtractError, ExtractLimits};
use flate2::read::ZlibDecoder;
use std::io::Cursor;
use std::sync::atomic::AtomicBool;

fn find_subslice(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start >= haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|pos| start + pos)
}

fn decode_pdf_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        let mut i = 2;
        while i + 1 < bytes.len() {
            units.push(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
            i += 2;
        }
        return String::from_utf16_lossy(&units);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

fn parse_pdf_literal_string(data: &[u8], start: usize) -> (String, usize) {
    let mut out = Vec::new();
    let mut i = start + 1;
    let mut depth = 1usize;

    while i < data.len() {
        let b = data[i];
        if b == b'\\' {
            i += 1;
            if i >= data.len() {
                break;
            }
            match data[i] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'(' => out.push(b'('),
                b')' => out.push(b')'),
                b'\\' => out.push(b'\\'),
                b'\r' => {
                    if i + 1 < data.len() && data[i + 1] == b'\n' {
                        i += 1;
                    }
                }
                b'\n' => {}
                c if (b'0'..=b'7').contains(&c) => {
                    let mut oct = (c - b'0') as u16;
                    for _ in 0..2 {
                        if i + 1 < data.len() && (b'0'..=b'7').contains(&data[i + 1]) {
                            i += 1;
                            oct = oct * 8 + (data[i] - b'0') as u16;
                        } else {
                            break;
                        }
                    }
                    out.push((oct & 0xff) as u8);
                }
                other => out.push(other),
            }
            i += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
            out.push(b);
            i += 1;
        } else if b == b')' {
            depth -= 1;
            i += 1;
            if depth == 0 {
                break;
            }
            out.push(b);
        } else {
            out.push(b);
            i += 1;
        }
    }

    (decode_pdf_bytes(&out), i)
}

fn parse_pdf_hex_string(data: &[u8], start: usize) -> (String, usize) {
    let mut nibbles = Vec::new();
    let mut i = start + 1;

    while i < data.len() {
        let b = data[i];
        i += 1;
        if b == b'>' {
            break;
        }
        if let Some(val) = match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        } {
            nibbles.push(val);
        }
    }

    if nibbles.len() % 2 == 1 {
        nibbles.push(0);
    }

    let mut raw = Vec::with_capacity(nibbles.len() / 2);
    for pair in nibbles.chunks_exact(2) {
        raw.push((pair[0] << 4) | pair[1]);
    }
    (decode_pdf_bytes(&raw), i)
}

fn extract_text_operators(
    stream_bytes: &[u8],
    out: &mut String,
    cancel: Option<&AtomicBool>,
) -> Result<(), ExtractError> {
    let mut pos = 0usize;
    while let Some(bt) = find_subslice(stream_bytes, b"BT", pos) {
        check_cancelled(cancel)?;
        let before_ok = bt == 0 || stream_bytes[bt - 1].is_ascii_whitespace();
        let after_ok = bt + 2 >= stream_bytes.len() || stream_bytes[bt + 2].is_ascii_whitespace();
        if !before_ok || !after_ok {
            pos = bt + 2;
            continue;
        }

        let Some(et) = find_subslice(stream_bytes, b"ET", bt + 2) else {
            break;
        };
        let block = &stream_bytes[bt + 2..et];
        let mut i = 0usize;
        let mut pending_strings: Vec<String> = Vec::new();

        while i < block.len() {
            let b = block[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if b == b'%' {
                while i < block.len() && block[i] != b'\n' && block[i] != b'\r' {
                    i += 1;
                }
                continue;
            }
            if b == b'(' {
                let (s, next) = parse_pdf_literal_string(block, i);
                pending_strings.push(s);
                i = next;
                continue;
            }
            if b == b'<' && (i + 1 >= block.len() || block[i + 1] != b'<') {
                let (s, next) = parse_pdf_hex_string(block, i);
                pending_strings.push(s);
                i = next;
                continue;
            }
            if b == b'[' {
                let mut arr_text = String::new();
                i += 1;
                while i < block.len() && block[i] != b']' {
                    if block[i] == b'(' {
                        let (s, next) = parse_pdf_literal_string(block, i);
                        arr_text.push_str(&s);
                        i = next;
                    } else if block[i] == b'<' && (i + 1 >= block.len() || block[i + 1] != b'<') {
                        let (s, next) = parse_pdf_hex_string(block, i);
                        arr_text.push_str(&s);
                        i = next;
                    } else {
                        i += 1;
                    }
                }
                if i < block.len() && block[i] == b']' {
                    i += 1;
                }
                pending_strings.push(arr_text);
                continue;
            }

            // Read operator/token
            let tok_start = i;
            while i < block.len()
                && !block[i].is_ascii_whitespace()
                && !matches!(block[i], b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'%')
            {
                i += 1;
            }
            if i == tok_start {
                i += 1;
                continue;
            }
            let tok = &block[tok_start..i];
            match tok {
                b"Tj" | b"TJ" => {
                    for s in pending_strings.drain(..) {
                        out.push_str(&s);
                    }
                }
                b"'" | b"\"" => {
                    out.push('\n');
                    for s in pending_strings.drain(..) {
                        out.push_str(&s);
                    }
                }
                b"T*" => {
                    pending_strings.clear();
                    out.push('\n');
                }
                b"Td" | b"TD" | b"Tm" => {
                    pending_strings.clear();
                    if !out.ends_with('\n') && !out.ends_with(' ') && !out.is_empty() {
                        out.push(' ');
                    }
                }
                _ => {
                    if pending_strings.len() > 32 {
                        pending_strings.clear();
                    }
                }
            }
        }

        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        pos = et + 2;
    }

    Ok(())
}

pub fn extract_pdf_text(
    input: &[u8],
    limits: &ExtractLimits,
    cancel: Option<&AtomicBool>,
) -> Result<String, ExtractError> {
    let header_window = &input[..input.len().min(1024)];
    if find_subslice(header_window, b"%PDF-", 0).is_none() {
        return Err(ExtractError::MalformedInput(
            "missing %PDF- header".to_string(),
        ));
    }

    if find_subslice(input, b"/Encrypt", 0).is_some() {
        return Err(ExtractError::UnsupportedFormat(
            "encrypted PDFs are not supported".to_string(),
        ));
    }

    let mut out = String::new();
    let mut total_decompressed = 0usize;
    let mut streams_seen = 0usize;
    let mut pos = 0usize;

    while let Some(stream_kw) = find_subslice(input, b"stream", pos) {
        check_cancelled(cancel)?;
        let dict_start = stream_kw.saturating_sub(2048);
        let dict_slice = &input[dict_start..stream_kw];

        let after_kw = stream_kw + b"stream".len();
        let data_start = if input.get(after_kw..after_kw + 2) == Some(b"\r\n") {
            after_kw + 2
        } else if input.get(after_kw) == Some(&b'\n') {
            after_kw + 1
        } else {
            pos = after_kw;
            continue;
        };

        let Some(endstream) = find_subslice(input, b"endstream", data_start) else {
            break;
        };

        streams_seen += 1;
        if streams_seen > limits.max_pdf_streams {
            return Err(ExtractError::LimitExceeded(format!(
                "PDF stream count exceeds limit ({})",
                limits.max_pdf_streams
            )));
        }

        let is_image = find_subslice(dict_slice, b"/Subtype /Image", 0).is_some()
            || find_subslice(dict_slice, b"/Subtype/Image", 0).is_some();
        if is_image {
            pos = endstream + b"endstream".len();
            continue;
        }

        let mut raw_stream = &input[data_start..endstream];
        while raw_stream.ends_with(b"\n") || raw_stream.ends_with(b"\r") {
            raw_stream = &raw_stream[..raw_stream.len() - 1];
        }

        let is_flate = find_subslice(dict_slice, b"/FlateDecode", 0).is_some();
        if is_flate {
            let decoder = ZlibDecoder::new(Cursor::new(raw_stream));
            match read_bounded(
                decoder,
                raw_stream.len().max(1),
                limits.max_entry_decompressed_bytes,
                &mut total_decompressed,
                limits.max_total_decompressed_bytes,
                limits.max_compression_ratio,
                cancel,
            ) {
                Ok(decoded) => {
                    extract_text_operators(&decoded, &mut out, cancel)?;
                }
                Err(err @ ExtractError::LimitExceeded(_)) | Err(err @ ExtractError::Cancelled) => {
                    return Err(err)
                }
                Err(_) => {
                    // Ignore non-text / unsupported filter streams cleanly
                }
            }
        } else {
            extract_text_operators(raw_stream, &mut out, cancel)?;
        }

        pos = endstream + b"endstream".len();
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn extracts_uncompressed_and_flate_pdf_text_including_utf16be() {
        let content_stream =
            b"BT\n/F1 12 Tf\n(Hello \\(PDF\\) World) Tj\nT*\n[<FEFF65E5672C8A9E>] TJ\nET";
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content_stream).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Length ");
        pdf.extend_from_slice(compressed.len().to_string().as_bytes());
        pdf.extend_from_slice(b" /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

        let res = crate::extract_text(
            &pdf,
            "application/pdf",
            "doc.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res.extractor, "pdf");
        assert_eq!(res.excerpt, "Hello (PDF) World\n日本語");
    }

    #[test]
    fn rejects_encrypted_pdf_missing_header_and_flate_bomb() {
        assert!(matches!(
            extract_pdf_text(b"not a pdf", &ExtractLimits::default(), None),
            Err(ExtractError::MalformedInput(_))
        ));

        let encrypted = b"%PDF-1.7\n1 0 obj\n<< /Encrypt 2 0 R >>\nendobj\n";
        assert!(matches!(
            extract_pdf_text(encrypted, &ExtractLimits::default(), None),
            Err(ExtractError::UnsupportedFormat(_))
        ));

        let bomb_raw = vec![b'A'; 5 * 1024 * 1024];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&bomb_raw).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut bomb_pdf = Vec::new();
        bomb_pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n");
        bomb_pdf.extend_from_slice(&compressed);
        bomb_pdf.extend_from_slice(b"\nendstream\nendobj\n");

        assert!(matches!(
            extract_pdf_text(&bomb_pdf, &ExtractLimits::default(), None),
            Err(ExtractError::LimitExceeded(_))
        ));
    }
}
