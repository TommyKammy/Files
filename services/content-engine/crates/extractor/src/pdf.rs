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
    max_expanded_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(), ExtractError> {
    let mut i = 0usize;
    let mut in_text_object = false;
    let mut pending_strings: Vec<String> = Vec::new();
    let mut iter_count = 0usize;

    while i < stream_bytes.len() {
        iter_count += 1;
        if iter_count % 1024 == 0 {
            check_cancelled(cancel)?;
        }

        let b = stream_bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < stream_bytes.len() && stream_bytes[i] != b'\n' && stream_bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            let (s, next) = parse_pdf_literal_string(stream_bytes, i);
            if in_text_object {
                pending_strings.push(s);
            }
            i = next;
            continue;
        }
        if b == b'<' && (i + 1 >= stream_bytes.len() || stream_bytes[i + 1] != b'<') {
            let (s, next) = parse_pdf_hex_string(stream_bytes, i);
            if in_text_object {
                pending_strings.push(s);
            }
            i = next;
            continue;
        }
        if b == b'[' {
            let mut arr_text = String::new();
            i += 1;
            while i < stream_bytes.len() && stream_bytes[i] != b']' {
                if stream_bytes[i] == b'(' {
                    let (s, next) = parse_pdf_literal_string(stream_bytes, i);
                    if in_text_object {
                        arr_text.push_str(&s);
                    }
                    i = next;
                } else if stream_bytes[i] == b'<'
                    && (i + 1 >= stream_bytes.len() || stream_bytes[i + 1] != b'<')
                {
                    let (s, next) = parse_pdf_hex_string(stream_bytes, i);
                    if in_text_object {
                        arr_text.push_str(&s);
                    }
                    i = next;
                } else {
                    i += 1;
                }
            }
            if i < stream_bytes.len() && stream_bytes[i] == b']' {
                i += 1;
            }
            if in_text_object {
                pending_strings.push(arr_text);
            }
            continue;
        }

        let tok_start = i;
        while i < stream_bytes.len()
            && !stream_bytes[i].is_ascii_whitespace()
            && !matches!(
                stream_bytes[i],
                b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'%'
            )
        {
            i += 1;
        }
        if i == tok_start {
            i += 1;
            continue;
        }
        let tok = &stream_bytes[tok_start..i];
        match tok {
            b"BT" if !in_text_object => {
                in_text_object = true;
                pending_strings.clear();
            }
            b"ET" if in_text_object => {
                in_text_object = false;
                pending_strings.clear();
                if !out.is_empty() && !out.ends_with('\n') {
                    push_checked_pdf(out, "\n", max_expanded_bytes)?;
                }
            }
            b"Tj" | b"TJ" if in_text_object => {
                for s in pending_strings.drain(..) {
                    push_checked_pdf(out, &s, max_expanded_bytes)?;
                }
            }
            b"'" | b"\"" if in_text_object => {
                push_checked_pdf(out, "\n", max_expanded_bytes)?;
                for s in pending_strings.drain(..) {
                    push_checked_pdf(out, &s, max_expanded_bytes)?;
                }
            }
            b"T*" if in_text_object => {
                pending_strings.clear();
                push_checked_pdf(out, "\n", max_expanded_bytes)?;
            }
            b"Td" | b"TD" | b"Tm" if in_text_object => {
                pending_strings.clear();
                if !out.ends_with('\n') && !out.ends_with(' ') && !out.is_empty() {
                    push_checked_pdf(out, " ", max_expanded_bytes)?;
                }
            }
            _ => {
                if pending_strings.len() > 32 {
                    pending_strings.clear();
                }
            }
        }
    }

    Ok(())
}

fn push_checked_pdf(
    out: &mut String,
    s: &str,
    max_expanded_bytes: usize,
) -> Result<(), ExtractError> {
    let next = out
        .len()
        .checked_add(s.len())
        .ok_or_else(|| ExtractError::LimitExceeded("expanded PDF text overflow".to_string()))?;
    if next > max_expanded_bytes {
        return Err(ExtractError::LimitExceeded(
            "expanded PDF text exceeded limit".to_string(),
        ));
    }
    out.push_str(s);
    Ok(())
}

/// Locates the dictionary `<< ... >>` belonging solely to the stream keyword at `stream_kw`,
/// bounded below by `min_bound` and any intervening `endobj` / `endstream` markers.
fn current_stream_dictionary(input: &[u8], stream_kw: usize, min_bound: usize) -> &[u8] {
    let window_start = min_bound.max(stream_kw.saturating_sub(4096));
    let mut obj_start = window_start;

    if let Some(off) = rfind_subslice(&input[window_start..stream_kw], b"endobj") {
        obj_start = obj_start.max(window_start + off + b"endobj".len());
    }
    if let Some(off) = rfind_subslice(&input[window_start..stream_kw], b"endstream") {
        obj_start = obj_start.max(window_start + off + b"endstream".len());
    }

    let region = &input[obj_start..stream_kw];
    // Walk from the end of `region` backwards to match the `<< ... >>` immediately before `stream`.
    let Some(close_rel) = rfind_subslice(region, b">>") else {
        return &[];
    };

    let mut depth = 0usize;
    let mut idx = close_rel + 2;
    while idx >= 2 {
        if &region[idx - 2..idx] == b">>" {
            depth += 1;
            idx -= 2;
        } else if &region[idx - 2..idx] == b"<<" {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return &region[idx - 2..close_rel + 2];
            }
            idx -= 2;
        } else {
            idx -= 1;
        }
    }

    &region[..=close_rel + 1]
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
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
        let before_ok = stream_kw == 0 || input[stream_kw - 1].is_ascii_whitespace();
        let after_kw = stream_kw + b"stream".len();
        if !before_ok {
            pos = after_kw;
            continue;
        }

        let dict_slice = current_stream_dictionary(input, stream_kw, pos);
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
                    extract_text_operators(
                        &decoded,
                        &mut out,
                        limits.max_expanded_text_bytes,
                        cancel,
                    )?;
                }
                Err(err @ ExtractError::LimitExceeded(_)) | Err(err @ ExtractError::Cancelled) => {
                    return Err(err)
                }
                Err(_) => {
                    // Ignore non-text / unsupported filter streams cleanly
                }
            }
        } else {
            extract_text_operators(raw_stream, &mut out, limits.max_expanded_text_bytes, cancel)?;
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
    fn handles_et_inside_strings_and_image_stream_immediately_before_text_stream() {
        let pdf = b"%PDF-1.4\n\
            1 0 obj\n<< /Subtype /Image /Filter /FlateDecode /Length 4 >>\nstream\n\x00\x01\x02\x03\nendstream\nendobj\n\
            2 0 obj\n<< /Length 56 >>\nstream\nBT (SECRET ET VALUE) Tj % ET comment\n (REAL) Tj ET\nendstream\nendobj\n";

        let res = crate::extract_text(
            pdf,
            "application/pdf",
            "mixed.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res.excerpt, "SECRET ET VALUEREAL");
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
