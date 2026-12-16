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

fn is_pdf_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x00 | 0x0C)
}

fn is_pdf_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn skip_pdf_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if is_pdf_ws(bytes[i]) {
            i += 1;
        } else if bytes[i] == b'%' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
        } else {
            break;
        }
    }
    i
}

fn skip_pdf_name(bytes: &[u8], start: usize) -> usize {
    if bytes.get(start) != Some(&b'/') {
        return start;
    }
    let mut i = start + 1;
    while i < bytes.len() && !is_pdf_ws(bytes[i]) && !is_pdf_delim(bytes[i]) {
        i += 1;
    }
    i
}

fn skip_pdf_literal_string(bytes: &[u8], start: usize) -> usize {
    if bytes.get(start) != Some(&b'(') {
        return start;
    }
    let mut i = start + 1;
    let mut depth = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i = (i + 2).min(bytes.len());
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => i += 1,
        }
    }
    bytes.len()
}

fn skip_pdf_hex_string(bytes: &[u8], start: usize) -> usize {
    if bytes.get(start) != Some(&b'<') {
        return start;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'>' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn read_pdf_word_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && !is_pdf_ws(bytes[i]) && !is_pdf_delim(bytes[i]) {
        i += 1;
    }
    i
}

fn skip_pdf_value(bytes: &[u8], start: usize) -> usize {
    let start = skip_pdf_ws_and_comments(bytes, start);
    if start >= bytes.len() {
        return bytes.len();
    }
    match bytes[start] {
        b'/' => skip_pdf_name(bytes, start),
        b'(' => skip_pdf_literal_string(bytes, start),
        b'<' if bytes.get(start + 1) != Some(&b'<') => skip_pdf_hex_string(bytes, start),
        b'[' | b'<' => {
            #[derive(Clone, Copy, PartialEq, Eq)]
            enum Container {
                Array,
                Dict,
            }
            let mut stack: Vec<Container> = Vec::new();
            let mut i = start;
            if bytes.get(i..i + 2) == Some(b"<<") {
                stack.push(Container::Dict);
                i += 2;
            } else if bytes[i] == b'[' {
                stack.push(Container::Array);
                i += 1;
            } else {
                return i + 1;
            }
            while i < bytes.len() {
                i = skip_pdf_ws_and_comments(bytes, i);
                if i >= bytes.len() {
                    break;
                }
                if bytes.get(i..i + 2) == Some(b"<<") {
                    stack.push(Container::Dict);
                    i += 2;
                } else if bytes[i] == b'[' {
                    stack.push(Container::Array);
                    i += 1;
                } else if bytes.get(i..i + 2) == Some(b">>") {
                    if stack.last() == Some(&Container::Dict) {
                        stack.pop();
                        i += 2;
                        if stack.is_empty() {
                            return i;
                        }
                    } else {
                        i += 2;
                    }
                } else if bytes[i] == b']' {
                    if stack.last() == Some(&Container::Array) {
                        stack.pop();
                        i += 1;
                        if stack.is_empty() {
                            return i;
                        }
                    } else {
                        i += 1;
                    }
                } else if bytes[i] == b'(' {
                    i = skip_pdf_literal_string(bytes, i);
                } else if bytes[i] == b'<' {
                    i = skip_pdf_hex_string(bytes, i);
                } else if bytes[i] == b'/' {
                    i = skip_pdf_name(bytes, i);
                } else {
                    let word_end = read_pdf_word_end(bytes, i);
                    i = if word_end > i { word_end } else { i + 1 };
                }
            }
            bytes.len()
        }
        _ => {
            let w1_end = read_pdf_word_end(bytes, start);
            let w1 = &bytes[start..w1_end];
            if !w1.is_empty() && w1.iter().all(|b| b.is_ascii_digit()) {
                let w2_start = skip_pdf_ws_and_comments(bytes, w1_end);
                let w2_end = read_pdf_word_end(bytes, w2_start);
                let w2 = &bytes[w2_start..w2_end];
                if !w2.is_empty() && w2.iter().all(|b| b.is_ascii_digit()) {
                    let w3_start = skip_pdf_ws_and_comments(bytes, w2_end);
                    let w3_end = read_pdf_word_end(bytes, w3_start);
                    if &bytes[w3_start..w3_end] == b"R" {
                        return w3_end;
                    }
                }
            }
            if w1_end > start {
                w1_end
            } else {
                start + 1
            }
        }
    }
}

/// Scans only top-level entries inside a PDF dictionary `<< ... >>` and returns the
/// raw slice of the value associated with `key` (key passed without leading `/`).
fn find_top_level_dict_value<'a>(dict: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut start = 0usize;
    while start < dict.len() && is_pdf_ws(dict[start]) {
        start += 1;
    }
    let mut end = dict.len();
    while end > start && is_pdf_ws(dict[end - 1]) {
        end -= 1;
    }
    let trimmed = &dict[start..end];
    if !trimmed.starts_with(b"<<") || !trimmed.ends_with(b">>") || trimmed.len() < 4 {
        return None;
    }
    let inner = &trimmed[2..trimmed.len() - 2];

    let mut i = 0usize;
    while i < inner.len() {
        i = skip_pdf_ws_and_comments(inner, i);
        if i >= inner.len() {
            break;
        }
        if inner[i] != b'/' {
            break;
        }
        let key_end = skip_pdf_name(inner, i);
        let name = &inner[i + 1..key_end];
        let val_start = skip_pdf_ws_and_comments(inner, key_end);
        if val_start >= inner.len() {
            break;
        }
        let val_end = skip_pdf_value(inner, val_start);
        if name == key {
            return Some(&inner[val_start..val_end]);
        }
        i = val_end;
    }
    None
}

fn parse_pdf_name_token(slice: &[u8]) -> Option<&[u8]> {
    let s = skip_pdf_ws_and_comments(slice, 0);
    if slice.get(s) != Some(&b'/') {
        return None;
    }
    let end = skip_pdf_name(slice, s);
    Some(&slice[s..end])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PdfStreamFilter {
    None,
    FlateOnly,
}

fn parse_stream_filter(dict: &[u8]) -> Result<PdfStreamFilter, ExtractError> {
    let Some(val) = find_top_level_dict_value(dict, b"Filter") else {
        return Ok(PdfStreamFilter::None);
    };
    let s = skip_pdf_ws_and_comments(val, 0);
    if s >= val.len() {
        return Err(ExtractError::MalformedInput(
            "empty PDF /Filter value".to_string(),
        ));
    }

    if val[s] == b'/' {
        let end = skip_pdf_name(val, s);
        let name = &val[s..end];
        let rest = skip_pdf_ws_and_comments(val, end);
        if rest != val.len() {
            return Err(ExtractError::MalformedInput(
                "unexpected trailing tokens in PDF /Filter".to_string(),
            ));
        }
        if name == b"/FlateDecode" {
            return Ok(PdfStreamFilter::FlateOnly);
        }
        return Err(ExtractError::UnsupportedFormat(format!(
            "unsupported PDF stream filter: {}",
            String::from_utf8_lossy(name)
        )));
    }

    if val[s] == b'[' {
        let mut i = s + 1;
        let mut filters: Vec<&[u8]> = Vec::new();
        let mut closed = false;
        while i < val.len() {
            i = skip_pdf_ws_and_comments(val, i);
            if i >= val.len() {
                return Err(ExtractError::MalformedInput(
                    "unterminated PDF /Filter array".to_string(),
                ));
            }
            if val[i] == b']' {
                closed = true;
                break;
            }
            if val[i] != b'/' {
                return Err(ExtractError::UnsupportedFormat(
                    "unsupported non-name entry in PDF /Filter array".to_string(),
                ));
            }
            let end = skip_pdf_name(val, i);
            filters.push(&val[i..end]);
            i = end;
        }
        if !closed {
            return Err(ExtractError::MalformedInput(
                "unterminated PDF /Filter array".to_string(),
            ));
        }
        return match filters.as_slice() {
            [] => Ok(PdfStreamFilter::None),
            [f] if *f == b"/FlateDecode" => Ok(PdfStreamFilter::FlateOnly),
            _ => Err(ExtractError::UnsupportedFormat(
                "unsupported PDF stream filter chain".to_string(),
            )),
        };
    }

    Err(ExtractError::UnsupportedFormat(
        "unsupported indirect or non-name PDF stream /Filter".to_string(),
    ))
}

fn parse_direct_stream_length(dict: &[u8]) -> Option<usize> {
    let val = find_top_level_dict_value(dict, b"Length")?;
    let s = skip_pdf_ws_and_comments(val, 0);
    let end = read_pdf_word_end(val, s);
    let token = &val[s..end];
    if token.is_empty() || !token.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let after = skip_pdf_ws_and_comments(val, end);
    if after != val.len() {
        return None;
    }
    std::str::from_utf8(token).ok()?.parse::<usize>().ok()
}

fn strip_single_trailing_eol(mut bytes: &[u8]) -> &[u8] {
    if bytes.ends_with(b"\r\n") {
        bytes = &bytes[..bytes.len() - 2];
    } else if bytes.ends_with(b"\n") || bytes.ends_with(b"\r") {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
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
        let before_ok =
            stream_kw == 0 || is_pdf_ws(input[stream_kw - 1]) || is_pdf_delim(input[stream_kw - 1]);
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

        let declared_match = parse_direct_stream_length(dict_slice).and_then(|len| {
            let declared_end = data_start.checked_add(len)?;
            if declared_end > input.len() {
                return None;
            }
            let check = skip_pdf_ws_and_comments(input, declared_end);
            let after_end = check + b"endstream".len();
            if input.get(check..after_end) == Some(b"endstream")
                && input
                    .get(after_end)
                    .is_none_or(|&b| is_pdf_ws(b) || is_pdf_delim(b))
            {
                Some((&input[data_start..declared_end], after_end))
            } else {
                None
            }
        });

        let (raw_stream, next_pos) = if let Some(found) = declared_match {
            found
        } else {
            let Some(endstream) = find_subslice(input, b"endstream", data_start) else {
                if !dict_slice.is_empty() {
                    return Err(ExtractError::MalformedInput(
                        "unterminated PDF stream".to_string(),
                    ));
                }
                break;
            };
            let span = &input[data_start..endstream];
            let raw = match parse_direct_stream_length(dict_slice) {
                Some(len) if len <= span.len() => &span[..len],
                _ => strip_single_trailing_eol(span),
            };
            (raw, endstream + b"endstream".len())
        };

        streams_seen += 1;
        if streams_seen > limits.max_pdf_streams {
            return Err(ExtractError::LimitExceeded(format!(
                "PDF stream count exceeds limit ({})",
                limits.max_pdf_streams
            )));
        }

        let is_image = find_top_level_dict_value(dict_slice, b"Subtype")
            .and_then(parse_pdf_name_token)
            == Some(b"/Image");
        let is_xref = find_top_level_dict_value(dict_slice, b"Type").and_then(parse_pdf_name_token)
            == Some(b"/XRef");
        if is_image || is_xref {
            pos = next_pos;
            continue;
        }

        match parse_stream_filter(dict_slice)? {
            PdfStreamFilter::FlateOnly => {
                let decoder = ZlibDecoder::new(Cursor::new(raw_stream));
                let decoded = read_bounded(
                    decoder,
                    raw_stream.len().max(1),
                    limits.max_entry_decompressed_bytes,
                    &mut total_decompressed,
                    limits.max_total_decompressed_bytes,
                    limits.max_compression_ratio,
                    cancel,
                )?;
                extract_text_operators(&decoded, &mut out, limits.max_expanded_text_bytes, cancel)?;
            }
            PdfStreamFilter::None => {
                extract_text_operators(
                    raw_stream,
                    &mut out,
                    limits.max_expanded_text_bytes,
                    cancel,
                )?;
            }
        }

        pos = next_pos;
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

    #[test]
    fn validates_filter_chains_and_fails_closed_on_corrupt_flate() {
        // 1. Multi-filter chain [/ASCII85Decode /FlateDecode] must fail closed as UnsupportedFormat
        let multi_filter = b"%PDF-1.4\n1 0 obj\n<< /Filter [/ASCII85Decode /FlateDecode] >>\nstream\n~>\nendstream\nendobj\n";
        assert!(matches!(
            extract_pdf_text(multi_filter, &ExtractLimits::default(), None),
            Err(ExtractError::UnsupportedFormat(_))
        ));

        // 2. Single-element array [/FlateDecode] is supported and extracts text
        let content_stream = b"BT (Array Flate OK) Tj ET";
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content_stream).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut single_array_pdf = Vec::new();
        single_array_pdf
            .extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Filter [/FlateDecode] /Length ");
        single_array_pdf.extend_from_slice(compressed.len().to_string().as_bytes());
        single_array_pdf.extend_from_slice(b" >>\nstream\n");
        single_array_pdf.extend_from_slice(&compressed);
        single_array_pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let extracted =
            extract_pdf_text(&single_array_pdf, &ExtractLimits::default(), None).unwrap();
        assert_eq!(extracted, "Array Flate OK\n");

        // 3. Corrupt /FlateDecode payload must propagate decoding error instead of returning Ok
        let corrupt_flate = b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\nnot-valid-zlib\nendstream\nendobj\n";
        assert!(matches!(
            extract_pdf_text(corrupt_flate, &ExtractLimits::default(), None),
            Err(ExtractError::MalformedInput(_))
        ));
    }

    #[test]
    fn handles_delimiter_before_stream_and_endstream_inside_string_using_length() {
        // 1. Dictionary delimiter `>>` immediately before `stream` without whitespace
        let stream1 = b"BT (VISIBLE) Tj ET";
        let pdf_no_ws = format!(
            "%PDF-1.4\n1 0 obj\n<< /Length {} >>stream\n{}\nendstream\nendobj\n",
            stream1.len(),
            std::str::from_utf8(stream1).unwrap()
        );
        let res1 = crate::extract_text(
            pdf_no_ws.as_bytes(),
            "application/pdf",
            "delim.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res1.excerpt, "VISIBLE");

        // 2. Literal `(endstream)` inside uncompressed stream resolved cleanly via declared `/Length`
        let stream2 = b"BT (endstream) Tj (VISIBLE) Tj ET";
        let pdf_literal_endstream = format!(
            "%PDF-1.4\n1 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n",
            stream2.len(),
            std::str::from_utf8(stream2).unwrap()
        );
        let res2 = crate::extract_text(
            pdf_literal_endstream.as_bytes(),
            "application/pdf",
            "literal-endstream.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res2.excerpt, "endstreamVISIBLE");
    }
}
