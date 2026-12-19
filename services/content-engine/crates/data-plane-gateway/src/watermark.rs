//! Server-side dynamic watermarking for confidential/preview-only delivery (`AC-19`).
//!
//! Uses valid PDF incremental updates for classic-xref unencrypted PDFs so
//! existing page contents remain intact and text remains extractable.
//! Encrypted or unsupported PDFs and non-watermarkable binary formats fail closed.

use thiserror::Error;

pub const MAX_WATERMARK_INPUT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_WATERMARK_TEXT_CHARS: usize = 160;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WatermarkError {
    #[error("input exceeds maximum watermark size")]
    TooLarge,
    #[error("encrypted PDFs cannot be dynamically watermarked")]
    EncryptedPdf,
    #[error("invalid or malformed PDF document")]
    InvalidPdf,
    #[error("unsupported PDF xref/structure for dynamic watermarking")]
    UnsupportedPdfStructure,
    #[error("media type does not support dynamic watermarking")]
    UnsupportedMediaType,
}

pub fn sanitize_watermark_text(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(MAX_WATERMARK_TEXT_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

fn escape_pdf_ascii_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        let ch = if c.is_ascii() && (0x20..=0x7e).contains(&(c as u32)) {
            c
        } else {
            '?'
        };
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            other => out.push(other),
        }
    }
    out
}

pub fn apply_dynamic_watermark(
    bytes: &[u8],
    mime_type: &str,
    watermark_text: &str,
) -> Result<Vec<u8>, WatermarkError> {
    if bytes.len() > MAX_WATERMARK_INPUT_BYTES {
        return Err(WatermarkError::TooLarge);
    }
    let clean_text = sanitize_watermark_text(watermark_text);
    if clean_text.is_empty() {
        return Err(WatermarkError::InvalidPdf);
    }

    let base_mime = mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    match base_mime.as_str() {
        "application/pdf" => apply_pdf_incremental_watermark(bytes, &clean_text),
        "text/plain" | "text/csv" | "text/markdown" => {
            let mut out = Vec::with_capacity(bytes.len() + clean_text.len() + 32);
            out.extend_from_slice(b"[FILES WATERMARK: ");
            out.extend_from_slice(clean_text.as_bytes());
            out.extend_from_slice(b"]\n");
            out.extend_from_slice(bytes);
            Ok(out)
        }
        _ => Err(WatermarkError::UnsupportedMediaType),
    }
}

fn find_last_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

fn find_bytes_from(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if start >= haystack.len() || haystack.len() - start < needle.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|pos| start + pos)
}

fn parse_last_startxref(pdf: &[u8]) -> Result<usize, WatermarkError> {
    let eof_pos = find_last_bytes(pdf, b"%%EOF").ok_or(WatermarkError::InvalidPdf)?;
    let prefix = &pdf[..eof_pos];
    let sx_pos =
        find_last_bytes(prefix, b"startxref").ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let num_slice = &prefix[sx_pos + b"startxref".len()..];
    let text =
        std::str::from_utf8(num_slice).map_err(|_| WatermarkError::UnsupportedPdfStructure)?;
    let offset_str = text
        .split_whitespace()
        .next()
        .ok_or(WatermarkError::UnsupportedPdfStructure)?;
    offset_str
        .parse::<usize>()
        .map_err(|_| WatermarkError::UnsupportedPdfStructure)
}

fn dict_has_hex_escaped_name(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if paren_depth > 0 {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            i += 1;
            continue;
        }
        if b == b'<' {
            if bytes.get(i + 1) == Some(&b'<') {
                i += 2;
                continue;
            }
            i += 1;
            while i < bytes.len() && bytes[i] != b'>' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b == b'>' && bytes.get(i + 1) == Some(&b'>') {
            i += 2;
            continue;
        }
        if b == b'/' {
            i += 1;
            while i < bytes.len() && !is_pdf_delimiter(bytes[i]) {
                if bytes[i] == b'#' {
                    return true;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    false
}

fn parse_indirect_ref_array_ids(inner: &[u8]) -> Result<Vec<u32>, WatermarkError> {
    let mut ids = Vec::new();
    let mut p = 0usize;
    while p < inner.len() {
        while p < inner.len() && inner[p].is_ascii_whitespace() {
            p += 1;
        }
        if p >= inner.len() {
            break;
        }
        if inner[p] == b'%' {
            while p < inner.len() && inner[p] != b'\n' && inner[p] != b'\r' {
                p += 1;
            }
            continue;
        }
        let n_start = p;
        while p < inner.len() && inner[p].is_ascii_digit() {
            p += 1;
        }
        let n = &inner[n_start..p];
        while p < inner.len() && inner[p].is_ascii_whitespace() {
            p += 1;
        }
        let g_start = p;
        while p < inner.len() && inner[p].is_ascii_digit() {
            p += 1;
        }
        let g = &inner[g_start..p];
        while p < inner.len() && inner[p].is_ascii_whitespace() {
            p += 1;
        }
        if n.is_empty()
            || g.is_empty()
            || inner.get(p) != Some(&b'R')
            || !inner.get(p + 1).is_none_or(|&ch| is_pdf_delimiter(ch))
        {
            return Err(WatermarkError::UnsupportedPdfStructure);
        }
        let obj_num = std::str::from_utf8(n)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or(WatermarkError::UnsupportedPdfStructure)?;
        ids.push(obj_num);
        p += 1;
    }
    Ok(ids)
}

fn collect_referenced_page_ids(
    dicts: &std::collections::BTreeMap<u32, ParsedPage>,
    node_id: u32,
    depth: usize,
    visited_nodes: &mut std::collections::BTreeSet<u32>,
    leaf_pages: &mut std::collections::BTreeSet<u32>,
) -> Result<(), WatermarkError> {
    if depth > 32 || !visited_nodes.insert(node_id) {
        return Err(WatermarkError::UnsupportedPdfStructure);
    }
    let node = dicts
        .get(&node_id)
        .ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let dict = &node.dict_inner;
    if is_page_dict(dict) {
        leaf_pages.insert(node_id);
        return Ok(());
    }
    // Otherwise must be a `/Pages` node containing `/Kids [...]`.
    if parse_indirect_ref_obj_num(dict, b"/Kids").is_some() {
        return Err(WatermarkError::UnsupportedPdfStructure);
    }
    let kids_pos =
        find_top_level_key(dict, b"/Kids").ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let mut j = kids_pos + 5;
    while j < dict.len() {
        if dict[j].is_ascii_whitespace() {
            j += 1;
            continue;
        }
        if dict[j] == b'%' {
            while j < dict.len() && dict[j] != b'\n' && dict[j] != b'\r' {
                j += 1;
            }
            continue;
        }
        break;
    }
    if dict.get(j) != Some(&b'[') {
        return Err(WatermarkError::UnsupportedPdfStructure);
    }
    let close_pos =
        find_matching_array_end(dict, j).ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let kids_ids = parse_indirect_ref_array_ids(&dict[j + 1..close_pos])?;
    for child_id in kids_ids {
        collect_referenced_page_ids(dicts, child_id, depth + 1, visited_nodes, leaf_pages)?;
    }
    Ok(())
}

fn parse_page_contents_obj_ids(dict_inner: &[u8]) -> Result<Vec<u32>, WatermarkError> {
    let mut i = 0usize;
    let mut dict_depth = 0usize;
    let mut array_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut found: Option<Vec<u32>> = None;

    while i < dict_inner.len() {
        let b = dict_inner[i];
        if paren_depth > 0 {
            if b == b'\\' {
                i = (i + 2).min(dict_inner.len());
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < dict_inner.len() && dict_inner[i] != b'\n' && dict_inner[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            i += 1;
            continue;
        }
        if b == b'<' {
            if dict_inner.get(i + 1) == Some(&b'<') {
                dict_depth += 1;
                i += 2;
                continue;
            }
            i += 1;
            while i < dict_inner.len() && dict_inner[i] != b'>' {
                i += 1;
            }
            if i < dict_inner.len() {
                i += 1;
            }
            continue;
        }
        if b == b'>' && dict_inner.get(i + 1) == Some(&b'>') {
            dict_depth = dict_depth.saturating_sub(1);
            i += 2;
            continue;
        }
        if b == b'[' {
            array_depth += 1;
            i += 1;
            continue;
        }
        if b == b']' {
            array_depth = array_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if dict_depth == 0
            && array_depth == 0
            && dict_inner[i..].starts_with(b"/Contents")
            && dict_inner.get(i + 9).is_none_or(|&n| is_pdf_delimiter(n))
        {
            if found.is_some() {
                return Err(WatermarkError::UnsupportedPdfStructure);
            }
            let mut j = i + 9;
            while j < dict_inner.len() && dict_inner[j].is_ascii_whitespace() {
                j += 1;
            }
            if dict_inner.get(j) == Some(&b'[') {
                let close_pos = find_matching_array_end(dict_inner, j)
                    .ok_or(WatermarkError::UnsupportedPdfStructure)?;
                let ids = parse_indirect_ref_array_ids(&dict_inner[j + 1..close_pos])?;
                found = Some(ids);
                i = close_pos + 1;
                continue;
            }
            if dict_inner[j..].starts_with(b"null")
                && dict_inner.get(j + 4).is_none_or(|&n| is_pdf_delimiter(n))
            {
                found = Some(Vec::new());
                i = j + 4;
                continue;
            }
            let mut k = j;
            let n_start = k;
            while k < dict_inner.len() && dict_inner[k].is_ascii_digit() {
                k += 1;
            }
            let n = &dict_inner[n_start..k];
            while k < dict_inner.len() && dict_inner[k].is_ascii_whitespace() {
                k += 1;
            }
            let g_start = k;
            while k < dict_inner.len() && dict_inner[k].is_ascii_digit() {
                k += 1;
            }
            let g = &dict_inner[g_start..k];
            while k < dict_inner.len() && dict_inner[k].is_ascii_whitespace() {
                k += 1;
            }
            if !n.is_empty()
                && !g.is_empty()
                && dict_inner.get(k) == Some(&b'R')
                && dict_inner.get(k + 1).is_none_or(|&n| is_pdf_delimiter(n))
            {
                let obj_num = std::str::from_utf8(n)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .ok_or(WatermarkError::UnsupportedPdfStructure)?;
                found = Some(vec![obj_num]);
                i = k + 1;
                continue;
            }
            return Err(WatermarkError::UnsupportedPdfStructure);
        }
        i += 1;
    }
    Ok(found.unwrap_or_default())
}

fn check_uncompressed_streams_q_balance(streams: &[&[u8]]) -> Result<(), WatermarkError> {
    let mut depth: i64 = 0;
    let mut paren_depth = 0usize;
    let mut string_escaped = false;
    let mut in_hex_string = false;
    let mut in_inline_image_dict = false;
    let mut in_inline_image_data = false;
    let mut awaiting_id_ws = false;
    let mut after_id_cr = false;

    for &stream_bytes in streams {
        let mut i = 0usize;
        while i < stream_bytes.len() {
            if awaiting_id_ws {
                awaiting_id_ws = false;
                if stream_bytes[i] == b'\r' {
                    after_id_cr = true;
                    i += 1;
                    continue;
                }
                if stream_bytes[i].is_ascii_whitespace() {
                    i += 1;
                    continue;
                }
            }
            if after_id_cr {
                after_id_cr = false;
                if stream_bytes[i] == b'\n' {
                    i += 1;
                    continue;
                }
            }
            if in_inline_image_data {
                if stream_bytes[i..].starts_with(b"EI")
                    && (i == 0 || stream_bytes[i - 1].is_ascii_whitespace())
                    && stream_bytes.get(i + 2).is_none_or(|&n| is_pdf_delimiter(n))
                {
                    in_inline_image_data = false;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            let b = stream_bytes[i];
            if paren_depth > 0 {
                if string_escaped {
                    string_escaped = false;
                    i += 1;
                    continue;
                }
                if b == b'\\' {
                    string_escaped = true;
                } else if b == b'(' {
                    paren_depth += 1;
                } else if b == b')' {
                    paren_depth -= 1;
                }
                i += 1;
                continue;
            }
            if in_hex_string {
                if b == b'>' {
                    in_hex_string = false;
                }
                i += 1;
                continue;
            }
            if b == b'%' {
                while i < stream_bytes.len() && stream_bytes[i] != b'\n' && stream_bytes[i] != b'\r'
                {
                    i += 1;
                }
                continue;
            }
            if b == b'(' {
                paren_depth = 1;
                i += 1;
                continue;
            }
            if b == b'<' {
                if stream_bytes.get(i + 1) == Some(&b'<') {
                    i += 2;
                    continue;
                }
                in_hex_string = true;
                i += 1;
                continue;
            }
            if b == b'>' && stream_bytes.get(i + 1) == Some(&b'>') {
                i += 2;
                continue;
            }
            // Skip PDF name tokens (e.g. `/Q` or `/q` font/resource names) so `/`
            // acting as a delimiter does not misclassify them as `q`/`Q` operators.
            if b == b'/' {
                i += 1;
                while i < stream_bytes.len() && !is_pdf_delimiter(stream_bytes[i]) {
                    i += 1;
                }
                continue;
            }
            // Track inline image boundaries (`BI ... ID <data> EI`) so pixel bytes
            // inside inline images are excluded from graphics-state operator counting.
            if !in_inline_image_dict
                && stream_bytes[i..].starts_with(b"BI")
                && (i == 0 || is_pdf_delimiter(stream_bytes[i - 1]))
                && stream_bytes.get(i + 2).is_none_or(|&n| is_pdf_delimiter(n))
            {
                in_inline_image_dict = true;
                i += 2;
                continue;
            }
            if in_inline_image_dict
                && stream_bytes[i..].starts_with(b"ID")
                && (i == 0 || is_pdf_delimiter(stream_bytes[i - 1]))
                && stream_bytes.get(i + 2).is_none_or(|&n| is_pdf_delimiter(n))
            {
                in_inline_image_dict = false;
                in_inline_image_data = true;
                awaiting_id_ws = true;
                i += 2;
                continue;
            }
            if !in_inline_image_dict
                && (b == b'q' || b == b'Q')
                && (i == 0 || is_pdf_delimiter(stream_bytes[i - 1]))
                && stream_bytes.get(i + 1).is_none_or(|&n| is_pdf_delimiter(n))
            {
                if b == b'q' {
                    depth += 1;
                } else {
                    depth -= 1;
                    if depth < 0 {
                        return Err(WatermarkError::UnsupportedPdfStructure);
                    }
                }
            }
            i += 1;
        }
    }
    if depth != 0
        || paren_depth != 0
        || in_hex_string
        || in_inline_image_dict
        || in_inline_image_data
    {
        return Err(WatermarkError::UnsupportedPdfStructure);
    }
    Ok(())
}

fn collect_stream_bodies(pdf: &[u8]) -> std::collections::BTreeMap<u32, (Vec<u8>, Vec<u8>)> {
    let mut streams = std::collections::BTreeMap::new();
    let mut cursor = 0usize;
    while let Some(obj_kw) = find_bytes_from(pdf, b"obj", cursor) {
        let prev_ok = obj_kw > 0 && pdf[obj_kw - 1].is_ascii_whitespace();
        let next_ok = pdf.get(obj_kw + 3).is_none_or(|&b| is_pdf_delimiter(b));
        if !prev_ok || !next_ok {
            cursor = obj_kw + 3;
            continue;
        }
        let line_start = pdf[..obj_kw]
            .iter()
            .rposition(|&b| b == b'\n' || b == b'\r')
            .map(|p| p + 1)
            .unwrap_or(0);
        let header = trim_ascii_bytes(&pdf[line_start..obj_kw]);
        let mut parts = header
            .split(|b| b.is_ascii_whitespace())
            .filter(|s| !s.is_empty());
        let (Some(obj_s), Some(_gen_s), None) = (parts.next(), parts.next(), parts.next()) else {
            cursor = obj_kw + 3;
            continue;
        };
        let Some(obj_num) = std::str::from_utf8(obj_s)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            cursor = obj_kw + 3;
            continue;
        };
        let body_start = obj_kw + 3;
        let Some(endobj_pos) = find_bytes_from(pdf, b"endobj", body_start) else {
            break;
        };
        let body = &pdf[body_start..endobj_pos];
        cursor = endobj_pos + 6;
        if let Some(st_rel) =
            find_bytes_from(body, b"\nstream", 0).or_else(|| find_bytes_from(body, b"\rstream", 0))
        {
            let mut data_start = st_rel + 7;
            if body.get(data_start) == Some(&b'\r') {
                data_start += 1;
            }
            if body.get(data_start) == Some(&b'\n') {
                data_start += 1;
            }
            if let Some(endst_rel) = find_last_bytes(&body[data_start..], b"endstream") {
                let dict_part = body[..st_rel].to_vec();
                let stream_data = body[data_start..data_start + endst_rel].to_vec();
                streams.insert(obj_num, (dict_part, stream_data));
            }
        }
    }
    streams
}

fn extract_trailer_dict(pdf: &[u8], startxref: usize) -> Result<(u32, String), WatermarkError> {
    if startxref >= pdf.len() {
        return Err(WatermarkError::UnsupportedPdfStructure);
    }
    let tail = &pdf[startxref..];
    if !tail.starts_with(b"xref") {
        return Err(WatermarkError::UnsupportedPdfStructure);
    }
    let trailer_rel =
        find_bytes_from(tail, b"trailer", 4).ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let dict_start = find_bytes_from(tail, b"<<", trailer_rel).ok_or(WatermarkError::InvalidPdf)?;
    let dict_end = find_matching_dict_end(tail, dict_start).ok_or(WatermarkError::InvalidPdf)?;
    let dict_bytes = &tail[dict_start..dict_end + 2];
    if dict_has_hex_escaped_name(&tail[dict_start + 2..dict_end]) {
        return Err(WatermarkError::UnsupportedPdfStructure);
    }
    let dict_str = String::from_utf8_lossy(dict_bytes);
    if dict_str.contains("/Encrypt") {
        return Err(WatermarkError::EncryptedPdf);
    }
    if dict_str.contains("/XRefStm") {
        return Err(WatermarkError::UnsupportedPdfStructure);
    }
    let size = parse_dict_u32(&dict_str, "/Size").ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let root =
        parse_indirect_ref(&dict_str, "/Root").ok_or(WatermarkError::UnsupportedPdfStructure)?;
    Ok((size, root))
}

fn find_matching_dict_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut depth = 0usize;
    let mut paren_depth = 0usize;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if paren_depth > 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            i += 1;
            continue;
        }
        if b == b'<' && bytes[i + 1] == b'<' {
            depth += 1;
            i += 2;
            continue;
        }
        if b == b'<' {
            // Hexadecimal string `<...>`: advance past closing `>` so `<...>>>`
            // is never mistaken for a `>>` dictionary terminator.
            i += 1;
            while i < bytes.len() && bytes[i] != b'>' {
                i += 1;
            }
            if i >= bytes.len() {
                return None;
            }
            i += 1;
            continue;
        }
        if b == b'>' && bytes[i + 1] == b'>' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    None
}

fn find_top_level_key(dict_inner: &[u8], key: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let mut dict_depth = 0usize;
    let mut array_depth = 0usize;
    let mut paren_depth = 0usize;

    while i < dict_inner.len() {
        let b = dict_inner[i];
        if paren_depth > 0 {
            if b == b'\\' {
                i = (i + 2).min(dict_inner.len());
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < dict_inner.len() && dict_inner[i] != b'\n' && dict_inner[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            i += 1;
            continue;
        }
        if b == b'<' && dict_inner.get(i + 1) == Some(&b'<') {
            dict_depth += 1;
            i += 2;
            continue;
        }
        if b == b'<' {
            i += 1;
            while i < dict_inner.len() && dict_inner[i] != b'>' {
                i += 1;
            }
            if i < dict_inner.len() {
                i += 1;
            }
            continue;
        }
        if b == b'>' && dict_inner.get(i + 1) == Some(&b'>') {
            dict_depth = dict_depth.saturating_sub(1);
            i += 2;
            continue;
        }
        if b == b'[' {
            array_depth += 1;
            i += 1;
            continue;
        }
        if b == b']' {
            array_depth = array_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if dict_depth == 0
            && array_depth == 0
            && dict_inner[i..].starts_with(key)
            && dict_inner
                .get(i + key.len())
                .is_none_or(|&next| is_pdf_delimiter(next))
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_dict_u32(dict: &str, key: &str) -> Option<u32> {
    let idx = dict.find(key)?;
    let after = dict[idx + key.len()..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

fn parse_indirect_ref(dict: &str, key: &str) -> Option<String> {
    let idx = dict.find(key)?;
    let after = dict[idx + key.len()..].trim_start();
    let mut parts = after.split_whitespace();
    let obj = parts.next()?;
    let gen = parts.next()?;
    let r = parts.next()?;
    if obj.chars().all(|c| c.is_ascii_digit())
        && gen.chars().all(|c| c.is_ascii_digit())
        && r.starts_with('R')
    {
        Some(format!("{obj} {gen} R"))
    } else {
        None
    }
}

struct ParsedPage {
    obj_num: u32,
    gen_num: u32,
    dict_inner: Vec<u8>,
}

fn parse_indirect_dicts(
    pdf: &[u8],
) -> (
    std::collections::BTreeMap<u32, ParsedPage>,
    std::collections::BTreeSet<u32>,
) {
    let mut dicts = std::collections::BTreeMap::new();
    let mut stream_obj_nums = std::collections::BTreeSet::new();
    let mut cursor = 0usize;

    while let Some(obj_kw) = find_bytes_from(pdf, b"obj", cursor) {
        // Must be preceded by ASCII whitespace and followed by a PDF delimiter (or EOF)
        let prev_ok = obj_kw > 0 && pdf[obj_kw - 1].is_ascii_whitespace();
        let next_ok = pdf.get(obj_kw + 3).is_none_or(|&b| is_pdf_delimiter(b));
        if !prev_ok || !next_ok {
            cursor = obj_kw + 3;
            continue;
        }
        let line_start = pdf[..obj_kw]
            .iter()
            .rposition(|&b| b == b'\n' || b == b'\r')
            .map(|p| p + 1)
            .unwrap_or(0);
        let header = trim_ascii_bytes(&pdf[line_start..obj_kw]);
        let mut parts = header
            .split(|b| b.is_ascii_whitespace())
            .filter(|s| !s.is_empty());
        let (Some(obj_s), Some(gen_s), None) = (parts.next(), parts.next(), parts.next()) else {
            cursor = obj_kw + 3;
            continue;
        };
        let (Ok(obj_str), Ok(gen_str)) = (std::str::from_utf8(obj_s), std::str::from_utf8(gen_s))
        else {
            cursor = obj_kw + 3;
            continue;
        };
        let (Ok(obj_num), Ok(gen_num)) = (obj_str.parse::<u32>(), gen_str.parse::<u32>()) else {
            cursor = obj_kw + 3;
            continue;
        };

        let body_start = obj_kw + 3;
        let Some(endobj_pos) = find_bytes_from(pdf, b"endobj", body_start) else {
            break;
        };
        let body = &pdf[body_start..endobj_pos];
        cursor = endobj_pos + 6;

        // Track stream objects so `/Contents` refs can be verified as actual streams
        // (rejecting indirect `/Contents` arrays instead of nesting an array ref).
        if find_bytes_from(body, b"\nstream", 0).is_some()
            || find_bytes_from(body, b"\rstream", 0).is_some()
        {
            stream_obj_nums.insert(obj_num);
            continue;
        }
        let Some(dict_start) = find_bytes_from(body, b"<<", 0) else {
            continue;
        };
        let Some(dict_end) = find_matching_dict_end(body, dict_start) else {
            continue;
        };
        let inner = trim_ascii_bytes(&body[dict_start + 2..dict_end]).to_vec();
        dicts.insert(
            obj_num,
            ParsedPage {
                obj_num,
                gen_num,
                dict_inner: inner,
            },
        );
    }

    (dicts, stream_obj_nums)
}

fn has_trailing_pdf_comment(bytes: &[u8]) -> bool {
    let line_start = bytes
        .iter()
        .rposition(|&b| b == b'\n' || b == b'\r')
        .map(|p| p + 1)
        .unwrap_or(0);
    let line = &bytes[line_start..];
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    while i < line.len() {
        let b = line[i];
        if paren_depth > 0 {
            if b == b'\\' {
                i = (i + 2).min(line.len());
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            i += 1;
            continue;
        }
        if b == b'<' && line.get(i + 1) == Some(&b'<') {
            i += 2;
            continue;
        }
        if b == b'<' {
            i += 1;
            while i < line.len() && line[i] != b'>' {
                i += 1;
            }
            if i < line.len() {
                i += 1;
            }
            continue;
        }
        if b == b'%' {
            return true;
        }
        i += 1;
    }
    false
}

fn push_pdf_sep(out: &mut Vec<u8>) {
    if has_trailing_pdf_comment(out) {
        out.push(b'\n');
    } else {
        out.push(b' ');
    }
}

fn contents_array_refs_are_streams(
    existing: &[u8],
    stream_obj_nums: &std::collections::BTreeSet<u32>,
) -> bool {
    let mut i = 0usize;
    while i < existing.len() {
        while i < existing.len() && existing[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= existing.len() {
            break;
        }
        if existing[i] == b'%' {
            while i < existing.len() && existing[i] != b'\n' && existing[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        let n_start = i;
        while i < existing.len() && existing[i].is_ascii_digit() {
            i += 1;
        }
        let n = &existing[n_start..i];
        while i < existing.len() && existing[i].is_ascii_whitespace() {
            i += 1;
        }
        let g_start = i;
        while i < existing.len() && existing[i].is_ascii_digit() {
            i += 1;
        }
        let g = &existing[g_start..i];
        while i < existing.len() && existing[i].is_ascii_whitespace() {
            i += 1;
        }
        if n.is_empty()
            || g.is_empty()
            || existing.get(i) != Some(&b'R')
            || !existing.get(i + 1).is_none_or(|&b| is_pdf_delimiter(b))
        {
            return false;
        }
        let Some(obj_num) = std::str::from_utf8(n)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            return false;
        };
        if !stream_obj_nums.contains(&obj_num) {
            return false;
        }
        i += 1;
    }
    true
}

fn parse_obj_num_from_ref(raw_ref: &str) -> Option<u32> {
    raw_ref.split_whitespace().next()?.parse::<u32>().ok()
}

fn parse_dict_u32_bytes(dict_inner: &[u8], key: &[u8]) -> Option<u32> {
    let pos = find_top_level_key(dict_inner, key)?;
    let mut j = pos + key.len();
    while j < dict_inner.len() && dict_inner[j].is_ascii_whitespace() {
        j += 1;
    }
    let start = j;
    while j < dict_inner.len() && dict_inner[j].is_ascii_digit() {
        j += 1;
    }
    if j == start {
        return None;
    }
    std::str::from_utf8(&dict_inner[start..j])
        .ok()?
        .parse::<u32>()
        .ok()
}

fn parse_indirect_ref_obj_num(dict_inner: &[u8], key: &[u8]) -> Option<u32> {
    let pos = find_top_level_key(dict_inner, key)?;
    let mut k = pos + key.len();
    while k < dict_inner.len() && dict_inner[k].is_ascii_whitespace() {
        k += 1;
    }
    let n_start = k;
    while k < dict_inner.len() && dict_inner[k].is_ascii_digit() {
        k += 1;
    }
    let n = &dict_inner[n_start..k];
    while k < dict_inner.len() && dict_inner[k].is_ascii_whitespace() {
        k += 1;
    }
    let g_start = k;
    while k < dict_inner.len() && dict_inner[k].is_ascii_digit() {
        k += 1;
    }
    let g = &dict_inner[g_start..k];
    while k < dict_inner.len() && dict_inner[k].is_ascii_whitespace() {
        k += 1;
    }
    if !n.is_empty()
        && !g.is_empty()
        && dict_inner.get(k) == Some(&b'R')
        && dict_inner.get(k + 1).is_none_or(|&b| is_pdf_delimiter(b))
    {
        return std::str::from_utf8(n).ok()?.parse::<u32>().ok();
    }
    None
}

fn is_page_dict(dict: &[u8]) -> bool {
    let Some(pos_rel) = find_top_level_key(dict, b"/Type") else {
        return false;
    };
    let mut pos = pos_rel + 5;
    while pos < dict.len() && dict[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if let Some(after_page) = dict[pos..].strip_prefix(b"/Page") {
        let next = after_page.first();
        return !matches!(next, Some(&b) if b.is_ascii_alphanumeric() || b == b'_');
    }
    false
}

fn find_matching_array_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'[') {
        return None;
    }
    let mut i = start;
    let mut depth = 0usize;
    let mut paren_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if paren_depth > 0 {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            i += 1;
            continue;
        }
        if b == b'<' && bytes.get(i + 1) == Some(&b'<') {
            i += 2;
            continue;
        }
        if b == b'<' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'>' {
                i += 1;
            }
            if i >= bytes.len() {
                return None;
            }
            i += 1;
            continue;
        }
        if b == b'[' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b']' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    None
}

fn parse_pdf_box(dict_inner: &[u8], key: &[u8]) -> Option<(f64, f64, f64, f64)> {
    let pos = find_top_level_key(dict_inner, key)?;
    let mut j = pos + key.len();
    while j < dict_inner.len() && dict_inner[j].is_ascii_whitespace() {
        j += 1;
    }
    if dict_inner.get(j) != Some(&b'[') {
        return None;
    }
    let close_pos = find_matching_array_end(dict_inner, j)?;
    let inner = std::str::from_utf8(&dict_inner[j + 1..close_pos]).ok()?;
    let nums: Vec<f64> = inner
        .split_whitespace()
        .filter_map(|t| t.parse::<f64>().ok())
        .collect();
    if nums.len() != 4 || nums.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let min_x = nums[0].min(nums[2]);
    let min_y = nums[1].min(nums[3]);
    let max_x = nums[0].max(nums[2]);
    let max_y = nums[1].max(nums[3]);
    Some((min_x, min_y, max_x, max_y))
}

fn choose_watermark_font_name(dict_inner: &[u8]) -> String {
    let mut candidate = "FWM".to_string();
    let mut idx = 0u32;
    loop {
        let needle = format!("/{candidate}");
        let nb = needle.as_bytes();
        let mut collides = false;
        let mut search = 0usize;
        while let Some(pos) = find_bytes_from(dict_inner, nb, search) {
            if dict_inner
                .get(pos + nb.len())
                .is_none_or(|&b| is_pdf_delimiter(b))
            {
                collides = true;
                break;
            }
            search = pos + nb.len();
        }
        if !collides {
            return candidate;
        }
        idx += 1;
        candidate = format!("FWM_{idx}");
    }
}

fn build_page_watermark_stream(
    dict_inner: &[u8],
    escaped_text: &str,
    font_name: &str,
) -> Result<String, WatermarkError> {
    let (min_x, min_y, max_x, max_y) = parse_pdf_box(dict_inner, b"/CropBox")
        .or_else(|| parse_pdf_box(dict_inner, b"/MediaBox"))
        .ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let width = max_x - min_x;
    let height = max_y - min_y;
    if !width.is_finite() || !height.is_finite() || width <= 20.0 || height <= 20.0 {
        return Err(WatermarkError::UnsupportedPdfStructure);
    }

    let font_size = (width.min(height) * 0.05).clamp(4.0, 18.0);
    let x = min_x + width * 0.08;
    let y1 = min_y + height * 0.30;
    let y2 = min_y + height * 0.65;

    Ok(format!(
        "Q\nq 0.60 g BT /{font_name} {font_size:.2} Tf 1 0 0 1 {x:.2} {y1:.2} Tm ({escaped_text}) Tj ET BT /{font_name} {font_size:.2} Tf 1 0 0 1 {x:.2} {y2:.2} Tm ({escaped_text}) Tj ET Q\n"
    ))
}

fn is_pdf_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}

fn rewrite_page_dict(
    dict_inner: &[u8],
    font_obj_id: u32,
    save_stream_obj_id: u32,
    wm_stream_obj_id: u32,
    font_name: &str,
    stream_obj_nums: &std::collections::BTreeSet<u32>,
) -> Result<Vec<u8>, WatermarkError> {
    let bytes = dict_inner;
    let mut out = Vec::with_capacity(bytes.len() + 128);
    let mut i = 0usize;
    let mut dict_depth = 0usize;
    let mut array_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut has_contents = false;
    let mut has_resources = false;

    while i < bytes.len() {
        let b = bytes[i];
        if paren_depth > 0 {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(b);
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                out.push(bytes[i]);
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'<' && bytes.get(i + 1) == Some(&b'<') {
            dict_depth += 1;
            out.extend_from_slice(b"<<");
            i += 2;
            continue;
        }
        if b == b'<' {
            let start_hex = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'>' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            out.extend_from_slice(&bytes[start_hex..i]);
            continue;
        }
        if b == b'>' && bytes.get(i + 1) == Some(&b'>') {
            dict_depth = dict_depth.saturating_sub(1);
            out.extend_from_slice(b">>");
            i += 2;
            continue;
        }
        if b == b'[' {
            array_depth += 1;
            out.push(b);
            i += 1;
            continue;
        }
        if b == b']' {
            array_depth = array_depth.saturating_sub(1);
            out.push(b);
            i += 1;
            continue;
        }
        if dict_depth == 0
            && array_depth == 0
            && bytes[i..].starts_with(b"/Contents")
            && bytes.get(i + 9).is_none_or(|&b| is_pdf_delimiter(b))
        {
            if has_contents {
                return Err(WatermarkError::UnsupportedPdfStructure);
            }
            has_contents = true;
            let mut j = i + 9;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) == Some(&b'[') {
                if let Some(close_pos) = find_matching_array_end(bytes, j) {
                    let existing = trim_ascii_bytes(&bytes[j + 1..close_pos]);
                    if !contents_array_refs_are_streams(existing, stream_obj_nums) {
                        return Err(WatermarkError::UnsupportedPdfStructure);
                    }
                    out.extend_from_slice(b"/Contents [");
                    out.extend_from_slice(format!("{save_stream_obj_id} 0 R ").as_bytes());
                    if !existing.is_empty() {
                        out.extend_from_slice(existing);
                        push_pdf_sep(&mut out);
                    }
                    out.extend_from_slice(format!("{wm_stream_obj_id} 0 R]").as_bytes());
                    i = close_pos + 1;
                    continue;
                }
                return Err(WatermarkError::UnsupportedPdfStructure);
            }
            // Single indirect ref: e.g. `4 0 R` (possibly immediately followed by `/Resources`, `<`, etc.)
            let mut k = j;
            let n_start = k;
            while k < bytes.len() && bytes[k].is_ascii_digit() {
                k += 1;
            }
            let n = &bytes[n_start..k];
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            let g_start = k;
            while k < bytes.len() && bytes[k].is_ascii_digit() {
                k += 1;
            }
            let g = &bytes[g_start..k];
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if !n.is_empty()
                && !g.is_empty()
                && bytes.get(k) == Some(&b'R')
                && bytes.get(k + 1).is_none_or(|&b| is_pdf_delimiter(b))
            {
                let target_obj_num = std::str::from_utf8(n)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .ok_or(WatermarkError::UnsupportedPdfStructure)?;
                // Reject indirect `/Contents` arrays (or missing refs) rather than nesting an array ref.
                if !stream_obj_nums.contains(&target_obj_num) {
                    return Err(WatermarkError::UnsupportedPdfStructure);
                }
                out.extend_from_slice(format!("/Contents [{save_stream_obj_id} 0 R ").as_bytes());
                out.extend_from_slice(n);
                out.push(b' ');
                out.extend_from_slice(g);
                out.extend_from_slice(format!(" R {wm_stream_obj_id} 0 R]").as_bytes());
                i = k + 1;
                continue;
            }
            // Fail closed rather than claiming watermarked: true with untouched /Contents.
            return Err(WatermarkError::UnsupportedPdfStructure);
        } else if dict_depth == 0
            && array_depth == 0
            && bytes[i..].starts_with(b"/Resources")
            && matches!(
                bytes.get(i + 10),
                None | Some(b' ' | b'\t' | b'\r' | b'\n' | b'<')
            )
        {
            let mut j = i + 10;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) == Some(&b'<') && bytes.get(j + 1) == Some(&b'<') {
                if let Some(end_pos) = find_matching_dict_end(bytes, j) {
                    has_resources = true;
                    let res_inner = trim_ascii_bytes(&bytes[j + 2..end_pos]);
                    let updated_res =
                        inject_font_into_resources(res_inner, font_obj_id, font_name)?;
                    out.extend_from_slice(b"/Resources << ");
                    out.extend_from_slice(&updated_res);
                    push_pdf_sep(&mut out);
                    out.extend_from_slice(b">>");
                    i = end_pos + 2;
                    continue;
                }
            }
            // Fail closed on indirect (`/Resources n 0 R`) or malformed resources
            // so we never duplicate `/Resources` or drop existing page resources.
            return Err(WatermarkError::UnsupportedPdfStructure);
        }

        out.push(bytes[i]);
        i += 1;
    }

    if !has_contents {
        push_pdf_sep(&mut out);
        out.extend_from_slice(
            format!("/Contents [{save_stream_obj_id} 0 R {wm_stream_obj_id} 0 R]").as_bytes(),
        );
    }
    if !has_resources {
        // Fail closed when `/Resources` is absent on the page dict (e.g. inherited
        // from a parent `/Pages` node) so existing inherited resources are not shadowed.
        return Err(WatermarkError::UnsupportedPdfStructure);
    }
    Ok(out)
}

fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn inject_font_into_resources(
    res_inner: &[u8],
    font_obj_id: u32,
    font_name: &str,
) -> Result<Vec<u8>, WatermarkError> {
    let mut i = 0usize;
    let mut dict_depth = 0usize;
    let mut array_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut out = Vec::with_capacity(res_inner.len() + 64);
    let mut injected = false;

    while i < res_inner.len() {
        let b = res_inner[i];
        if paren_depth > 0 {
            if b == b'\\' && i + 1 < res_inner.len() {
                out.push(b);
                out.push(res_inner[i + 1]);
                i += 2;
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
            }
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'%' {
            while i < res_inner.len() && res_inner[i] != b'\n' && res_inner[i] != b'\r' {
                out.push(res_inner[i]);
                i += 1;
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'<' && res_inner.get(i + 1) == Some(&b'<') {
            dict_depth += 1;
            out.extend_from_slice(b"<<");
            i += 2;
            continue;
        }
        if b == b'<' {
            let start_hex = i;
            i += 1;
            while i < res_inner.len() && res_inner[i] != b'>' {
                i += 1;
            }
            if i < res_inner.len() {
                i += 1;
            }
            out.extend_from_slice(&res_inner[start_hex..i]);
            continue;
        }
        if b == b'>' && res_inner.get(i + 1) == Some(&b'>') {
            dict_depth = dict_depth.saturating_sub(1);
            out.extend_from_slice(b">>");
            i += 2;
            continue;
        }
        if b == b'[' {
            array_depth += 1;
            out.push(b);
            i += 1;
            continue;
        }
        if b == b']' {
            array_depth = array_depth.saturating_sub(1);
            out.push(b);
            i += 1;
            continue;
        }
        if !injected
            && dict_depth == 0
            && array_depth == 0
            && res_inner[i..].starts_with(b"/Font")
            && matches!(
                res_inner.get(i + 5),
                None | Some(b' ' | b'\t' | b'\r' | b'\n' | b'<')
            )
        {
            let mut j = i + 5;
            while j < res_inner.len() && res_inner[j].is_ascii_whitespace() {
                j += 1;
            }
            if res_inner.get(j) == Some(&b'<') && res_inner.get(j + 1) == Some(&b'<') {
                if let Some(end_pos) = find_matching_dict_end(res_inner, j) {
                    let fonts_inner = trim_ascii_bytes(&res_inner[j + 2..end_pos]);
                    out.extend_from_slice(b"/Font << ");
                    if !fonts_inner.is_empty() {
                        out.extend_from_slice(fonts_inner);
                        push_pdf_sep(&mut out);
                    }
                    out.extend_from_slice(format!("/{font_name} {font_obj_id} 0 R >>").as_bytes());
                    injected = true;
                    i = end_pos + 2;
                    continue;
                }
            }
            // Fail closed on indirect (`/Font n 0 R`) or malformed font dictionaries
            // so we never duplicate `/Font` inside `/Resources`.
            return Err(WatermarkError::UnsupportedPdfStructure);
        }
        out.push(res_inner[i]);
        i += 1;
    }

    if !injected {
        push_pdf_sep(&mut out);
        out.extend_from_slice(format!("/Font << /{font_name} {font_obj_id} 0 R >>").as_bytes());
    }
    Ok(out)
}

fn apply_pdf_incremental_watermark(
    pdf: &[u8],
    clean_text: &str,
) -> Result<Vec<u8>, WatermarkError> {
    if !pdf.starts_with(b"%PDF-") {
        return Err(WatermarkError::InvalidPdf);
    }
    // Fail closed immediately for encrypted PDFs
    if find_bytes_from(pdf, b"/Encrypt", 0).is_some() {
        return Err(WatermarkError::EncryptedPdf);
    }

    let orig_startxref = parse_last_startxref(pdf)?;
    let (orig_size, root_ref) = extract_trailer_dict(pdf, orig_startxref)?;
    let (dicts, stream_obj_nums) = parse_indirect_dicts(pdf);
    let stream_bodies = collect_stream_bodies(pdf);
    for obj in dicts.values() {
        if dict_has_hex_escaped_name(&obj.dict_inner) {
            return Err(WatermarkError::UnsupportedPdfStructure);
        }
        if find_bytes_from(&obj.dict_inner, b"/ObjStm", 0).is_some() {
            return Err(WatermarkError::UnsupportedPdfStructure);
        }
    }
    for (dict_part, _) in stream_bodies.values() {
        if dict_has_hex_escaped_name(dict_part)
            || find_bytes_from(dict_part, b"/ObjStm", 0).is_some()
        {
            return Err(WatermarkError::UnsupportedPdfStructure);
        }
    }

    let dedup_pages: std::collections::BTreeMap<u32, &ParsedPage> = dicts
        .iter()
        .filter(|(_, obj)| is_page_dict(&obj.dict_inner))
        .map(|(&num, obj)| (num, obj))
        .collect();
    if dedup_pages.is_empty() {
        return Err(WatermarkError::InvalidPdf);
    }

    // Verify complete page coverage by walking Catalog -> Pages -> /Kids and matching
    // exact referenced page IDs against `/Count` and `dedup_pages` so orphan/fake `/Type /Page`
    // objects cannot mask an unwatermarked real page.
    let root_obj_num =
        parse_obj_num_from_ref(&root_ref).ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let catalog = dicts
        .get(&root_obj_num)
        .ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let pages_obj_num = parse_indirect_ref_obj_num(&catalog.dict_inner, b"/Pages")
        .ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let pages_root = dicts
        .get(&pages_obj_num)
        .ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let declared_count = parse_dict_u32_bytes(&pages_root.dict_inner, b"/Count")
        .ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let mut visited_nodes = std::collections::BTreeSet::new();
    let mut referenced_page_ids = std::collections::BTreeSet::new();
    collect_referenced_page_ids(
        &dicts,
        pages_obj_num,
        0,
        &mut visited_nodes,
        &mut referenced_page_ids,
    )?;
    if declared_count == 0
        || referenced_page_ids.len() != declared_count as usize
        || dedup_pages.len() != declared_count as usize
        || !referenced_page_ids
            .iter()
            .all(|id| dedup_pages.contains_key(id))
    {
        return Err(WatermarkError::UnsupportedPdfStructure);
    }

    // Validate q/Q graphics-state balance across each page's ordered `/Contents`
    // sequence (never unrelated non-page streams, and never each split stream in
    // isolation since a `q` in one stream may be closed by a `Q` in a later stream).
    for page in dedup_pages.values() {
        let content_ids = parse_page_contents_obj_ids(&page.dict_inner)?;
        if content_ids.is_empty() {
            continue;
        }
        let mut page_streams: Vec<&[u8]> = Vec::with_capacity(content_ids.len());
        let mut all_uncompressed = true;
        for id in content_ids {
            match stream_bodies.get(&id) {
                Some((dict_part, data)) if find_bytes_from(dict_part, b"/Filter", 0).is_none() => {
                    page_streams.push(data.as_slice());
                }
                _ => {
                    all_uncompressed = false;
                    break;
                }
            }
        }
        if all_uncompressed {
            check_uncompressed_streams_q_balance(&page_streams)?;
        }
    }

    let escaped = escape_pdf_ascii_string(clean_text);

    // Build page-specific watermark streams anchored inside each page's visible
    // CropBox/MediaBox using a collision-free font resource name per page.
    let mut page_wm_streams: Vec<(&ParsedPage, String, String)> =
        Vec::with_capacity(dedup_pages.len());
    for page in dedup_pages.values() {
        let font_name = choose_watermark_font_name(&page.dict_inner);
        let wm_stream = build_page_watermark_stream(&page.dict_inner, &escaped, &font_name)?;
        page_wm_streams.push((page, font_name, wm_stream));
    }

    // Isolate original page contents with leading `q` (save_stream_obj_id) and
    // trailing `Q` so any CTM or clipping path left active by the original stream
    // is reset before drawing the watermark.
    let max_existing_id = dicts
        .keys()
        .chain(stream_obj_nums.iter())
        .copied()
        .max()
        .unwrap_or(0);
    let min_next_id = max_existing_id
        .checked_add(1)
        .ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let font_obj_id = orig_size.max(min_next_id);
    let save_stream_obj_id = font_obj_id
        .checked_add(1)
        .ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let mut next_obj_id = save_stream_obj_id
        .checked_add(1)
        .ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let save_stream = "q\n";
    let total_wm_bytes: usize = page_wm_streams.iter().map(|(_, _, s)| s.len()).sum();

    let mut out = Vec::with_capacity(pdf.len() + total_wm_bytes + 1024);
    out.extend_from_slice(pdf);
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }

    // Track (obj_num, gen_num, byte_offset) for xref subsections
    let mut entries: Vec<(u32, u32, usize)> = Vec::with_capacity(page_wm_streams.len() * 2 + 2);

    // 1. Font object
    entries.push((font_obj_id, 0, out.len()));
    let font_obj = format!(
        "{font_obj_id} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    );
    out.extend_from_slice(font_obj.as_bytes());

    // 2. Leading graphics-state save stream object
    entries.push((save_stream_obj_id, 0, out.len()));
    let save_obj = format!(
        "{save_stream_obj_id} 0 obj\n<< /Length {} >>\nstream\n{save_stream}endstream\nendobj\n",
        save_stream.len()
    );
    out.extend_from_slice(save_obj.as_bytes());

    // 3. Per-page watermark content streams + updated page dictionaries
    for (page, font_name, wm_stream) in page_wm_streams {
        let wm_stream_obj_id = next_obj_id;
        next_obj_id = next_obj_id
            .checked_add(1)
            .ok_or(WatermarkError::UnsupportedPdfStructure)?;

        entries.push((wm_stream_obj_id, 0, out.len()));
        let stream_obj = format!(
            "{wm_stream_obj_id} 0 obj\n<< /Length {} >>\nstream\n{wm_stream}endstream\nendobj\n",
            wm_stream.len()
        );
        out.extend_from_slice(stream_obj.as_bytes());

        let updated_inner = rewrite_page_dict(
            &page.dict_inner,
            font_obj_id,
            save_stream_obj_id,
            wm_stream_obj_id,
            &font_name,
            &stream_obj_nums,
        )?;
        entries.push((page.obj_num, page.gen_num, out.len()));
        out.extend_from_slice(format!("{} {} obj\n<< ", page.obj_num, page.gen_num).as_bytes());
        out.extend_from_slice(&updated_inner);
        push_pdf_sep(&mut out);
        out.extend_from_slice(b">>\nendobj\n");
    }

    let new_size = next_obj_id;

    // 4. Write sorted classic xref table + trailer
    entries.sort_by_key(|(num, _, _)| *num);
    let new_xref_offset = out.len();
    out.extend_from_slice(b"xref\n");

    let mut idx = 0usize;
    while idx < entries.len() {
        let start_num = entries[idx].0;
        let mut end = idx + 1;
        while end < entries.len() && entries[end].0 == entries[end - 1].0 + 1 {
            end += 1;
        }
        let count = end - idx;
        out.extend_from_slice(format!("{start_num} {count}\n").as_bytes());
        for &(_, gen, offset) in &entries[idx..end] {
            out.extend_from_slice(format!("{offset:010} {gen:05} n \n").as_bytes());
        }
        idx = end;
    }

    let trailer = format!(
        "trailer\n<< /Size {new_size} /Root {root_ref} /Prev {orig_startxref} >>\nstartxref\n{new_xref_offset}\n%%EOF\n"
    );
    out.extend_from_slice(trailer.as_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use files_content_engine_extractor::{extract_text, ExtractLimits};

    pub fn build_minimal_pdf(body_text: &str) -> Vec<u8> {
        let stream = format!("BT /F1 12 Tf 72 720 Td ({body_text}) Tj ET\n");
        let objs = vec![
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{stream}endstream\nendobj\n",
                stream.len()
            ),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ];
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = vec![0usize];
        for obj in &objs {
            offsets.push(pdf.len());
            pdf.extend_from_slice(obj.as_bytes());
        }
        let xref_offset = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets[1..] {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        pdf
    }

    #[test]
    fn watermarks_pdf_preserving_extractable_text_and_fails_closed_on_invalid_inputs() {
        let base_pdf = build_minimal_pdf("Quarterly Revenue Report");
        let watermarked = apply_dynamic_watermark(
            &base_pdf,
            "application/pdf",
            "viewer@corp.test | CONFIDENTIAL",
        )
        .expect("watermark");

        assert!(watermarked.len() > base_pdf.len());
        let text = String::from_utf8_lossy(&watermarked);
        assert!(text.contains("viewer@corp.test | CONFIDENTIAL"));
        assert!(text.contains("/Prev "));

        let extracted = extract_text(
            &watermarked,
            "application/pdf",
            "report.pdf",
            10_000,
            &ExtractLimits::default(),
            None,
        )
        .expect("extract watermarked pdf");
        assert!(extracted.excerpt.contains("Quarterly Revenue Report"));
        assert!(extracted.excerpt.contains("viewer@corp.test"));

        // Text watermark
        let wm_txt = apply_dynamic_watermark(b"hello", "text/plain", "user@test.local").unwrap();
        assert!(String::from_utf8(wm_txt)
            .unwrap()
            .starts_with("[FILES WATERMARK: user@test.local]\nhello"));

        // Encrypted PDF rejected
        let enc_pdf = b"%PDF-1.4\n1 0 obj << /Encrypt 2 0 R >> endobj\n%%EOF\n";
        assert_eq!(
            apply_dynamic_watermark(enc_pdf, "application/pdf", "u@test"),
            Err(WatermarkError::EncryptedPdf)
        );

        // Unsupported binary format rejected
        assert_eq!(
            apply_dynamic_watermark(b"\x01\x02\x03", "application/octet-stream", "u@test"),
            Err(WatermarkError::UnsupportedMediaType)
        );
    }

    fn build_pdf_with_page_dict(page_dict_body: &str) -> Vec<u8> {
        let stream = b"BT /F1 12 Tf 72 720 Td (Hello) Tj ET\n";
        let objs = vec![
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
            format!("3 0 obj\n<< {page_dict_body} >>\nendobj\n"),
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
                stream.len(),
                String::from_utf8_lossy(stream)
            ),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
            "6 0 obj\n<< /Font << /F1 5 0 R >> >>\nendobj\n".to_string(),
        ];
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = vec![0usize];
        for obj in &objs {
            offsets.push(pdf.len());
            pdf.extend_from_slice(obj.as_bytes());
        }
        let xref_offset = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets[1..] {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        pdf
    }

    #[test]
    fn rejects_indirect_and_inherited_page_resources() {
        let indirect_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources 6 0 R",
        );
        assert_eq!(
            apply_dynamic_watermark(&indirect_pdf, "application/pdf", "u@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );

        let inherited_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R",
        );
        assert_eq!(
            apply_dynamic_watermark(&inherited_pdf, "application/pdf", "u@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );

        let indirect_font_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font 7 0 R >>",
        );
        assert_eq!(
            apply_dynamic_watermark(&indirect_font_pdf, "application/pdf", "u@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );
    }

    #[test]
    fn handles_utf8_page_dict_and_isolates_original_graphics_state() {
        let utf8_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /T (日本語注釈) /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> /Note (透かし確認) >>",
        );
        let out = apply_dynamic_watermark(&utf8_pdf, "application/pdf", "viewer@corp.test")
            .expect("must not panic on multibyte UTF-8 in page/resources dict");
        let text = String::from_utf8_lossy(&out);
        // Wrapped contents: [save_stream 0 R 4 0 R wm_stream 0 R]
        assert!(text.contains("/Contents [8 0 R 4 0 R 9 0 R]"));
        assert!(text.contains("stream\nq\nendstream"));
        assert!(text.contains("stream\nQ\nq 0.60 g "));
    }

    #[test]
    fn preserves_binary_utf16be_strings_and_places_watermark_inside_visible_bounds() {
        let utf16_bytes: &[u8] = b"/T (\xfe\xff\x00H\x00i)";
        let stream = b"BT /F1 12 Tf 10 20 Td (Small) Tj ET\n";
        let mut page_obj = b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /CropBox [10 20 110 120] ".to_vec();
        page_obj.extend_from_slice(utf16_bytes);
        page_obj.extend_from_slice(
            b" /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        );
        let objs: Vec<Vec<u8>> = vec![
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_vec(),
            b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_vec(),
            page_obj,
            {
                let mut o =
                    format!("4 0 obj\n<< /Length {} >>\nstream\n", stream.len()).into_bytes();
                o.extend_from_slice(stream);
                o.extend_from_slice(b"endstream\nendobj\n");
                o
            },
            b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_vec(),
        ];
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = vec![0usize];
        for obj in &objs {
            offsets.push(pdf.len());
            pdf.extend_from_slice(obj);
        }
        let xref_offset = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets[1..] {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );

        let out = apply_dynamic_watermark(&pdf, "application/pdf", "wm@test")
            .expect("watermark small CropBox + UTF-16BE PDF");
        // Exact raw UTF-16BE bytes must survive in the rewritten page dictionary (last occurrence).
        let first_pos = find_bytes_from(&out, utf16_bytes, 0).expect("orig utf16");
        let second_pos = find_bytes_from(&out, utf16_bytes, first_pos + utf16_bytes.len());
        assert!(
            second_pos.is_some(),
            "rewritten page dict must preserve raw UTF-16BE bytes"
        );

        // Watermark coordinates must be computed inside CropBox [10 20 110 120] (100x100):
        // x = 10 + 8 = 18.00, y1 = 20 + 30 = 50.00, y2 = 20 + 65 = 85.00, font = 5.00
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("/FWM 5.00 Tf 1 0 0 1 18.00 50.00 Tm (wm@test) Tj"));
        assert!(text.contains("/FWM 5.00 Tf 1 0 0 1 18.00 85.00 Tm (wm@test) Tj"));

        // Degenerate/missing page box must fail closed
        let no_box_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >>",
        );
        assert_eq!(
            apply_dynamic_watermark(&no_box_pdf, "application/pdf", "wm@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );
    }

    #[test]
    fn rewrites_compact_contents_ref_and_fails_closed_on_unrewritable_contents() {
        let compact_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R/Resources<< /Font << /F1 5 0 R >> >>",
        );
        let out = apply_dynamic_watermark(&compact_pdf, "application/pdf", "compact@test")
            .expect("compact /Contents 4 0 R/Resources must be rewritten");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("/Contents [8 0 R 4 0 R 9 0 R]/Resources <<"));

        let bad_contents_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents (inline) /Resources << /Font << /F1 5 0 R >> >>",
        );
        assert_eq!(
            apply_dynamic_watermark(&bad_contents_pdf, "application/pdf", "compact@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );
    }

    #[test]
    fn discovers_tab_delimited_obj_and_verifies_declared_page_count() {
        let s1 = b"BT /F1 12 Tf 72 720 Td (Page One) Tj ET\n";
        let s2 = b"BT /F1 12 Tf 72 720 Td (Page Two) Tj ET\n";
        let objs = vec![
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R /Resources << /Font << /F1 7 0 R >> >> >>\nendobj\n".to_string(),
            // Tab before `obj` on page 2
            "4 0\tobj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 6 0 R /Resources << /Font << /F1 7 0 R >> >> >>\nendobj\n".to_string(),
            format!("5 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", s1.len(), String::from_utf8_lossy(s1)),
            format!("6 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", s2.len(), String::from_utf8_lossy(s2)),
            "7 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ];
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = vec![0usize];
        for o in &objs {
            offsets.push(pdf.len());
            pdf.extend_from_slice(o.as_bytes());
        }
        let xref_offset = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets[1..] {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );

        let out = apply_dynamic_watermark(&pdf, "application/pdf", "both-pages@test")
            .expect("both pages including tab-delimited obj must be watermarked");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("/Contents [9 0 R 5 0 R 10 0 R]"));
        assert!(text.contains("/Contents [9 0 R 6 0 R 11 0 R]"));

        // Mismatched /Count must fail closed rather than partially watermarking
        let bad_count_pdf = String::from_utf8(pdf)
            .unwrap()
            .replace("/Count 2", "/Count 3")
            .into_bytes();
        assert_eq!(
            apply_dynamic_watermark(&bad_count_pdf, "application/pdf", "both-pages@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );
    }

    #[test]
    fn avoids_font_name_collision_when_page_already_defines_fwm() {
        let colliding_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /FWM 5 0 R >> >>",
        );
        let out = apply_dynamic_watermark(&colliding_pdf, "application/pdf", "nocollide@test")
            .expect("must pick non-colliding font resource name");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("/Font << /FWM 5 0 R /FWM_1 7 0 R >>"));
        assert!(text.contains("BT /FWM_1 "));
        assert!(!text.contains("/FWM 5 0 R /FWM 7 0 R"));
    }

    #[test]
    fn ignores_nested_annotation_contents_and_string_literals_when_rewriting_page_dict() {
        let annot_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [<< /Subtype /Text /Contents (comment text) /Note (nested (>>) /Contents) >>] /Note (literal /Contents \\(fake\\)) /Contents 4 0 R /Resources << /Note (literal /Font) /Font << /F1 5 0 R >> >>",
        );
        let out = apply_dynamic_watermark(&annot_pdf, "application/pdf", "annot@test")
            .expect("nested annotation /Contents must not be treated as page /Contents");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains(
            "/Annots [<< /Subtype /Text /Contents (comment text) /Note (nested (>>) /Contents) >>]"
        ));
        assert!(text.contains("/Contents [8 0 R 4 0 R 9 0 R]"));
        assert!(text.contains("/Note (literal /Font) /Font << /F1 5 0 R /FWM 7 0 R >>"));
    }

    #[test]
    fn preserves_hex_string_adjacent_to_closing_dict_delimiter() {
        let stream = b"BT /F1 12 Tf 72 720 Td (Hex) Tj ET\n";
        let objs = vec![
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> /LastModified <443A3230323631323139>>>\nendobj\n".to_string(),
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
                stream.len(),
                String::from_utf8_lossy(stream)
            ),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ];
        let mut compact_hex_pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = vec![0usize];
        for o in &objs {
            offsets.push(compact_hex_pdf.len());
            compact_hex_pdf.extend_from_slice(o.as_bytes());
        }
        let xref_offset = compact_hex_pdf.len();
        compact_hex_pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets[1..] {
            compact_hex_pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        compact_hex_pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        let out = apply_dynamic_watermark(&compact_hex_pdf, "application/pdf", "hex@test")
            .expect("hex string immediately before >> must parse cleanly");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("/LastModified <443A3230323631323139> >>\nendobj"));
    }

    #[test]
    fn preserves_comment_newlines_and_rejects_indirect_contents_array() {
        let comment_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R % note\n>> >> /Note (ok) % trailing\n",
        );
        let out = apply_dynamic_watermark(&comment_pdf, "application/pdf", "comment@test")
            .expect("trailing PDF comments must not swallow inserted entries or >>");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("/F1 5 0 R % note\n/FWM 7 0 R >>"));
        assert!(text.contains("/Note (ok) % trailing\n>>\nendobj"));

        // Indirect /Contents array (`6 0 obj [4 0 R] endobj`) must fail closed
        let stream = b"BT /F1 12 Tf 72 720 Td (IndirectArr) Tj ET\n";
        let objs = vec![
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 6 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
                stream.len(),
                String::from_utf8_lossy(stream)
            ),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
            "6 0 obj\n[4 0 R]\nendobj\n".to_string(),
        ];
        let mut indirect_arr_pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = vec![0usize];
        for o in &objs {
            offsets.push(indirect_arr_pdf.len());
            indirect_arr_pdf.extend_from_slice(o.as_bytes());
        }
        let xref_offset = indirect_arr_pdf.len();
        indirect_arr_pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets[1..] {
            indirect_arr_pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        indirect_arr_pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        assert_eq!(
            apply_dynamic_watermark(&indirect_arr_pdf, "application/pdf", "comment@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );
    }

    #[test]
    fn ignores_commented_closing_bracket_inside_contents_array() {
        let pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents [4 0 R % ] fake close\n] /Resources << /Font << /F1 5 0 R >> >>",
        );
        let out = apply_dynamic_watermark(&pdf, "application/pdf", "arrcomment@test")
            .expect("commented ] inside /Contents array must be ignored");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("/Contents [8 0 R 4 0 R % ] fake close\n9 0 R] /Resources <<"));
        assert!(!text.contains("9 0 R]]"));
    }

    #[test]
    fn rejects_hex_escaped_names_xrefstm_objstm_duplicate_contents_orphan_page_unbalanced_q_and_size_overflow(
    ) {
        // 1. `/#43ontents` hex-escape bypass rejected
        let hex_contents_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /#43ontents 4 0 R /Resources << /Font << /F1 5 0 R >> >>",
        );
        assert_eq!(
            apply_dynamic_watermark(&hex_contents_pdf, "application/pdf", "hex@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );

        // 2. `/#45ncrypt` hex-escape bypass in trailer rejected
        let enc_hex = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >>",
        );
        let enc_hex_replaced = String::from_utf8_lossy(&enc_hex)
            .replace("/Root 1 0 R", "/Root 1 0 R /#45ncrypt 9 0 R")
            .into_bytes();
        assert_eq!(
            apply_dynamic_watermark(&enc_hex_replaced, "application/pdf", "enchex@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );

        // 3. Hybrid `/XRefStm` trailer rejected
        let xrefstm_pdf = String::from_utf8_lossy(&enc_hex)
            .replace("/Root 1 0 R", "/Root 1 0 R /XRefStm 100")
            .into_bytes();
        assert_eq!(
            apply_dynamic_watermark(&xrefstm_pdf, "application/pdf", "xrefstm@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );

        // 4. Duplicate `/Contents` keys rejected
        let dup_contents_pdf = build_pdf_with_page_dict(
            "/Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >>",
        );
        assert_eq!(
            apply_dynamic_watermark(&dup_contents_pdf, "application/pdf", "dup@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );

        // 5. Unbalanced `q` / `Q` inside uncompressed content stream rejected
        let unbalanced_stream = b"q 0 0 0 0 cm BT /F1 12 Tf (hi) Tj ET";
        let objs = [
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
                unbalanced_stream.len(),
                String::from_utf8_lossy(unbalanced_stream)
            ),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ];
        let mut unbalanced_pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = vec![0usize];
        for o in &objs {
            offsets.push(unbalanced_pdf.len());
            unbalanced_pdf.extend_from_slice(o.as_bytes());
        }
        let xref_off = unbalanced_pdf.len();
        unbalanced_pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in &offsets[1..] {
            unbalanced_pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        unbalanced_pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        assert_eq!(
            apply_dynamic_watermark(&unbalanced_pdf, "application/pdf", "qbal@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );

        // 6. Orphan `/Type /Page` not referenced by `/Pages -> /Kids` rejected
        let orphan_objs = [
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
            "4 0 obj\n<< /Length 2 >>\nstream\n\n\nendstream\nendobj\n".to_string(),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
            "6 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
        ];
        let mut orphan_pdf = b"%PDF-1.4\n".to_vec();
        let mut o_off = vec![0usize];
        for o in &orphan_objs {
            o_off.push(orphan_pdf.len());
            orphan_pdf.extend_from_slice(o.as_bytes());
        }
        let ox = orphan_pdf.len();
        orphan_pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", orphan_objs.len() + 1).as_bytes(),
        );
        for off in &o_off[1..] {
            orphan_pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        orphan_pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{ox}\n%%EOF\n",
                orphan_objs.len() + 1
            )
            .as_bytes(),
        );
        assert_eq!(
            apply_dynamic_watermark(&orphan_pdf, "application/pdf", "orphan@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );

        // 7. `/Size 4294967295` overflow rejected without panic
        let overflow_pdf = String::from_utf8_lossy(&enc_hex)
            .replace("/Size 7", "/Size 4294967295")
            .into_bytes();
        assert_ne!(
            overflow_pdf, enc_hex,
            "test fixture replacement for /Size must match"
        );
        assert_eq!(
            apply_dynamic_watermark(&overflow_pdf, "application/pdf", "overflow@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );
    }

    #[test]
    fn validates_q_balance_across_split_page_contents_and_ignores_non_page_streams() {
        let build_pdf = |objs: &[String]| -> Vec<u8> {
            let mut pdf = b"%PDF-1.4\n".to_vec();
            let mut offsets = vec![0usize];
            for o in objs {
                offsets.push(pdf.len());
                pdf.extend_from_slice(o.as_bytes());
            }
            let xref_pos = pdf.len();
            pdf.extend_from_slice(
                format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
            );
            for off in &offsets[1..] {
                pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            pdf.extend_from_slice(
                format!(
                    "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                    objs.len() + 1
                )
                .as_bytes(),
            );
            pdf
        };

        // Valid split `/Contents [4 0 R 5 0 R]` where `q` in stream 4 is closed by `Q` in stream 5,
        // plus an unrelated non-page stream 7 containing bare `q`.
        let s4 = b"q BT /F1 12 Tf (part1) Tj ET\n";
        let s5 = b"Q\n";
        let s7 = b"q non-page raw stream";
        let valid_split = build_pdf(&[
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents [4 0 R 5 0 R] /Resources << /Font << /F1 6 0 R >> >> >>\nendobj\n".to_string(),
            format!("4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", s4.len(), String::from_utf8_lossy(s4)),
            format!("5 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", s5.len(), String::from_utf8_lossy(s5)),
            "6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
            format!("7 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", s7.len(), String::from_utf8_lossy(s7)),
        ]);
        let wm = apply_dynamic_watermark(&valid_split, "application/pdf", "split@test")
            .expect("split q/Q balanced across page /Contents and non-page stream must succeed");
        assert!(String::from_utf8_lossy(&wm).contains("split@test"));

        // Unbalanced `q` across split page `/Contents [4 0 R 5 0 R]` must still fail closed.
        let bad_s5 = b"BT /F1 12 Tf (no close) Tj ET\n";
        let unbalanced_split = build_pdf(&[
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents [4 0 R 5 0 R] /Resources << /Font << /F1 6 0 R >> >> >>\nendobj\n".to_string(),
            format!("4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", s4.len(), String::from_utf8_lossy(s4)),
            format!("5 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", bad_s5.len(), String::from_utf8_lossy(bad_s5)),
            "6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ]);
        assert_eq!(
            apply_dynamic_watermark(&unbalanced_split, "application/pdf", "split@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );

        // Resource names `/Q` and `/q` inside content streams must not be treated as q/Q operators.
        let named_q_stream = b"BT /Q 12 Tf (hello) Tj ET\n";
        let named_q_pdf = build_pdf(&[
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /Q 5 0 R >> >> >>\nendobj\n".to_string(),
            format!("4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", named_q_stream.len(), String::from_utf8_lossy(named_q_stream)),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ]);
        let named_q_wm = apply_dynamic_watermark(&named_q_pdf, "application/pdf", "fontq@test")
            .expect("font resource named /Q must not trigger q/Q imbalance");
        assert!(String::from_utf8_lossy(&named_q_wm).contains("fontq@test"));

        // PDF comments inside `/Kids [...]` must be skipped when resolving page-tree children.
        let kids_comment_stream = b"BT /F1 12 Tf (ok) Tj ET\n";
        let kids_comment_pdf = build_pdf(&[
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R % sole page comment\n] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
            format!("4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", kids_comment_stream.len(), String::from_utf8_lossy(kids_comment_stream)),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ]);
        let kids_comment_wm =
            apply_dynamic_watermark(&kids_comment_pdf, "application/pdf", "kidscomment@test")
                .expect("comment inside /Kids array must be ignored");
        assert!(String::from_utf8_lossy(&kids_comment_wm).contains("kidscomment@test"));

        // Inline image data (`BI ... ID  Q  EI`) containing ` Q ` pixel bytes must be ignored.
        let inline_img_stream = b"q BI /W 1 /H 1 /CS /RGB /BPC 8 ID  Q  EI Q\n";
        let inline_img_pdf = build_pdf(&[
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
                inline_img_stream.len(),
                String::from_utf8_lossy(inline_img_stream)
            ),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ]);
        let inline_img_wm =
            apply_dynamic_watermark(&inline_img_pdf, "application/pdf", "inlineimg@test")
                .expect("inline image pixel bytes ` Q ` must not trigger q/Q imbalance");
        assert!(String::from_utf8_lossy(&inline_img_wm).contains("inlineimg@test"));

        // Literal string split across `/Contents [4 0 R 5 0 R]` containing `Q` must succeed.
        let lit_p1 = b"BT /F1 12 Tf (abc\n";
        let lit_p2 = b"Q xyz) Tj ET\n";
        let split_lit_pdf = build_pdf(&[
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents [4 0 R 5 0 R] /Resources << /Font << /F1 6 0 R >> >> >>\nendobj\n".to_string(),
            format!("4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", lit_p1.len(), String::from_utf8_lossy(lit_p1)),
            format!("5 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n", lit_p2.len(), String::from_utf8_lossy(lit_p2)),
            "6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ]);
        let split_lit_wm =
            apply_dynamic_watermark(&split_lit_pdf, "application/pdf", "splitlit@test")
                .expect("literal string split across /Contents streams must preserve paren_depth");
        assert!(String::from_utf8_lossy(&split_lit_wm).contains("splitlit@test"));

        // Marked-content property dictionary containing `(> Q)` must consume `<<`/`>>`
        // before hex-string detection so `Q` inside the literal string is ignored.
        let mc_stream = b"/Span << /ActualText (> Q) >> BDC BT /F1 12 Tf (hi) Tj ET EMC\n";
        let mc_pdf = build_pdf(&[
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
                mc_stream.len(),
                String::from_utf8_lossy(mc_stream)
            ),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ]);
        let mc_wm = apply_dynamic_watermark(&mc_pdf, "application/pdf", "mcdict@test")
            .expect("marked-content dictionary with (> Q) must succeed");
        assert!(String::from_utf8_lossy(&mc_wm).contains("mcdict@test"));

        // Hex-escaped name inside a nested `<< ... >>` dict must still be rejected.
        let nested_hex_pdf = build_pdf(&[
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_string(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_string(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Note << /ActualText (> ) /#41 1 >> /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n".to_string(),
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
                b"BT /F1 12 Tf (ok) Tj ET\n".len(),
                "BT /F1 12 Tf (ok) Tj ET\n"
            ),
            "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_string(),
        ]);
        assert_eq!(
            apply_dynamic_watermark(&nested_hex_pdf, "application/pdf", "nestedhex@test"),
            Err(WatermarkError::UnsupportedPdfStructure)
        );
    }
}
