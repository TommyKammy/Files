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
    let dict_str = String::from_utf8_lossy(&tail[dict_start..dict_end + 2]);
    if dict_str.contains("/Encrypt") {
        return Err(WatermarkError::EncryptedPdf);
    }
    let size = parse_dict_u32(&dict_str, "/Size").ok_or(WatermarkError::UnsupportedPdfStructure)?;
    let root =
        parse_indirect_ref(&dict_str, "/Root").ok_or(WatermarkError::UnsupportedPdfStructure)?;
    Ok((size, root))
}

fn find_matching_dict_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut depth = 0usize;
    let mut in_string = false;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b')' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'(' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'<' && bytes[i + 1] == b'<' {
            depth += 1;
            i += 2;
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
    dict_inner: String,
}

fn parse_page_objects(pdf: &[u8]) -> Vec<ParsedPage> {
    let text = String::from_utf8_lossy(pdf);
    let mut pages = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel) = text[cursor..].find(" obj") {
        let obj_kw = cursor + rel;
        let line_start = text[..obj_kw]
            .rfind(['\n', '\r'])
            .map(|p| p + 1)
            .unwrap_or(0);
        let header = text[line_start..obj_kw].trim();
        let mut parts = header.split_whitespace();
        let (Some(obj_s), Some(gen_s), None) = (parts.next(), parts.next(), parts.next()) else {
            cursor = obj_kw + 4;
            continue;
        };
        let (Ok(obj_num), Ok(gen_num)) = (obj_s.parse::<u32>(), gen_s.parse::<u32>()) else {
            cursor = obj_kw + 4;
            continue;
        };

        let body_start = obj_kw + 4;
        let Some(endobj_rel) = text[body_start..].find("endobj") else {
            break;
        };
        let body = &text[body_start..body_start + endobj_rel];
        cursor = body_start + endobj_rel + 6;

        // Skip stream objects; /Page objects are pure dictionaries
        if body.contains("\nstream") || body.contains("\rstream") {
            continue;
        }
        let body_bytes = body.as_bytes();
        let Some(dict_start) = find_bytes_from(body_bytes, b"<<", 0) else {
            continue;
        };
        let Some(dict_end) = find_matching_dict_end(body_bytes, dict_start) else {
            continue;
        };
        let dict_str = &body[dict_start..dict_end + 2];
        if is_page_dict(dict_str) {
            let inner = dict_str[2..dict_str.len() - 2].trim().to_string();
            pages.push(ParsedPage {
                obj_num,
                gen_num,
                dict_inner: inner,
            });
        }
    }

    pages
}

fn is_page_dict(dict: &str) -> bool {
    let mut search = 0usize;
    while let Some(rel) = dict[search..].find("/Type") {
        let pos = search + rel + 5;
        let rest = dict[pos..].trim_start();
        if let Some(after_page) = rest.strip_prefix("/Page") {
            let next = after_page.chars().next();
            return !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '_');
        }
        search = pos;
    }
    false
}

fn rewrite_page_dict(
    dict_inner: &str,
    font_obj_id: u32,
    save_stream_obj_id: u32,
    wm_stream_obj_id: u32,
) -> Result<Vec<u8>, WatermarkError> {
    let bytes = dict_inner.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + 128);
    let mut i = 0usize;
    let mut has_contents = false;
    let mut has_resources = false;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"/Contents")
            && matches!(
                bytes.get(i + 9),
                None | Some(b' ' | b'\t' | b'\r' | b'\n' | b'[')
            )
        {
            has_contents = true;
            let mut j = i + 9;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) == Some(&b'[') {
                if let Some(close_rel) = bytes[j..].iter().position(|&b| b == b']') {
                    let existing = trim_ascii_bytes(&bytes[j + 1..j + close_rel]);
                    out.extend_from_slice(b"/Contents [");
                    out.extend_from_slice(format!("{save_stream_obj_id} 0 R ").as_bytes());
                    if !existing.is_empty() {
                        out.extend_from_slice(existing);
                        out.push(b' ');
                    }
                    out.extend_from_slice(format!("{wm_stream_obj_id} 0 R]").as_bytes());
                    i = j + close_rel + 1;
                    continue;
                }
            } else {
                // Single indirect ref: e.g. `4 0 R`
                let rest = &bytes[j..];
                let mut tokens = rest
                    .split(|b| b.is_ascii_whitespace())
                    .filter(|s| !s.is_empty());
                if let (Some(n), Some(g), Some(r)) = (tokens.next(), tokens.next(), tokens.next()) {
                    if !n.is_empty()
                        && n.iter().all(|b| b.is_ascii_digit())
                        && !g.is_empty()
                        && g.iter().all(|b| b.is_ascii_digit())
                        && r == b"R"
                    {
                        if let Some(r_end) = rest.iter().position(|&b| b == b'R').map(|p| p + 1) {
                            out.extend_from_slice(
                                format!("/Contents [{save_stream_obj_id} 0 R ").as_bytes(),
                            );
                            out.extend_from_slice(n);
                            out.push(b' ');
                            out.extend_from_slice(g);
                            out.extend_from_slice(format!(" R {wm_stream_obj_id} 0 R]").as_bytes());
                            i = j + r_end;
                            continue;
                        }
                    }
                }
            }
        } else if bytes[i..].starts_with(b"/Resources")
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
                    let updated_res = inject_font_into_resources(res_inner, font_obj_id)?;
                    out.extend_from_slice(b"/Resources << ");
                    out.extend_from_slice(&updated_res);
                    out.extend_from_slice(b" >>");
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
        out.extend_from_slice(
            format!(" /Contents [{save_stream_obj_id} 0 R {wm_stream_obj_id} 0 R]").as_bytes(),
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
) -> Result<Vec<u8>, WatermarkError> {
    let mut i = 0usize;
    let mut out = Vec::with_capacity(res_inner.len() + 64);
    let mut injected = false;

    while i < res_inner.len() {
        if !injected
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
                        out.push(b' ');
                    }
                    out.extend_from_slice(format!("/FWM {font_obj_id} 0 R >>").as_bytes());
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
        out.extend_from_slice(format!(" /Font << /FWM {font_obj_id} 0 R >>").as_bytes());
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
    let pages = parse_page_objects(pdf);
    if pages.is_empty() {
        return Err(WatermarkError::InvalidPdf);
    }

    let escaped = escape_pdf_ascii_string(clean_text);
    // Isolate original page contents with leading `q` (save_stream_obj_id) and
    // trailing `Q` so any CTM or clipping path left active by the original stream
    // is reset before drawing the watermark.
    let save_stream = "q\n";
    let wm_stream = format!(
        "Q\nq 0.60 g BT /FWM 18 Tf 0.707 0.707 -0.707 0.707 72 180 Tm ({escaped}) Tj ET BT /FWM 18 Tf 0.707 0.707 -0.707 0.707 140 420 Tm ({escaped}) Tj ET Q\n"
    );

    let font_obj_id = orig_size;
    let save_stream_obj_id = orig_size + 1;
    let wm_stream_obj_id = orig_size + 2;
    let new_size = orig_size + 3;

    let mut out = Vec::with_capacity(pdf.len() + wm_stream.len() + 1024);
    out.extend_from_slice(pdf);
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }

    // Track (obj_num, gen_num, byte_offset) for xref subsections
    let mut entries: Vec<(u32, u32, usize)> = Vec::with_capacity(pages.len() + 3);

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

    // 3. Watermark content stream object (starts with `Q` to restore initial state)
    entries.push((wm_stream_obj_id, 0, out.len()));
    let stream_obj = format!(
        "{wm_stream_obj_id} 0 obj\n<< /Length {} >>\nstream\n{wm_stream}endstream\nendobj\n",
        wm_stream.len()
    );
    out.extend_from_slice(stream_obj.as_bytes());

    // 4. Updated page objects (deduped by obj_num, keeping latest definition)
    let mut dedup_pages: std::collections::BTreeMap<u32, &ParsedPage> =
        std::collections::BTreeMap::new();
    for page in &pages {
        dedup_pages.insert(page.obj_num, page);
    }
    for page in dedup_pages.values() {
        let updated_inner = rewrite_page_dict(
            &page.dict_inner,
            font_obj_id,
            save_stream_obj_id,
            wm_stream_obj_id,
        )?;
        entries.push((page.obj_num, page.gen_num, out.len()));
        out.extend_from_slice(format!("{} {} obj\n<< ", page.obj_num, page.gen_num).as_bytes());
        out.extend_from_slice(&updated_inner);
        out.extend_from_slice(b" >>\nendobj\n");
    }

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
}
