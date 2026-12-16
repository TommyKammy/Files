use crate::{check_cancelled, read_bounded, ExtractError, ExtractLimits, OoxmlKind};
use flate2::read::DeflateDecoder;
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::HashMap;
use std::io::Cursor;
use std::sync::atomic::AtomicBool;

const EOCD_SIG: u32 = 0x0605_4b50;
const CD_SIG: u32 = 0x0201_4b50;
const LFH_SIG: u32 = 0x0403_4b50;
const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

#[derive(Debug, Clone)]
struct ZipEntryMeta {
    name: String,
    compression_method: u16,
    compressed_size: usize,
    uncompressed_size: usize,
    local_header_offset: usize,
}

fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn find_eocd_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let min_off = bytes.len().saturating_sub(22 + 65_535);
    let mut i = bytes.len() - 22;
    loop {
        if le_u32(bytes, i) == EOCD_SIG {
            let comment_len = le_u16(bytes, i + 20) as usize;
            if i + 22 + comment_len <= bytes.len() {
                return Some(i);
            }
        }
        if i == min_off {
            break;
        }
        i -= 1;
    }
    None
}

fn want_ooxml_entry(kind: OoxmlKind, name: &str) -> bool {
    match kind {
        OoxmlKind::Docx => name == "word/document.xml",
        OoxmlKind::Xlsx => {
            name == "xl/sharedStrings.xml"
                || parse_numbered_xml_suffix(name, "xl/worksheets/sheet").is_some()
        }
        OoxmlKind::Pptx => parse_numbered_xml_suffix(name, "ppt/slides/slide").is_some(),
    }
}

fn parse_numbered_xml_suffix(name: &str, prefix: &str) -> Option<u32> {
    let lower = name.to_ascii_lowercase();
    let rest = lower.strip_prefix(prefix)?;
    let num_part = rest.strip_suffix(".xml")?;
    if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    num_part.parse::<u32>().ok()
}

fn parse_central_directory(
    bytes: &[u8],
    kind: OoxmlKind,
    limits: &ExtractLimits,
) -> Result<Vec<ZipEntryMeta>, ExtractError> {
    let eocd_off = find_eocd_offset(bytes)
        .ok_or_else(|| ExtractError::MalformedInput("missing ZIP EOCD record".to_string()))?;

    let disk_number = le_u16(bytes, eocd_off + 4);
    let cd_start_disk = le_u16(bytes, eocd_off + 6);
    let total_entries = le_u16(bytes, eocd_off + 10) as usize;
    let cd_size = le_u32(bytes, eocd_off + 12) as usize;
    let cd_offset = le_u32(bytes, eocd_off + 16) as usize;

    if disk_number != 0 || cd_start_disk != 0 {
        return Err(ExtractError::MalformedInput(
            "multi-disk OOXML archives are not supported".to_string(),
        ));
    }
    if total_entries == 0 {
        return Err(ExtractError::MalformedInput(
            "OOXML archive has no entries".to_string(),
        ));
    }
    if total_entries > limits.max_zip_entries {
        return Err(ExtractError::LimitExceeded(format!(
            "OOXML entry count exceeds limit ({})",
            limits.max_zip_entries
        )));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| ExtractError::MalformedInput("central directory overflow".to_string()))?;
    if cd_end > eocd_off || cd_offset >= bytes.len() {
        return Err(ExtractError::MalformedInput(
            "invalid central directory bounds".to_string(),
        ));
    }

    let mut entries = Vec::new();
    let mut offset = cd_offset;

    for _ in 0..total_entries {
        if offset + 46 > cd_end {
            return Err(ExtractError::MalformedInput(
                "truncated central directory header".to_string(),
            ));
        }
        if le_u32(bytes, offset) != CD_SIG {
            return Err(ExtractError::MalformedInput(
                "invalid central directory header signature".to_string(),
            ));
        }

        let compression_method = le_u16(bytes, offset + 10);
        let compressed_size = le_u32(bytes, offset + 20) as usize;
        let uncompressed_size = le_u32(bytes, offset + 24) as usize;
        let file_name_len = le_u16(bytes, offset + 28) as usize;
        let extra_len = le_u16(bytes, offset + 30) as usize;
        let comment_len = le_u16(bytes, offset + 32) as usize;
        let local_header_offset = le_u32(bytes, offset + 42) as usize;

        let name_end = offset + 46 + file_name_len;
        let next_offset = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| ExtractError::MalformedInput("CD entry offset overflow".to_string()))?;
        if next_offset > cd_end || next_offset > bytes.len() {
            return Err(ExtractError::MalformedInput(
                "central directory entry exceeds bounds".to_string(),
            ));
        }

        let name = std::str::from_utf8(&bytes[offset + 46..name_end])
            .map_err(|_| ExtractError::InvalidUtf8)?
            .to_string();

        if want_ooxml_entry(kind, &name) {
            if uncompressed_size > limits.max_entry_decompressed_bytes {
                return Err(ExtractError::LimitExceeded(
                    "OOXML entry uncompressed size exceeds limit".to_string(),
                ));
            }
            entries.push(ZipEntryMeta {
                name,
                compression_method,
                compressed_size,
                uncompressed_size,
                local_header_offset,
            });
        }

        offset = next_offset;
    }

    Ok(entries)
}

fn read_zip_entry_xml(
    bytes: &[u8],
    entry: &ZipEntryMeta,
    total_decompressed: &mut usize,
    limits: &ExtractLimits,
    cancel: Option<&AtomicBool>,
) -> Result<String, ExtractError> {
    let lfh = entry.local_header_offset;
    if lfh.checked_add(30).is_none_or(|end| end > bytes.len()) {
        return Err(ExtractError::MalformedInput(
            "local file header out of bounds".to_string(),
        ));
    }
    if le_u32(bytes, lfh) != LFH_SIG {
        return Err(ExtractError::MalformedInput(
            "invalid local file header signature".to_string(),
        ));
    }

    let lfh_name_len = le_u16(bytes, lfh + 26) as usize;
    let lfh_extra_len = le_u16(bytes, lfh + 28) as usize;
    let data_start = lfh
        .checked_add(30)
        .and_then(|v| v.checked_add(lfh_name_len))
        .and_then(|v| v.checked_add(lfh_extra_len))
        .ok_or_else(|| ExtractError::MalformedInput("data start overflow".to_string()))?;
    let data_end = data_start
        .checked_add(entry.compressed_size)
        .ok_or_else(|| ExtractError::MalformedInput("data end overflow".to_string()))?;

    if data_end > bytes.len() {
        return Err(ExtractError::MalformedInput(
            "compressed entry extends past end of file".to_string(),
        ));
    }

    let payload = &bytes[data_start..data_end];
    let raw_bytes = match entry.compression_method {
        METHOD_STORE => read_bounded(
            Cursor::new(payload),
            entry.compressed_size.max(1),
            limits.max_entry_decompressed_bytes,
            total_decompressed,
            limits.max_total_decompressed_bytes,
            limits.max_compression_ratio,
            cancel,
        )?,
        METHOD_DEFLATE => {
            let decoder = DeflateDecoder::new(Cursor::new(payload));
            read_bounded(
                decoder,
                entry.compressed_size,
                limits.max_entry_decompressed_bytes,
                total_decompressed,
                limits.max_total_decompressed_bytes,
                limits.max_compression_ratio,
                cancel,
            )?
        }
        other => {
            return Err(ExtractError::UnsupportedFormat(format!(
                "unsupported ZIP compression method {other}"
            )));
        }
    };

    if entry.uncompressed_size != 0 && raw_bytes.len() != entry.uncompressed_size {
        return Err(ExtractError::MalformedInput(
            "entry decompressed length does not match central directory".to_string(),
        ));
    }

    String::from_utf8(raw_bytes).map_err(|_| ExtractError::InvalidUtf8)
}

fn push_checked_str(out: &mut String, s: &str, remaining: &mut usize) -> Result<(), ExtractError> {
    if s.len() > *remaining {
        return Err(ExtractError::LimitExceeded(
            "OOXML expanded text exceeded limit".to_string(),
        ));
    }
    *remaining -= s.len();
    out.push_str(s);
    Ok(())
}

fn push_unescaped_text(
    out: &mut String,
    text_event: &quick_xml::events::BytesText<'_>,
    remaining: &mut usize,
) -> Result<(), ExtractError> {
    let decoded = text_event
        .unescape()
        .map_err(|err| ExtractError::MalformedInput(format!("invalid XML text/entity: {err}")))?;
    push_checked_str(out, decoded.as_ref(), remaining)
}

fn push_cdata_text(
    out: &mut String,
    cdata_event: &quick_xml::events::BytesCData<'_>,
    remaining: &mut usize,
) -> Result<(), ExtractError> {
    let raw = std::str::from_utf8(cdata_event.as_ref()).map_err(|_| ExtractError::InvalidUtf8)?;
    push_checked_str(out, raw, remaining)
}

fn extract_docx_xml(
    xml: &str,
    limits: &ExtractLimits,
    remaining: &mut usize,
    cancel: Option<&AtomicBool>,
) -> Result<String, ExtractError> {
    let mut reader = Reader::from_str(xml);
    let mut out = String::new();
    let mut depth = 0usize;
    let mut saw_element = false;
    let mut in_w_t = false;

    loop {
        check_cancelled(cancel)?;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                saw_element = true;
                depth += 1;
                if depth > limits.max_xml_depth {
                    return Err(ExtractError::LimitExceeded(
                        "XML element nesting depth exceeded limit".to_string(),
                    ));
                }
                match e.name().as_ref() {
                    b"w:t" | b"t" => in_w_t = true,
                    b"w:tab" | b"tab" => push_checked_str(&mut out, " ", remaining)?,
                    b"w:br" | b"br" => push_checked_str(&mut out, "\n", remaining)?,
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                saw_element = true;
                if depth + 1 > limits.max_xml_depth {
                    return Err(ExtractError::LimitExceeded(
                        "XML element nesting depth exceeded limit".to_string(),
                    ));
                }
                match e.name().as_ref() {
                    b"w:tab" | b"tab" => push_checked_str(&mut out, " ", remaining)?,
                    b"w:br" | b"br" => push_checked_str(&mut out, "\n", remaining)?,
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                match e.name().as_ref() {
                    b"w:t" | b"t" => in_w_t = false,
                    b"w:p" | b"p" | b"w:tr" | b"tr" => push_checked_str(&mut out, "\n", remaining)?,
                    _ => {}
                }
                if depth == 0 {
                    return Err(ExtractError::MalformedInput(
                        "unexpected XML closing tag".to_string(),
                    ));
                }
                depth -= 1;
            }
            Ok(Event::Text(e)) if in_w_t => {
                push_unescaped_text(&mut out, &e, remaining)?;
            }
            Ok(Event::CData(e)) if in_w_t => {
                push_cdata_text(&mut out, &e, remaining)?;
            }
            Ok(Event::Eof) => {
                if !saw_element || depth != 0 || in_w_t {
                    return Err(ExtractError::MalformedInput(
                        "truncated DOCX XML: unexpected EOF with unclosed elements".to_string(),
                    ));
                }
                break;
            }
            Err(err) => {
                return Err(ExtractError::MalformedInput(format!(
                    "XML parse error: {err}"
                )));
            }
            _ => {}
        }
    }

    Ok(out)
}

fn extract_pptx_slide_xml(
    xml: &str,
    limits: &ExtractLimits,
    remaining: &mut usize,
    cancel: Option<&AtomicBool>,
) -> Result<String, ExtractError> {
    let mut reader = Reader::from_str(xml);
    let mut out = String::new();
    let mut depth = 0usize;
    let mut saw_element = false;
    let mut in_a_t = false;

    loop {
        check_cancelled(cancel)?;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                saw_element = true;
                depth += 1;
                if depth > limits.max_xml_depth {
                    return Err(ExtractError::LimitExceeded(
                        "XML element nesting depth exceeded limit".to_string(),
                    ));
                }
                match e.name().as_ref() {
                    b"a:t" => in_a_t = true,
                    b"a:br" => push_checked_str(&mut out, "\n", remaining)?,
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                saw_element = true;
                if depth + 1 > limits.max_xml_depth {
                    return Err(ExtractError::LimitExceeded(
                        "XML element nesting depth exceeded limit".to_string(),
                    ));
                }
                if e.name().as_ref() == b"a:br" {
                    push_checked_str(&mut out, "\n", remaining)?;
                }
            }
            Ok(Event::End(e)) => {
                match e.name().as_ref() {
                    b"a:t" => in_a_t = false,
                    b"a:p" => push_checked_str(&mut out, "\n", remaining)?,
                    _ => {}
                }
                if depth == 0 {
                    return Err(ExtractError::MalformedInput(
                        "unexpected XML closing tag".to_string(),
                    ));
                }
                depth -= 1;
            }
            Ok(Event::Text(e)) if in_a_t => {
                push_unescaped_text(&mut out, &e, remaining)?;
            }
            Ok(Event::CData(e)) if in_a_t => {
                push_cdata_text(&mut out, &e, remaining)?;
            }
            Ok(Event::Eof) => {
                if !saw_element || depth != 0 || in_a_t {
                    return Err(ExtractError::MalformedInput(
                        "truncated PPTX XML: unexpected EOF with unclosed elements".to_string(),
                    ));
                }
                break;
            }
            Err(err) => {
                return Err(ExtractError::MalformedInput(format!(
                    "XML parse error: {err}"
                )));
            }
            _ => {}
        }
    }

    Ok(out)
}

fn parse_shared_strings(
    xml: &str,
    limits: &ExtractLimits,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<String>, ExtractError> {
    let mut reader = Reader::from_str(xml);
    let mut strings = Vec::new();
    let mut depth = 0usize;
    let mut saw_element = false;
    let mut in_si = false;
    let mut in_t = false;
    let mut current_si = String::new();
    let mut remaining = limits.max_expanded_text_bytes;

    loop {
        check_cancelled(cancel)?;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                saw_element = true;
                depth += 1;
                if depth > limits.max_xml_depth {
                    return Err(ExtractError::LimitExceeded(
                        "XML element nesting depth exceeded limit".to_string(),
                    ));
                }
                match e.name().as_ref() {
                    b"si" => {
                        in_si = true;
                        current_si.clear();
                    }
                    b"t" if in_si => in_t = true,
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                saw_element = true;
                if depth + 1 > limits.max_xml_depth {
                    return Err(ExtractError::LimitExceeded(
                        "XML element nesting depth exceeded limit".to_string(),
                    ));
                }
                if e.name().as_ref() == b"si" {
                    strings.push(String::new());
                }
            }
            Ok(Event::End(e)) => {
                match e.name().as_ref() {
                    b"t" => in_t = false,
                    b"si" if in_si => {
                        in_si = false;
                        strings.push(std::mem::take(&mut current_si));
                    }
                    _ => {}
                }
                if depth == 0 {
                    return Err(ExtractError::MalformedInput(
                        "unexpected XML closing tag".to_string(),
                    ));
                }
                depth -= 1;
            }
            Ok(Event::Text(e)) if in_si && in_t => {
                push_unescaped_text(&mut current_si, &e, &mut remaining)?;
            }
            Ok(Event::CData(e)) if in_si && in_t => {
                push_cdata_text(&mut current_si, &e, &mut remaining)?;
            }
            Ok(Event::Eof) => {
                if !saw_element || depth != 0 || in_si || in_t {
                    return Err(ExtractError::MalformedInput(
                        "truncated XLSX sharedStrings XML: unexpected EOF with unclosed elements"
                            .to_string(),
                    ));
                }
                break;
            }
            Err(err) => {
                return Err(ExtractError::MalformedInput(format!(
                    "XML parse error: {err}"
                )));
            }
            _ => {}
        }
    }

    Ok(strings)
}

fn extract_xlsx_sheet_xml(
    xml: &str,
    shared_strings: &[String],
    limits: &ExtractLimits,
    remaining: &mut usize,
    cancel: Option<&AtomicBool>,
) -> Result<String, ExtractError> {
    let mut reader = Reader::from_str(xml);
    let mut out = String::new();
    let mut depth = 0usize;
    let mut saw_element = false;
    let mut in_row = false;
    let mut row_buf = String::new();
    let mut cell_type = String::new();
    let mut in_cell = false;
    let mut in_v = false;
    let mut in_t = false;
    let mut cell_buf = String::new();
    let mut cell_budget = limits.max_expanded_text_bytes;

    loop {
        check_cancelled(cancel)?;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                saw_element = true;
                depth += 1;
                if depth > limits.max_xml_depth {
                    return Err(ExtractError::LimitExceeded(
                        "XML element nesting depth exceeded limit".to_string(),
                    ));
                }
                match e.name().as_ref() {
                    b"row" => {
                        in_row = true;
                        row_buf.clear();
                    }
                    b"c" if in_row => {
                        in_cell = true;
                        cell_type.clear();
                        cell_buf.clear();
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref() == b"t" {
                                if let Ok(v) = attr.unescape_value() {
                                    cell_type = v.into_owned();
                                }
                            }
                        }
                        cell_budget = if cell_type == "inlineStr" || cell_type == "str" {
                            *remaining
                        } else {
                            limits.max_expanded_text_bytes
                        };
                    }
                    b"v" if in_cell => {
                        in_v = true;
                        cell_buf.clear();
                    }
                    b"t" if in_cell && cell_type == "inlineStr" => {
                        in_t = true;
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(_)) => {
                saw_element = true;
                if depth + 1 > limits.max_xml_depth {
                    return Err(ExtractError::LimitExceeded(
                        "XML element nesting depth exceeded limit".to_string(),
                    ));
                }
            }
            Ok(Event::End(e)) => {
                match e.name().as_ref() {
                    b"v" if in_cell => in_v = false,
                    b"t" if in_cell => in_t = false,
                    b"c" if in_cell => {
                        in_cell = false;
                        match cell_type.as_str() {
                            "s" => {
                                if let Ok(idx) = cell_buf.trim().parse::<usize>() {
                                    if let Some(val) = shared_strings.get(idx) {
                                        if !val.is_empty() {
                                            if !row_buf.is_empty() {
                                                push_checked_str(&mut row_buf, " ", remaining)?;
                                            }
                                            push_checked_str(&mut row_buf, val, remaining)?;
                                        }
                                    }
                                }
                            }
                            "inlineStr" | "str" if !cell_buf.is_empty() => {
                                if !row_buf.is_empty() {
                                    push_checked_str(&mut row_buf, " ", remaining)?;
                                }
                                push_checked_str(&mut row_buf, &cell_buf, remaining)?;
                                cell_buf.clear();
                            }
                            _ => {}
                        }
                    }
                    b"row" if in_row => {
                        in_row = false;
                        if !row_buf.is_empty() {
                            push_checked_str(&mut row_buf, "\n", remaining)?;
                            out.push_str(&row_buf);
                            row_buf.clear();
                        }
                    }
                    _ => {}
                }
                if depth == 0 {
                    return Err(ExtractError::MalformedInput(
                        "unexpected XML closing tag".to_string(),
                    ));
                }
                depth -= 1;
            }
            Ok(Event::Text(e)) if in_cell && (in_v || in_t) => {
                push_unescaped_text(&mut cell_buf, &e, &mut cell_budget)?;
            }
            Ok(Event::CData(e)) if in_cell && (in_v || in_t) => {
                push_cdata_text(&mut cell_buf, &e, &mut cell_budget)?;
            }
            Ok(Event::Eof) => {
                if !saw_element
                    || depth != 0
                    || in_row
                    || in_cell
                    || in_v
                    || in_t
                    || !row_buf.is_empty()
                {
                    return Err(ExtractError::MalformedInput(
                        "truncated XLSX worksheet XML: unexpected EOF with unclosed elements"
                            .to_string(),
                    ));
                }
                break;
            }
            Err(err) => {
                return Err(ExtractError::MalformedInput(format!(
                    "XML parse error: {err}"
                )));
            }
            _ => {}
        }
    }

    Ok(out)
}

pub fn extract_ooxml_text(
    input: &[u8],
    kind: OoxmlKind,
    limits: &ExtractLimits,
    cancel: Option<&AtomicBool>,
) -> Result<String, ExtractError> {
    let entries = parse_central_directory(bytes_non_empty(input)?, kind, limits)?;
    if entries.is_empty() {
        return Err(ExtractError::MalformedInput(
            "OOXML archive is missing required document parts".to_string(),
        ));
    }

    let mut total_decompressed = 0usize;
    let mut expanded_remaining = limits.max_expanded_text_bytes;
    let by_name: HashMap<&str, &ZipEntryMeta> =
        entries.iter().map(|e| (e.name.as_str(), e)).collect();

    match kind {
        OoxmlKind::Docx => {
            let Some(doc) = by_name.get("word/document.xml") else {
                return Err(ExtractError::MalformedInput(
                    "DOCX archive is missing word/document.xml".to_string(),
                ));
            };
            let xml = read_zip_entry_xml(input, doc, &mut total_decompressed, limits, cancel)?;
            extract_docx_xml(&xml, limits, &mut expanded_remaining, cancel)
        }
        OoxmlKind::Xlsx => {
            let shared_strings = if let Some(shared) = by_name.get("xl/sharedStrings.xml") {
                let xml =
                    read_zip_entry_xml(input, shared, &mut total_decompressed, limits, cancel)?;
                parse_shared_strings(&xml, limits, cancel)?
            } else {
                Vec::new()
            };

            let mut sheets: Vec<(u32, &ZipEntryMeta)> = entries
                .iter()
                .filter_map(|e| {
                    parse_numbered_xml_suffix(&e.name, "xl/worksheets/sheet").map(|n| (n, e))
                })
                .collect();
            sheets.sort_by(|(na, a), (nb, b)| na.cmp(nb).then_with(|| a.name.cmp(&b.name)));
            if sheets.is_empty() {
                return Err(ExtractError::MalformedInput(
                    "XLSX archive is missing worksheet XML parts".to_string(),
                ));
            }

            let mut out = String::new();
            for (_, sheet) in sheets {
                let xml =
                    read_zip_entry_xml(input, sheet, &mut total_decompressed, limits, cancel)?;
                let text = extract_xlsx_sheet_xml(
                    &xml,
                    &shared_strings,
                    limits,
                    &mut expanded_remaining,
                    cancel,
                )?;
                if !text.trim().is_empty() {
                    out.push_str(text.trim());
                    out.push('\n');
                }
            }

            if out.is_empty() && !shared_strings.is_empty() {
                let mut fallback_remaining = limits.max_expanded_text_bytes;
                let mut fallback = String::new();
                for s in &shared_strings {
                    if !fallback.is_empty() {
                        push_checked_str(&mut fallback, "\n", &mut fallback_remaining)?;
                    }
                    push_checked_str(&mut fallback, s, &mut fallback_remaining)?;
                }
                return Ok(fallback);
            }
            Ok(out)
        }
        OoxmlKind::Pptx => {
            let mut slides: Vec<(u32, &ZipEntryMeta)> = entries
                .iter()
                .filter_map(|e| {
                    parse_numbered_xml_suffix(&e.name, "ppt/slides/slide").map(|n| (n, e))
                })
                .collect();
            slides.sort_by(|(na, a), (nb, b)| na.cmp(nb).then_with(|| a.name.cmp(&b.name)));
            if slides.is_empty() {
                return Err(ExtractError::MalformedInput(
                    "PPTX archive is missing slide XML parts".to_string(),
                ));
            }

            let mut out = String::new();
            for (_, slide) in slides {
                let xml =
                    read_zip_entry_xml(input, slide, &mut total_decompressed, limits, cancel)?;
                let text = extract_pptx_slide_xml(&xml, limits, &mut expanded_remaining, cancel)?;
                if !text.trim().is_empty() {
                    out.push_str(text.trim());
                    out.push('\n');
                }
            }
            Ok(out)
        }
    }
}

fn bytes_non_empty(input: &[u8]) -> Result<&[u8], ExtractError> {
    if input.is_empty() {
        return Err(ExtractError::MalformedInput(
            "empty OOXML archive".to_string(),
        ));
    }
    Ok(input)
}
