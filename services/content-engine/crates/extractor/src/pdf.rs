use crate::{check_cancelled, read_bounded, ExtractError, ExtractLimits};
use flate2::read::ZlibDecoder;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum PdfFontEncoding {
    /// No `/Font` map entry resolved (e.g., catalog-less stream snippet without `/Resources`);
    /// keeps UTF-16BE BOM -> UTF-8 -> Latin-1 byte decoding.
    #[default]
    Unset,
    WinAnsi,
    MacRoman,
    Standard,
    Unsupported,
}

const WIN_ANSI_80_9F: [Option<char>; 32] = [
    Some('\u{20AC}'), // 0x80 Euro
    None,             // 0x81 undefined
    Some('\u{201A}'), // 0x82 quotesinglbase
    Some('\u{0192}'), // 0x83 florin
    Some('\u{201E}'), // 0x84 quotedblbase
    Some('\u{2026}'), // 0x85 ellipsis
    Some('\u{2020}'), // 0x86 dagger
    Some('\u{2021}'), // 0x87 daggerdbl
    Some('\u{02C6}'), // 0x88 circumflex
    Some('\u{2030}'), // 0x89 perthousand
    Some('\u{0160}'), // 0x8A Scaron
    Some('\u{2039}'), // 0x8B guilsinglleft
    Some('\u{0152}'), // 0x8C OE
    None,             // 0x8D undefined
    Some('\u{017D}'), // 0x8E Zcaron
    None,             // 0x8F undefined
    None,             // 0x90 undefined
    Some('\u{2018}'), // 0x91 quoteleft
    Some('\u{2019}'), // 0x92 quoteright
    Some('\u{201C}'), // 0x93 quotedblleft
    Some('\u{201D}'), // 0x94 quotedblright
    Some('\u{2022}'), // 0x95 bullet
    Some('\u{2013}'), // 0x96 endash
    Some('\u{2014}'), // 0x97 emdash
    Some('\u{02DC}'), // 0x98 tilde
    Some('\u{2122}'), // 0x99 trademark
    Some('\u{0161}'), // 0x9A scaron
    Some('\u{203A}'), // 0x9B guilsinglright
    Some('\u{0153}'), // 0x9C oe
    None,             // 0x9D undefined
    Some('\u{017E}'), // 0x9E zcaron
    Some('\u{0178}'), // 0x9F Ydieresis
];

const MAC_ROMAN_80_FF: [Option<char>; 128] = [
    Some('Ä'),
    Some('Å'),
    Some('Ç'),
    Some('É'),
    Some('Ñ'),
    Some('Ö'),
    Some('Ü'),
    Some('á'),
    Some('à'),
    Some('â'),
    Some('ä'),
    Some('ã'),
    Some('å'),
    Some('ç'),
    Some('é'),
    Some('è'),
    Some('ê'),
    Some('ë'),
    Some('í'),
    Some('ì'),
    Some('î'),
    Some('ï'),
    Some('ñ'),
    Some('ó'),
    Some('ò'),
    Some('ô'),
    Some('ö'),
    Some('õ'),
    Some('ú'),
    Some('ù'),
    Some('û'),
    Some('ü'),
    Some('†'),
    Some('°'),
    Some('¢'),
    Some('£'),
    Some('§'),
    Some('•'),
    Some('¶'),
    Some('ß'),
    Some('®'),
    Some('©'),
    Some('™'),
    Some('´'),
    Some('¨'),
    Some('≠'),
    Some('Æ'),
    Some('Ø'),
    Some('∞'),
    Some('±'),
    Some('≤'),
    Some('≥'),
    Some('¥'),
    Some('µ'),
    Some('∂'),
    Some('∑'),
    Some('∏'),
    Some('π'),
    Some('∫'),
    Some('ª'),
    Some('º'),
    Some('Ω'),
    Some('æ'),
    Some('ø'),
    Some('¿'),
    Some('¡'),
    Some('¬'),
    Some('√'),
    Some('ƒ'),
    Some('≈'),
    Some('∆'),
    Some('«'),
    Some('»'),
    Some('…'),
    Some('\u{00A0}'),
    Some('À'),
    Some('Ã'),
    Some('Õ'),
    Some('Œ'),
    Some('œ'),
    Some('–'),
    Some('—'),
    Some('“'),
    Some('”'),
    Some('‘'),
    Some('’'),
    Some('÷'),
    Some('◊'),
    Some('ÿ'),
    Some('Ÿ'),
    Some('\u{2044}'),
    Some('¤'),
    Some('‹'),
    Some('›'),
    Some('ﬁ'),
    Some('ﬂ'),
    Some('‡'),
    Some('·'),
    Some('‚'),
    Some('„'),
    Some('‰'),
    Some('Â'),
    Some('Ê'),
    Some('Á'),
    Some('Ë'),
    Some('È'),
    Some('Í'),
    Some('Î'),
    Some('Ï'),
    Some('Ì'),
    Some('Ó'),
    Some('Ô'),
    None, // 0xF0 undefined in PDF MacRomanEncoding
    Some('Ò'),
    Some('Ú'),
    Some('Û'),
    Some('Ù'),
    Some('ı'),
    Some('ˆ'),
    Some('˜'),
    Some('¯'),
    Some('˘'),
    Some('˙'),
    Some('˚'),
    Some('¸'),
    Some('˝'),
    Some('˛'),
    Some('ˇ'),
];

fn decode_standard_encoding_byte(b: u8) -> Option<char> {
    if b < 0x80 {
        return Some(b as char);
    }
    match b {
        0xA1 => Some('¡'),
        0xA2 => Some('¢'),
        0xA3 => Some('£'),
        0xA4 => Some('\u{2044}'),
        0xA5 => Some('¥'),
        0xA6 => Some('ƒ'),
        0xA7 => Some('§'),
        0xA8 => Some('¤'),
        0xA9 => Some('\''),
        0xAA => Some('“'),
        0xAB => Some('«'),
        0xAC => Some('‹'),
        0xAD => Some('›'),
        0xAE => Some('ﬁ'),
        0xAF => Some('ﬂ'),
        0xB1 => Some('–'),
        0xB2 => Some('†'),
        0xB3 => Some('‡'),
        0xB4 => Some('·'),
        0xB6 => Some('¶'),
        0xB7 => Some('•'),
        0xB8 => Some('‚'),
        0xB9 => Some('„'),
        0xBA => Some('”'),
        0xBB => Some('»'),
        0xBC => Some('…'),
        0xBD => Some('‰'),
        0xBF => Some('¿'),
        0xC1 => Some('`'),
        0xC2 => Some('´'),
        0xC3 => Some('ˆ'),
        0xC4 => Some('˜'),
        0xC5 => Some('¯'),
        0xC6 => Some('˘'),
        0xC7 => Some('˙'),
        0xC8 => Some('¨'),
        0xCA => Some('˚'),
        0xCB => Some('¸'),
        0xCD => Some('˝'),
        0xCE => Some('˛'),
        0xCF => Some('ˇ'),
        0xD0 => Some('—'),
        0xE1 => Some('Æ'),
        0xE3 => Some('ª'),
        0xE8 => Some('Ł'),
        0xE9 => Some('Ø'),
        0xEA => Some('Œ'),
        0xEB => Some('º'),
        0xF1 => Some('æ'),
        0xF5 => Some('ı'),
        0xF8 => Some('ł'),
        0xF9 => Some('ø'),
        0xFA => Some('œ'),
        0xFB => Some('ß'),
        _ => None,
    }
}

fn decode_pdf_bytes_with_encoding(
    bytes: &[u8],
    encoding: PdfFontEncoding,
) -> Result<String, ExtractError> {
    match encoding {
        PdfFontEncoding::Unset => {
            if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
                let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
                let mut i = 2;
                while i + 1 < bytes.len() {
                    units.push(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
                    i += 2;
                }
                return Ok(String::from_utf16_lossy(&units));
            }
            Ok(match std::str::from_utf8(bytes) {
                Ok(s) => s.to_string(),
                Err(_) => bytes.iter().map(|&b| b as char).collect(),
            })
        }
        PdfFontEncoding::WinAnsi => {
            let mut out = String::with_capacity(bytes.len());
            for &b in bytes {
                if !(0x80..0xA0).contains(&b) {
                    out.push(b as char);
                } else {
                    let ch = WIN_ANSI_80_9F[(b - 0x80) as usize].ok_or_else(|| {
                        ExtractError::UnsupportedFormat(
                            "unsupported byte in PDF WinAnsiEncoding text".to_string(),
                        )
                    })?;
                    out.push(ch);
                }
            }
            Ok(out)
        }
        PdfFontEncoding::MacRoman => {
            let mut out = String::with_capacity(bytes.len());
            for &b in bytes {
                if b < 0x80 {
                    out.push(b as char);
                } else {
                    let ch = MAC_ROMAN_80_FF[(b - 0x80) as usize].ok_or_else(|| {
                        ExtractError::UnsupportedFormat(
                            "unsupported byte in PDF MacRomanEncoding text".to_string(),
                        )
                    })?;
                    out.push(ch);
                }
            }
            Ok(out)
        }
        PdfFontEncoding::Standard => {
            let mut out = String::with_capacity(bytes.len());
            for &b in bytes {
                let ch = decode_standard_encoding_byte(b).ok_or_else(|| {
                    ExtractError::UnsupportedFormat(
                        "unsupported byte in PDF StandardEncoding text".to_string(),
                    )
                })?;
                out.push(ch);
            }
            Ok(out)
        }
        PdfFontEncoding::Unsupported => Err(ExtractError::UnsupportedFormat(
            "unsupported PDF font encoding".to_string(),
        )),
    }
}

fn parse_pdf_literal_string(
    data: &[u8],
    start: usize,
    encoding: PdfFontEncoding,
) -> Result<(String, usize), ExtractError> {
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

    Ok((decode_pdf_bytes_with_encoding(&out, encoding)?, i))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_pdf_name(raw_no_slash: &[u8]) -> Result<Cow<'_, [u8]>, ExtractError> {
    if !raw_no_slash.contains(&b'#') {
        return Ok(Cow::Borrowed(raw_no_slash));
    }
    let mut out = Vec::with_capacity(raw_no_slash.len());
    let mut i = 0usize;
    while i < raw_no_slash.len() {
        if raw_no_slash[i] == b'#' {
            let hi = raw_no_slash
                .get(i + 1)
                .and_then(|&b| hex_nibble(b))
                .ok_or_else(|| {
                    ExtractError::MalformedInput("invalid # escape in PDF name".to_string())
                })?;
            let lo = raw_no_slash
                .get(i + 2)
                .and_then(|&b| hex_nibble(b))
                .ok_or_else(|| {
                    ExtractError::MalformedInput("invalid # escape in PDF name".to_string())
                })?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(ExtractError::MalformedInput(
                    "NUL escape #00 is invalid in PDF name".to_string(),
                ));
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(raw_no_slash[i]);
            i += 1;
        }
    }
    Ok(Cow::Owned(out))
}

fn parse_pdf_hex_string(
    data: &[u8],
    start: usize,
    encoding: PdfFontEncoding,
) -> Result<(String, usize), ExtractError> {
    let mut nibbles = Vec::new();
    let mut i = start + 1;

    while i < data.len() {
        let b = data[i];
        i += 1;
        if b == b'>' {
            break;
        }
        if let Some(val) = hex_nibble(b) {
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
    Ok((decode_pdf_bytes_with_encoding(&raw, encoding)?, i))
}

fn is_pdf_number_token(tok: &[u8]) -> bool {
    let body = tok
        .strip_prefix(b"+")
        .or_else(|| tok.strip_prefix(b"-"))
        .unwrap_or(tok);
    !body.is_empty()
        && body.iter().any(|b| b.is_ascii_digit())
        && body.iter().all(|b| b.is_ascii_digit() || *b == b'.')
}

#[derive(Default)]
struct PdfTextState {
    in_text_object: bool,
    pending_strings: Vec<String>,
    pending_bytes: usize,
    last_operand_name: Option<Vec<u8>>,
    last_font_candidate: Option<Vec<u8>>,
    active_encoding: PdfFontEncoding,
    encoding_stack: Vec<PdfFontEncoding>,
}

impl PdfTextState {
    fn clear_pending(&mut self) {
        self.pending_strings.clear();
        self.pending_bytes = 0;
    }

    fn push_pending(
        &mut self,
        s: String,
        out_len: usize,
        max_expanded_bytes: usize,
    ) -> Result<(), ExtractError> {
        let next_pending = self
            .pending_bytes
            .checked_add(s.len())
            .and_then(|p| p.checked_add(out_len))
            .ok_or_else(|| ExtractError::LimitExceeded("expanded PDF text overflow".to_string()))?;
        if next_pending > max_expanded_bytes {
            return Err(ExtractError::LimitExceeded(
                "expanded PDF text exceeded limit".to_string(),
            ));
        }
        if self.pending_strings.len() >= 1024 {
            return Err(ExtractError::LimitExceeded(
                "too many pending PDF string operands".to_string(),
            ));
        }
        self.pending_bytes += s.len();
        self.pending_strings.push(s);
        Ok(())
    }
}

struct PdfExecutionContext<'a> {
    parsed_streams: &'a [ParsedStream<'a>],
    stream_index_by_id: &'a HashMap<(u32, u32), usize>,
    image_ids: &'a HashSet<(u32, u32)>,
    dict_slices_by_id: &'a HashMap<(u32, u32), &'a [u8]>,
    object_names_by_id: &'a HashMap<(u32, u32), Vec<u8>>,
    max_expanded_bytes: usize,
    max_executions: usize,
    executed_count: usize,
    active_forms: Vec<(u32, u32)>,
}

fn extract_text_operators_with_state(
    stream_bytes: &[u8],
    state: &mut PdfTextState,
    xobjects: &HashMap<Vec<u8>, (u32, u32)>,
    fonts: &HashMap<Vec<u8>, PdfFontEncoding>,
    ctx: &mut PdfExecutionContext<'_>,
    out: &mut String,
    cancel: Option<&AtomicBool>,
) -> Result<(), ExtractError> {
    let mut i = 0usize;
    let mut iter_count = 0usize;
    let max_expanded_bytes = ctx.max_expanded_bytes;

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
            state.last_operand_name = None;
            state.last_font_candidate = None;
            if state.in_text_object {
                let (s, next) = parse_pdf_literal_string(stream_bytes, i, state.active_encoding)?;
                state.push_pending(s, out.len(), max_expanded_bytes)?;
                i = next;
            } else {
                i = skip_pdf_literal_string(stream_bytes, i);
            }
            continue;
        }
        if stream_bytes.get(i..i + 2) == Some(b"<<") {
            state.last_operand_name = None;
            state.last_font_candidate = None;
            let dict_end = parse_pdf_dict_end(stream_bytes, i).ok_or_else(|| {
                ExtractError::MalformedInput(
                    "unterminated inline PDF dictionary in content stream".to_string(),
                )
            })?;
            i = dict_end;
            continue;
        }
        if b == b'<' {
            state.last_operand_name = None;
            state.last_font_candidate = None;
            if state.in_text_object {
                let (s, next) = parse_pdf_hex_string(stream_bytes, i, state.active_encoding)?;
                state.push_pending(s, out.len(), max_expanded_bytes)?;
                i = next;
            } else {
                i = skip_pdf_hex_string(stream_bytes, i);
            }
            continue;
        }
        if b == b'[' {
            state.last_operand_name = None;
            state.last_font_candidate = None;
            let mut arr_text = String::new();
            let arr_budget =
                max_expanded_bytes.saturating_sub(out.len().saturating_add(state.pending_bytes));
            i += 1;
            while i < stream_bytes.len() && stream_bytes[i] != b']' {
                iter_count += 1;
                if iter_count % 1024 == 0 {
                    check_cancelled(cancel)?;
                }
                if stream_bytes[i] == b'%' {
                    while i < stream_bytes.len()
                        && stream_bytes[i] != b'\n'
                        && stream_bytes[i] != b'\r'
                    {
                        i += 1;
                    }
                    continue;
                }
                if stream_bytes.get(i..i + 2) == Some(b"<<") {
                    i = parse_pdf_dict_end(stream_bytes, i).ok_or_else(|| {
                        ExtractError::MalformedInput(
                            "unterminated inline PDF dictionary in text array".to_string(),
                        )
                    })?;
                    continue;
                }
                if stream_bytes[i] == b'(' {
                    if state.in_text_object {
                        let (s, next) =
                            parse_pdf_literal_string(stream_bytes, i, state.active_encoding)?;
                        push_checked_pdf(&mut arr_text, &s, arr_budget)?;
                        i = next;
                    } else {
                        i = skip_pdf_literal_string(stream_bytes, i);
                    }
                } else if stream_bytes[i] == b'<' {
                    if state.in_text_object {
                        let (s, next) =
                            parse_pdf_hex_string(stream_bytes, i, state.active_encoding)?;
                        push_checked_pdf(&mut arr_text, &s, arr_budget)?;
                        i = next;
                    } else {
                        i = skip_pdf_hex_string(stream_bytes, i);
                    }
                } else if stream_bytes[i] == b'/' {
                    i = skip_pdf_name(stream_bytes, i);
                } else {
                    i += 1;
                }
            }
            if i < stream_bytes.len() && stream_bytes[i] == b']' {
                i += 1;
            }
            if state.in_text_object {
                state.push_pending(arr_text, out.len(), max_expanded_bytes)?;
            }
            continue;
        }
        if b == b'/' {
            let name_end = skip_pdf_name(stream_bytes, i);
            let decoded = decode_pdf_name(&stream_bytes[i + 1..name_end])?.into_owned();
            state.last_operand_name = Some(decoded.clone());
            state.last_font_candidate = Some(decoded);
            i = name_end;
            continue;
        }

        let tok_start = i;
        i = read_pdf_word_end(stream_bytes, i);
        if i == tok_start {
            state.last_operand_name = None;
            state.last_font_candidate = None;
            i += 1;
            continue;
        }
        let tok = &stream_bytes[tok_start..i];
        if is_pdf_number_token(tok) {
            state.last_operand_name = None;
            continue;
        }
        let op_name = if tok == b"Do" {
            state.last_operand_name.take()
        } else {
            state.last_operand_name = None;
            None
        };
        let font_name = if tok == b"Tf" {
            state.last_font_candidate.take()
        } else {
            state.last_font_candidate = None;
            None
        };
        match tok {
            b"q" => {
                if state.encoding_stack.len() < 256 {
                    state.encoding_stack.push(state.active_encoding);
                }
            }
            b"Q" => {
                if let Some(prev) = state.encoding_stack.pop() {
                    state.active_encoding = prev;
                }
            }
            b"Tf" => {
                if let Some(name) = font_name {
                    if !fonts.is_empty() {
                        state.active_encoding = fonts
                            .get(&name)
                            .copied()
                            .unwrap_or(PdfFontEncoding::Unsupported);
                    }
                }
            }
            b"BT" if !state.in_text_object => {
                state.in_text_object = true;
                state.clear_pending();
            }
            b"ET" if state.in_text_object => {
                state.in_text_object = false;
                state.clear_pending();
                if !out.is_empty() && !out.ends_with('\n') {
                    push_checked_pdf(out, "\n", max_expanded_bytes)?;
                }
            }
            b"Tj" | b"TJ" if state.in_text_object => {
                if state.active_encoding == PdfFontEncoding::Unsupported {
                    return Err(ExtractError::UnsupportedFormat(
                        "unsupported PDF font encoding".to_string(),
                    ));
                }
                for s in state.pending_strings.drain(..) {
                    push_checked_pdf(out, &s, max_expanded_bytes)?;
                }
                state.pending_bytes = 0;
            }
            b"'" | b"\"" if state.in_text_object => {
                if state.active_encoding == PdfFontEncoding::Unsupported {
                    return Err(ExtractError::UnsupportedFormat(
                        "unsupported PDF font encoding".to_string(),
                    ));
                }
                push_checked_pdf(out, "\n", max_expanded_bytes)?;
                for s in state.pending_strings.drain(..) {
                    push_checked_pdf(out, &s, max_expanded_bytes)?;
                }
                state.pending_bytes = 0;
            }
            b"T*" if state.in_text_object => {
                state.clear_pending();
                push_checked_pdf(out, "\n", max_expanded_bytes)?;
            }
            b"Td" | b"TD" | b"Tm" if state.in_text_object => {
                state.clear_pending();
                if !out.ends_with('\n') && !out.ends_with(' ') && !out.is_empty() {
                    push_checked_pdf(out, " ", max_expanded_bytes)?;
                }
            }
            b"BI" => {
                i = skip_inline_image(stream_bytes, i, cancel)?;
            }
            b"Do" => {
                if let Some(xobj_name) = op_name {
                    if let Some(&target_id) = xobjects.get(&xobj_name) {
                        if ctx.image_ids.contains(&target_id) {
                            continue;
                        }
                        if let Some(&idx) = ctx.stream_index_by_id.get(&target_id) {
                            if ctx.parsed_streams[idx].is_form {
                                if ctx.active_forms.contains(&target_id) {
                                    return Err(ExtractError::MalformedInput(
                                        "cycle in PDF Form XObject /Do invocation".to_string(),
                                    ));
                                }
                                if ctx.active_forms.len() >= 16 {
                                    return Err(ExtractError::LimitExceeded(
                                        "PDF Form XObject nesting depth exceeded limit".to_string(),
                                    ));
                                }
                                ctx.executed_count += 1;
                                if ctx.executed_count > ctx.max_executions {
                                    return Err(ExtractError::LimitExceeded(format!(
                                        "PDF content stream execution count exceeds limit ({})",
                                        ctx.max_executions
                                    )));
                                }
                                let form_xobjects = match ctx.parsed_streams[idx].resources {
                                    Some(res_slice) => {
                                        let resolved = resolve_xobject_map(
                                            Some(res_slice),
                                            ctx.dict_slices_by_id,
                                        )?;
                                        if resolved.is_empty() {
                                            xobjects.clone()
                                        } else {
                                            resolved
                                        }
                                    }
                                    None => xobjects.clone(),
                                };
                                let mut form_fonts = fonts.clone();
                                if let Some(res_slice) = ctx.parsed_streams[idx].resources {
                                    let resolved_fonts = resolve_font_map(
                                        Some(res_slice),
                                        ctx.dict_slices_by_id,
                                        ctx.object_names_by_id,
                                    )?;
                                    form_fonts.extend(resolved_fonts);
                                }
                                ctx.active_forms.push(target_id);
                                let mut form_state = PdfTextState {
                                    active_encoding: state.active_encoding,
                                    ..PdfTextState::default()
                                };
                                let res = extract_text_operators_with_state(
                                    &ctx.parsed_streams[idx].data,
                                    &mut form_state,
                                    &form_xobjects,
                                    &form_fonts,
                                    ctx,
                                    out,
                                    cancel,
                                );
                                ctx.active_forms.pop();
                                res?;
                                if form_state.in_text_object {
                                    return Err(ExtractError::MalformedInput(
                                        "unclosed PDF text object in Form stream".to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                if state.pending_strings.len() > 32 {
                    state.clear_pending();
                }
            }
        }
    }

    Ok(())
}

fn parse_direct_uint(slice: &[u8]) -> Option<usize> {
    let s = skip_pdf_ws_and_comments(slice, 0);
    let end = read_pdf_word_end(slice, s);
    let token = &slice[s..end];
    if token.is_empty() || !token.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let after = skip_pdf_ws_and_comments(slice, end);
    if after != slice.len() {
        return None;
    }
    std::str::from_utf8(token).ok()?.parse::<usize>().ok()
}

fn is_empty_pdf_array(slice: &[u8]) -> bool {
    let s = skip_pdf_ws_and_comments(slice, 0);
    if slice.get(s) != Some(&b'[') {
        return false;
    }
    let inner_start = skip_pdf_ws_and_comments(slice, s + 1);
    slice.get(inner_start) == Some(&b']')
}

fn inline_image_colorspace_components(slice: &[u8]) -> Result<Option<usize>, ExtractError> {
    let s = skip_pdf_ws_and_comments(slice, 0);
    if slice.get(s) == Some(&b'/') {
        let Some(name) = decode_pdf_name_token(&slice[s..])? else {
            return Ok(None);
        };
        return Ok(match name.as_ref() {
            b"G" | b"DeviceGray" | b"I" | b"Indexed" => Some(1),
            b"RGB" | b"DeviceRGB" => Some(3),
            b"CMYK" | b"DeviceCMYK" => Some(4),
            _ => None,
        });
    }
    if slice.get(s) == Some(&b'[') {
        let inner = skip_pdf_ws_and_comments(slice, s + 1);
        if slice.get(inner) == Some(&b'/') {
            if let Some(name) = decode_pdf_name_token(&slice[inner..])? {
                return Ok(match name.as_ref() {
                    b"I" | b"Indexed" => Some(1),
                    b"G" | b"DeviceGray" => Some(1),
                    b"RGB" | b"DeviceRGB" => Some(3),
                    b"CMYK" | b"DeviceCMYK" => Some(4),
                    _ => None,
                });
            }
        }
    }
    Ok(None)
}

fn skip_inline_image(
    stream_bytes: &[u8],
    after_bi: usize,
    cancel: Option<&AtomicBool>,
) -> Result<usize, ExtractError> {
    let mut i = after_bi;
    let mut iter_count = 0usize;
    let mut width: Option<usize> = None;
    let mut height: Option<usize> = None;
    let mut bpc: Option<usize> = None;
    let mut is_mask = false;
    let mut components: Option<usize> = None;
    let mut has_filter = false;
    let mut id_end: Option<usize> = None;

    while i < stream_bytes.len() {
        iter_count += 1;
        if iter_count % 1024 == 0 {
            check_cancelled(cancel)?;
        }

        i = skip_pdf_ws_and_comments(stream_bytes, i);
        if i >= stream_bytes.len() {
            break;
        }

        match stream_bytes[i] {
            b'/' => {
                let key_end = skip_pdf_name(stream_bytes, i);
                let key = decode_pdf_name(&stream_bytes[i + 1..key_end])?;
                let val_start = skip_pdf_ws_and_comments(stream_bytes, key_end);
                if val_start >= stream_bytes.len() {
                    return Err(ExtractError::MalformedInput(
                        "missing PDF inline image dictionary value".to_string(),
                    ));
                }
                let val_end = skip_pdf_value(stream_bytes, val_start);
                let val_slice = &stream_bytes[val_start..val_end];
                match key.as_ref() {
                    b"W" | b"Width" => width = parse_direct_uint(val_slice),
                    b"H" | b"Height" => height = parse_direct_uint(val_slice),
                    b"BPC" | b"BitsPerComponent" => bpc = parse_direct_uint(val_slice),
                    b"IM" | b"ImageMask" => {
                        let vs = skip_pdf_ws_and_comments(val_slice, 0);
                        let ve = read_pdf_word_end(val_slice, vs);
                        is_mask = &val_slice[vs..ve] == b"true";
                    }
                    b"CS" | b"ColorSpace" => {
                        components = inline_image_colorspace_components(val_slice)?;
                    }
                    b"F" | b"Filter" => {
                        has_filter = !is_empty_pdf_array(val_slice);
                    }
                    _ => {}
                }
                i = val_end;
            }
            b'(' => i = skip_pdf_literal_string(stream_bytes, i),
            b'<' => i = skip_pdf_value(stream_bytes, i),
            b'[' => i = skip_pdf_value(stream_bytes, i),
            _ => {
                let w_end = read_pdf_word_end(stream_bytes, i);
                if w_end == i {
                    i += 1;
                    continue;
                }
                if &stream_bytes[i..w_end] == b"ID" {
                    id_end = Some(w_end);
                    break;
                }
                i = w_end;
            }
        }
    }

    let id_end = id_end.ok_or_else(|| {
        ExtractError::MalformedInput("unterminated PDF inline image header".to_string())
    })?;
    if id_end >= stream_bytes.len() || !is_pdf_ws(stream_bytes[id_end]) {
        return Err(ExtractError::MalformedInput(
            "PDF inline image ID missing whitespace".to_string(),
        ));
    }

    let candidates: &[usize] = if stream_bytes.get(id_end..id_end + 2) == Some(b"\r\n") {
        &[id_end + 2, id_end + 1]
    } else {
        &[id_end + 1]
    };

    if !has_filter {
        if let (Some(w), Some(h)) = (width, height) {
            let geom = if is_mask {
                Some((1usize, bpc.unwrap_or(1)))
            } else {
                components.zip(bpc)
            };
            if let Some((comp, bits)) = geom {
                if let Some(expected_len) = w
                    .checked_mul(comp)
                    .and_then(|v| v.checked_mul(bits))
                    .and_then(|v| v.checked_add(7))
                    .map(|v| v / 8)
                    .and_then(|row_bytes| row_bytes.checked_mul(h))
                {
                    for &data_start in candidates {
                        if let Some(data_end) = data_start.checked_add(expected_len) {
                            if data_end <= stream_bytes.len() {
                                let after_data = skip_pdf_ws_and_comments(stream_bytes, data_end);
                                if stream_bytes.get(after_data..after_data + 2) == Some(b"EI")
                                    && stream_bytes
                                        .get(after_data + 2)
                                        .is_none_or(|&b| is_pdf_ws(b) || is_pdf_delim(b))
                                {
                                    return Ok(after_data + 2);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let primary_start = candidates[0];
    let mut k = primary_start.saturating_add(1);
    while k < stream_bytes.len() {
        if (k - primary_start) % 1024 == 0 {
            check_cancelled(cancel)?;
        }
        if is_pdf_ws(stream_bytes[k - 1])
            && stream_bytes.get(k..k + 2) == Some(b"EI")
            && stream_bytes
                .get(k + 2)
                .is_none_or(|&b| is_pdf_ws(b) || is_pdf_delim(b))
        {
            return Ok(k + 2);
        }
        k += 1;
    }

    Err(ExtractError::MalformedInput(
        "unterminated PDF inline image data".to_string(),
    ))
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

fn scan_pdf_container_end(bytes: &[u8], start: usize) -> Option<usize> {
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
    } else if bytes.get(i) == Some(&b'[') {
        stack.push(Container::Array);
        i += 1;
    } else {
        return None;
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
                    return Some(i);
                }
            } else {
                return None;
            }
        } else if bytes[i] == b']' {
            if stack.last() == Some(&Container::Array) {
                stack.pop();
                i += 1;
                if stack.is_empty() {
                    return Some(i);
                }
            } else {
                return None;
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
    None
}

fn parse_pdf_dict_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start..start + 2) != Some(b"<<") {
        return None;
    }
    scan_pdf_container_end(bytes, start)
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
        b'[' | b'<' => scan_pdf_container_end(bytes, start).unwrap_or(bytes.len()),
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

type PdfDictEntry<'a> = (Cow<'a, [u8]>, &'a [u8]);

/// Strictly parses top-level entries inside a PDF dictionary `<< ... >>`, normalizing `#XX` escapes
/// in dictionary keys and failing closed if the dictionary or any name escape is malformed.
fn parse_top_level_dict(dict: &[u8]) -> Result<Vec<PdfDictEntry<'_>>, ExtractError> {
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
        return Err(ExtractError::MalformedInput(
            "malformed PDF dictionary".to_string(),
        ));
    }
    if parse_pdf_dict_end(trimmed, 0) != Some(trimmed.len()) {
        return Err(ExtractError::MalformedInput(
            "unterminated or unbalanced PDF dictionary".to_string(),
        ));
    }
    let inner = &trimmed[2..trimmed.len() - 2];

    let mut entries = Vec::new();
    let mut i = 0usize;
    while i < inner.len() {
        i = skip_pdf_ws_and_comments(inner, i);
        if i >= inner.len() {
            break;
        }
        if inner[i] != b'/' {
            return Err(ExtractError::MalformedInput(
                "malformed PDF dictionary key".to_string(),
            ));
        }
        let key_end = skip_pdf_name(inner, i);
        let name = decode_pdf_name(&inner[i + 1..key_end])?;
        let val_start = skip_pdf_ws_and_comments(inner, key_end);
        if val_start >= inner.len() {
            return Err(ExtractError::MalformedInput(
                "missing PDF dictionary value".to_string(),
            ));
        }
        let val_end = if inner.get(val_start..val_start + 2) == Some(b"<<")
            || inner[val_start] == b'['
        {
            scan_pdf_container_end(inner, val_start).ok_or_else(|| {
                ExtractError::MalformedInput("unterminated container in PDF dictionary".to_string())
            })?
        } else {
            skip_pdf_value(inner, val_start)
        };
        entries.push((name, &inner[val_start..val_end]));
        i = val_end;
    }
    Ok(entries)
}

fn dict_entry<'a>(entries: &[PdfDictEntry<'a>], key: &[u8]) -> Option<&'a [u8]> {
    entries
        .iter()
        .find(|(k, _)| k.as_ref() == key)
        .map(|(_, v)| *v)
}

fn decode_pdf_name_token(slice: &[u8]) -> Result<Option<Cow<'_, [u8]>>, ExtractError> {
    let s = skip_pdf_ws_and_comments(slice, 0);
    if slice.get(s) != Some(&b'/') {
        return Ok(None);
    }
    let end = skip_pdf_name(slice, s);
    decode_pdf_name(&slice[s + 1..end]).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PdfStreamFilter {
    None,
    FlateOnly,
}

fn is_pdf_null_value(val: &[u8]) -> bool {
    let s = skip_pdf_ws_and_comments(val, 0);
    if s >= val.len() {
        return false;
    }
    let word_end = read_pdf_word_end(val, s);
    &val[s..word_end] == b"null" && skip_pdf_ws_and_comments(val, word_end) == val.len()
}

fn parse_stream_filter_entries(
    entries: &[PdfDictEntry<'_>],
) -> Result<PdfStreamFilter, ExtractError> {
    let Some(val) = dict_entry(entries, b"Filter").filter(|v| !is_pdf_null_value(v)) else {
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
        let name = decode_pdf_name(&val[s + 1..end])?;
        let rest = skip_pdf_ws_and_comments(val, end);
        if rest != val.len() {
            return Err(ExtractError::MalformedInput(
                "unexpected trailing tokens in PDF /Filter".to_string(),
            ));
        }
        if name.as_ref() == b"FlateDecode" {
            return Ok(PdfStreamFilter::FlateOnly);
        }
        return Err(ExtractError::UnsupportedFormat(format!(
            "unsupported PDF stream filter: /{}",
            String::from_utf8_lossy(name.as_ref())
        )));
    }

    if val[s] == b'[' {
        let mut i = s + 1;
        let mut filters: Vec<Cow<'_, [u8]>> = Vec::new();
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
            filters.push(decode_pdf_name(&val[i + 1..end])?);
            i = end;
        }
        if !closed {
            return Err(ExtractError::MalformedInput(
                "unterminated PDF /Filter array".to_string(),
            ));
        }
        return match filters.as_slice() {
            [] => Ok(PdfStreamFilter::None),
            [f] if f.as_ref() == b"FlateDecode" => Ok(PdfStreamFilter::FlateOnly),
            _ => Err(ExtractError::UnsupportedFormat(
                "unsupported PDF stream filter chain".to_string(),
            )),
        };
    }

    Err(ExtractError::UnsupportedFormat(
        "unsupported indirect or non-name PDF stream /Filter".to_string(),
    ))
}

fn validate_single_flate_parms(val: &[u8]) -> Result<(), ExtractError> {
    let s = skip_pdf_ws_and_comments(val, 0);
    if s >= val.len() {
        return Err(ExtractError::MalformedInput(
            "empty PDF /DecodeParms entry".to_string(),
        ));
    }
    if is_pdf_null_value(val) {
        return Ok(());
    }
    if val.get(s..s + 2) == Some(b"<<") {
        let parms = parse_top_level_dict(&val[s..])?;
        if let Some(pred_val) = dict_entry(&parms, b"Predictor") {
            if parse_direct_uint(pred_val) != Some(1) {
                return Err(ExtractError::UnsupportedFormat(
                    "unsupported FlateDecode /DecodeParms /Predictor".to_string(),
                ));
            }
        }
        return Ok(());
    }
    Err(ExtractError::UnsupportedFormat(
        "unsupported or indirect FlateDecode /DecodeParms".to_string(),
    ))
}

fn validate_flate_decode_parms(entries: &[PdfDictEntry<'_>]) -> Result<(), ExtractError> {
    let Some(val) = dict_entry(entries, b"DecodeParms") else {
        return Ok(());
    };
    let s = skip_pdf_ws_and_comments(val, 0);
    if s >= val.len() {
        return Err(ExtractError::MalformedInput(
            "empty PDF /DecodeParms value".to_string(),
        ));
    }
    if val[s] == b'[' {
        let Some(arr_end) = scan_pdf_container_end(val, s) else {
            return Err(ExtractError::MalformedInput(
                "unterminated PDF /DecodeParms array".to_string(),
            ));
        };
        if skip_pdf_ws_and_comments(val, arr_end) != val.len() {
            return Err(ExtractError::MalformedInput(
                "unexpected trailing tokens after PDF /DecodeParms array".to_string(),
            ));
        }
        let inner = &val[s + 1..arr_end - 1];
        let mut elems = Vec::new();
        let mut i = 0usize;
        while i < inner.len() {
            i = skip_pdf_ws_and_comments(inner, i);
            if i >= inner.len() {
                break;
            }
            let val_end = skip_pdf_value(inner, i);
            elems.push(&inner[i..val_end]);
            i = val_end;
        }
        return match elems.as_slice() {
            [] => Ok(()),
            [elem] => validate_single_flate_parms(elem),
            _ => Err(ExtractError::UnsupportedFormat(
                "unsupported multi-element PDF /DecodeParms array".to_string(),
            )),
        };
    }
    validate_single_flate_parms(val)
}

fn parse_direct_stream_length_entries(entries: &[PdfDictEntry<'_>]) -> Option<usize> {
    dict_entry(entries, b"Length").and_then(parse_direct_uint)
}

fn parse_indirect_ref(slice: &[u8]) -> Option<(u32, u32)> {
    let w1_start = skip_pdf_ws_and_comments(slice, 0);
    let w1_end = read_pdf_word_end(slice, w1_start);
    let obj_num = std::str::from_utf8(&slice[w1_start..w1_end])
        .ok()?
        .parse::<u32>()
        .ok()?;

    let w2_start = skip_pdf_ws_and_comments(slice, w1_end);
    let w2_end = read_pdf_word_end(slice, w2_start);
    let gen_num = std::str::from_utf8(&slice[w2_start..w2_end])
        .ok()?
        .parse::<u32>()
        .ok()?;

    let w3_start = skip_pdf_ws_and_comments(slice, w2_end);
    let w3_end = read_pdf_word_end(slice, w3_start);
    if &slice[w3_start..w3_end] != b"R" {
        return None;
    }
    if skip_pdf_ws_and_comments(slice, w3_end) != slice.len() {
        return None;
    }
    Some((obj_num, gen_num))
}

fn parse_indirect_ref_array(slice: &[u8]) -> Result<Vec<(u32, u32)>, ExtractError> {
    let s = skip_pdf_ws_and_comments(slice, 0);
    if slice.get(s) != Some(&b'[') {
        return Err(ExtractError::UnsupportedFormat(
            "expected indirect reference array".to_string(),
        ));
    }
    let Some(arr_end) = scan_pdf_container_end(slice, s) else {
        return Err(ExtractError::MalformedInput(
            "unterminated PDF reference array".to_string(),
        ));
    };
    if skip_pdf_ws_and_comments(slice, arr_end) != slice.len() {
        return Err(ExtractError::MalformedInput(
            "unexpected trailing tokens after PDF reference array".to_string(),
        ));
    }
    let inner = &slice[s + 1..arr_end - 1];
    let mut refs = Vec::new();
    let mut i = 0usize;
    while i < inner.len() {
        i = skip_pdf_ws_and_comments(inner, i);
        if i >= inner.len() {
            break;
        }
        let w1_end = read_pdf_word_end(inner, i);
        let obj_num = std::str::from_utf8(&inner[i..w1_end])
            .ok()
            .and_then(|t| t.parse::<u32>().ok())
            .ok_or_else(|| {
                ExtractError::UnsupportedFormat(
                    "unsupported non-reference entry in PDF /Contents array".to_string(),
                )
            })?;

        let w2_start = skip_pdf_ws_and_comments(inner, w1_end);
        let w2_end = read_pdf_word_end(inner, w2_start);
        let gen_num = std::str::from_utf8(&inner[w2_start..w2_end])
            .ok()
            .and_then(|t| t.parse::<u32>().ok())
            .ok_or_else(|| {
                ExtractError::UnsupportedFormat(
                    "unsupported non-reference entry in PDF /Contents array".to_string(),
                )
            })?;

        let w3_start = skip_pdf_ws_and_comments(inner, w2_end);
        let w3_end = read_pdf_word_end(inner, w3_start);
        if &inner[w3_start..w3_end] != b"R" {
            return Err(ExtractError::UnsupportedFormat(
                "unsupported non-reference entry in PDF /Contents array".to_string(),
            ));
        }
        refs.push((obj_num, gen_num));
        i = w3_end;
    }
    Ok(refs)
}

#[derive(Debug, Clone)]
enum PdfContentsSpec {
    Single((u32, u32)),
    Array(Vec<(u32, u32)>),
}

struct PdfPagesNode<'a> {
    kids: PdfContentsSpec,
    has_parent: bool,
    resources: Option<&'a [u8]>,
}

struct PdfPageRecord<'a> {
    contents: Option<PdfContentsSpec>,
    resources_chain: Vec<&'a [u8]>,
}

struct ParsedStream<'a> {
    is_form: bool,
    resources: Option<&'a [u8]>,
    data: Cow<'a, [u8]>,
}

fn resolve_dict_slice<'a>(
    val: &'a [u8],
    dict_slices_by_id: &HashMap<(u32, u32), &'a [u8]>,
) -> Option<&'a [u8]> {
    let s = skip_pdf_ws_and_comments(val, 0);
    if val.get(s..s + 2) == Some(b"<<") {
        Some(&val[s..])
    } else if let Some(id) = parse_indirect_ref(&val[s..]) {
        dict_slices_by_id.get(&id).copied()
    } else {
        None
    }
}

fn resolve_xobject_map<'a>(
    resources_val: Option<&'a [u8]>,
    dict_slices_by_id: &HashMap<(u32, u32), &'a [u8]>,
) -> Result<HashMap<Vec<u8>, (u32, u32)>, ExtractError> {
    let mut map = HashMap::new();
    let Some(res_val) = resources_val else {
        return Ok(map);
    };
    let Some(res_slice) = resolve_dict_slice(res_val, dict_slices_by_id) else {
        return Ok(map);
    };
    let res_entries = parse_top_level_dict(res_slice)?;
    let Some(xobj_val) = dict_entry(&res_entries, b"XObject") else {
        return Ok(map);
    };
    let Some(xobj_slice) = resolve_dict_slice(xobj_val, dict_slices_by_id) else {
        return Ok(map);
    };
    let xobj_entries = parse_top_level_dict(xobj_slice)?;
    for (name, val) in xobj_entries {
        if let Some(target_id) = parse_indirect_ref(val) {
            map.insert(name.into_owned(), target_id);
        }
    }
    Ok(map)
}

fn map_standard_encoding_name(name: &[u8]) -> PdfFontEncoding {
    match name {
        b"WinAnsiEncoding" => PdfFontEncoding::WinAnsi,
        b"MacRomanEncoding" => PdfFontEncoding::MacRoman,
        b"StandardEncoding" => PdfFontEncoding::Standard,
        _ => PdfFontEncoding::Unsupported,
    }
}

fn resolve_encoding_name_token<'a>(
    val: &'a [u8],
    object_names_by_id: &'a HashMap<(u32, u32), Vec<u8>>,
) -> Result<Option<Cow<'a, [u8]>>, ExtractError> {
    if let Some(name) = decode_pdf_name_token(val)? {
        return Ok(Some(name));
    }
    if let Some(id) = parse_indirect_ref(val) {
        if let Some(name) = object_names_by_id.get(&id) {
            return Ok(Some(Cow::Borrowed(name.as_slice())));
        }
    }
    Ok(None)
}

fn resolve_single_font_encoding(
    font_val: &[u8],
    dict_slices_by_id: &HashMap<(u32, u32), &[u8]>,
    object_names_by_id: &HashMap<(u32, u32), Vec<u8>>,
) -> Result<PdfFontEncoding, ExtractError> {
    let Some(font_slice) = resolve_dict_slice(font_val, dict_slices_by_id) else {
        return Ok(PdfFontEncoding::Unsupported);
    };
    let font_entries = parse_top_level_dict(font_slice)?;
    if dict_entry(&font_entries, b"ToUnicode").is_some_and(|v| !is_pdf_null_value(v)) {
        return Ok(PdfFontEncoding::Unsupported);
    }
    let subtype = dict_entry(&font_entries, b"Subtype")
        .filter(|v| !is_pdf_null_value(v))
        .and_then(|v| decode_pdf_name_token(v).transpose())
        .transpose()?;
    if matches!(subtype.as_deref(), Some(b"Type0") | Some(b"Type3")) {
        return Ok(PdfFontEncoding::Unsupported);
    }

    let base_font = dict_entry(&font_entries, b"BaseFont")
        .filter(|v| !is_pdf_null_value(v))
        .and_then(|v| decode_pdf_name_token(v).transpose())
        .transpose()?;
    let symbolic_default = matches!(
        base_font.as_deref(),
        Some(b"Symbol") | Some(b"ZapfDingbats")
    );

    let Some(enc_val) = dict_entry(&font_entries, b"Encoding").filter(|v| !is_pdf_null_value(v))
    else {
        return Ok(if symbolic_default {
            PdfFontEncoding::Unsupported
        } else {
            PdfFontEncoding::Standard
        });
    };

    if let Some(enc_name) = resolve_encoding_name_token(enc_val, object_names_by_id)? {
        return Ok(map_standard_encoding_name(enc_name.as_ref()));
    }

    if let Some(enc_slice) = resolve_dict_slice(enc_val, dict_slices_by_id) {
        let enc_entries = parse_top_level_dict(enc_slice)?;
        if dict_entry(&enc_entries, b"Differences")
            .is_some_and(|v| !is_pdf_null_value(v) && !is_empty_pdf_array(v))
        {
            return Ok(PdfFontEncoding::Unsupported);
        }
        let Some(base_val) =
            dict_entry(&enc_entries, b"BaseEncoding").filter(|v| !is_pdf_null_value(v))
        else {
            return Ok(if symbolic_default {
                PdfFontEncoding::Unsupported
            } else {
                PdfFontEncoding::Standard
            });
        };
        if let Some(base_name) = resolve_encoding_name_token(base_val, object_names_by_id)? {
            return Ok(map_standard_encoding_name(base_name.as_ref()));
        }
    }

    Ok(PdfFontEncoding::Unsupported)
}

fn resolve_font_map(
    resources_val: Option<&[u8]>,
    dict_slices_by_id: &HashMap<(u32, u32), &[u8]>,
    object_names_by_id: &HashMap<(u32, u32), Vec<u8>>,
) -> Result<HashMap<Vec<u8>, PdfFontEncoding>, ExtractError> {
    let mut map = HashMap::new();
    let Some(res_val) = resources_val else {
        return Ok(map);
    };
    let Some(res_slice) = resolve_dict_slice(res_val, dict_slices_by_id) else {
        return Ok(map);
    };
    let res_entries = parse_top_level_dict(res_slice)?;
    let Some(font_val) = dict_entry(&res_entries, b"Font").filter(|v| !is_pdf_null_value(v)) else {
        return Ok(map);
    };
    let Some(font_slice) = resolve_dict_slice(font_val, dict_slices_by_id) else {
        return Ok(map);
    };
    let font_entries = parse_top_level_dict(font_slice)?;
    for (name, val) in font_entries {
        if is_pdf_null_value(val) {
            continue;
        }
        let encoding = resolve_single_font_encoding(val, dict_slices_by_id, object_names_by_id)?;
        map.insert(name.into_owned(), encoding);
    }
    Ok(map)
}

fn resolve_xobject_map_chain<'a>(
    resources_chain: &[&'a [u8]],
    dict_slices_by_id: &HashMap<(u32, u32), &'a [u8]>,
) -> Result<HashMap<Vec<u8>, (u32, u32)>, ExtractError> {
    let mut merged = HashMap::new();
    for &res_val in resources_chain {
        merged.extend(resolve_xobject_map(Some(res_val), dict_slices_by_id)?);
    }
    Ok(merged)
}

fn resolve_font_map_chain(
    resources_chain: &[&[u8]],
    dict_slices_by_id: &HashMap<(u32, u32), &[u8]>,
    object_names_by_id: &HashMap<(u32, u32), Vec<u8>>,
) -> Result<HashMap<Vec<u8>, PdfFontEncoding>, ExtractError> {
    let mut merged = HashMap::new();
    for &res_val in resources_chain {
        merged.extend(resolve_font_map(
            Some(res_val),
            dict_slices_by_id,
            object_names_by_id,
        )?);
    }
    Ok(merged)
}

fn parse_ref_or_array(val: &[u8], kind_label: &str) -> Result<PdfContentsSpec, ExtractError> {
    let s = skip_pdf_ws_and_comments(val, 0);
    if s >= val.len() {
        return Err(ExtractError::MalformedInput(format!(
            "empty PDF {kind_label} value"
        )));
    }
    if val[s] == b'[' {
        return parse_indirect_ref_array(&val[s..]).map(PdfContentsSpec::Array);
    }
    if let Some(id) = parse_indirect_ref(&val[s..]) {
        return Ok(PdfContentsSpec::Single(id));
    }
    Err(ExtractError::UnsupportedFormat(format!(
        "unsupported PDF {kind_label} value"
    )))
}

fn parse_page_contents_spec(
    entries: &[PdfDictEntry<'_>],
) -> Result<Option<PdfContentsSpec>, ExtractError> {
    if dict_entry(entries, b"Type")
        .and_then(|v| decode_pdf_name_token(v).transpose())
        .transpose()?
        .as_deref()
        != Some(b"Page")
    {
        return Ok(None);
    }
    let Some(val) = dict_entry(entries, b"Contents").filter(|v| !is_pdf_null_value(v)) else {
        return Ok(None);
    };
    parse_ref_or_array(val, "/Page /Contents").map(Some)
}

fn strip_single_trailing_eol(mut bytes: &[u8]) -> &[u8] {
    if bytes.ends_with(b"\r\n") {
        bytes = &bytes[..bytes.len() - 2];
    } else if bytes.ends_with(b"\n") || bytes.ends_with(b"\r") {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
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

    let mut total_decompressed = 0usize;
    let mut streams_seen = 0usize;
    let mut parsed_streams: Vec<ParsedStream<'_>> = Vec::new();
    let mut stream_index_by_id: HashMap<(u32, u32), usize> = HashMap::new();
    let mut image_ids: HashSet<(u32, u32)> = HashSet::new();
    let mut dict_slices_by_id: HashMap<(u32, u32), &[u8]> = HashMap::new();
    let mut object_names_by_id: HashMap<(u32, u32), Vec<u8>> = HashMap::new();
    let mut arrays_by_id: HashMap<(u32, u32), Vec<(u32, u32)>> = HashMap::new();
    let mut page_contents_fallback: Vec<PdfPageRecord<'_>> = Vec::new();
    let mut page_records_by_id: HashMap<(u32, u32), PdfPageRecord<'_>> = HashMap::new();
    let mut pages_nodes_by_id: HashMap<(u32, u32), PdfPagesNode<'_>> = HashMap::new();
    let mut pages_node_order: Vec<(u32, u32)> = Vec::new();
    let mut catalog_pages_by_id: HashMap<(u32, u32), (u32, u32)> = HashMap::new();
    let mut fallback_catalog_pages: Option<(u32, u32)> = None;
    let mut trailer_root: Option<(u32, u32)> = None;

    let mut current_obj: Option<(u32, u32)> = None;
    let mut last_dict: Option<(usize, usize)> = None;
    let mut dict_immediately_preceded = false;
    let mut prev_word_trailer = false;
    let mut pos = 0usize;
    let mut iter_count = 0usize;

    // Phase 1: forward lexical scan to associate every stream with its exact preceding dictionary,
    // indirect object ID, and catalog/page-tree/page/resources metadata without misreading string literals.
    while pos < input.len() {
        iter_count += 1;
        if iter_count % 1024 == 0 {
            check_cancelled(cancel)?;
        }

        pos = skip_pdf_ws_and_comments(input, pos);
        if pos >= input.len() {
            break;
        }

        if input.get(pos..pos + 2) == Some(b"<<") {
            let end = parse_pdf_dict_end(input, pos).ok_or_else(|| {
                ExtractError::MalformedInput("unterminated PDF dictionary".to_string())
            })?;
            last_dict = Some((pos, end));
            dict_immediately_preceded = true;
            if let Some(obj_id) = current_obj {
                dict_slices_by_id.insert(obj_id, &input[pos..end]);
            }
            let entries = parse_top_level_dict(&input[pos..end])?;
            if dict_entry(&entries, b"Encrypt").is_some_and(|v| !is_pdf_null_value(v)) {
                return Err(ExtractError::UnsupportedFormat(
                    "encrypted PDFs are not supported".to_string(),
                ));
            }
            let type_name = dict_entry(&entries, b"Type")
                .and_then(|v| decode_pdf_name_token(v).transpose())
                .transpose()?;
            if (prev_word_trailer || current_obj.is_none() || type_name.as_deref() == Some(b"XRef"))
                && dict_entry(&entries, b"Root").is_some()
            {
                if let Some(root_ref) = dict_entry(&entries, b"Root").and_then(parse_indirect_ref) {
                    trailer_root = Some(root_ref);
                }
            }
            if type_name.as_deref() == Some(b"Catalog") {
                if let Some(pages_ref) = dict_entry(&entries, b"Pages").and_then(parse_indirect_ref)
                {
                    if let Some(obj_id) = current_obj {
                        catalog_pages_by_id.insert(obj_id, pages_ref);
                    }
                    fallback_catalog_pages = Some(pages_ref);
                }
            } else if type_name.as_deref() == Some(b"Pages") {
                if let Some(obj_id) = current_obj {
                    let Some(kids_val) = dict_entry(&entries, b"Kids") else {
                        return Err(ExtractError::MalformedInput(
                            "PDF /Pages node missing /Kids".to_string(),
                        ));
                    };
                    let kids = parse_ref_or_array(kids_val, "/Pages /Kids")?;
                    let has_parent = dict_entry(&entries, b"Parent").is_some();
                    let resources = dict_entry(&entries, b"Resources");
                    if !pages_nodes_by_id.contains_key(&obj_id) {
                        pages_node_order.push(obj_id);
                    }
                    pages_nodes_by_id.insert(
                        obj_id,
                        PdfPagesNode {
                            kids,
                            has_parent,
                            resources,
                        },
                    );
                }
            } else if type_name.as_deref() == Some(b"Page") {
                let contents = parse_page_contents_spec(&entries)?;
                let resources_chain: Vec<&[u8]> =
                    dict_entry(&entries, b"Resources").into_iter().collect();
                if let Some(obj_id) = current_obj {
                    page_records_by_id.insert(
                        obj_id,
                        PdfPageRecord {
                            contents: contents.clone(),
                            resources_chain: resources_chain.clone(),
                        },
                    );
                }
                if contents.is_some() {
                    page_contents_fallback.push(PdfPageRecord {
                        contents,
                        resources_chain,
                    });
                }
            }
            prev_word_trailer = false;
            pos = end;
            continue;
        }

        match input[pos] {
            b'(' => {
                pos = skip_pdf_literal_string(input, pos);
                dict_immediately_preceded = false;
                prev_word_trailer = false;
            }
            b'<' => {
                pos = skip_pdf_hex_string(input, pos);
                dict_immediately_preceded = false;
                prev_word_trailer = false;
            }
            b'[' => {
                let end = skip_pdf_value(input, pos);
                if let Some(obj_id) = current_obj {
                    if last_dict.is_none() {
                        if let Ok(refs) = parse_indirect_ref_array(&input[pos..end]) {
                            arrays_by_id.insert(obj_id, refs);
                        }
                    }
                }
                pos = end;
                dict_immediately_preceded = false;
                prev_word_trailer = false;
            }
            b'/' => {
                let end = skip_pdf_name(input, pos);
                if let Some(obj_id) = current_obj {
                    if last_dict.is_none() {
                        object_names_by_id
                            .insert(obj_id, decode_pdf_name(&input[pos + 1..end])?.into_owned());
                    }
                }
                pos = end;
                dict_immediately_preceded = false;
                prev_word_trailer = false;
            }
            _ => {
                let w1_end = read_pdf_word_end(input, pos);
                if w1_end == pos {
                    pos += 1;
                    dict_immediately_preceded = false;
                    prev_word_trailer = false;
                    continue;
                }
                let tok = &input[pos..w1_end];
                if tok != b"stream" {
                    prev_word_trailer = tok == b"trailer";
                }

                if tok.iter().all(|b| b.is_ascii_digit()) {
                    let w2_start = skip_pdf_ws_and_comments(input, w1_end);
                    let w2_end = read_pdf_word_end(input, w2_start);
                    let w2 = &input[w2_start..w2_end];
                    if !w2.is_empty() && w2.iter().all(|b| b.is_ascii_digit()) {
                        let w3_start = skip_pdf_ws_and_comments(input, w2_end);
                        let w3_end = read_pdf_word_end(input, w3_start);
                        if &input[w3_start..w3_end] == b"obj" {
                            if let (Ok(obj_num), Ok(gen_num)) = (
                                std::str::from_utf8(tok).unwrap_or("").parse::<u32>(),
                                std::str::from_utf8(w2).unwrap_or("").parse::<u32>(),
                            ) {
                                current_obj = Some((obj_num, gen_num));
                                last_dict = None;
                                dict_immediately_preceded = false;
                                pos = w3_end;
                                continue;
                            }
                        }
                    }
                }

                if tok == b"endobj" {
                    current_obj = None;
                    last_dict = None;
                    dict_immediately_preceded = false;
                    pos = w1_end;
                    continue;
                }

                if tok == b"stream" {
                    let data_start = if input.get(w1_end..w1_end + 2) == Some(b"\r\n") {
                        w1_end + 2
                    } else if input.get(w1_end) == Some(&b'\n') {
                        w1_end + 1
                    } else {
                        return Err(ExtractError::MalformedInput(
                            "malformed PDF stream keyword without EOL".to_string(),
                        ));
                    };

                    let (d_start, d_end) = last_dict
                        .filter(|_| dict_immediately_preceded)
                        .ok_or_else(|| {
                            ExtractError::MalformedInput(
                                "PDF stream missing preceding dictionary".to_string(),
                            )
                        })?;
                    let entries = parse_top_level_dict(&input[d_start..d_end])?;

                    let declared_match =
                        parse_direct_stream_length_entries(&entries).and_then(|len| {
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
                            return Err(ExtractError::MalformedInput(
                                "unterminated PDF stream".to_string(),
                            ));
                        };
                        let span = &input[data_start..endstream];
                        let raw = match parse_direct_stream_length_entries(&entries) {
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

                    let stream_type = dict_entry(&entries, b"Type")
                        .and_then(|v| decode_pdf_name_token(v).transpose())
                        .transpose()?;
                    let is_image = dict_entry(&entries, b"Subtype")
                        .and_then(|v| decode_pdf_name_token(v).transpose())
                        .transpose()?
                        .as_deref()
                        == Some(b"Image");
                    let is_xref = stream_type.as_deref() == Some(b"XRef");
                    if is_image || is_xref {
                        if is_image {
                            if let Some(obj_id) = current_obj {
                                image_ids.insert(obj_id);
                            }
                        }
                        pos = next_pos;
                        last_dict = None;
                        dict_immediately_preceded = false;
                        continue;
                    }
                    if stream_type.as_deref() == Some(b"ObjStm") {
                        return Err(ExtractError::UnsupportedFormat(
                            "PDF object streams (/ObjStm) are not supported".to_string(),
                        ));
                    }
                    if dict_entry(&entries, b"F").is_some_and(|v| !is_pdf_null_value(v)) {
                        return Err(ExtractError::UnsupportedFormat(
                            "external PDF stream (/F) is not supported".to_string(),
                        ));
                    }

                    let data = match parse_stream_filter_entries(&entries)? {
                        PdfStreamFilter::FlateOnly => {
                            validate_flate_decode_parms(&entries)?;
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
                            Cow::Owned(decoded)
                        }
                        PdfStreamFilter::None => Cow::Borrowed(raw_stream),
                    };

                    let is_form = dict_entry(&entries, b"Subtype")
                        .and_then(|v| decode_pdf_name_token(v).transpose())
                        .transpose()?
                        .as_deref()
                        == Some(b"Form");
                    let resources = if is_form {
                        dict_entry(&entries, b"Resources")
                    } else {
                        None
                    };
                    let idx = parsed_streams.len();
                    parsed_streams.push(ParsedStream {
                        is_form,
                        resources,
                        data,
                    });
                    if let Some(obj_id) = current_obj {
                        stream_index_by_id.insert(obj_id, idx);
                    }

                    pos = next_pos;
                    last_dict = None;
                    dict_immediately_preceded = false;
                    continue;
                }

                pos = w1_end;
                dict_immediately_preceded = false;
            }
        }
    }

    // Resolve document page order via the catalog/page tree when present, failing closed if a
    // declared catalog cannot be resolved (such as catalog/page metadata stored in /ObjStm).
    let tree_roots: Vec<(u32, u32)> = if let Some(root_id) = trailer_root {
        let Some(&pages_id) = catalog_pages_by_id.get(&root_id) else {
            return Err(ExtractError::UnsupportedFormat(
                "unresolved PDF /Catalog /Pages root".to_string(),
            ));
        };
        vec![pages_id]
    } else if let Some(pages_id) = fallback_catalog_pages {
        vec![pages_id]
    } else if !pages_nodes_by_id.is_empty() {
        let roots: Vec<(u32, u32)> = pages_node_order
            .iter()
            .copied()
            .filter(|id| !pages_nodes_by_id[id].has_parent)
            .collect();
        if roots.is_empty() {
            return Err(ExtractError::MalformedInput(
                "cycle in PDF page tree".to_string(),
            ));
        }
        roots
    } else {
        Vec::new()
    };

    let has_page_tree = !tree_roots.is_empty();
    let ordered_pages: Vec<PdfPageRecord<'_>> = if has_page_tree {
        let mut ordered = Vec::new();
        let mut visited_pages_nodes = HashSet::new();
        let max_tree_visits = limits.max_pdf_streams.saturating_mul(4).max(1024);
        let mut tree_visits = 0usize;
        type PdfTreeFrame<'a> = ((u32, u32), Vec<&'a [u8]>);
        let mut stack: Vec<PdfTreeFrame<'_>> = tree_roots
            .into_iter()
            .rev()
            .map(|id| (id, Vec::new()))
            .collect();
        while let Some((node_id, mut inherited_res)) = stack.pop() {
            tree_visits += 1;
            if tree_visits > max_tree_visits {
                return Err(ExtractError::LimitExceeded(
                    "PDF page tree traversal exceeded limit".to_string(),
                ));
            }
            if let Some(pages_node) = pages_nodes_by_id.get(&node_id) {
                if !visited_pages_nodes.insert(node_id) {
                    return Err(ExtractError::MalformedInput(
                        "cycle in PDF page tree".to_string(),
                    ));
                }
                if let Some(res) = pages_node.resources {
                    inherited_res.push(res);
                }
                let kids = match &pages_node.kids {
                    PdfContentsSpec::Array(refs) => refs,
                    PdfContentsSpec::Single(arr_id) => {
                        arrays_by_id.get(arr_id).ok_or_else(|| {
                            ExtractError::UnsupportedFormat(
                                "unresolved indirect PDF /Pages /Kids array".to_string(),
                            )
                        })?
                    }
                };
                for &kid in kids.iter().rev() {
                    stack.push((kid, inherited_res.clone()));
                }
            } else if let Some(page) = page_records_by_id.get(&node_id) {
                if page.contents.is_some() {
                    inherited_res.extend(page.resources_chain.iter().copied());
                    ordered.push(PdfPageRecord {
                        contents: page.contents.clone(),
                        resources_chain: inherited_res,
                    });
                }
            } else {
                return Err(ExtractError::UnsupportedFormat(
                    "unresolved PDF page tree node".to_string(),
                ));
            }
        }
        ordered
    } else {
        page_contents_fallback
    };

    // Phase 2: execute content streams in document order, preserving text state across each
    // `/Type /Page`'s `/Contents` stream sequence and invoking Form XObjects only at `Do` sites.
    let mut out = String::new();
    let mut ctx = PdfExecutionContext {
        parsed_streams: &parsed_streams,
        stream_index_by_id: &stream_index_by_id,
        image_ids: &image_ids,
        dict_slices_by_id: &dict_slices_by_id,
        object_names_by_id: &object_names_by_id,
        max_expanded_bytes: limits.max_expanded_text_bytes,
        max_executions: limits.max_pdf_streams,
        executed_count: 0,
        active_forms: Vec::new(),
    };
    let empty_xobjects: HashMap<Vec<u8>, (u32, u32)> = HashMap::new();
    let empty_fonts: HashMap<Vec<u8>, PdfFontEncoding> = HashMap::new();

    if has_page_tree || !page_records_by_id.is_empty() || !ordered_pages.is_empty() {
        for page in &ordered_pages {
            let Some(spec) = &page.contents else {
                continue;
            };
            let refs = match spec {
                PdfContentsSpec::Array(refs) => refs.clone(),
                PdfContentsSpec::Single(id) => {
                    if stream_index_by_id.contains_key(id) {
                        vec![*id]
                    } else if let Some(arr) = arrays_by_id.get(id) {
                        arr.clone()
                    } else {
                        return Err(ExtractError::UnsupportedFormat(
                            "unresolved PDF /Contents stream reference".to_string(),
                        ));
                    }
                }
            };
            let page_xobjects =
                resolve_xobject_map_chain(&page.resources_chain, &dict_slices_by_id)?;
            let page_fonts = resolve_font_map_chain(
                &page.resources_chain,
                &dict_slices_by_id,
                &object_names_by_id,
            )?;
            let mut state = PdfTextState::default();
            for stream_id in refs {
                ctx.executed_count += 1;
                if ctx.executed_count > ctx.max_executions {
                    return Err(ExtractError::LimitExceeded(format!(
                        "PDF content stream execution count exceeds limit ({})",
                        ctx.max_executions
                    )));
                }
                let Some(&idx) = stream_index_by_id.get(&stream_id) else {
                    return Err(ExtractError::UnsupportedFormat(
                        "unresolved PDF /Contents stream reference".to_string(),
                    ));
                };
                extract_text_operators_with_state(
                    &parsed_streams[idx].data,
                    &mut state,
                    &page_xobjects,
                    &page_fonts,
                    &mut ctx,
                    &mut out,
                    cancel,
                )?;
            }
            if state.in_text_object {
                return Err(ExtractError::MalformedInput(
                    "unclosed PDF text object in page /Contents".to_string(),
                ));
            }
        }
    } else {
        for stream in &parsed_streams {
            let mut state = PdfTextState::default();
            extract_text_operators_with_state(
                &stream.data,
                &mut state,
                &empty_xobjects,
                &empty_fonts,
                &mut ctx,
                &mut out,
                cancel,
            )?;
            if state.in_text_object {
                return Err(ExtractError::UnsupportedFormat(
                    "unclosed PDF text object in unlinked stream".to_string(),
                ));
            }
        }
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

    #[test]
    fn handles_dict_literal_delimiters_malformed_dicts_array_comments_and_page_contents_arrays() {
        // 1. Dictionary with literal string `(>>)` AND unsupported filter must fail closed (not default to unfiltered)
        let dict_with_string_parens = b"%PDF-1.4\n1 0 obj\n<< /Note (>>) /Filter /ASCII85Decode >>\nstream\n~>\nendstream\nendobj\n";
        assert!(matches!(
            extract_pdf_text(dict_with_string_parens, &ExtractLimits::default(), None),
            Err(ExtractError::UnsupportedFormat(_))
        ));

        // 2. Malformed stream dictionary must fail closed as MalformedInput
        let malformed_dict =
            b"%PDF-1.4\n1 0 obj\n<< 123 /Filter /ASCII85Decode >>\nstream\n~>\nendstream\nendobj\n";
        assert!(matches!(
            extract_pdf_text(malformed_dict, &ExtractLimits::default(), None),
            Err(ExtractError::MalformedInput(_))
        ));

        // 3. Comments inside `[...] TJ` arrays must be skipped cleanly
        let array_comment_pdf =
            b"%PDF-1.4\n1 0 obj\n<< /Length 44 >>\nstream\nBT [(VISIBLE) % (HIDDEN)\n] TJ ET\nendstream\nendobj\n";
        let res_comment = crate::extract_text(
            array_comment_pdf,
            "application/pdf",
            "array-comment.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_comment.excerpt, "VISIBLE");

        // 4. `/Type /Page` `/Contents [4 0 R 5 0 R]` preserves BT/Tj state across streams (including out-of-order objects)
        let split_contents_pdf = b"%PDF-1.4\n\
            3 0 obj\n<< /Type /Page /Contents [4 0 R 5 0 R] >>\nendobj\n\
            5 0 obj\n<< /Length 5 >>\nstream\nTj ET\nendstream\nendobj\n\
            4 0 obj\n<< /Length 22 >>\nstream\nBT /F1 12 Tf (VISIBLE)\nendstream\nendobj\n";
        let res_split = crate::extract_text(
            split_contents_pdf,
            "application/pdf",
            "split.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_split.excerpt, "VISIBLE");

        // 5. Indirect `/Contents 10 0 R` resolving to an indirect reference array `[4 0 R 5 0 R]`
        let indirect_contents_pdf = b"%PDF-1.4\n\
            3 0 obj\n<< /Type /Page /Contents 10 0 R >>\nendobj\n\
            10 0 obj\n[4 0 R 5 0 R]\nendobj\n\
            4 0 obj\n<< /Length 22 >>\nstream\nBT /F1 12 Tf (VISIBLE)\nendstream\nendobj\n\
            5 0 obj\n<< /Length 5 >>\nstream\nTj ET\nendstream\nendobj\n";
        let res_indirect = crate::extract_text(
            indirect_contents_pdf,
            "application/pdf",
            "indirect-split.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_indirect.excerpt, "VISIBLE");

        // 6. Missing `/Contents` stream reference fails closed
        let missing_ref_pdf = b"%PDF-1.4\n\
            3 0 obj\n<< /Type /Page /Contents [4 0 R 99 0 R] >>\nendobj\n\
            4 0 obj\n<< /Length 17 >>\nstream\nBT (VISIBLE) Tj ET\nendstream\nendobj\n";
        assert!(matches!(
            extract_pdf_text(missing_ref_pdf, &ExtractLimits::default(), None),
            Err(ExtractError::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn enforces_pending_operand_budget_stream_ref_limits_and_escaped_pdf_names() {
        // 1. Repeated large literal operands retained without Tj must hit expanded-text limit immediately
        let big_lit = "A".repeat(1024);
        let operand_pdf = format!(
            "%PDF-1.4\n\
            3 0 obj\n<< /Type /Page /Contents [4 0 R 5 0 R 5 0 R 5 0 R] >>\nendobj\n\
            4 0 obj\n<< /Length 2 >>\nstream\nBT\nendstream\nendobj\n\
            5 0 obj\n<< /Length {} >>\nstream\n({big_lit})\nendstream\nendobj\n",
            big_lit.len() + 2
        );
        let tight_limits = ExtractLimits {
            max_expanded_text_bytes: 64,
            ..ExtractLimits::default()
        };
        assert!(matches!(
            extract_pdf_text(operand_pdf.as_bytes(), &tight_limits, None),
            Err(ExtractError::LimitExceeded(_))
        ));

        // 2. Unclosed BT at end of page /Contents without overflow must still fail closed
        let unclosed_bt_pdf = b"%PDF-1.4\n\
            3 0 obj\n<< /Type /Page /Contents [4 0 R 5 0 R] >>\nendobj\n\
            4 0 obj\n<< /Length 2 >>\nstream\nBT\nendstream\nendobj\n\
            5 0 obj\n<< /Length 3 >>\nstream\n(A)\nendstream\nendobj\n";
        assert!(matches!(
            extract_pdf_text(unclosed_bt_pdf, &ExtractLimits::default(), None),
            Err(ExtractError::MalformedInput(_))
        ));

        // 3. Repeated content stream references exceeding max_pdf_streams must fail closed
        let loop_pdf = b"%PDF-1.4\n\
            3 0 obj\n<< /Type /Page /Contents [4 0 R 4 0 R 4 0 R] >>\nendobj\n\
            4 0 obj\n<< /Length 13 >>\nstream\nBT (A) Tj ET\nendstream\nendobj\n";
        let two_stream_limit = ExtractLimits {
            max_pdf_streams: 2,
            ..ExtractLimits::default()
        };
        assert!(matches!(
            extract_pdf_text(loop_pdf, &two_stream_limit, None),
            Err(ExtractError::LimitExceeded(_))
        ));

        // 4. Escaped PDF dictionary names must be normalized before filter/encryption checks
        let escaped_unsupported =
            b"%PDF-1.4\n1 0 obj\n<< /Filt#65r /ASCII85Decode >>\nstream\n~>\nendstream\nendobj\n";
        assert!(matches!(
            extract_pdf_text(escaped_unsupported, &ExtractLimits::default(), None),
            Err(ExtractError::UnsupportedFormat(_))
        ));

        let escaped_encrypt = b"%PDF-1.4\n1 0 obj\n<< /En#63rypt 2 0 R >>\nendobj\n";
        assert!(matches!(
            extract_pdf_text(escaped_encrypt, &ExtractLimits::default(), None),
            Err(ExtractError::UnsupportedFormat(_))
        ));

        let content_stream = b"BT (Escaped Flate OK) Tj ET";
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content_stream).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut escaped_flate_pdf = Vec::new();
        escaped_flate_pdf
            .extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Filt#65r /Fl#61teDecode /Lengt#68 ");
        escaped_flate_pdf.extend_from_slice(compressed.len().to_string().as_bytes());
        escaped_flate_pdf.extend_from_slice(b" >>\nstream\n");
        escaped_flate_pdf.extend_from_slice(&compressed);
        escaped_flate_pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let extracted =
            extract_pdf_text(&escaped_flate_pdf, &ExtractLimits::default(), None).unwrap();
        assert_eq!(extracted, "Escaped Flate OK\n");
    }

    #[test]
    fn handles_compact_name_delimiters_inline_marked_content_dicts_and_encrypt_text_mentions() {
        // 1. Compact operators without whitespace before/after name and string delimiters
        let s1 = "BT/F1 12 Tf(Hello)Tj ET";
        let compact_pdf = format!(
            "%PDF-1.4\n1 0 obj\n<< /Length {} >>\nstream\n{s1}\nendstream\nendobj\n",
            s1.len()
        );
        let res_compact = crate::extract_text(
            compact_pdf.as_bytes(),
            "application/pdf",
            "compact.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_compact.excerpt, "Hello");

        // 2. Inline marked-content property dictionary `<< ... >>` inside BT...ET must be skipped
        let s2 = "BT /F1 12 Tf /Span << /Lang (en-US) >> BDC (Hello) Tj EMC ET";
        let marked_pdf = format!(
            "%PDF-1.4\n1 0 obj\n<< /Length {} >>\nstream\n{s2}\nendstream\nendobj\n",
            s2.len()
        );
        let res_marked = crate::extract_text(
            marked_pdf.as_bytes(),
            "application/pdf",
            "marked.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_marked.excerpt, "Hello");

        // 3. Literal `/Encrypt` mentioned in visible text or comments is NOT treated as encryption
        let s3 = "BT (Use /Encrypt to encrypt a PDF) Tj ET";
        let mentions_encrypt_pdf = format!(
            "%PDF-1.4\n% comment mentions /Encrypt\n1 0 obj\n<< /Length {} >>\nstream\n{s3}\nendstream\nendobj\n",
            s3.len()
        );
        let res_mentions = crate::extract_text(
            mentions_encrypt_pdf.as_bytes(),
            "application/pdf",
            "docs.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_mentions.excerpt, "Use /Encrypt to encrypt a PDF");
    }

    #[test]
    fn validates_decode_parms_traverses_page_tree_order_and_skips_inline_images() {
        // 1. FlateDecode with /DecodeParms /Predictor 12 must fail closed as UnsupportedFormat
        let content = b"BT (Hidden) Tj ET";
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut predictor_pdf = Vec::new();
        predictor_pdf.extend_from_slice(
            b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 4 >> /Length ",
        );
        predictor_pdf.extend_from_slice(compressed.len().to_string().as_bytes());
        predictor_pdf.extend_from_slice(b" >>\nstream\n");
        predictor_pdf.extend_from_slice(&compressed);
        predictor_pdf.extend_from_slice(b"\nendstream\nendobj\n");
        assert!(matches!(
            extract_pdf_text(&predictor_pdf, &ExtractLimits::default(), None),
            Err(ExtractError::UnsupportedFormat(_))
        ));

        // 1b. Predictor 1 (no-op) succeeds cleanly
        let mut pred1_pdf = Vec::new();
        pred1_pdf.extend_from_slice(
            b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /DecodeParms << /Predictor 1 >> /Length ",
        );
        pred1_pdf.extend_from_slice(compressed.len().to_string().as_bytes());
        pred1_pdf.extend_from_slice(b" >>\nstream\n");
        pred1_pdf.extend_from_slice(&compressed);
        pred1_pdf.extend_from_slice(b"\nendstream\nendobj\n");
        assert_eq!(
            extract_pdf_text(&pred1_pdf, &ExtractLimits::default(), None).unwrap(),
            "Hidden\n"
        );

        // 2. Page tree /Kids order takes precedence over physical object order in file
        let reordered_pages_pdf = b"%PDF-1.4\n\
            1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [7 0 R 4 0 R] /Count 2 >>\nendobj\n\
            7 0 obj\n<< /Type /Pages /Parent 2 0 R /Kids [8 0 R] /Count 1 >>\nendobj\n\
            3 0 obj\n<< /Type /Page /Parent 4 0 R /Contents 5 0 R >>\nendobj\n\
            5 0 obj\n<< /Length 16 >>\nstream\nBT (THIRD) Tj ET\nendstream\nendobj\n\
            4 0 obj\n<< /Type /Pages /Parent 2 0 R /Kids [3 0 R 9 0 R] /Count 2 >>\nendobj\n\
            8 0 obj\n<< /Type /Page /Parent 7 0 R /Contents 10 0 R >>\nendobj\n\
            10 0 obj\n<< /Length 16 >>\nstream\nBT (FIRST) Tj ET\nendstream\nendobj\n\
            9 0 obj\n<< /Type /Page /Parent 4 0 R /Contents 11 0 R >>\nendobj\n\
            11 0 obj\n<< /Length 17 >>\nstream\nBT (SECOND) Tj ET\nendstream\nendobj\n\
            trailer\n<< /Root 1 0 R >>\n%%EOF\n";
        // /Kids order: [7 -> [8 (-> 10 FIRST)], 4 -> [3 (-> 5 THIRD), 9 (-> 11 SECOND)]] => FIRST\nTHIRD\nSECOND
        let res_tree = crate::extract_text(
            reordered_pages_pdf,
            "application/pdf",
            "tree.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_tree.excerpt, "FIRST\nTHIRD\nSECOND");

        // 2b. Cyclic /Pages tree must fail closed
        let cyclic_pages_pdf = b"%PDF-1.4\n\
            1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
            3 0 obj\n<< /Type /Pages /Parent 2 0 R /Kids [2 0 R] /Count 1 >>\nendobj\n\
            trailer\n<< /Root 1 0 R >>\n";
        assert!(matches!(
            extract_pdf_text(cyclic_pages_pdf, &ExtractLimits::default(), None),
            Err(ExtractError::MalformedInput(_))
        ));

        // 3. Inline image (`BI ... ID <12 bytes> EI`) must not interpret pixel bytes as text operators
        let inline_img_stream = "BI /W 2 /H 2 /CS /RGB /BPC 8 ID BT (X) Tj ET EI BT (Hello) Tj ET";
        let inline_img_pdf = format!(
            "%PDF-1.4\n1 0 obj\n<< /Length {} >>\nstream\n{inline_img_stream}\nendstream\nendobj\n",
            inline_img_stream.len()
        );
        let res_inline = crate::extract_text(
            inline_img_pdf.as_bytes(),
            "application/pdf",
            "inline-img.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_inline.excerpt, "Hello");
    }

    #[test]
    fn extracts_form_xobjects_only_at_invocation_sites_and_rejects_cycles() {
        // 1. Unused Form XObject must NOT be emitted; invoked Form must run at each `Do` site
        let form_pdf = b"%PDF-1.4\n\
            1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
            3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /XObject << /UsedFm 6 0 R /UnusedFm 7 0 R >> >> /Contents 4 0 R >>\nendobj\n\
            4 0 obj\n<< /Length 36 >>\nstream\n/UsedFm Do\nBT (MID) Tj ET\n/UsedFm Do\nendstream\nendobj\n\
            6 0 obj\n<< /Subtype /Form /Length 15 >>\nstream\nBT (FORM) Tj ET\nendstream\nendobj\n\
            7 0 obj\n<< /Subtype /Form /Length 17 >>\nstream\nBT (UNUSED) Tj ET\nendstream\nendobj\n\
            trailer\n<< /Root 1 0 R >>\n";
        let res_form = crate::extract_text(
            form_pdf,
            "application/pdf",
            "form.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_form.excerpt, "FORM\nMID\nFORM");

        // 2. Self-referential / cyclic Form XObject `Do` must fail closed
        let cyclic_form_pdf = b"%PDF-1.4\n\
            1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
            3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Loop 5 0 R >> >> /Contents 4 0 R >>\nendobj\n\
            4 0 obj\n<< /Length 8 >>\nstream\n/Loop Do\nendstream\nendobj\n\
            5 0 obj\n<< /Subtype /Form /Resources << /XObject << /Loop 5 0 R >> >> /Length 8 >>\nstream\n/Loop Do\nendstream\nendobj\n\
            trailer\n<< /Root 1 0 R >>\n";
        assert!(matches!(
            extract_pdf_text(cyclic_form_pdf, &ExtractLimits::default(), None),
            Err(ExtractError::MalformedInput(_))
        ));

        // 3. Form XObject `/Name Do` split across `/Contents` stream array boundaries
        let split_do_pdf = b"%PDF-1.4\n\
            1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
            3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Fm1 6 0 R >> >> /Contents [4 0 R 5 0 R] >>\nendobj\n\
            4 0 obj\n<< /Length 5 >>\nstream\n/Fm1 \nendstream\nendobj\n\
            5 0 obj\n<< /Length 2 >>\nstream\nDo\nendstream\nendobj\n\
            6 0 obj\n<< /Subtype /Form /Length 16 >>\nstream\nBT (Hello) Tj ET\nendstream\nendobj\n\
            trailer\n<< /Root 1 0 R >>\n";
        let res_split_do = crate::extract_text(
            split_do_pdf,
            "application/pdf",
            "split-do.pdf",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_split_do.excerpt, "Hello");
    }

    #[test]
    fn rejects_unresolved_catalog_and_objstm_instead_of_extracting_unreferenced_streams() {
        // 1. Trailer /Root pointing to an unresolved Catalog must fail closed (never fall back to all streams)
        let unresolved_catalog_pdf = b"%PDF-1.5\n\
            4 0 obj\n<< /Length 16 >>\nstream\nBT (Hello) Tj ET\nendstream\nendobj\n\
            5 0 obj\n<< /Length 23 >>\nstream\nBT (Unreferenced) Tj ET\nendstream\nendobj\n\
            trailer\n<< /Size 6 /Root 1 0 R >>\n";
        assert!(matches!(
            extract_pdf_text(unresolved_catalog_pdf, &ExtractLimits::default(), None),
            Err(ExtractError::UnsupportedFormat(_))
        ));

        // 2. PDF containing an `/ObjStm` must fail closed as UnsupportedFormat
        let objstm_pdf = b"%PDF-1.5\n\
            10 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Length 21 >>\nstream\n1 0 << /Type /Catalog >>\nendstream\nendobj\n\
            4 0 obj\n<< /Length 16 >>\nstream\nBT (Hello) Tj ET\nendstream\nendobj\n\
            5 0 obj\n<< /Type /XRef /Root 1 0 R /Length 0 >>\nstream\n\nendstream\nendobj\n";
        assert!(matches!(
            extract_pdf_text(objstm_pdf, &ExtractLimits::default(), None),
            Err(ExtractError::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn treats_null_page_contents_and_null_dict_entries_as_absent() {
        // 1. Multi-page PDF mixing `/Contents null` blank page and populated page
        let mixed_pages_pdf = b"%PDF-1.4\n\
            1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n\
            3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents null >>\nendobj\n\
            4 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 5 0 R >>\nendobj\n\
            5 0 obj\n<< /Filter null /F null /Length 19 >>\nstream\nBT (Page Two) Tj ET\nendstream\nendobj\n\
            trailer\n<< /Root 1 0 R /Encrypt null >>\n";
        let mixed_text =
            extract_pdf_text(mixed_pages_pdf, &ExtractLimits::default(), None).unwrap();
        assert_eq!(mixed_text, "Page Two\n");

        // 2. Single blank `/Contents null` page without catalog must not fall back to unreferenced streams
        let blank_catalogless_pdf = b"%PDF-1.4\n\
            3 0 obj\n<< /Type /Page /Contents null >>\nendobj\n\
            5 0 obj\n<< /Length 23 >>\nstream\nBT (Unreferenced) Tj ET\nendstream\nendobj\n";
        let blank_text =
            extract_pdf_text(blank_catalogless_pdf, &ExtractLimits::default(), None).unwrap();
        assert_eq!(blank_text, "");
    }

    #[test]
    fn honors_active_font_encoding_for_winansi_macroman_and_rejects_unsupported_encodings() {
        // 1. /WinAnsiEncoding decodes 0x80 as Euro (€), 0x93/0x94 quotes, and C3 A9 as Ã©
        // (both literal and hex operands across Tf switches and q/Q save-restore).
        let winansi_stream =
            "BT\n/F1 12 Tf\n(\\200 \\223Hi\\224 \\303\\251) Tj <802096> Tj\nq /F2 10 Tf (\\216) Tj Q\n(\\200) Tj\nET\n";
        let winansi_pdf = format!(
            "%PDF-1.4\n\
            1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
            3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n\
            4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n\
            5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /MacRomanEncoding >>\nendobj\n\
            6 0 obj\n<< /Length {} >>\nstream\n{winansi_stream}\nendstream\nendobj\n\
            trailer\n<< /Root 1 0 R >>\n",
            winansi_stream.len()
        );
        let extracted =
            extract_pdf_text(winansi_pdf.as_bytes(), &ExtractLimits::default(), None).unwrap();
        assert_eq!(extracted, "€ “Hi” Ã©€ –é€\n");

        // Verify hex strings also honor WinAnsiEncoding when inside TJ array
        let winansi_hex_pdf = b"%PDF-1.4\n\
            1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
            3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n\
            4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n\
            5 0 obj\n<< /Length 42 >>\nstream\nBT /F1 12 Tf [<80> -10 <934F4B94>] TJ ET\nendstream\nendobj\n\
            trailer\n<< /Root 1 0 R >>\n";
        let hex_extracted =
            extract_pdf_text(winansi_hex_pdf, &ExtractLimits::default(), None).unwrap();
        assert_eq!(hex_extracted, "€\u{201C}OK\u{201D}\n");

        // 2. Unsupported font encodings (/Type0 Identity-H, /ToUnicode, /Differences, /Symbol) fail closed
        for font_obj in [
            "<< /Type /Font /Subtype /Type0 /Encoding /Identity-H >>",
            "<< /Type /Font /Subtype /Type1 /Encoding /WinAnsiEncoding /ToUnicode 9 0 R >>",
            "<< /Type /Font /Subtype /Type1 /Encoding << /BaseEncoding /WinAnsiEncoding /Differences [128 /Euro] >> >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Symbol >>",
        ] {
            let bad_pdf = format!(
                "%PDF-1.4\n\
                1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
                2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
                3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n\
                4 0 obj\n{font_obj}\nendobj\n\
                5 0 obj\n<< /Length 26 >>\nstream\nBT /F1 12 Tf <0041> Tj ET\nendstream\nendobj\n\
                trailer\n<< /Root 1 0 R >>\n"
            );
            assert!(
                matches!(
                    extract_pdf_text(bad_pdf.as_bytes(), &ExtractLimits::default(), None),
                    Err(ExtractError::UnsupportedFormat(_))
                ),
                "font {font_obj} must fail closed as UnsupportedFormat"
            );
        }
    }
}
