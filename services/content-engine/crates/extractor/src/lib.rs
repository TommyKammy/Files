//! Bounded, fail-closed text extraction for plain text, OOXML (`.docx`, `.xlsx`, `.pptx`),
//! and PDF files without HTTP/Tokio dependencies (`ARC-03`).

pub mod ooxml;
pub mod pdf;

use sha2::{Digest, Sha256};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

pub const RATIO_CHECK_THRESHOLD_BYTES: usize = 64 * 1024;
const CHUNK_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractLimits {
    pub max_input_bytes: usize,
    pub max_zip_entries: usize,
    pub max_entry_decompressed_bytes: usize,
    pub max_total_decompressed_bytes: usize,
    pub max_compression_ratio: usize,
    pub max_xml_depth: usize,
    pub max_pdf_streams: usize,
    pub max_expanded_text_bytes: usize,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 20 * 1024 * 1024,
            max_zip_entries: 500,
            max_entry_decompressed_bytes: 4 * 1024 * 1024,
            max_total_decompressed_bytes: 16 * 1024 * 1024,
            max_compression_ratio: 100,
            max_xml_depth: 64,
            max_pdf_streams: 256,
            max_expanded_text_bytes: 8 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedContent {
    pub extractor: String,
    pub excerpt: String,
    pub char_count: usize,
    pub truncated: bool,
    pub input_sha256: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExtractError {
    #[error("extraction limit exceeded: {0}")]
    LimitExceeded(String),
    #[error("unsupported format: {0}")]
    UnsupportedFormat(String),
    #[error("input is not valid UTF-8")]
    InvalidUtf8,
    #[error("malformed input: {0}")]
    MalformedInput(String),
    #[error("extraction cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OoxmlKind {
    Docx,
    Xlsx,
    Pptx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetectedFormat {
    Ooxml(OoxmlKind),
    Pdf,
    PlainText,
}

pub(crate) fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<(), ExtractError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(ExtractError::Cancelled);
    }
    Ok(())
}

pub(crate) fn read_bounded<R: Read>(
    mut reader: R,
    compressed_size: usize,
    max_entry_bytes: usize,
    total_decompressed: &mut usize,
    max_total_bytes: usize,
    max_ratio: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, ExtractError> {
    let mut out = Vec::new();
    let mut buf = [0u8; CHUNK_BYTES];

    loop {
        check_cancelled(cancel)?;
        let n = reader
            .read(&mut buf)
            .map_err(|err| ExtractError::MalformedInput(format!("stream read error: {err}")))?;
        if n == 0 {
            break;
        }

        let next_entry = out
            .len()
            .checked_add(n)
            .ok_or_else(|| ExtractError::LimitExceeded("entry size overflow".to_string()))?;
        if next_entry > max_entry_bytes {
            return Err(ExtractError::LimitExceeded(
                "entry decompressed bytes exceeded limit".to_string(),
            ));
        }

        let next_total = total_decompressed
            .checked_add(n)
            .ok_or_else(|| ExtractError::LimitExceeded("total size overflow".to_string()))?;
        if next_total > max_total_bytes {
            return Err(ExtractError::LimitExceeded(
                "total decompressed bytes exceeded limit".to_string(),
            ));
        }

        if next_entry > RATIO_CHECK_THRESHOLD_BYTES {
            let denom = compressed_size.max(1);
            if next_entry / denom > max_ratio {
                return Err(ExtractError::LimitExceeded(
                    "suspicious compression ratio (zip bomb guard)".to_string(),
                ));
            }
        }

        *total_decompressed = next_total;
        out.extend_from_slice(&buf[..n]);
    }

    Ok(out)
}

fn extension_lower(file_name: &str) -> Option<String> {
    let trimmed = file_name.trim();
    let dot = trimmed.rfind('.')?;
    let ext = &trimmed[dot + 1..];
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

fn detect_format(mime_type: &str, file_name: &str) -> Option<DetectedFormat> {
    let norm_mime = mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let ext = extension_lower(file_name);

    match norm_mime.as_str() {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => {
            return Some(DetectedFormat::Ooxml(OoxmlKind::Docx));
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => {
            return Some(DetectedFormat::Ooxml(OoxmlKind::Xlsx));
        }
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => {
            return Some(DetectedFormat::Ooxml(OoxmlKind::Pptx));
        }
        "application/pdf" => {
            return Some(DetectedFormat::Pdf);
        }
        _ => {}
    }

    if let Some(ref e) = ext {
        match e.as_str() {
            "docx" => return Some(DetectedFormat::Ooxml(OoxmlKind::Docx)),
            "xlsx" => return Some(DetectedFormat::Ooxml(OoxmlKind::Xlsx)),
            "pptx" => return Some(DetectedFormat::Ooxml(OoxmlKind::Pptx)),
            "pdf" => return Some(DetectedFormat::Pdf),
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "zip" | "gz" | "tar" | "7z"
            | "rar" | "mp4" | "mov" | "mp3" | "wav" | "exe" | "bin" | "doc" | "xls" | "ppt" => {
                return None;
            }
            _ => {}
        }
    }

    if norm_mime.starts_with("text/")
        || matches!(
            norm_mime.as_str(),
            "application/json"
                | "application/xml"
                | "application/yaml"
                | "application/x-yaml"
                | "application/csv"
                | "application/javascript"
                | "application/typescript"
                | "application/sql"
                | "image/svg+xml"
        )
    {
        return Some(DetectedFormat::PlainText);
    }

    if let Some(ref e) = ext {
        if matches!(
            e.as_str(),
            "txt"
                | "md"
                | "markdown"
                | "csv"
                | "tsv"
                | "json"
                | "xml"
                | "yaml"
                | "yml"
                | "log"
                | "ini"
                | "conf"
                | "toml"
                | "sql"
                | "env"
                | "html"
                | "htm"
                | "svg"
                | "css"
                | "js"
                | "ts"
                | "py"
                | "rs"
        ) {
            return Some(DetectedFormat::PlainText);
        }
    }

    None
}

pub fn normalize_and_truncate(raw: &str, max_output_chars: usize) -> (String, usize, bool) {
    let lf = raw.replace("\r\n", "\n").replace('\r', "\n");

    let mut collapsed = String::with_capacity(lf.len());
    let mut pending_space = false;
    let mut newline_run = 0usize;

    for ch in lf.chars() {
        if ch == '\n' {
            pending_space = false;
            if !collapsed.is_empty() && newline_run < 2 {
                collapsed.push('\n');
                newline_run += 1;
            }
        } else if ch == ' ' || ch == '\t' {
            if !collapsed.is_empty() && newline_run == 0 {
                pending_space = true;
            }
        } else {
            if pending_space {
                collapsed.push(' ');
                pending_space = false;
            }
            newline_run = 0;
            collapsed.push(ch);
        }
    }

    let trimmed = collapsed.trim();
    if max_output_chars == 0 || trimmed.is_empty() {
        return (String::new(), 0, !trimmed.is_empty());
    }

    let mut excerpt = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for ch in trimmed.chars() {
        if count >= max_output_chars {
            truncated = true;
            break;
        }
        excerpt.push(ch);
        count += 1;
    }

    (excerpt, count, truncated)
}

pub fn extract_text(
    input: &[u8],
    mime_type: &str,
    file_name: &str,
    max_output_chars: usize,
    limits: &ExtractLimits,
    cancel: Option<&AtomicBool>,
) -> Result<ExtractedContent, ExtractError> {
    check_cancelled(cancel)?;
    let input_sha256 = hex_lower(&Sha256::digest(input));

    if input.len() > limits.max_input_bytes {
        return Err(ExtractError::LimitExceeded(format!(
            "input exceeds max_input_bytes ({})",
            limits.max_input_bytes
        )));
    }

    let Some(format) = detect_format(mime_type, file_name) else {
        return Err(ExtractError::UnsupportedFormat(
            "unsupported mimeType or file extension".to_string(),
        ));
    };

    let (extractor, raw_text) = match format {
        DetectedFormat::PlainText => {
            let text = std::str::from_utf8(input).map_err(|_| ExtractError::InvalidUtf8)?;
            ("plain_text".to_string(), text.to_string())
        }
        DetectedFormat::Ooxml(kind) => {
            let label = match kind {
                OoxmlKind::Docx => "ooxml_docx",
                OoxmlKind::Xlsx => "ooxml_xlsx",
                OoxmlKind::Pptx => "ooxml_pptx",
            };
            let text = ooxml::extract_ooxml_text(input, kind, limits, cancel)?;
            (label.to_string(), text)
        }
        DetectedFormat::Pdf => {
            let text = pdf::extract_pdf_text(input, limits, cancel)?;
            ("pdf".to_string(), text)
        }
    };

    let (excerpt, char_count, truncated) = normalize_and_truncate(&raw_text, max_output_chars);
    Ok(ExtractedContent {
        extractor,
        excerpt,
        char_count,
        truncated,
        input_sha256,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use files_content_engine_contracts::ZipCompressionMode;
    use files_content_engine_zip::{StreamingZipWriter, ZipLimits};
    use std::io::Cursor;

    fn build_test_zip(entries: &[(&str, &[u8])], mode: ZipCompressionMode) -> Vec<u8> {
        let mut writer = StreamingZipWriter::new(Vec::new(), mode, ZipLimits::default()).unwrap();
        for &(name, data) in entries {
            writer
                .add_entry(name, Cursor::new(data), Some(data.len() as u64), None)
                .unwrap();
        }
        let (bytes, _) = writer.finish().unwrap();
        bytes
    }

    #[test]
    fn extracts_and_truncates_plain_text_by_unicode_chars() {
        let input = "  こんにちは\t世界  \r\n\r\n\r\n  ２行目テスト  ".as_bytes();
        let res = extract_text(
            input,
            "text/plain; charset=utf-8",
            "note.txt",
            7,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();

        assert_eq!(res.extractor, "plain_text");
        assert_eq!(res.excerpt, "こんにちは 世");
        assert_eq!(res.char_count, 7);
        assert!(res.truncated);
        assert_eq!(res.input_sha256.len(), 64);
    }

    #[test]
    fn rejects_invalid_utf8_and_unsupported_formats() {
        let invalid = [0xff_u8, 0xfe, 0x00];
        assert_eq!(
            extract_text(
                &invalid,
                "text/plain",
                "bad.txt",
                100,
                &ExtractLimits::default(),
                None
            ),
            Err(ExtractError::InvalidUtf8)
        );

        assert!(matches!(
            extract_text(
                b"\x89PNG\r\n\x1a\n",
                "image/png",
                "img.png",
                100,
                &ExtractLimits::default(),
                None
            ),
            Err(ExtractError::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn extracts_docx_xlsx_and_pptx_with_entities_and_numeric_sorting() {
        let docx_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
            <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
              <w:body>
                <w:p><w:r><w:t>Hello &amp; こんにちは</w:t><w:tab/><w:t>World</w:t></w:r></w:p>
                <w:p><w:r><w:t>Second&#10;Line</w:t></w:r></w:p>
              </w:body>
            </w:document>"#
            .as_bytes();
        let docx = build_test_zip(
            &[("word/document.xml", docx_xml)],
            ZipCompressionMode::Deflate,
        );
        let res_docx = extract_text(
            &docx,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "report.docx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_docx.extractor, "ooxml_docx");
        assert!(res_docx.excerpt.contains("Hello & こんにちは World"));
        assert!(res_docx.excerpt.contains("Second\nLine"));

        let shared_xml = r#"<sst><si><t>ItemA</t></si><si><t>項目B</t></si></sst>"#.as_bytes();
        let sheet2 =
            br#"<worksheet><sheetData><row><c t="s"><v>1</v></c></row></sheetData></worksheet>"#;
        let sheet10 = br#"<worksheet><sheetData><row><c t="inlineStr"><is><t>Sheet10Val</t></is></c><c t="s"><v>0</v></c></row></sheetData></worksheet>"#;
        let xlsx = build_test_zip(
            &[
                ("xl/sharedStrings.xml", shared_xml),
                ("xl/worksheets/sheet10.xml", sheet10),
                ("xl/worksheets/sheet2.xml", sheet2),
            ],
            ZipCompressionMode::Deflate,
        );
        let res_xlsx = extract_text(
            &xlsx,
            "application/octet-stream",
            "book.xlsx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_xlsx.extractor, "ooxml_xlsx");
        let idx_sheet2 = res_xlsx.excerpt.find("項目B").unwrap();
        let idx_sheet10 = res_xlsx.excerpt.find("Sheet10Val ItemA").unwrap();
        assert!(idx_sheet2 < idx_sheet10, "sheet2 must precede sheet10");

        let slide2 = br#"<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide2</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let slide1 = br#"<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide1 &lt;OK&gt;</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let pptx = build_test_zip(
            &[
                ("ppt/slides/slide2.xml", slide2),
                ("ppt/slides/slide1.xml", slide1),
            ],
            ZipCompressionMode::Store,
        );
        let res_pptx = extract_text(
            &pptx,
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "deck.pptx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_pptx.extractor, "ooxml_pptx");
        assert_eq!(res_pptx.excerpt, "Slide1 <OK>\nSlide2");
    }

    #[test]
    fn rejects_ooxml_archives_missing_required_document_parts() {
        let plain_zip = build_test_zip(
            &[("readme.txt", b"not an office doc")],
            ZipCompressionMode::Deflate,
        );
        for (mime, name) in [
            (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "fake.docx",
            ),
            (
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "fake.xlsx",
            ),
            (
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "fake.pptx",
            ),
        ] {
            assert!(matches!(
                extract_text(
                    &plain_zip,
                    mime,
                    name,
                    1000,
                    &ExtractLimits::default(),
                    None
                ),
                Err(ExtractError::MalformedInput(_))
            ));
        }

        let shared_only_xlsx = build_test_zip(
            &[(
                "xl/sharedStrings.xml",
                br#"<sst><si><t>Orphan</t></si></sst>"#,
            )],
            ZipCompressionMode::Deflate,
        );
        assert!(matches!(
            extract_text(
                &shared_only_xlsx,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "no-sheets.xlsx",
                1000,
                &ExtractLimits::default(),
                None,
            ),
            Err(ExtractError::MalformedInput(_))
        ));
    }

    #[test]
    fn extracts_cdata_from_docx_xlsx_and_pptx_without_unescaping_and_respects_budget() {
        let docx = build_test_zip(
            &[(
                "word/document.xml",
                br#"<w:document><w:body><w:p><w:t><![CDATA[4111111111111111 &amp; literal]]></w:t></w:p></w:body></w:document>"#,
            )],
            ZipCompressionMode::Deflate,
        );
        let res_docx = extract_text(
            &docx,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "cdata.docx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_docx.excerpt, "4111111111111111 &amp; literal");

        let xlsx = build_test_zip(
            &[
                (
                    "xl/sharedStrings.xml",
                    br#"<sst><si><t><![CDATA[Shared &amp; CDATA]]></t></si></sst>"#,
                ),
                (
                    "xl/worksheets/sheet1.xml",
                    br#"<worksheet><sheetData><row><c t="s"><v>0</v></c><c t="inlineStr"><is><t><![CDATA[Inline &lt;CDATA&gt;]]></t></is></c></row></sheetData></worksheet>"#,
                ),
            ],
            ZipCompressionMode::Deflate,
        );
        let res_xlsx = extract_text(
            &xlsx,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "cdata.xlsx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_xlsx.excerpt, "Shared &amp; CDATA Inline &lt;CDATA&gt;");

        let pptx = build_test_zip(
            &[(
                "ppt/slides/slide1.xml",
                br#"<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t><![CDATA[Slide &amp; CDATA]]></a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#,
            )],
            ZipCompressionMode::Deflate,
        );
        let res_pptx = extract_text(
            &pptx,
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "cdata.pptx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(res_pptx.excerpt, "Slide &amp; CDATA");

        let tight_limits = ExtractLimits {
            max_expanded_text_bytes: 10,
            ..ExtractLimits::default()
        };
        assert!(matches!(
            extract_text(
                &docx,
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "cdata.docx",
                1000,
                &tight_limits,
                None,
            ),
            Err(ExtractError::LimitExceeded(_))
        ));
    }

    #[test]
    fn blocks_ooxml_zip_bomb_and_excessive_xml_nesting() {
        // 5 MiB of zeros compresses > 1000:1 -> triggers compression ratio or entry limit
        let bomb_payload = vec![b'0'; 5 * 1024 * 1024];
        let bomb_docx = build_test_zip(
            &[("word/document.xml", &bomb_payload)],
            ZipCompressionMode::Deflate,
        );
        assert!(matches!(
            extract_text(
                &bomb_docx,
                "application/octet-stream",
                "bomb.docx",
                1000,
                &ExtractLimits::default(),
                None
            ),
            Err(ExtractError::LimitExceeded(_))
        ));

        // XML nesting depth > 64
        let open = "<w:p>".repeat(80);
        let close = "</w:p>".repeat(80);
        let deep_xml = format!("<w:document>{open}<w:t>deep</w:t>{close}</w:document>");
        let deep_docx = build_test_zip(
            &[("word/document.xml", deep_xml.as_bytes())],
            ZipCompressionMode::Deflate,
        );
        assert!(matches!(
            extract_text(
                &deep_docx,
                "application/octet-stream",
                "deep.docx",
                1000,
                &ExtractLimits::default(),
                None
            ),
            Err(ExtractError::LimitExceeded(_))
        ));

        // XLSX billion-laughs-style shared string expansion (> max_expanded_text_bytes)
        let big_shared = "A".repeat(200_000);
        let shared_xml = format!("<sst><si><t>{big_shared}</t></si></sst>");
        let rows = "<row><c t=\"s\"><v>0</v></c></row>".repeat(60); // 12 MB expanded (> 8 MiB limit)
        let sheet_xml = format!("<worksheet><sheetData>{rows}</sheetData></worksheet>");
        let bomb_xlsx = build_test_zip(
            &[
                ("xl/sharedStrings.xml", shared_xml.as_bytes()),
                ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
            ],
            ZipCompressionMode::Deflate,
        );
        assert!(matches!(
            extract_text(
                &bomb_xlsx,
                "application/octet-stream",
                "expand-bomb.xlsx",
                1000,
                &ExtractLimits::default(),
                None
            ),
            Err(ExtractError::LimitExceeded(_))
        ));
    }

    #[test]
    fn rejects_truncated_ooxml_xml_at_eof() {
        // 1. Truncated XLSX worksheet (unclosed <row>, <sheetData>, <worksheet>) must fail closed
        let truncated_xlsx_sheet = build_test_zip(
            &[(
                "xl/worksheets/sheet1.xml",
                br#"<worksheet><sheetData><row><c t="inlineStr"><is><t>Secret</t></is></c>"#,
            )],
            ZipCompressionMode::Deflate,
        );
        assert!(matches!(
            extract_text(
                &truncated_xlsx_sheet,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "truncated-sheet.xlsx",
                1000,
                &ExtractLimits::default(),
                None
            ),
            Err(ExtractError::MalformedInput(_))
        ));

        // 2. Truncated XLSX sharedStrings alongside valid sheet1 must fail closed
        let truncated_xlsx_shared = build_test_zip(
            &[
                ("xl/sharedStrings.xml", br#"<sst><si><t>Unclosed"#),
                (
                    "xl/worksheets/sheet1.xml",
                    br#"<worksheet><sheetData><row><c t="s"><v>0</v></c></row></sheetData></worksheet>"#,
                ),
            ],
            ZipCompressionMode::Deflate,
        );
        assert!(matches!(
            extract_text(
                &truncated_xlsx_shared,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "truncated-shared.xlsx",
                1000,
                &ExtractLimits::default(),
                None
            ),
            Err(ExtractError::MalformedInput(_))
        ));

        // 3. Truncated DOCX document.xml must fail closed
        let truncated_docx = build_test_zip(
            &[(
                "word/document.xml",
                br#"<w:document><w:body><w:p><w:r><w:t>Truncated"#,
            )],
            ZipCompressionMode::Deflate,
        );
        assert!(matches!(
            extract_text(
                &truncated_docx,
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "truncated.docx",
                1000,
                &ExtractLimits::default(),
                None
            ),
            Err(ExtractError::MalformedInput(_))
        ));

        // 4. Truncated PPTX slide XML must fail closed
        let truncated_pptx = build_test_zip(
            &[(
                "ppt/slides/slide1.xml",
                br#"<p:sld><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Truncated"#,
            )],
            ZipCompressionMode::Deflate,
        );
        assert!(matches!(
            extract_text(
                &truncated_pptx,
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "truncated.pptx",
                1000,
                &ExtractLimits::default(),
                None
            ),
            Err(ExtractError::MalformedInput(_))
        ));

        // 5. Empty or XML-declaration-only OOXML part must fail closed
        for xml in [b"".as_slice(), br#"<?xml version="1.0" encoding="UTF-8"?>"#] {
            let empty_docx =
                build_test_zip(&[("word/document.xml", xml)], ZipCompressionMode::Store);
            assert!(matches!(
                extract_text(
                    &empty_docx,
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    "empty.docx",
                    1000,
                    &ExtractLimits::default(),
                    None
                ),
                Err(ExtractError::MalformedInput(_))
            ));
        }

        // 6. Valid self-closing root XML succeeds with empty excerpt
        let empty_sheet_xlsx = build_test_zip(
            &[("xl/worksheets/sheet1.xml", br#"<worksheet/>"#)],
            ZipCompressionMode::Deflate,
        );
        let empty_res = extract_text(
            &empty_sheet_xlsx,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "empty-sheet.xlsx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(empty_res.excerpt, "");
    }

    #[test]
    fn resolves_ooxml_namespaces_and_extracts_pptx_slides_in_presentation_order() {
        // 1. PPTX slides ordered via ppt/presentation.xml + _rels/presentation.xml.rels (slide2 before slide1),
        // using custom prefix `d:` bound to the DrawingML namespace and default namespace on DOCX/XLSX.
        let pres_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
            <pres:presentation xmlns:pres="http://schemas.openxmlformats.org/presentationml/2006/main"
                               xmlns:rel="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
              <pres:sldIdLst>
                <pres:sldId id="257" rel:id="rId2"/>
                <pres:sldId id="256" rel:id="rId1"/>
              </pres:sldIdLst>
            </pres:presentation>"#;
        let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
              <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="/ppt/slides/slide2.xml"/>
            </Relationships>"#;
        let slide1 =
            br#"<pres:sld xmlns:pres="http://schemas.openxmlformats.org/presentationml/2006/main"
                                  xmlns:d="http://schemas.openxmlformats.org/drawingml/2006/main">
            <pres:cSld><pres:spTree><pres:sp><pres:txBody>
              <d:p><d:r><d:t>Logical Second</d:t></d:r></d:p>
            </pres:txBody></pres:sp></pres:spTree></pres:cSld></pres:sld>"#;
        let slide2 =
            br#"<pres:sld xmlns:pres="http://schemas.openxmlformats.org/presentationml/2006/main"
                                  xmlns:d="http://schemas.openxmlformats.org/drawingml/2006/main">
            <pres:cSld><pres:spTree><pres:sp><pres:txBody>
              <d:p><d:r><d:t>Logical First</d:t></d:r></d:p>
            </pres:txBody></pres:sp></pres:spTree></pres:cSld></pres:sld>"#;

        let reordered_pptx = build_test_zip(
            &[
                ("ppt/presentation.xml", pres_xml),
                ("ppt/_rels/presentation.xml.rels", pres_rels),
                ("ppt/slides/slide1.xml", slide1),
                ("ppt/slides/slide2.xml", slide2),
            ],
            ZipCompressionMode::Deflate,
        );
        let pptx_res = extract_text(
            &reordered_pptx,
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "reordered.pptx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(pptx_res.excerpt, "Logical First\nLogical Second");

        // 2. DOCX & XLSX using arbitrary namespace prefixes extract cleanly
        let prefixed_docx = build_test_zip(
            &[(
                "word/document.xml",
                br#"<doc:document xmlns:doc="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
                    <doc:body><doc:p><doc:r><doc:t>Prefixed DOCX</doc:t></doc:r></doc:p></doc:body>
                  </doc:document>"#,
            )],
            ZipCompressionMode::Deflate,
        );
        let docx_res = extract_text(
            &prefixed_docx,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "prefixed.docx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(docx_res.excerpt, "Prefixed DOCX");

        let prefixed_xlsx = build_test_zip(
            &[
                (
                    "xl/sharedStrings.xml",
                    br#"<ss:sst xmlns:ss="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><ss:si><ss:t>CellVal</ss:t></ss:si></ss:sst>"#,
                ),
                (
                    "xl/worksheets/sheet1.xml",
                    br#"<ss:worksheet xmlns:ss="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><ss:sheetData><ss:row><ss:c t="s"><ss:v>0</ss:v></ss:c></ss:row></ss:sheetData></ss:worksheet>"#,
                ),
            ],
            ZipCompressionMode::Deflate,
        );
        let xlsx_res = extract_text(
            &prefixed_xlsx,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "prefixed.xlsx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(xlsx_res.excerpt, "CellVal");

        // Reordered XLSX workbook extracts sheets in xl/workbook.xml + _rels/workbook.xml.rels order (sheet2 before sheet1)
        let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
            <ss:workbook xmlns:ss="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
                         xmlns:rel="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
              <ss:sheets>
                <ss:sheet name="SecondFirst" sheetId="2" rel:id="rId2"/>
                <ss:sheet name="FirstSecond" sheetId="1" rel:id="rId1"/>
              </ss:sheets>
            </ss:workbook>"#;
        let workbook_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
              <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="/xl/worksheets/customSheet.xml"/>
            </Relationships>"#;
        let reordered_xlsx = build_test_zip(
            &[
                ("xl/workbook.xml", workbook_xml),
                ("xl/_rels/workbook.xml.rels", workbook_rels),
                (
                    "xl/worksheets/sheet1.xml",
                    br#"<worksheet><sheetData><row><c t="inlineStr"><is><t>SheetOneSecond</t></is></c></row></sheetData></worksheet>"#,
                ),
                (
                    "xl/worksheets/customSheet.xml",
                    br#"<worksheet><sheetData><row><c t="inlineStr"><is><t>SheetTwoFirst</t></is></c></row></sheetData></worksheet>"#,
                ),
            ],
            ZipCompressionMode::Deflate,
        );
        let reordered_xlsx_res = extract_text(
            &reordered_xlsx,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "reordered.xlsx",
            1000,
            &ExtractLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(reordered_xlsx_res.excerpt, "SheetTwoFirst\nSheetOneSecond");

        // 3. Unsupported bound root namespace must fail closed instead of returning empty excerpt
        let bad_ns_pptx = build_test_zip(
            &[(
                "ppt/slides/slide1.xml",
                br#"<x:sld xmlns:x="http://example.com/unsupported" xmlns:d="http://example.com/unsupported"><d:p><d:t>Hidden</d:t></d:p></x:sld>"#,
            )],
            ZipCompressionMode::Store,
        );
        assert!(matches!(
            extract_text(
                &bad_ns_pptx,
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "bad-ns.pptx",
                1000,
                &ExtractLimits::default(),
                None,
            ),
            Err(ExtractError::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn cooperative_cancellation_stops_extraction() {
        let cancel = AtomicBool::new(true);
        assert_eq!(
            extract_text(
                b"hello",
                "text/plain",
                "a.txt",
                100,
                &ExtractLimits::default(),
                Some(&cancel)
            ),
            Err(ExtractError::Cancelled)
        );
    }

    #[test]
    fn detects_env_and_svg_mime_and_rejects_legacy_office_binaries() {
        let env_dot = extract_text(
            b"API_KEY=secret-value\n",
            "application/octet-stream",
            ".env",
            100,
            &ExtractLimits::default(),
            None,
        )
        .expect(".env must extract as plain_text");
        assert_eq!(env_dot.extractor, "plain_text");
        assert_eq!(env_dot.excerpt, "API_KEY=secret-value");

        let env_named = extract_text(
            b"DB_PASS=secret\n",
            "application/octet-stream",
            "prod.env",
            100,
            &ExtractLimits::default(),
            None,
        )
        .expect("prod.env must extract as plain_text");
        assert_eq!(env_named.extractor, "plain_text");

        let svg = extract_text(
            b"<svg>ok</svg>",
            "image/svg+xml",
            "diagram",
            100,
            &ExtractLimits::default(),
            None,
        )
        .expect("image/svg+xml must extract as plain_text");
        assert_eq!(svg.extractor, "plain_text");

        for legacy_name in ["legacy.doc", "legacy.xls", "legacy.ppt"] {
            assert!(matches!(
                extract_text(
                    b"binary",
                    "text/plain",
                    legacy_name,
                    100,
                    &ExtractLimits::default(),
                    None,
                ),
                Err(ExtractError::UnsupportedFormat(_))
            ));
        }
    }
}
