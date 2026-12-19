//! Single-pass streaming PKZIP archive builder (`STORE` and `DEFLATE`)
//! with Zip-Slip prevention, case-insensitive path deduplication,
//! MS-DOS timestamp conversion, and streaming size/count limits.

use crc32fast::Hasher as Crc32Hasher;
use files_content_engine_contracts::{validate_archive_path, ZipCompressionMode};
use flate2::write::DeflateEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use thiserror::Error;

const LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4b50;
const DATA_DESCRIPTOR_SIG: u32 = 0x0807_4b50;
const CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4b50;
const END_OF_CENTRAL_DIR_SIG: u32 = 0x0605_4b50;

const VERSION_NEEDED: u16 = 20; // PKZIP 2.0 (DEFLATE + UTF-8)
const VERSION_MADE_BY: u16 = 20;
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008; // Bit 3
const FLAG_UTF8: u16 = 0x0800; // Bit 11
const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const PKZIP32_MAX: u64 = u32::MAX as u64;

/// Default timestamp (2026-01-01T00:00:00Z) used when `modified_at` is omitted.
const DEFAULT_DOS_TIME: u16 = 0;
const DEFAULT_DOS_DATE: u16 = ((2026 - 1980) << 9) | (1 << 5) | 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipLimits {
    pub max_entries: usize,
    pub max_total_uncompressed_bytes: u64,
    pub max_entry_uncompressed_bytes: u64,
    pub max_archive_bytes: u64,
}

impl Default for ZipLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_total_uncompressed_bytes: 512 * 1024 * 1024,
            max_entry_uncompressed_bytes: 256 * 1024 * 1024,
            max_archive_bytes: 512 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipBuildSummary {
    pub entry_count: usize,
    pub uncompressed_bytes: u64,
    pub archive_bytes: u64,
    pub archive_sha256: String,
}

#[derive(Debug, Error)]
pub enum ZipError {
    #[error("I/O error while writing ZIP archive: {0}")]
    Io(#[from] io::Error),
    #[error("invalid archive path: {0}")]
    InvalidPath(String),
    #[error("invalid ISO-8601 timestamp: {0}")]
    InvalidTimestamp(String),
    #[error("entry size mismatch for '{path}': expected {expected} bytes, read {actual} bytes")]
    SizeMismatch {
        path: String,
        expected: u64,
        actual: u64,
    },
    #[error("ZIP limit exceeded: {0}")]
    LimitExceeded(String),
    #[error("ZIP build cancelled")]
    Cancelled,
    #[error("invalid ZIP writer state: {0}")]
    InvalidState(&'static str),
}

/// Validates an archive entry path using the canonical contract rules and
/// normalizes Windows backslashes to forward slashes.
pub fn validate_and_normalize_archive_path(raw: &str) -> Result<String, ZipError> {
    validate_archive_path(raw).map_err(|err| ZipError::InvalidPath(err.to_string()))?;
    Ok(raw.replace('\\', "/"))
}

/// Deduplicates normalized archive paths case-insensitively while preserving
/// directory prefix and extension (`docs/a.txt` -> `docs/a (1).txt`).
pub fn dedupe_archive_path(
    normalized_path: &str,
    used_paths_lower: &mut HashSet<String>,
) -> Result<String, ZipError> {
    let lower = normalized_path.to_lowercase();
    if used_paths_lower.insert(lower) {
        return Ok(normalized_path.to_string());
    }

    let (dir, base) = match normalized_path.rfind('/') {
        Some(idx) => (&normalized_path[..=idx], &normalized_path[idx + 1..]),
        None => ("", normalized_path),
    };

    let (stem, ext) = match base.rfind('.') {
        Some(dot) if dot > 0 && dot < base.len() - 1 => (&base[..dot], &base[dot..]),
        _ => (base, ""),
    };

    for idx in 1..=100_000_usize {
        let candidate = format!("{dir}{stem} ({idx}){ext}");
        let cand_lower = candidate.to_lowercase();
        if used_paths_lower.insert(cand_lower) {
            return Ok(candidate);
        }
    }

    Err(ZipError::LimitExceeded(
        "too many duplicate archive paths".to_string(),
    ))
}

/// Parses an RFC 3339 / ISO-8601 timestamp with explicit timezone (`Z` or `±HH:MM` / `±HHMM`)
/// into MS-DOS `(time, date)` clamped to 1980–2107 UTC.
pub fn parse_iso_to_dos_time_date(raw: Option<&str>) -> Result<(u16, u16), ZipError> {
    let Some(input) = raw else {
        return Ok((DEFAULT_DOS_TIME, DEFAULT_DOS_DATE));
    };
    let s = input.trim();
    if !s.is_ascii() {
        return Err(ZipError::InvalidTimestamp(
            "timestamp must be ASCII".to_string(),
        ));
    }
    if s.len() < 20 {
        return Err(ZipError::InvalidTimestamp(
            "timestamp too short; expected YYYY-MM-DDTHH:MM:SSZ".to_string(),
        ));
    }

    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(ZipError::InvalidTimestamp(
            "expected YYYY-MM-DDTHH:MM:SS format".to_string(),
        ));
    }

    let year: i64 = parse_digits(&s[0..4])?;
    let month: u32 = parse_digits_u32(&s[5..7])?;
    let day: u32 = parse_digits_u32(&s[8..10])?;
    let hour: u32 = parse_digits_u32(&s[11..13])?;
    let minute: u32 = parse_digits_u32(&s[14..16])?;
    let second: u32 = parse_digits_u32(&s[17..19])?;

    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return Err(ZipError::InvalidTimestamp(
            "invalid calendar date".to_string(),
        ));
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(ZipError::InvalidTimestamp(
            "invalid time of day".to_string(),
        ));
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 {
            return Err(ZipError::InvalidTimestamp(
                "invalid fractional seconds".to_string(),
            ));
        }
        rest = &after_dot[frac_len..];
    }

    let offset_seconds: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes()[3] == b':'
    {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let oh = parse_digits_u32(&rest[1..3])? as i64;
        let om = parse_digits_u32(&rest[4..6])? as i64;
        if oh > 23 || om > 59 {
            return Err(ZipError::InvalidTimestamp(
                "invalid timezone offset".to_string(),
            ));
        }
        sign * (oh * 3600 + om * 60)
    } else if rest.len() == 5 && (rest.starts_with('+') || rest.starts_with('-')) {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let oh = parse_digits_u32(&rest[1..3])? as i64;
        let om = parse_digits_u32(&rest[3..5])? as i64;
        if oh > 23 || om > 59 {
            return Err(ZipError::InvalidTimestamp(
                "invalid timezone offset".to_string(),
            ));
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return Err(ZipError::InvalidTimestamp(
            "missing or invalid timezone offset".to_string(),
        ));
    };

    let unix_secs = days_from_civil(year, month, day) * 86_400
        + (hour as i64) * 3600
        + (minute as i64) * 60
        + (second as i64)
        - offset_seconds;
    let total_days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400) as u32;

    let (utc_year, utc_month, utc_day) = civil_from_days(total_days);
    let utc_hour = secs_of_day / 3600;
    let utc_min = (secs_of_day % 3600) / 60;
    let utc_sec = secs_of_day % 60;

    let (clamped_year, clamped_month, clamped_day, clamped_hour, clamped_min, clamped_sec) =
        if utc_year < 1980 {
            (1980_u32, 1_u32, 1_u32, 0_u32, 0_u32, 0_u32)
        } else if utc_year > 2107 {
            (2107_u32, 12_u32, 31_u32, 23_u32, 59_u32, 58_u32)
        } else {
            (
                utc_year as u32,
                utc_month,
                utc_day,
                utc_hour,
                utc_min,
                utc_sec,
            )
        };

    let dos_time = ((clamped_hour << 11) | (clamped_min << 5) | (clamped_sec / 2)) as u16;
    let dos_date = (((clamped_year - 1980) << 9) | (clamped_month << 5) | clamped_day) as u16;
    Ok((dos_time, dos_date))
}

fn parse_digits(s: &str) -> Result<i64, ZipError> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ZipError::InvalidTimestamp(
            "expected ASCII digits".to_string(),
        ));
    }
    s.parse::<i64>()
        .map_err(|_| ZipError::InvalidTimestamp("invalid integer".to_string()))
}

fn parse_digits_u32(s: &str) -> Result<u32, ZipError> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ZipError::InvalidTimestamp(
            "expected ASCII digits".to_string(),
        ));
    }
    s.parse::<u32>()
        .map_err(|_| ZipError::InvalidTimestamp("invalid integer".to_string()))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's `days_from_civil` (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let m = m as i64;
    let d = d as i64;
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's `civil_from_days` (UTC `(year, month, day)` from days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

struct CountingSha256Writer<W: Write> {
    inner: W,
    bytes_written: u64,
    max_bytes: u64,
    hasher: Sha256,
}

impl<W: Write> CountingSha256Writer<W> {
    fn new(inner: W, max_bytes: u64) -> Self {
        Self {
            inner,
            bytes_written: 0,
            max_bytes,
            hasher: Sha256::new(),
        }
    }

    fn write_checked(&mut self, buf: &[u8]) -> Result<(), ZipError> {
        let next_len = self
            .bytes_written
            .checked_add(buf.len() as u64)
            .ok_or_else(|| ZipError::LimitExceeded("archive size overflow".to_string()))?;
        if next_len > self.max_bytes || next_len > PKZIP32_MAX {
            return Err(ZipError::LimitExceeded(
                "archive output exceeds maxArchiveBytes".to_string(),
            ));
        }
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.bytes_written = next_len;
        Ok(())
    }

    fn finalize(mut self) -> Result<(W, u64, String), ZipError> {
        self.inner.flush()?;
        let digest = self.hasher.finalize();
        Ok((self.inner, self.bytes_written, hex_lower(&digest)))
    }
}

struct EntryWriteCounter<'a, W: Write> {
    sink: &'a mut CountingSha256Writer<W>,
    written: u64,
    limit_error: Option<ZipError>,
}

impl<W: Write> Write for EntryWriteCounter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Err(err) = self.sink.write_checked(buf) {
            let io_err = io::Error::other(err.to_string());
            self.limit_error = Some(err);
            return Err(io_err);
        }
        self.written = self.written.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.inner.flush()
    }
}

struct CentralDirEntry {
    name_bytes: Vec<u8>,
    method: u16,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_header_offset: u32,
}

enum ActiveEntryCompressor {
    Store,
    Deflate(DeflateEncoder<Vec<u8>>),
}

struct ActiveEntryState {
    name_bytes: Vec<u8>,
    method: u16,
    dos_time: u16,
    dos_date: u16,
    local_header_offset: u32,
    expected_size: Option<u64>,
    crc_hasher: Crc32Hasher,
    uncompressed: u64,
    compressed: u64,
    compressor: ActiveEntryCompressor,
}

pub struct StreamingZipWriter<W: Write> {
    writer: CountingSha256Writer<W>,
    mode: ZipCompressionMode,
    limits: ZipLimits,
    used_paths_lower: HashSet<String>,
    entries: Vec<CentralDirEntry>,
    total_uncompressed_bytes: u64,
    cancel_flag: Option<Arc<AtomicBool>>,
    active_entry: Option<ActiveEntryState>,
}

impl<W: Write> StreamingZipWriter<W> {
    pub fn new(writer: W, mode: ZipCompressionMode, limits: ZipLimits) -> Result<Self, ZipError> {
        if limits.max_entries == 0
            || limits.max_archive_bytes == 0
            || limits.max_total_uncompressed_bytes == 0
            || limits.max_entry_uncompressed_bytes == 0
        {
            return Err(ZipError::InvalidState("all ZipLimits must be positive"));
        }
        Ok(Self {
            writer: CountingSha256Writer::new(writer, limits.max_archive_bytes),
            mode,
            limits,
            used_paths_lower: HashSet::new(),
            entries: Vec::new(),
            total_uncompressed_bytes: 0,
            cancel_flag: None,
            active_entry: None,
        })
    }

    pub fn with_cancel(mut self, cancel_flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = Some(cancel_flag);
        self
    }

    fn check_cancelled(&self) -> Result<(), ZipError> {
        if self
            .cancel_flag
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            return Err(ZipError::Cancelled);
        }
        Ok(())
    }

    pub fn begin_entry(
        &mut self,
        raw_archive_path: &str,
        expected_size: Option<u64>,
        modified_at: Option<&str>,
    ) -> Result<(), ZipError> {
        self.check_cancelled()?;
        if self.active_entry.is_some() {
            return Err(ZipError::InvalidState("previous ZIP entry is still open"));
        }

        if self.entries.len() >= self.limits.max_entries {
            return Err(ZipError::LimitExceeded(format!(
                "entry count exceeds max_entries ({})",
                self.limits.max_entries
            )));
        }

        let normalized = validate_and_normalize_archive_path(raw_archive_path)?;
        let deduped = dedupe_archive_path(&normalized, &mut self.used_paths_lower)?;
        let name_bytes = deduped.into_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err(ZipError::InvalidPath(
                "UTF-8 archive path exceeds 65535 bytes".to_string(),
            ));
        }

        let (dos_time, dos_date) = parse_iso_to_dos_time_date(modified_at)?;
        let local_header_offset_u64 = self.writer.bytes_written;
        if local_header_offset_u64 > PKZIP32_MAX {
            return Err(ZipError::LimitExceeded(
                "local header offset exceeds 32-bit PKZIP limit".to_string(),
            ));
        }
        let local_header_offset = local_header_offset_u64 as u32;

        let method = match self.mode {
            ZipCompressionMode::Store => METHOD_STORE,
            ZipCompressionMode::Deflate => METHOD_DEFLATE,
        };
        let flags = FLAG_DATA_DESCRIPTOR | FLAG_UTF8;

        let mut lfh = [0u8; 30];
        lfh[0..4].copy_from_slice(&LOCAL_FILE_HEADER_SIG.to_le_bytes());
        lfh[4..6].copy_from_slice(&VERSION_NEEDED.to_le_bytes());
        lfh[6..8].copy_from_slice(&flags.to_le_bytes());
        lfh[8..10].copy_from_slice(&method.to_le_bytes());
        lfh[10..12].copy_from_slice(&dos_time.to_le_bytes());
        lfh[12..14].copy_from_slice(&dos_date.to_le_bytes());
        lfh[26..28].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        self.writer.write_checked(&lfh)?;
        self.writer.write_checked(&name_bytes)?;

        let compressor = match self.mode {
            ZipCompressionMode::Store => ActiveEntryCompressor::Store,
            ZipCompressionMode::Deflate => ActiveEntryCompressor::Deflate(DeflateEncoder::new(
                Vec::new(),
                Compression::default(),
            )),
        };

        self.active_entry = Some(ActiveEntryState {
            name_bytes,
            method,
            dos_time,
            dos_date,
            local_header_offset,
            expected_size,
            crc_hasher: Crc32Hasher::new(),
            uncompressed: 0,
            compressed: 0,
            compressor,
        });
        Ok(())
    }

    pub fn write_entry_chunk(&mut self, slice: &[u8]) -> Result<(), ZipError> {
        self.check_cancelled()?;
        if slice.is_empty() {
            return Ok(());
        }
        let Some(entry) = self.active_entry.as_mut() else {
            return Err(ZipError::InvalidState("no active ZIP entry"));
        };
        entry.uncompressed = record_uncompressed_bytes(
            &mut self.total_uncompressed_bytes,
            &self.limits,
            entry.uncompressed,
            slice.len() as u64,
        )?;
        entry.crc_hasher.update(slice);
        match &mut entry.compressor {
            ActiveEntryCompressor::Store => {
                self.writer.write_checked(slice)?;
                entry.compressed = entry.compressed.saturating_add(slice.len() as u64);
            }
            ActiveEntryCompressor::Deflate(encoder) => {
                encoder.write_all(slice).map_err(ZipError::Io)?;
                let flushed = std::mem::take(encoder.get_mut());
                if !flushed.is_empty() {
                    self.writer.write_checked(&flushed)?;
                    entry.compressed = entry.compressed.saturating_add(flushed.len() as u64);
                }
            }
        }
        if entry.compressed > PKZIP32_MAX {
            return Err(ZipError::LimitExceeded(
                "compressed entry exceeds 32-bit PKZIP limit".to_string(),
            ));
        }
        Ok(())
    }

    pub fn finish_entry(&mut self) -> Result<(), ZipError> {
        self.check_cancelled()?;
        let Some(mut entry) = self.active_entry.take() else {
            return Err(ZipError::InvalidState("no active ZIP entry"));
        };

        if let ActiveEntryCompressor::Deflate(encoder) = entry.compressor {
            let tail = encoder.finish().map_err(ZipError::Io)?;
            if !tail.is_empty() {
                self.writer.write_checked(&tail)?;
                entry.compressed = entry.compressed.saturating_add(tail.len() as u64);
            }
        }

        if entry.compressed > PKZIP32_MAX {
            return Err(ZipError::LimitExceeded(
                "compressed entry exceeds 32-bit PKZIP limit".to_string(),
            ));
        }

        if let Some(expected) = entry.expected_size {
            if entry.uncompressed != expected {
                return Err(ZipError::SizeMismatch {
                    path: String::from_utf8_lossy(&entry.name_bytes).to_string(),
                    expected,
                    actual: entry.uncompressed,
                });
            }
        }

        let crc = entry.crc_hasher.finalize();
        let mut dd = [0u8; 16];
        dd[0..4].copy_from_slice(&DATA_DESCRIPTOR_SIG.to_le_bytes());
        dd[4..8].copy_from_slice(&crc.to_le_bytes());
        dd[8..12].copy_from_slice(&(entry.compressed as u32).to_le_bytes());
        dd[12..16].copy_from_slice(&(entry.uncompressed as u32).to_le_bytes());
        self.writer.write_checked(&dd)?;

        self.entries.push(CentralDirEntry {
            name_bytes: entry.name_bytes,
            method: entry.method,
            dos_time: entry.dos_time,
            dos_date: entry.dos_date,
            crc32: crc,
            compressed_size: entry.compressed as u32,
            uncompressed_size: entry.uncompressed as u32,
            local_header_offset: entry.local_header_offset,
        });
        Ok(())
    }

    pub fn add_entry<R: Read>(
        &mut self,
        raw_archive_path: &str,
        mut reader: R,
        expected_size: Option<u64>,
        modified_at: Option<&str>,
    ) -> Result<(), ZipError> {
        self.check_cancelled()?;
        if self.active_entry.is_some() {
            return Err(ZipError::InvalidState("previous ZIP entry is still open"));
        }

        if self.entries.len() >= self.limits.max_entries {
            return Err(ZipError::LimitExceeded(format!(
                "entry count exceeds max_entries ({})",
                self.limits.max_entries
            )));
        }

        let normalized = validate_and_normalize_archive_path(raw_archive_path)?;
        let deduped = dedupe_archive_path(&normalized, &mut self.used_paths_lower)?;
        let name_bytes = deduped.into_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err(ZipError::InvalidPath(
                "UTF-8 archive path exceeds 65535 bytes".to_string(),
            ));
        }

        let (dos_time, dos_date) = parse_iso_to_dos_time_date(modified_at)?;
        let local_header_offset_u64 = self.writer.bytes_written;
        if local_header_offset_u64 > PKZIP32_MAX {
            return Err(ZipError::LimitExceeded(
                "local header offset exceeds 32-bit PKZIP limit".to_string(),
            ));
        }
        let local_header_offset = local_header_offset_u64 as u32;

        let method = match self.mode {
            ZipCompressionMode::Store => METHOD_STORE,
            ZipCompressionMode::Deflate => METHOD_DEFLATE,
        };
        let flags = FLAG_DATA_DESCRIPTOR | FLAG_UTF8;

        // 1. Local File Header (30 bytes + filename)
        let mut lfh = [0u8; 30];
        lfh[0..4].copy_from_slice(&LOCAL_FILE_HEADER_SIG.to_le_bytes());
        lfh[4..6].copy_from_slice(&VERSION_NEEDED.to_le_bytes());
        lfh[6..8].copy_from_slice(&flags.to_le_bytes());
        lfh[8..10].copy_from_slice(&method.to_le_bytes());
        lfh[10..12].copy_from_slice(&dos_time.to_le_bytes());
        lfh[12..14].copy_from_slice(&dos_date.to_le_bytes());
        // CRC-32, compressed size, and uncompressed size are 0 in LFH when bit 3 is set.
        lfh[26..28].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        self.writer.write_checked(&lfh)?;
        self.writer.write_checked(&name_bytes)?;

        // 2. Stream entry bytes through CRC-32 + optional DEFLATE encoder
        let mut crc_hasher = Crc32Hasher::new();
        let mut entry_uncompressed: u64 = 0;
        let mut chunk = [0u8; STREAM_CHUNK_BYTES];

        let cancel_flag = self.cancel_flag.clone();
        let entry_compressed = match self.mode {
            ZipCompressionMode::Store => {
                let mut counter = EntryWriteCounter {
                    sink: &mut self.writer,
                    written: 0,
                    limit_error: None,
                };
                loop {
                    if cancel_flag
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::Relaxed))
                    {
                        return Err(ZipError::Cancelled);
                    }
                    let read_len = reader.read(&mut chunk)?;
                    if read_len == 0 {
                        break;
                    }
                    let slice = &chunk[..read_len];
                    entry_uncompressed = record_uncompressed_bytes(
                        &mut self.total_uncompressed_bytes,
                        &self.limits,
                        entry_uncompressed,
                        read_len as u64,
                    )?;
                    crc_hasher.update(slice);
                    if let Err(io_err) = counter.write_all(slice) {
                        return Err(counter.limit_error.unwrap_or(ZipError::Io(io_err)));
                    }
                }
                counter.written
            }
            ZipCompressionMode::Deflate => {
                let counter = EntryWriteCounter {
                    sink: &mut self.writer,
                    written: 0,
                    limit_error: None,
                };
                let mut encoder = DeflateEncoder::new(counter, Compression::default());
                loop {
                    if cancel_flag
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::Relaxed))
                    {
                        return Err(ZipError::Cancelled);
                    }
                    let read_len = reader.read(&mut chunk)?;
                    if read_len == 0 {
                        break;
                    }
                    let slice = &chunk[..read_len];
                    entry_uncompressed = record_uncompressed_bytes(
                        &mut self.total_uncompressed_bytes,
                        &self.limits,
                        entry_uncompressed,
                        read_len as u64,
                    )?;
                    crc_hasher.update(slice);
                    if let Err(io_err) = encoder.write_all(slice) {
                        return Err(encoder
                            .get_mut()
                            .limit_error
                            .take()
                            .unwrap_or(ZipError::Io(io_err)));
                    }
                }
                if let Err(io_err) = encoder.try_finish() {
                    return Err(encoder
                        .get_mut()
                        .limit_error
                        .take()
                        .unwrap_or(ZipError::Io(io_err)));
                }
                let counter = encoder.finish().map_err(ZipError::Io)?;
                if let Some(limit_err) = counter.limit_error {
                    return Err(limit_err);
                }
                counter.written
            }
        };

        if entry_compressed > PKZIP32_MAX {
            return Err(ZipError::LimitExceeded(
                "compressed entry exceeds 32-bit PKZIP limit".to_string(),
            ));
        }

        if let Some(expected) = expected_size {
            if entry_uncompressed != expected {
                return Err(ZipError::SizeMismatch {
                    path: String::from_utf8_lossy(&name_bytes).to_string(),
                    expected,
                    actual: entry_uncompressed,
                });
            }
        }

        let crc = crc_hasher.finalize();

        // 3. 16-byte Data Descriptor
        let mut dd = [0u8; 16];
        dd[0..4].copy_from_slice(&DATA_DESCRIPTOR_SIG.to_le_bytes());
        dd[4..8].copy_from_slice(&crc.to_le_bytes());
        dd[8..12].copy_from_slice(&(entry_compressed as u32).to_le_bytes());
        dd[12..16].copy_from_slice(&(entry_uncompressed as u32).to_le_bytes());
        self.writer.write_checked(&dd)?;

        self.entries.push(CentralDirEntry {
            name_bytes,
            method,
            dos_time,
            dos_date,
            crc32: crc,
            compressed_size: entry_compressed as u32,
            uncompressed_size: entry_uncompressed as u32,
            local_header_offset,
        });

        Ok(())
    }
}

fn record_uncompressed_bytes(
    total_uncompressed_bytes: &mut u64,
    limits: &ZipLimits,
    current_entry: u64,
    delta: u64,
) -> Result<u64, ZipError> {
    let next_entry = current_entry
        .checked_add(delta)
        .ok_or_else(|| ZipError::LimitExceeded("entry size overflow".to_string()))?;
    if next_entry > limits.max_entry_uncompressed_bytes || next_entry > PKZIP32_MAX {
        return Err(ZipError::LimitExceeded(
            "entry uncompressed size exceeds limit".to_string(),
        ));
    }

    let next_total = total_uncompressed_bytes
        .checked_add(delta)
        .ok_or_else(|| ZipError::LimitExceeded("total uncompressed size overflow".to_string()))?;
    if next_total > limits.max_total_uncompressed_bytes {
        return Err(ZipError::LimitExceeded(
            "total uncompressed bytes exceeds limit".to_string(),
        ));
    }
    *total_uncompressed_bytes = next_total;
    Ok(next_entry)
}

impl<W: Write> StreamingZipWriter<W> {
    pub fn finish(mut self) -> Result<(W, ZipBuildSummary), ZipError> {
        self.check_cancelled()?;
        if self.active_entry.is_some() {
            return Err(ZipError::InvalidState("unclosed ZIP entry"));
        }
        if self.entries.len() > u16::MAX as usize {
            return Err(ZipError::LimitExceeded(
                "entry count exceeds 16-bit PKZIP EOCD limit".to_string(),
            ));
        }

        let central_dir_offset = self.writer.bytes_written;
        if central_dir_offset > PKZIP32_MAX {
            return Err(ZipError::LimitExceeded(
                "central directory offset exceeds 32-bit PKZIP limit".to_string(),
            ));
        }

        let flags = FLAG_DATA_DESCRIPTOR | FLAG_UTF8;
        for entry in &self.entries {
            let mut cdh = [0u8; 46];
            cdh[0..4].copy_from_slice(&CENTRAL_DIR_HEADER_SIG.to_le_bytes());
            cdh[4..6].copy_from_slice(&VERSION_MADE_BY.to_le_bytes());
            cdh[6..8].copy_from_slice(&VERSION_NEEDED.to_le_bytes());
            cdh[8..10].copy_from_slice(&flags.to_le_bytes());
            cdh[10..12].copy_from_slice(&entry.method.to_le_bytes());
            cdh[12..14].copy_from_slice(&entry.dos_time.to_le_bytes());
            cdh[14..16].copy_from_slice(&entry.dos_date.to_le_bytes());
            cdh[16..20].copy_from_slice(&entry.crc32.to_le_bytes());
            cdh[20..24].copy_from_slice(&entry.compressed_size.to_le_bytes());
            cdh[24..28].copy_from_slice(&entry.uncompressed_size.to_le_bytes());
            cdh[28..30].copy_from_slice(&(entry.name_bytes.len() as u16).to_le_bytes());
            // extra, comment, disk, internal attrs, external attrs = 0
            cdh[42..46].copy_from_slice(&entry.local_header_offset.to_le_bytes());
            self.writer.write_checked(&cdh)?;
            self.writer.write_checked(&entry.name_bytes)?;
        }

        let central_dir_size = self.writer.bytes_written - central_dir_offset;
        if central_dir_size > PKZIP32_MAX {
            return Err(ZipError::LimitExceeded(
                "central directory size exceeds 32-bit PKZIP limit".to_string(),
            ));
        }

        let count16 = self.entries.len() as u16;
        let mut eocd = [0u8; 22];
        eocd[0..4].copy_from_slice(&END_OF_CENTRAL_DIR_SIG.to_le_bytes());
        eocd[8..10].copy_from_slice(&count16.to_le_bytes());
        eocd[10..12].copy_from_slice(&count16.to_le_bytes());
        eocd[12..16].copy_from_slice(&(central_dir_size as u32).to_le_bytes());
        eocd[16..20].copy_from_slice(&(central_dir_offset as u32).to_le_bytes());
        self.writer.write_checked(&eocd)?;

        let entry_count = self.entries.len();
        let uncompressed_bytes = self.total_uncompressed_bytes;
        let (inner, archive_bytes, archive_sha256) = self.writer.finalize()?;

        Ok((
            inner,
            ZipBuildSummary {
                entry_count,
                uncompressed_bytes,
                archive_bytes,
                archive_sha256,
            },
        ))
    }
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
    use flate2::read::DeflateDecoder;
    use std::io::Cursor;

    struct ParsedEntry {
        name: String,
        method: u16,
        dos_time: u16,
        dos_date: u16,
        data: Vec<u8>,
    }

    fn le_u16(b: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([b[off], b[off + 1]])
    }

    fn le_u32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }

    /// Minimal independent PKZIP parser verifying Central Directory, Local File Headers,
    /// Data Descriptors, CRC-32 checksums, and STORE/DEFLATE decompression.
    fn parse_and_verify_zip(archive: &[u8]) -> Vec<ParsedEntry> {
        let eocd_off = archive
            .windows(4)
            .rposition(|w| w == END_OF_CENTRAL_DIR_SIG.to_le_bytes())
            .expect("EOCD signature missing");
        assert_eq!(eocd_off + 22, archive.len(), "unexpected trailing bytes");

        let entry_count = le_u16(archive, eocd_off + 8) as usize;
        assert_eq!(entry_count, le_u16(archive, eocd_off + 10) as usize);
        let cd_size = le_u32(archive, eocd_off + 12) as usize;
        let cd_off = le_u32(archive, eocd_off + 16) as usize;
        assert_eq!(cd_off + cd_size, eocd_off);

        let mut cursor = cd_off;
        let mut parsed = Vec::with_capacity(entry_count);

        for _ in 0..entry_count {
            assert_eq!(le_u32(archive, cursor), CENTRAL_DIR_HEADER_SIG);
            let flags = le_u16(archive, cursor + 8);
            assert_ne!(flags & FLAG_UTF8, 0);
            assert_ne!(flags & FLAG_DATA_DESCRIPTOR, 0);
            let method = le_u16(archive, cursor + 10);
            let dos_time = le_u16(archive, cursor + 12);
            let dos_date = le_u16(archive, cursor + 14);
            let crc = le_u32(archive, cursor + 16);
            let comp_size = le_u32(archive, cursor + 20) as usize;
            let uncomp_size = le_u32(archive, cursor + 24) as usize;
            let name_len = le_u16(archive, cursor + 28) as usize;
            let extra_len = le_u16(archive, cursor + 30) as usize;
            let comment_len = le_u16(archive, cursor + 32) as usize;
            let lfh_off = le_u32(archive, cursor + 42) as usize;

            let name = std::str::from_utf8(&archive[cursor + 46..cursor + 46 + name_len])
                .unwrap()
                .to_string();
            cursor += 46 + name_len + extra_len + comment_len;

            // Verify matching Local File Header and Data Descriptor
            assert_eq!(le_u32(archive, lfh_off), LOCAL_FILE_HEADER_SIG);
            let lfh_name_len = le_u16(archive, lfh_off + 26) as usize;
            let lfh_extra_len = le_u16(archive, lfh_off + 28) as usize;
            let data_off = lfh_off + 30 + lfh_name_len + lfh_extra_len;
            let comp_slice = &archive[data_off..data_off + comp_size];

            let dd_off = data_off + comp_size;
            assert_eq!(le_u32(archive, dd_off), DATA_DESCRIPTOR_SIG);
            assert_eq!(le_u32(archive, dd_off + 4), crc);
            assert_eq!(le_u32(archive, dd_off + 8) as usize, comp_size);
            assert_eq!(le_u32(archive, dd_off + 12) as usize, uncomp_size);

            let out = match method {
                METHOD_STORE => comp_slice.to_vec(),
                METHOD_DEFLATE => {
                    let mut dec = DeflateDecoder::new(comp_slice);
                    let mut out = Vec::new();
                    dec.read_to_end(&mut out).unwrap();
                    out
                }
                other => panic!("unexpected compression method {other}"),
            };

            assert_eq!(out.len(), uncomp_size);
            let mut hasher = Crc32Hasher::new();
            hasher.update(&out);
            assert_eq!(hasher.finalize(), crc);

            parsed.push(ParsedEntry {
                name,
                method,
                dos_time,
                dos_date,
                data: out,
            });
        }
        assert_eq!(cursor, eocd_off);
        parsed
    }

    #[test]
    fn round_trips_store_and_deflate_with_utf8_empty_and_large_payloads() {
        let large_text = "Confidential contract clause 0123456789\n".repeat(4000);
        let pseudo_random: Vec<u8> = (0..16_384_u32)
            .map(|i| ((i.wrapping_mul(1664525).wrapping_add(1013904223)) >> 24) as u8)
            .collect();

        for mode in [ZipCompressionMode::Store, ZipCompressionMode::Deflate] {
            let mut writer =
                StreamingZipWriter::new(Vec::new(), mode, ZipLimits::default()).unwrap();
            writer
                .add_entry(
                    "設計書/仕様書.txt",
                    Cursor::new("日本語のテスト本文".as_bytes()),
                    Some("日本語のテスト本文".len() as u64),
                    Some("2026-03-01T01:30:00+09:00"),
                )
                .unwrap();
            writer
                .add_entry("empty.bin", Cursor::new(b""), Some(0), None)
                .unwrap();
            writer
                .add_entry(
                    "logs/large.txt",
                    Cursor::new(large_text.as_bytes()),
                    Some(large_text.len() as u64),
                    Some("2026-12-16T10:00:00Z"),
                )
                .unwrap();
            writer
                .add_entry(
                    "bin/random.dat",
                    Cursor::new(&pseudo_random),
                    Some(pseudo_random.len() as u64),
                    None,
                )
                .unwrap();

            let (bytes, summary) = writer.finish().unwrap();
            assert_eq!(summary.entry_count, 4);
            assert_eq!(summary.archive_bytes, bytes.len() as u64);

            let independent_sha = hex_lower(&Sha256::digest(&bytes));
            assert_eq!(summary.archive_sha256, independent_sha);

            if mode == ZipCompressionMode::Deflate {
                assert!(
                    summary.archive_bytes < summary.uncompressed_bytes / 2,
                    "DEFLATE archive ({}) should be much smaller than uncompressed ({})",
                    summary.archive_bytes,
                    summary.uncompressed_bytes
                );
            }

            let entries = parse_and_verify_zip(&bytes);
            assert_eq!(entries.len(), 4);
            assert_eq!(entries[0].name, "設計書/仕様書.txt");
            assert_eq!(entries[0].data, "日本語のテスト本文".as_bytes());
            // 2026-03-01T01:30:00+09:00 -> 2026-02-28T16:30:00Z
            let expected_time = (16 << 11) | (30 << 5);
            let expected_date = ((2026 - 1980) << 9) | (2 << 5) | 28;
            assert_eq!(entries[0].dos_time, expected_time);
            assert_eq!(entries[0].dos_date, expected_date);
            assert_eq!(entries[1].name, "empty.bin");
            assert!(entries[1].data.is_empty());
            assert_eq!(entries[2].data, large_text.as_bytes());
            assert_eq!(entries[3].data, pseudo_random);

            let expected_method = match mode {
                ZipCompressionMode::Store => METHOD_STORE,
                ZipCompressionMode::Deflate => METHOD_DEFLATE,
            };
            assert!(entries.iter().all(|e| e.method == expected_method));
        }
    }

    #[test]
    fn deduplicates_case_insensitive_paths_preserving_extensions() {
        let mut writer = StreamingZipWriter::new(
            Vec::new(),
            ZipCompressionMode::Deflate,
            ZipLimits::default(),
        )
        .unwrap();
        writer
            .add_entry("docs/a.txt", Cursor::new(b"one"), Some(3), None)
            .unwrap();
        writer
            .add_entry("DOCS/A.TXT", Cursor::new(b"two"), Some(3), None)
            .unwrap();
        writer
            .add_entry("docs/a (1).txt", Cursor::new(b"three"), Some(5), None)
            .unwrap();
        let (bytes, _) = writer.finish().unwrap();

        let entries = parse_and_verify_zip(&bytes);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["docs/a.txt", "DOCS/A (1).TXT", "docs/a (1) (1).txt"]
        );
        assert_eq!(entries[0].data, b"one");
        assert_eq!(entries[1].data, b"two");
        assert_eq!(entries[2].data, b"three");
    }

    #[test]
    fn rejects_zip_slip_and_unsafe_paths() {
        let bad_paths = [
            "../secret.txt",
            "a/../../secret.txt",
            "/etc/passwd",
            "\\Windows\\win.ini",
            "C:secret.txt",
            "C:\\secret.txt",
            "a\x00b.txt",
            "a\nb.txt",
            "a//b.txt",
            "a/./b.txt",
            "   ",
        ];

        for bad in bad_paths {
            let mut writer = StreamingZipWriter::new(
                Vec::new(),
                ZipCompressionMode::Store,
                ZipLimits::default(),
            )
            .unwrap();
            let res = writer.add_entry(bad, Cursor::new(b"x"), Some(1), None);
            assert!(
                matches!(res, Err(ZipError::InvalidPath(_))),
                "expected InvalidPath for {bad:?}, got {res:?}"
            );
        }
    }

    #[test]
    fn enforces_streaming_limits_size_mismatch_and_timestamps() {
        // 1. Entry uncompressed limit
        let mut w1 = StreamingZipWriter::new(
            Vec::new(),
            ZipCompressionMode::Deflate,
            ZipLimits {
                max_entries: 10,
                max_entry_uncompressed_bytes: 4,
                max_total_uncompressed_bytes: 100,
                max_archive_bytes: 1024,
            },
        )
        .unwrap();
        assert!(matches!(
            w1.add_entry("big.txt", Cursor::new(b"12345"), None, None),
            Err(ZipError::LimitExceeded(_))
        ));

        // 2. Total uncompressed limit
        let mut w2 = StreamingZipWriter::new(
            Vec::new(),
            ZipCompressionMode::Store,
            ZipLimits {
                max_entries: 10,
                max_entry_uncompressed_bytes: 10,
                max_total_uncompressed_bytes: 6,
                max_archive_bytes: 1024,
            },
        )
        .unwrap();
        w2.add_entry("a.txt", Cursor::new(b"1234"), Some(4), None)
            .unwrap();
        assert!(matches!(
            w2.add_entry("b.txt", Cursor::new(b"123"), Some(3), None),
            Err(ZipError::LimitExceeded(_))
        ));

        // 3. Archive output byte limit
        let mut w3 = StreamingZipWriter::new(
            Vec::new(),
            ZipCompressionMode::Store,
            ZipLimits {
                max_entries: 10,
                max_entry_uncompressed_bytes: 1024,
                max_total_uncompressed_bytes: 1024,
                max_archive_bytes: 40,
            },
        )
        .unwrap();
        assert!(matches!(
            w3.add_entry("a.txt", Cursor::new(b"0123456789"), None, None),
            Err(ZipError::LimitExceeded(_))
        ));

        // 4. Entry count limit
        let mut w4 = StreamingZipWriter::new(
            Vec::new(),
            ZipCompressionMode::Store,
            ZipLimits {
                max_entries: 1,
                ..ZipLimits::default()
            },
        )
        .unwrap();
        w4.add_entry("a.txt", Cursor::new(b"a"), Some(1), None)
            .unwrap();
        assert!(matches!(
            w4.add_entry("b.txt", Cursor::new(b"b"), Some(1), None),
            Err(ZipError::LimitExceeded(_))
        ));

        // 5. Declared vs actual size mismatch
        let mut w5 = StreamingZipWriter::new(
            Vec::new(),
            ZipCompressionMode::Deflate,
            ZipLimits::default(),
        )
        .unwrap();
        assert!(matches!(
            w5.add_entry("a.txt", Cursor::new(b"abc"), Some(99), None),
            Err(ZipError::SizeMismatch {
                expected: 99,
                actual: 3,
                ..
            })
        ));

        // 6. Invalid timestamp
        let mut w6 =
            StreamingZipWriter::new(Vec::new(), ZipCompressionMode::Store, ZipLimits::default())
                .unwrap();
        assert!(matches!(
            w6.add_entry(
                "a.txt",
                Cursor::new(b"abc"),
                Some(3),
                Some("2026-13-01T00:00:00Z")
            ),
            Err(ZipError::InvalidTimestamp(_))
        ));
        assert!(matches!(
            parse_iso_to_dos_time_date(Some("2026-01-01T00:00:00")),
            Err(ZipError::InvalidTimestamp(_))
        ));
        // Non-ASCII bytes at/before byte slice boundary must return InvalidTimestamp, never panic
        assert!(matches!(
            parse_iso_to_dos_time_date(Some("2026-01-01T00:00:0éZ")),
            Err(ZipError::InvalidTimestamp(_))
        ));
        assert!(matches!(
            parse_iso_to_dos_time_date(Some("2026-01-01T00:00:00+0é:00")),
            Err(ZipError::InvalidTimestamp(_))
        ));

        // 7. Cooperative cancellation aborts mid-stream
        let cancel_flag = Arc::new(AtomicBool::new(true));
        let mut w7 = StreamingZipWriter::new(
            Vec::new(),
            ZipCompressionMode::Deflate,
            ZipLimits::default(),
        )
        .unwrap()
        .with_cancel(cancel_flag);
        assert!(matches!(
            w7.add_entry("a.txt", Cursor::new(b"abc"), Some(3), None),
            Err(ZipError::Cancelled)
        ));
    }
}
