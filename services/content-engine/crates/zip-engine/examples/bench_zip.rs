use files_content_engine_contracts::ZipCompressionMode;
use files_content_engine_zip::{StreamingZipWriter, ZipLimits};
use std::io::Cursor;
use std::time::Instant;

fn build_synthetic_entry(index: usize, size_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size_bytes);
    if index % 3 == 2 {
        // Incompressible deterministic pseudo-random bytes (1/3 of files)
        let mut state: u32 = 0x9e37_79b9 ^ (index as u32);
        while out.len() < size_bytes {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            out.extend_from_slice(&state.to_le_bytes());
        }
    } else {
        // Compressible structured text/JSON payload (2/3 of files)
        let line = format!(
            "{{\"index\":{index},\"tenant\":\"tenant-bench\",\"classification\":\"internal\",\"note\":\"Enterprise file content sample line 0123456789abcdef\"}}\n"
        );
        let bytes = line.as_bytes();
        while out.len() < size_bytes {
            let take = (size_bytes - out.len()).min(bytes.len());
            out.extend_from_slice(&bytes[..take]);
        }
    }
    out.truncate(size_bytes);
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut mode = ZipCompressionMode::Deflate;
    let mut files: usize = 50;
    let mut size_kb: usize = 512;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" if i + 1 < args.len() => {
                mode = match args[i + 1].as_str() {
                    "store" => ZipCompressionMode::Store,
                    "deflate" => ZipCompressionMode::Deflate,
                    other => panic!("unsupported mode: {other}"),
                };
                i += 2;
            }
            "--files" if i + 1 < args.len() => {
                files = args[i + 1].parse().expect("invalid --files");
                i += 2;
            }
            "--size-kb" if i + 1 < args.len() => {
                size_kb = args[i + 1].parse().expect("invalid --size-kb");
                i += 2;
            }
            other => panic!("unknown arg: {other}"),
        }
    }

    let entry_size = size_kb * 1024;
    let inputs: Vec<(String, Vec<u8>)> = (0..files)
        .map(|idx| {
            let ext = if idx % 3 == 2 { "bin" } else { "jsonl" };
            (
                format!("folder-{}/file-{idx:04}.{ext}", idx / 10),
                build_synthetic_entry(idx, entry_size),
            )
        })
        .collect();

    let start = Instant::now();
    let mut writer = StreamingZipWriter::new(
        Vec::with_capacity(files * entry_size / 2),
        mode,
        ZipLimits::default(),
    )
    .expect("init zip writer");

    for (path, data) in &inputs {
        writer
            .add_entry(
                path,
                Cursor::new(data.as_slice()),
                Some(data.len() as u64),
                Some("2026-12-16T00:00:00Z"),
            )
            .expect("add zip entry");
    }

    let (archive, summary) = writer.finish().expect("finish zip");
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let mib = (summary.uncompressed_bytes as f64) / (1024.0 * 1024.0);
    let throughput_mib_s = if elapsed_ms > 0.0 {
        mib / (elapsed_ms / 1000.0)
    } else {
        0.0
    };

    let mode_label = match mode {
        ZipCompressionMode::Store => "store",
        ZipCompressionMode::Deflate => "deflate",
    };

    println!(
        "{{\"engine\":\"rust\",\"mode\":\"{mode_label}\",\"files\":{files},\"uncompressedBytes\":{},\"archiveBytes\":{},\"elapsedMs\":{elapsed_ms:.2},\"throughputMiBs\":{throughput_mib_s:.2},\"sha256\":\"{}\"}}",
        summary.uncompressed_bytes,
        archive.len(),
        summary.archive_sha256
    );
}
