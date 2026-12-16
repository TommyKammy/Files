#!/usr/bin/env node
/**
 * Finite synthetic benchmark comparing existing TypeScript `zip-builder.ts` (STORE)
 * against Rust `files-content-engine-zip` (`--release`, STORE & DEFLATE).
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../..');
const manifestPath = path.join(repoRoot, 'services/content-engine/Cargo.toml');
const tsZipBuilderUrl = pathToFileURL(
  path.join(repoRoot, 'apps/api/src/services/zip-builder.ts')
).href;

function buildSyntheticEntry(index, sizeBytes) {
  const out = new Uint8Array(sizeBytes);
  if (index % 3 === 2) {
    let state = (0x9e3779b9 ^ index) >>> 0;
    let offset = 0;
    while (offset < sizeBytes) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      const take = Math.min(4, sizeBytes - offset);
      for (let b = 0; b < take; b++) {
        out[offset + b] = (state >>> (b * 8)) & 0xff;
      }
      offset += take;
    }
  } else {
    const line = `{"index":${index},"tenant":"tenant-bench","classification":"internal","note":"Enterprise file content sample line 0123456789abcdef"}\n`;
    const encoded = new TextEncoder().encode(line);
    let offset = 0;
    while (offset < sizeBytes) {
      const take = Math.min(encoded.length, sizeBytes - offset);
      out.set(encoded.subarray(0, take), offset);
      offset += take;
    }
  }
  return out;
}

async function runTsBench(files, sizeKb) {
  const { buildZipArchive } = await import(tsZipBuilderUrl);
  const entryBytes = sizeKb * 1024;
  const fixedNow = new Date('2026-12-16T00:00:00Z');
  const entries = [];
  let uncompressedBytes = 0;
  for (let i = 0; i < files; i++) {
    const ext = i % 3 === 2 ? 'bin' : 'jsonl';
    const data = buildSyntheticEntry(i, entryBytes);
    uncompressedBytes += data.length;
    entries.push({
      path: `folder-${Math.floor(i / 10)}/file-${String(i).padStart(4, '0')}.${ext}`,
      data,
      lastModified: fixedNow,
    });
  }

  const start = performance.now();
  const archive = buildZipArchive(entries, { now: fixedNow });
  const elapsedMs = performance.now() - start;
  const rssMb = process.memoryUsage().rss / (1024 * 1024);
  const mib = uncompressedBytes / (1024 * 1024);
  const throughputMiBs = elapsedMs > 0 ? mib / (elapsedMs / 1000) : 0;

  return {
    engine: 'typescript',
    mode: 'store',
    files,
    uncompressedBytes,
    archiveBytes: archive.length,
    elapsedMs: Number(elapsedMs.toFixed(2)),
    throughputMiBs: Number(throughputMiBs.toFixed(2)),
    processRssMiB: Number(rssMb.toFixed(1)),
  };
}

function buildRustReleaseBinary() {
  execFileSync(
    'cargo',
    [
      'build',
      '--release',
      '--manifest-path',
      manifestPath,
      '-p',
      'files-content-engine-zip',
      '--example',
      'bench_zip',
      '--locked',
    ],
    { stdio: 'inherit' }
  );
  const exe = process.platform === 'win32' ? 'bench_zip.exe' : 'bench_zip';
  return path.join(repoRoot, 'services/content-engine/target/release/examples', exe);
}

function runRustBench(binPath, mode, files, sizeKb) {
  const stdout = execFileSync(
    binPath,
    ['--mode', mode, '--files', String(files), '--size-kb', String(sizeKb)],
    { encoding: 'utf8' }
  );
  return JSON.parse(stdout.trim());
}

async function main() {
  const rustBin = buildRustReleaseBinary();
  const scenarios = [
    { label: '50 files x 512 KiB (25 MiB)', files: 50, sizeKb: 512 },
    { label: '200 files x 64 KiB (12.5 MiB)', files: 200, sizeKb: 64 },
  ];

  console.log(
    `Platform: ${os.platform()}/${os.arch()}, Node: ${process.version}, Rust: ${execFileSync('rustc', ['-V'], { encoding: 'utf8' }).trim()}`
  );
  console.log('Dataset: 2/3 compressible JSONL + 1/3 incompressible pseudo-random bytes (in-memory synthetic benchmark)\n');

  for (const s of scenarios) {
    const ts = await runTsBench(s.files, s.sizeKb);
    const rsStore = runRustBench(rustBin, 'store', s.files, s.sizeKb);
    const rsDeflate = runRustBench(rustBin, 'deflate', s.files, s.sizeKb);

    console.log(`=== ${s.label} ===`);
    for (const row of [ts, rsStore, rsDeflate]) {
      const ratio = ((row.archiveBytes / row.uncompressedBytes) * 100).toFixed(1);
      console.log(
        `  ${row.engine.padEnd(10)} [${row.mode.padEnd(7)}]: ${String(row.elapsedMs).padStart(7)} ms | ${String(row.throughputMiBs).padStart(7)} MiB/s | archive ${row.archiveBytes} bytes (${ratio}%)`
      );
    }
    console.log('');
  }
}

await main();
