#!/usr/bin/env node
/**
 * Finite synthetic benchmark comparing existing TypeScript `zip-builder.ts` (STORE)
 * against Rust `files-content-engine-zip` (`--release`, STORE & DEFLATE).
 */
import { execFileSync, spawnSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../..');
const manifestPath = path.join(repoRoot, 'services/content-engine/Cargo.toml');
const tsZipBuilderUrl = pathToFileURL(
  path.join(repoRoot, 'apps/api/src/services/zip-builder.ts')
).href;

function buildTsBenchChildSource() {
  return `
import { performance } from 'node:perf_hooks';
const { buildZipArchive } = await import(${JSON.stringify(tsZipBuilderUrl)});
const files = Number(process.argv[1]);
const sizeKb = Number(process.argv[2]);
const entryBytes = sizeKb * 1024;
const fixedNow = new Date('2026-12-16T00:00:00Z');
const entries = [];
let uncompressedBytes = 0;

for (let i = 0; i < files; i++) {
  const out = new Uint8Array(entryBytes);
  if (i % 3 === 2) {
    let state = (0x9e3779b9 ^ i) >>> 0;
    let offset = 0;
    while (offset < entryBytes) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      const take = Math.min(4, entryBytes - offset);
      for (let b = 0; b < take; b++) out[offset + b] = (state >>> (b * 8)) & 0xff;
      offset += take;
    }
  } else {
    const line = \`{"index":\${i},"tenant":"tenant-bench","classification":"internal","note":"Enterprise file content sample line 0123456789abcdef"}\\n\`;
    const encoded = new TextEncoder().encode(line);
    let offset = 0;
    while (offset < entryBytes) {
      const take = Math.min(encoded.length, entryBytes - offset);
      out.set(encoded.subarray(0, take), offset);
      offset += take;
    }
  }
  const ext = i % 3 === 2 ? 'bin' : 'jsonl';
  uncompressedBytes += out.length;
  entries.push({
    path: \`folder-\${Math.floor(i / 10)}/file-\${String(i).padStart(4, '0')}.\${ext}\`,
    data: out,
    lastModified: fixedNow,
  });
}

const start = performance.now();
const archive = buildZipArchive(entries, { now: fixedNow });
const elapsedMs = performance.now() - start;
const maxRssKiB = process.resourceUsage().maxRSS;
const peakRssMiB = Number((maxRssKiB / 1024).toFixed(1));
const mib = uncompressedBytes / (1024 * 1024);
const throughputMiBs = elapsedMs > 0 ? mib / (elapsedMs / 1000) : 0;

console.log(JSON.stringify({
  engine: 'typescript',
  mode: 'store',
  files,
  uncompressedBytes,
  archiveBytes: archive.length,
  elapsedMs: Number(elapsedMs.toFixed(2)),
  throughputMiBs: Number(throughputMiBs.toFixed(2)),
  peakRssMiB,
}));
`;
}

function runTsBench(files, sizeKb) {
  const stdout = execFileSync(
    process.execPath,
    ['--input-type=module', '-e', buildTsBenchChildSource(), String(files), String(sizeKb)],
    { encoding: 'utf8', maxBuffer: 20 * 1024 * 1024 }
  );
  return JSON.parse(stdout.trim());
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

function measurePeakRssWithTime(binPath, args) {
  const timeBin = '/usr/bin/time';
  try {
    if (process.platform === 'darwin') {
      const out = execFileSync(timeBin, ['-l', binPath, ...args], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      return { stdout: out, peakRssMiB: null };
    }
  } catch {
    // Fallback below uses spawnSync to capture stderr cleanly.
  }
  return null;
}

function runRustBench(binPath, mode, files, sizeKb) {
  const args = ['--mode', mode, '--files', String(files), '--size-kb', String(sizeKb)];
  let peakRssMiB = null;
  let rawStdout = '';

  if (process.platform === 'darwin' || process.platform === 'linux') {
    const flag = process.platform === 'darwin' ? '-l' : '-v';
    const res = spawnSync('/usr/bin/time', [flag, binPath, ...args], { encoding: 'utf8' });
    if (res.status === 0 && res.stdout) {
      rawStdout = res.stdout;
      const stderr = res.stderr ?? '';
      if (process.platform === 'darwin') {
        const m = stderr.match(/(\d+)\s+maximum resident set size/i);
        if (m) {
          peakRssMiB = Number((Number(m[1]) / (1024 * 1024)).toFixed(1));
        }
      } else {
        const m = stderr.match(/Maximum resident set size \(kbytes\):\s*(\d+)/i);
        if (m) {
          peakRssMiB = Number((Number(m[1]) / 1024).toFixed(1));
        }
      }
    }
  }

  if (!rawStdout) {
    rawStdout = execFileSync(binPath, args, { encoding: 'utf8' });
  }
  const parsed = JSON.parse(rawStdout.trim());
  return { ...parsed, peakRssMiB };
}

void measurePeakRssWithTime;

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
    const ts = runTsBench(s.files, s.sizeKb);
    const rsStore = runRustBench(rustBin, 'store', s.files, s.sizeKb);
    const rsDeflate = runRustBench(rustBin, 'deflate', s.files, s.sizeKb);

    console.log(`=== ${s.label} ===`);
    for (const row of [ts, rsStore, rsDeflate]) {
      const ratio = ((row.archiveBytes / row.uncompressedBytes) * 100).toFixed(1);
      const peakStr = row.peakRssMiB !== null && row.peakRssMiB !== undefined ? `${row.peakRssMiB.toFixed(1)} MiB` : 'N/A';
      console.log(
        `  ${row.engine.padEnd(10)} [${row.mode.padEnd(7)}]: ${String(row.elapsedMs).padStart(7)} ms | ${String(row.throughputMiBs).padStart(7)} MiB/s | peak RSS ${peakStr.padStart(9)} | archive ${row.archiveBytes} bytes (${ratio}%)`
      );
    }
    console.log('');
  }
}

await main();
