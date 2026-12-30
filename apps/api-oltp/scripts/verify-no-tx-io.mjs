import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanNoTxIo } from './lib/no-tx-io-guard.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcDir = path.resolve(__dirname, '../src');
const args = new Set(process.argv.slice(2));
const jsonMode = args.has('--json');

const result = scanNoTxIo(srcDir);

if (jsonMode) {
  console.log(JSON.stringify(result, null, 2));
} else {
  console.log(
    `[no-tx-io-guard] scanned=${result.scannedFiles} findings=${result.totalFindings} allowlist=${result.totalAllowlistedExpected} violations=${result.violations.length} stale=${result.staleAllowlist.length} malformed=${result.malformedAllowlist.length}`
  );
  for (const v of result.violations) {
    const locs = v.findings.map((f) => `${f.relPath}:${f.line}`).join(', ');
    console.error(
      `[NO_TX_IO_VIOLATION] ${v.key} expected=${v.expectedCount} actual=${v.actualCount} (${locs})`
    );
  }
  for (const s of result.staleAllowlist) {
    console.error(
      `[STALE_ALLOWLIST] ${s.key} expected=${s.expectedCount} actual=${s.actualCount} (shrink TRANSITIONAL_TX_IO_ALLOWLIST)`
    );
  }
  for (const m of result.malformedAllowlist) {
    console.error(`[MALFORMED_ALLOWLIST] ${JSON.stringify(m)}`);
  }
}

if (!result.ok) {
  process.exitCode = 1;
}
