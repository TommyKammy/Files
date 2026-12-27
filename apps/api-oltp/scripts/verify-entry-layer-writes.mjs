#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  LEGACY_ENTRY_WRITE_BASELINE,
  checkBaselineAgainstBase,
  evaluateEntryLayerWriteGuard,
  listEntryLayerFiles,
  scanEntryLayerWritesFromFiles,
} from './lib/entry-layer-write-guard.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcRoot = path.resolve(__dirname, '../src');
const repoRoot = path.resolve(__dirname, '../../..');

const rawArgs = process.argv.slice(2);
let jsonOut = false;
let showSummary = false;
let checkBase = false;
let baseRef;

for (let i = 0; i < rawArgs.length; i += 1) {
  const arg = rawArgs[i];
  if (arg === '--json') {
    jsonOut = true;
  } else if (arg === '--summary') {
    showSummary = true;
  } else if (arg === '--check-base') {
    checkBase = true;
    const next = rawArgs[i + 1];
    if (next && !next.startsWith('--')) {
      baseRef = next;
      i += 1;
    }
  } else if (arg.startsWith('--check-base=')) {
    checkBase = true;
    baseRef = arg.slice('--check-base='.length) || undefined;
  }
}

const files = listEntryLayerFiles(srcRoot);
const findings = scanEntryLayerWritesFromFiles(files);
const result = evaluateEntryLayerWriteGuard(findings, LEGACY_ENTRY_WRITE_BASELINE);
const baseCheck = checkBase
  ? checkBaselineAgainstBase({ repoRoot, baseRef, nextBaseline: LEGACY_ENTRY_WRITE_BASELINE })
  : null;

const ok = result.ok && (baseCheck ? baseCheck.ok : true);

if (jsonOut) {
  process.stdout.write(
    `${JSON.stringify(
      {
        ...result,
        ok,
        scannedFiles: files.map((f) => f.relPath),
        ...(baseCheck ? { baseCheck } : {}),
      },
      null,
      2
    )}\n`
  );
  process.exitCode = ok ? 0 : 1;
} else {
  if (showSummary || ok) {
    console.log(
      `[entry-write-guard] scanned=${files.length} findings=${result.totalFindings} baseline=${result.totalBaselineExpected} violations=${result.violations.length} stale=${result.staleBaseline.length} malformed=${result.malformedBaseline.length}`
    );
    if (showSummary) {
      console.log(
        `[entry-write-guard] remaining legacy baseline by domain: ${JSON.stringify(result.byDomain)}`
      );
    }
    if (baseCheck) {
      if (baseCheck.status === 'checked') {
        console.log(
          `[entry-write-guard] base-check(${baseCheck.baseRef}): ok=${baseCheck.ok} prev=${baseCheck.previousBaselineCount} next=${result.totalBaselineExpected} regressions=${baseCheck.regressions.length}`
        );
      } else if (baseCheck.status === 'skipped_initial_introduction') {
        console.log(
          `[entry-write-guard] base-check(${baseCheck.baseRef}): skipped (guard module not yet present in base revision)`
        );
      }
    }
  }

  if (!result.ok) {
    for (const m of result.malformedBaseline) {
      console.error(`[MALFORMED] index=${m.index} reason=${m.reason}`);
    }
    for (const v of result.violations) {
      const f = v.finding;
      console.error(
        `[VIOLATION:${v.reason}] ${f.relPath}:${f.line} [${f.scope}] ${f.kind}(${f.target}) expected=${v.expectedCount} actual=${v.actualCount} :: ${f.snippet}`
      );
    }
    for (const s of result.staleBaseline) {
      const e = s.entry;
      console.error(
        `[STALE_BASELINE] ${e.relPath} [${e.scope}] ${e.kind}(${e.target}) expected=${s.expectedCount} actual=${s.actualCount} (shrink LEGACY_ENTRY_WRITE_BASELINE)`
      );
    }
  }

  if (baseCheck && !baseCheck.ok) {
    if (baseCheck.status === 'error') {
      console.error(`[BASE_CHECK_ERROR] ${baseCheck.error}`);
    }
    for (const r of baseCheck.regressions) {
      const e = r.entry;
      console.error(
        `[BASELINE_REGRESSION:${r.reason}] ${e.relPath} [${e.scope}] ${e.kind}(${e.target}) prev=${r.previousCount} next=${r.nextCount}`
      );
    }
  }

  if (!ok) {
    process.exitCode = 1;
  }
}
