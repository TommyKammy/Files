import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../..');
const ENGINE_MANIFEST = path.join(REPO_ROOT, 'services/content-engine/Cargo.toml');
const ENGINE_BIN = path.join(REPO_ROOT, 'services/content-engine/target/debug/files-content-engine');
const CLIENT_MODULE_PATH = path.join(REPO_ROOT, 'apps/api/src/services/content-engine-client.ts');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('failed to allocate free loopback port'));
        return;
      }
      const { port } = addr;
      server.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForHealthy(baseUrl, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) {
        return;
      }
    } catch {
      // still booting
    }
    await sleep(100);
  }
  throw new Error(`files-content-engine did not become healthy within ${timeoutMs}ms`);
}

function startEngine(port, internalToken) {
  return spawn(ENGINE_BIN, [], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      CONTENT_ENGINE_BIND_ADDR: `127.0.0.1:${port}`,
      CONTENT_ENGINE_INTERNAL_TOKEN: internalToken,
      CONTENT_ENGINE_MAX_BODY_BYTES: '150994944',
      CONTENT_ENGINE_REQUEST_TIMEOUT_MS: '5000',
      CONTENT_ENGINE_MAX_CONCURRENCY: '16',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

async function stopEngine(proc) {
  if (!proc || proc.exitCode !== null || proc.killed) {
    return;
  }
  await new Promise((resolve) => {
    const timer = setTimeout(() => {
      if (proc.exitCode === null) {
        proc.kill('SIGKILL');
      }
    }, 3000);
    proc.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
    proc.kill('SIGTERM');
  });
}

async function main() {
  console.log('Building Rust files-content-engine binary...');
  const build = spawnSync(
    'cargo',
    ['build', '--manifest-path', ENGINE_MANIFEST, '--bin', 'files-content-engine', '--locked'],
    { cwd: REPO_ROOT, stdio: 'inherit' }
  );
  if (build.status !== 0) {
    process.exit(build.status ?? 1);
  }

  const adapterMod = await import(pathToFileURL(CLIENT_MODULE_PATH).href);
  const {
    ContentEngineClient,
    ContentEngineError,
    parseContentEngineConfig,
    scanDlpWithProfile,
    resetContentEngineClientsForTests,
  } = adapterMod;

  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const internalToken = randomBytes(24).toString('hex');

  let child = startEngine(port, internalToken);
  try {
    await waitForHealthy(baseUrl);
    console.log(`Live Rust content-engine healthy at ${baseUrl}`);

    const envConfig = {
      CONTENT_ENGINE_BASE_URL: baseUrl,
      CONTENT_ENGINE_INTERNAL_TOKEN: internalToken,
      CONTENT_ENGINE_TIMEOUT_MS: '5000',
      CONTENT_ENGINE_MAX_CONCURRENCY: '8',
      CONTENT_ENGINE_CIRCUIT_FAILURE_THRESHOLD: '2',
      CONTENT_ENGINE_CIRCUIT_RESET_MS: '600',
    };

    const client = new ContentEngineClient(parseContentEngineConfig(envConfig));

    // 1. /health
    const health = await client.health('e2e-health-1');
    assert.equal(health.status, 'ok');
    assert.deepEqual(health.capabilities, { zip: true, extract: true, dlp: true });

    // 2. /v1/zip (DEFLATE + local SHA-256 verification)
    const zipRes = await client.buildZip({
      tenantId: 'e2e-tenant',
      operationId: 'e2e-zip-1',
      compression: 'deflate',
      maxTotalBytes: 1024 * 1024,
      entries: [
        {
          archivePath: 'docs/仕様書.txt',
          data: new TextEncoder().encode('日本語テストコンテンツ\n'.repeat(20)),
        },
        {
          archivePath: 'empty.txt',
          data: new Uint8Array(0),
        },
      ],
      correlationId: 'e2e-zip-1',
    });
    assert.equal(zipRes.archiveBytes[0], 0x50);
    assert.equal(zipRes.archiveBytes[1], 0x4b);
    const localSha = createHash('sha256').update(zipRes.archiveBytes).digest('hex');
    assert.equal(zipRes.archiveSha256, localSha);
    assert.equal(zipRes.entryCount, 2);

    // 3. /v1/extract (plain text + PDF)
    const txtRes = await client.extractText({
      tenantId: 'e2e-tenant',
      operationId: 'e2e-ext-txt',
      mimeType: 'text/plain',
      fileName: 'note.txt',
      maxOutputChars: 500,
      bytes: new TextEncoder().encode('Hello E2E Content Engine'),
    });
    assert.equal(txtRes.extractor, 'plain_text');
    assert.equal(txtRes.excerpt, 'Hello E2E Content Engine');

    const pdfBytes = new TextEncoder().encode(
      '%PDF-1.4\n1 0 obj\n<< /Length 26 >>\nstream\nBT (E2E PDF OK) Tj ET\nendstream\nendobj\n'
    );
    const pdfRes = await client.extractText({
      tenantId: 'e2e-tenant',
      operationId: 'e2e-ext-pdf',
      mimeType: 'application/pdf',
      fileName: 'report.pdf',
      maxOutputChars: 500,
      bytes: pdfBytes,
    });
    assert.equal(pdfRes.extractor, 'pdf');
    assert.equal(pdfRes.excerpt, 'E2E PDF OK');

    // 4. /v1/dlp/scan (required + advisory + not-required; verify zero raw PII in response)
    const scanReq = {
      tenantId: 'e2e-tenant',
      operationId: 'e2e-dlp-1',
      classification: 'confidential',
      profile: 'required',
      text: 'Card 4111-1111-1111-1111 detected',
      rules: [
        {
          ruleId: 'r-cc',
          ruleName: 'Credit Card',
          patternType: 'builtin_credit_card',
          action: 'escalate_confidential',
        },
      ],
    };
    const requiredDlp = await client.scanDlp(scanReq);
    assert.equal(requiredDlp.outcome, 'escalate');
    assert.equal(requiredDlp.matched, true);
    assert.equal(requiredDlp.findings.length, 1);
    assert.equal(requiredDlp.findings[0].matchCount, 1);
    assert.ok(!JSON.stringify(requiredDlp).includes('4111'));

    const uninspected = await client.scanDlp({ ...scanReq, profile: 'not-required' });
    assert.equal(uninspected.outcome, 'uninspected');
    assert.equal(uninspected.matched, false);

    // 5. Fault isolation: kill Rust binary and verify required fails closed -> circuit opens -> advisory degrades
    await stopEngine(child);
    resetContentEngineClientsForTests();

    await assert.rejects(
      () => scanDlpWithProfile(envConfig, { ...scanReq, operationId: 'e2e-down-1' }),
      (err) => err instanceof ContentEngineError && err.code === 'UNAVAILABLE'
    );
    await assert.rejects(
      () => scanDlpWithProfile(envConfig, { ...scanReq, operationId: 'e2e-down-2' }),
      (err) => err instanceof ContentEngineError && err.code === 'UNAVAILABLE'
    );
    // 3rd call must fast-fail with CIRCUIT_OPEN
    await assert.rejects(
      () => scanDlpWithProfile(envConfig, { ...scanReq, operationId: 'e2e-down-3' }),
      (err) => err instanceof ContentEngineError && err.code === 'CIRCUIT_OPEN'
    );

    const advisoryDown = await scanDlpWithProfile(envConfig, {
      ...scanReq,
      operationId: 'e2e-adv-down',
      profile: 'advisory',
    });
    assert.equal(advisoryDown.ok, false);
    assert.equal(advisoryDown.degraded, true);
    assert.equal(advisoryDown.errorCode, 'CIRCUIT_OPEN');

    // 6. Restart Rust binary and wait past circuitResetMs (600ms) -> verify half-open probe recovers
    child = startEngine(port, internalToken);
    await waitForHealthy(baseUrl);
    await sleep(650);

    const recovered = await scanDlpWithProfile(envConfig, {
      ...scanReq,
      operationId: 'e2e-recovered-1',
    });
    assert.equal(recovered.ok, true);
    assert.equal(recovered.response.outcome, 'escalate');

    console.log('Live TS adapter <-> Rust Content Engine E2E verification PASSED.');
  } finally {
    await stopEngine(child);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
