import { spawnSync } from 'node:child_process';
import pg from 'pg';

const { Client } = pg;

export function percentile(sorted, p) {
  if (!Array.isArray(sorted) || sorted.length === 0) return 0;
  const clamped = Math.max(0, Math.min(100, p));
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((clamped / 100) * sorted.length) - 1)
  );
  return sorted[idx];
}

export function summarizeLatencies(samplesMs) {
  if (!Array.isArray(samplesMs) || samplesMs.length === 0) {
    return {
      count: 0,
      minMs: 0,
      p50Ms: 0,
      p95Ms: 0,
      p99Ms: 0,
      maxMs: 0,
      meanMs: 0,
    };
  }
  const sorted = [...samplesMs].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const round = (v) => Number(v.toFixed(3));
  return {
    count: sorted.length,
    minMs: round(sorted[0]),
    p50Ms: round(percentile(sorted, 50)),
    p95Ms: round(percentile(sorted, 95)),
    p99Ms: round(percentile(sorted, 99)),
    maxMs: round(sorted[sorted.length - 1]),
    meanMs: round(sum / sorted.length),
  };
}

export function parsePeakRssMiB(timeStderr, platform = process.platform) {
  if (typeof timeStderr !== 'string' || timeStderr.length === 0) return null;
  if (platform === 'darwin') {
    const match = timeStderr.match(/(\d+)\s+maximum resident set size/i);
    if (!match) return null;
    const bytes = Number(match[1]);
    if (!Number.isFinite(bytes) || bytes < 0) return null;
    return Number((bytes / (1024 * 1024)).toFixed(2));
  }
  const match = timeStderr.match(/Maximum resident set size \(kbytes\):\s*(\d+)/i);
  if (!match) return null;
  const kib = Number(match[1]);
  if (!Number.isFinite(kib) || kib < 0) return null;
  return Number((kib / 1024).toFixed(2));
}

function collectPlanNodes(node, out) {
  if (!node || typeof node !== 'object') return;
  const parts = [node['Node Type'] ?? 'Unknown'];
  if (node['Relation Name']) parts.push(`on ${node['Relation Name']}`);
  if (node['Index Name']) parts.push(`using ${node['Index Name']}`);
  if (node['Join Type']) parts.push(`(${node['Join Type']})`);
  if (typeof node['Actual Rows'] === 'number') {
    const loops = typeof node['Actual Loops'] === 'number' ? node['Actual Loops'] : 1;
    parts.push(`rows=${node['Actual Rows']} loops=${loops}`);
  }
  out.push(parts.join(' '));
  if (Array.isArray(node.Plans)) {
    for (const child of node.Plans) {
      collectPlanNodes(child, out);
    }
  }
}

export function extractExplainMetrics(explainJson) {
  const root = Array.isArray(explainJson) ? explainJson[0] : explainJson;
  if (!root || typeof root !== 'object' || !root.Plan) {
    return {
      planningTimeMs: null,
      executionTimeMs: null,
      sharedHitBlocks: null,
      sharedReadBlocks: null,
      topNodeType: null,
      indexNames: [],
      summary: 'no plan',
    };
  }
  const plan = root.Plan;
  const nodes = [];
  collectPlanNodes(plan, nodes);

  const indexNames = new Set();
  const walkIndexes = (n) => {
    if (!n || typeof n !== 'object') return;
    if (typeof n['Index Name'] === 'string' && n['Index Name'].length > 0) {
      indexNames.add(n['Index Name']);
    }
    if (Array.isArray(n.Plans)) {
      for (const child of n.Plans) walkIndexes(child);
    }
  };
  walkIndexes(plan);

  return {
    planningTimeMs:
      typeof root['Planning Time'] === 'number'
        ? Number(root['Planning Time'].toFixed(3))
        : null,
    executionTimeMs:
      typeof root['Execution Time'] === 'number'
        ? Number(root['Execution Time'].toFixed(3))
        : null,
    sharedHitBlocks:
      typeof plan['Shared Hit Blocks'] === 'number' ? plan['Shared Hit Blocks'] : null,
    sharedReadBlocks:
      typeof plan['Shared Read Blocks'] === 'number' ? plan['Shared Read Blocks'] : null,
    topNodeType: typeof plan['Node Type'] === 'string' ? plan['Node Type'] : null,
    indexNames: [...indexNames],
    summary: nodes.slice(0, 8).join(' -> '),
  };
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function waitForPgReady(adminUrl, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const client = new Client({
      connectionString: adminUrl,
      connectionTimeoutMillis: 1000,
    });
    client.on('error', () => {});
    try {
      await client.connect();
      await client.query('SELECT 1');
      return;
    } catch {
      // Wait for initdb/restart and host port-forwarding readiness.
    } finally {
      await client.end().catch(() => {});
    }
    await sleep(250);
  }
  throw new Error(`Timed out waiting for PostgreSQL readiness after ${timeoutMs}ms`);
}

export function resolveDockerHostPort(containerName, containerPort = '5432/tcp') {
  const res = spawnSync('docker', ['port', containerName, containerPort], {
    encoding: 'utf8',
    stdio: 'pipe',
  });
  if (res.status !== 0) {
    throw new Error(`Failed to resolve docker port for ${containerName}: ${res.stderr}`);
  }
  const match = res.stdout.trim().match(/:(\d+)\s*$/m);
  if (!match) {
    throw new Error(`Unexpected docker port output: ${res.stdout}`);
  }
  return match[1];
}

export function buildRoleUrl(baseUrl, roleName, password) {
  const url = new URL(baseUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

export function parseArgValue(argv, prefix, fallback) {
  for (const arg of argv.slice(2)) {
    if (arg.startsWith(prefix)) {
      return arg.slice(prefix.length);
    }
  }
  return fallback;
}

export function parsePositiveIntArg(argv, prefix, fallback) {
  const raw = parseArgValue(argv, prefix, null);
  if (raw === null) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid integer for ${prefix}: ${raw}`);
  }
  return parsed;
}
