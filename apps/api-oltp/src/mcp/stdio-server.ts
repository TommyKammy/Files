import { loadFilesMcpConfigFromEnv } from './config.js';
import { createFilesMcpServer } from './server.js';

const MAX_STDIN_LINE_BYTES = 64 * 1024;

function writeStderrJson(payload: Record<string, unknown>): void {
  process.stderr.write(`${JSON.stringify(payload)}\n`);
}

function writeStdoutJson(payload: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

function main(): void {
  let config;
  try {
    config = loadFilesMcpConfigFromEnv(process.env);
  } catch (err) {
    writeStderrJson({
      level: 'error',
      event: 'mcp.config_invalid',
      message: err instanceof Error ? err.message : 'Invalid MCP configuration',
    });
    process.exit(1);
    return;
  }

  if (!config.enabled) {
    writeStderrJson({
      level: 'info',
      event: 'mcp.disabled',
      message: 'OLTP_MCP_ENABLED is not true; exiting cleanly without serving tools.',
    });
    process.exit(0);
    return;
  }

  const server = createFilesMcpServer(config, {
    onAuditLog: (entry) => {
      writeStderrJson({
        level: entry.outcome === 'ok' ? 'info' : 'warn',
        event: 'mcp.tool_call',
        ...entry,
      });
    },
  });

  // P2-07 / R2-P3-01: Bounded stdin framing and graceful EOF drain so trailing responses are never dropped.
  let chunks: Buffer[] = [];
  let bufferedBytes = 0;
  let discardingOversizedLine = false;
  const pendingResponses = new Set<Promise<void>>();

  const processLine = (lineBuf: Buffer): void => {
    const trimmed = lineBuf.toString('utf8').trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      writeStdoutJson({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' },
      });
      return;
    }
    const task = server
      .handleMessage(parsed)
      .then((res) => {
        if (res !== null) {
          process.stdout.write(`${JSON.stringify(res)}\n`);
        }
      })
      .finally(() => {
        pendingResponses.delete(task);
      });
    pendingResponses.add(task);
  };

  process.stdin.on('data', (chunk: Buffer) => {
    let offset = 0;
    while (offset < chunk.length) {
      const nlIdx = chunk.indexOf(0x0a, offset);
      if (nlIdx === -1) {
        const piece = chunk.subarray(offset);
        if (!discardingOversizedLine) {
          bufferedBytes += piece.length;
          if (bufferedBytes > MAX_STDIN_LINE_BYTES) {
            chunks = [];
            bufferedBytes = 0;
            discardingOversizedLine = true;
            writeStdoutJson({
              jsonrpc: '2.0',
              id: null,
              error: { code: -32600, message: 'Request frame exceeds byte limit' },
            });
          } else {
            chunks.push(piece);
          }
        }
        break;
      }

      const piece = chunk.subarray(offset, nlIdx);
      offset = nlIdx + 1;
      if (discardingOversizedLine) {
        discardingOversizedLine = false;
        continue;
      }
      bufferedBytes += piece.length;
      if (bufferedBytes > MAX_STDIN_LINE_BYTES) {
        chunks = [];
        bufferedBytes = 0;
        writeStdoutJson({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Request frame exceeds byte limit' },
        });
        continue;
      }
      chunks.push(piece);
      const lineBuf = Buffer.concat(chunks);
      chunks = [];
      bufferedBytes = 0;
      processLine(lineBuf);
    }
  });

  process.stdin.on('end', () => {
    if (!discardingOversizedLine && bufferedBytes > 0) {
      const lineBuf = Buffer.concat(chunks);
      chunks = [];
      bufferedBytes = 0;
      processLine(lineBuf);
    }
    void Promise.allSettled([...pendingResponses]).then(() => {
      process.stdout.end(() => {
        process.exit(0);
      });
    });
  });
}

main();
