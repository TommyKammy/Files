export function buildDiscoveryDiagnosticPayload(
  diagnostics: unknown[],
  excludedTargets?: unknown[]
): {
  summary: {
    total: number;
    killed: number;
    survived: number;
    timeout: number;
    errors: number;
    auditedExclusions: number;
  };
  diagnostics: unknown[];
  results: unknown[];
  auditedExclusions: unknown[];
};

export function createProcessManager(options?: {
  spawnImpl?: (...args: unknown[]) => unknown;
  killImpl?: (child: unknown) => void;
  waitTimeoutMs?: number;
  onWarn?: (msg: string) => void;
}): {
  runAsync: (
    cmd: string,
    args: string[],
    opts?: { cwd?: string; env?: NodeJS.ProcessEnv; timeoutMs?: number }
  ) => Promise<{
    status: number;
    signal: string | null;
    stdout: string;
    stderr: string;
    timedOut: boolean;
  }>;
  waitAndKillAll: () => Promise<void>;
  isShuttingDown: () => boolean;
  activeCount: () => number;
};
