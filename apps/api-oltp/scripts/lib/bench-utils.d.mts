export interface LatencySummary {
  count: number;
  minMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  maxMs: number;
  meanMs: number;
}

export interface ExplainMetrics {
  planningTimeMs: number | null;
  executionTimeMs: number | null;
  sharedHitBlocks: number | null;
  sharedReadBlocks: number | null;
  topNodeType: string | null;
  indexNames: string[];
  summary: string;
}

export function percentile(sorted: readonly number[], p: number): number;
export function summarizeLatencies(samplesMs: readonly number[]): LatencySummary;
export function parsePeakRssMiB(
  timeStderr: string,
  platform?: NodeJS.Platform
): number | null;
export function extractExplainMetrics(explainJson: unknown): ExplainMetrics;
export function sleep(ms: number): Promise<void>;
export function waitForPgReady(adminUrl: string, timeoutMs?: number): Promise<void>;
export function resolveDockerHostPort(
  containerName: string,
  containerPort?: string
): string;
export function buildRoleUrl(
  baseUrl: string,
  roleName: string,
  password: string
): string;
export function parseArgValue(
  argv: readonly string[],
  prefix: string,
  fallback: string | null
): string | null;
export function parsePositiveIntArg(
  argv: readonly string[],
  prefix: string,
  fallback: number
): number;
