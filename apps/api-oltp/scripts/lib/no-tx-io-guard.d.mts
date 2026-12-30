export interface NoTxIoFinding {
  relPath: string;
  line: number;
  scope: string;
  method: string;
  signature: string;
}

export interface TransitionalTxIoAllowlistEntry {
  relPath: string;
  scope: string;
  method: string;
  signature: string;
  expectedCount: number;
  targetIssue: string;
}

export interface NoTxIoScanResult {
  ok: boolean;
  scannedFiles: number;
  totalFindings: number;
  totalAllowlistedExpected: number;
  findings: NoTxIoFinding[];
  violations: Array<{
    key: string;
    expectedCount: number;
    actualCount: number;
    findings: NoTxIoFinding[];
  }>;
  staleAllowlist: Array<{
    key: string;
    expectedCount: number;
    actualCount: number;
  }>;
  malformedAllowlist: unknown[];
}

export const FORBIDDEN_TX_IO_METHODS: Set<string>;
export const FORBIDDEN_TX_IO_FUNCTIONS: Set<string>;
export const TRANSITIONAL_TX_IO_ALLOWLIST: TransitionalTxIoAllowlistEntry[];

export function scanNoTxIoSource(
  relPath: string,
  sourceText: string,
  allowlist?: TransitionalTxIoAllowlistEntry[]
): NoTxIoFinding[];

export function scanNoTxIo(
  srcDir: string,
  allowlist?: TransitionalTxIoAllowlistEntry[]
): NoTxIoScanResult;
