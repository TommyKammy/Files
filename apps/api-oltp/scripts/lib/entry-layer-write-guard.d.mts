export interface EntryLayerFile {
  relPath: string;
  sourceText: string;
}

export type LegacyBaselineDomain =
  | 'permissions'
  | 'folders'
  | 'files'
  | 'uploads'
  | 'note_attachments';

export interface EntryLayerWriteFinding {
  relPath: string;
  line: number;
  scope: string;
  kind: string;
  target: string;
  signature: string;
  snippet: string;
}

export interface PermittedExemptionCategory {
  id: string;
  description: string;
}

export interface VerifiedExemptionEntry {
  id: string;
  pathPattern: string;
  reason: string;
}

export interface LegacyBaselineEntry {
  relPath: string;
  scope: string;
  kind: string;
  target: string;
  signature: string;
  expectedCount: number;
  domain: LegacyBaselineDomain;
  issue: string;
}

export interface EntryLayerWriteViolation {
  reason: 'new_entry_layer_write' | 'baseline_count_exceeded';
  expectedCount: number;
  actualCount: number;
  finding: EntryLayerWriteFinding;
}

export interface StaleBaselineReport {
  reason: 'stale_baseline_entry';
  expectedCount: number;
  actualCount: number;
  entry: LegacyBaselineEntry;
}

export interface MalformedBaselineReport {
  index: number;
  reason: string;
  entry: unknown;
}

export interface EntryLayerWriteGuardResult {
  ok: boolean;
  totalFindings: number;
  totalBaselineExpected: number;
  matchedBaselineCount: number;
  byDomain: Partial<Record<LegacyBaselineDomain, number>>;
  violations: EntryLayerWriteViolation[];
  staleBaseline: StaleBaselineReport[];
  malformedBaseline: MalformedBaselineReport[];
}

export interface BaselineMonotonicityRegression {
  reason:
    | 'baseline_entry_added'
    | 'baseline_count_increased'
    | 'invalid_baseline_entry'
    | 'duplicate_baseline_entry'
    | 'invalid_previous_baseline_entry'
    | 'duplicate_previous_baseline_entry';
  previousCount: number;
  nextCount: number;
  entry: LegacyBaselineEntry | unknown;
}

export interface BaselineMonotonicityResult {
  ok: boolean;
  regressions: BaselineMonotonicityRegression[];
}

export type ExtractBaselineResult =
  | { ok: true; baseline: LegacyBaselineEntry[] }
  | { ok: false; error: string };

export interface BaseComparisonResult {
  ok: boolean;
  status: 'checked' | 'skipped_initial_introduction' | 'error';
  baseRef: string | null;
  previousBaselineCount?: number;
  error?: string;
  regressions: BaselineMonotonicityRegression[];
}

export const GUARD_MODULE_REPO_PATH: string;
export const ENTRY_LAYER_FILE_PATTERNS: readonly RegExp[];
export const VALID_BASELINE_DOMAINS: ReadonlySet<string>;
export const PERMITTED_EXEMPTION_CATEGORIES: readonly PermittedExemptionCategory[];
export const VERIFIED_EXEMPTIONS: readonly VerifiedExemptionEntry[];
export const LEGACY_ENTRY_WRITE_BASELINE: readonly LegacyBaselineEntry[];

export function isEntryLayerFile(relPath: string): boolean;
export function hasEntryLayerAstDeclarations(sourceText: string): boolean;
export function isEntryLayerSource(relPath: string, sourceText: string): boolean;
export function listEntryLayerFiles(srcRoot: string): EntryLayerFile[];
export function scanEntryLayerWritesFromFiles(files: readonly EntryLayerFile[]): EntryLayerWriteFinding[];
export function normalizeSignatureFull(rawText: string): string;
export function computeSignatureHash(rawText: string): string;
export function isValidBaselineEntry(entry: unknown): entry is LegacyBaselineEntry;
export function evaluateEntryLayerWriteGuard(
  findings: readonly EntryLayerWriteFinding[],
  baseline?: readonly LegacyBaselineEntry[]
): EntryLayerWriteGuardResult;
export function compareBaselineMonotonicity(
  previousBaseline: readonly LegacyBaselineEntry[],
  nextBaseline: readonly LegacyBaselineEntry[]
): BaselineMonotonicityResult;
export function extractBaselineFromSource(sourceText: string): ExtractBaselineResult;
export function checkBaselineAgainstBase(options: {
  repoRoot: string;
  baseRef?: string;
  nextBaseline?: readonly LegacyBaselineEntry[];
}): BaseComparisonResult;
