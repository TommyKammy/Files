export type MutationCategory = 'audit' | 'authz' | 'worker_cli_guard';

export interface MutationEdit {
  relPath: string;
  start: number;
  end: number;
  replacement: string;
}

export interface MutationTarget {
  id: string;
  category: MutationCategory;
  relPath: string;
  line: number;
  enclosingFn: string;
  branchTag?: string;
  description: string;
  snippet: string;
  fullCondition?: string;
  statementText?: string;
  precedingStatementText?: string;
  followingStatementText?: string;
  enclosingIfHeader?: string;
  ancestorPrecedingStatements?: string[];
  edits: MutationEdit[];
  memberIds?: string[];
  requiredKilledBy?: RegExp;
}

export interface DoubleDefenseGroup {
  id: string;
  reason: string;
  match: (target: MutationTarget) => boolean;
  keepIndividual?: (target: MutationTarget) => boolean;
  requiredKilledBy?: RegExp;
}

export interface SourceFileEntry {
  relPath: string;
  sourceText: string;
}

export type AuditedExclusionClassification =
  | 'duplicate_guard'
  | 'mathematically_equivalent'
  | 'unreachable_defense_in_depth';

export type AuditedInvariantScope =
  | 'ancestor_statement'
  | 'following_statement'
  | 'function'
  | 'file';

export interface AuditedSourceInvariant {
  scope: AuditedInvariantScope;
  relPath: string;
  functionName?: string;
  snippets: string[];
}

export interface AuditedMutationExclusion {
  id: string;
  category: MutationCategory;
  relPath: string;
  enclosingFn: string;
  fullCondition: string;
  statementText: string;
  enclosingIfHeader?: string;
  precedingStatementText?: string;
  requiredSourceInvariants?: AuditedSourceInvariant[];
  classification: AuditedExclusionClassification;
  reason: string;
}

export interface ExcludedMutationTarget {
  exclusionId: string;
  targetId: string;
  category: MutationCategory;
  relPath: string;
  line: number;
  enclosingFn: string;
  description: string;
  classification: AuditedExclusionClassification;
  reason: string;
}

export interface MutationDiagnostic {
  kind:
    | 'unresolved_audit_call'
    | 'malformed_audited_exclusion'
    | 'stale_audited_exclusion'
    | 'ambiguous_audited_exclusion'
    | 'duplicate_audited_exclusion';
  relPath: string;
  line: number;
  callee: string;
  reason: string;
}

export type MutationTargetList = MutationTarget[] & {
  diagnostics?: MutationDiagnostic[];
  excludedTargets?: ExcludedMutationTarget[];
};

export const MODULE_LOAD_ERROR_RE: RegExp;

export const DOUBLE_DEFENSE_GROUPS: DoubleDefenseGroup[];

export const AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS: AuditedMutationExclusion[];

export function inspectSecurityMutationTargetsFromFiles(
  fileEntries: SourceFileEntry[]
): { targets: MutationTarget[]; diagnostics: MutationDiagnostic[] };

export function discoverSecurityMutationTargetsFromFiles(
  fileEntries: SourceFileEntry[]
): MutationTargetList;

export function groupDoubleDefenseTargets(
  targets: MutationTarget[],
  groups?: DoubleDefenseGroup[]
): MutationTarget[];

export function applyAuditedEquivalentExclusions(
  targets: MutationTarget[],
  fileEntries: SourceFileEntry[],
  exclusions?: AuditedMutationExclusion[]
): {
  targets: MutationTarget[];
  excludedTargets: ExcludedMutationTarget[];
  diagnostics: MutationDiagnostic[];
};

export function discoverSecurityMutationTargets(
  srcRoot: string,
  options?: { groups?: DoubleDefenseGroup[]; exclusions?: AuditedMutationExclusion[] }
): MutationTargetList;

export function applyEditsToSource(sourceText: string, edits: MutationEdit[]): string;

export function transpileValidCheck(
  relPath: string,
  sourceText: string
): { ok: boolean; errors: Array<{ messageText: string | { messageText: string } }> };

export function transpileTsToJs(relPath: string, sourceText: string): string;

export function classifyMutationFailure(input: {
  stdout?: string;
  stderr?: string;
  timedOut?: boolean;
  signal?: string | null;
  mutatedRelPaths?: string[];
  requiredKilledBy?: RegExp | string | null;
  vitestJson?: {
    testResults?: Array<{
      name?: string;
      status?: string;
      message?: string;
      assertionResults?: Array<{
        fullName?: string;
        title?: string;
        status?: string;
        failureMessages?: string[];
      }>;
    }>;
  } | null;
}): {
  status: 'killed' | 'survived' | 'timeout' | 'error';
  detail: string | null;
  killedBy: string | null;
  snippet: string | null;
};
