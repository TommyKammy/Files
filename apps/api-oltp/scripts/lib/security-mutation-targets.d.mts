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
  edits: MutationEdit[];
  memberIds?: string[];
  requiredKilledBy?: RegExp;
}

export interface DoubleDefenseGroup {
  id: string;
  reason: string;
  match: (target: MutationTarget) => boolean;
  requiredKilledBy?: RegExp;
}

export interface SourceFileEntry {
  relPath: string;
  sourceText: string;
}

export interface MutationDiagnostic {
  kind: 'unresolved_audit_call';
  relPath: string;
  line: number;
  callee: string;
  reason: string;
}

export type MutationTargetList = MutationTarget[] & {
  diagnostics?: MutationDiagnostic[];
};

export const MODULE_LOAD_ERROR_RE: RegExp;

export const DOUBLE_DEFENSE_GROUPS: DoubleDefenseGroup[];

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

export function discoverSecurityMutationTargets(
  srcRoot: string,
  options?: { groups?: DoubleDefenseGroup[] }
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
