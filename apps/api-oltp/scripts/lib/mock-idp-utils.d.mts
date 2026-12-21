export const DEFAULT_MOCK_IDP_IMAGE: string;
export const DEFAULT_KNOWN_SCIM_GAPS: readonly string[];

export interface MockIdpScimCheck {
  name: string;
  result: string;
  detail?: string;
  log?: number;
}

export interface MockIdpScimRun {
  time?: string;
  kind?: string;
  flavor?: string;
  run?: string;
  passed?: number;
  failed?: number;
  warned?: number;
  checks?: MockIdpScimCheck[];
}

export interface ClassifiedScimConformance {
  ok: boolean;
  flavor: string;
  totalChecks: number;
  passedChecks: MockIdpScimCheck[];
  warnedChecks: MockIdpScimCheck[];
  knownGapFailures: MockIdpScimCheck[];
  unexpectedFailures: MockIdpScimCheck[];
}

export function extractSetCookieValues(headers: Headers): Map<string, string>;

export function classifyScimConformanceRun(
  run: MockIdpScimRun | null | undefined,
  knownGapNames?: readonly string[]
): ClassifiedScimConformance;
