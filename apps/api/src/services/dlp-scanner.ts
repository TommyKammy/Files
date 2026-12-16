import type { ClassificationLabel } from '../types/api';
import { buildAuditLogStmt } from './audit';
import { buildClassificationChangeStatements } from './classification-updater';
import {
  ContentEngineError,
  resolveContentEngineDlpProfile,
  scanDlpWithProfile,
  type ContentEngineEnvLike,
  type DlpRuleSpec,
  type InspectionProfile,
} from './content-engine-client';

/**
 * Phase 4 Task 7: ReDoS-safe PII detectors + tenant DLP rule evaluation.
 * NEVER persist or log raw matched values — only rule names and counts.
 */

export type DlpPatternType =
  | 'builtin_credit_card'
  | 'builtin_mynumber'
  | 'builtin_email_bulk'
  | 'custom_regex';
export type DlpAction = 'alert' | 'escalate_confidential';

export const DLP_PATTERN_TYPES: readonly DlpPatternType[] = [
  'builtin_credit_card',
  'builtin_mynumber',
  'builtin_email_bulk',
  'custom_regex',
];
export const DLP_ACTIONS: readonly DlpAction[] = ['alert', 'escalate_confidential'];

export const DLP_MAX_SCAN_CHARS = 16 * 1024;
export const DLP_MAX_SCAN_UTF8_BYTES = 4 * 1024 * 1024;
export const DLP_CUSTOM_PATTERN_MAX_LENGTH = 120;
export const DLP_EMAIL_BULK_THRESHOLD = 5;
export const DOWNLOAD_ANOMALY_THRESHOLD = 30;
const DOWNLOAD_WINDOW_MS = 10 * 60 * 1000;
const ANOMALY_DEDUPE_MS = 60 * 60 * 1000;

export interface DlpScanResult {
  matched: boolean;
  matchCount: number;
}

export function luhnValid(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** Japanese Individual Number (My Number) Mod-11 check digit validation. */
export function myNumberValid(digits: string): boolean {
  if (!/^\d{12}$/.test(digits)) return false;
  const check = digits.charCodeAt(11) - 48;
  let sum = 0;
  // p_n: n = 1 is the rightmost of the first 11 digits.
  for (let n = 1; n <= 11; n += 1) {
    const p = digits.charCodeAt(11 - n) - 48;
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const rem = sum % 11;
  const expected = rem <= 1 ? 0 : 11 - rem;
  return check === expected;
}

function scanCreditCards(text: string): number {
  let count = 0;
  for (const m of text.matchAll(/(?<![\d])\d(?:[ -]?\d){12,18}(?![\d])/g)) {
    if (luhnValid(m[0].replace(/[ -]/g, ''))) count += 1;
  }
  return count;
}

function scanMyNumbers(text: string): number {
  let count = 0;
  for (const m of text.matchAll(
    /(?<!\d[ -]?)\d{4}[ -]?\d{4}[ -]?\d{4}(?![ -]?\d)/g
  )) {
    if (myNumberValid(m[0].replace(/[ -]/g, ''))) count += 1;
  }
  return count;
}

function scanDistinctEmails(text: string): number {
  const seen = new Set<string>();
  for (const m of text.matchAll(/[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,5}/g)) {
    seen.add(m[0].toLowerCase());
  }
  return seen.size;
}

interface RegexFrame {
  hasQuantifier: boolean;
  hasAlternation: boolean;
  prevAtomUnboundedQuantified: boolean;
  anyBranchEndedUnbounded: boolean;
  adjacentBoundedStates: number;
  maxBranchEndBoundedStates: number;
  unboundedDotCount: number;
}

interface ParsedQuantifier {
  nextIndex: number;
  variable: boolean;
  unboundedOrWide: boolean;
  span: number;
  optionalOnly: boolean;
  repeating: boolean;
}

const MAX_BOUNDED_QUANTIFIER_SPAN = 16;
const MAX_ADJACENT_BOUNDED_STATES = 64;

function makeRegexFrame(): RegexFrame {
  return {
    hasQuantifier: false,
    hasAlternation: false,
    prevAtomUnboundedQuantified: false,
    anyBranchEndedUnbounded: false,
    adjacentBoundedStates: 1,
    maxBranchEndBoundedStates: 1,
    unboundedDotCount: 0,
  };
}

function parseRegexQuantifier(pattern: string, start: number): ParsedQuantifier | null {
  if (start >= pattern.length) return null;
  const ch = pattern[start];
  if (ch === '*' || ch === '+') {
    const nextIndex = pattern[start + 1] === '?' ? start + 2 : start + 1;
    return {
      nextIndex,
      variable: true,
      unboundedOrWide: true,
      span: Number.POSITIVE_INFINITY,
      optionalOnly: false,
      repeating: true,
    };
  }
  if (ch === '?') {
    const nextIndex = pattern[start + 1] === '?' ? start + 2 : start + 1;
    return {
      nextIndex,
      variable: true,
      unboundedOrWide: false,
      span: 2,
      optionalOnly: true,
      repeating: false,
    };
  }
  if (ch === '{') {
    const closeIdx = pattern.indexOf('}', start + 1);
    if (closeIdx === -1) return null;
    const match = /^(\d+)(?:,(\d*))?$/.exec(pattern.slice(start + 1, closeIdx));
    if (!match) return null;
    const min = Number.parseInt(match[1], 10);
    const hasComma = match[2] !== undefined;
    const hasUpper = hasComma && match[2] !== '';
    const max = hasUpper ? Number.parseInt(match[2], 10) : hasComma ? Number.POSITIVE_INFINITY : min;
    if (max < min) return null;
    const afterBrace = closeIdx + 1;
    const nextIndex = pattern[afterBrace] === '?' ? afterBrace + 1 : afterBrace;
    const variable = max > min;
    const span = max === Number.POSITIVE_INFINITY ? Number.POSITIVE_INFINITY : max - min + 1;
    return {
      nextIndex,
      variable,
      unboundedOrWide:
        max === Number.POSITIVE_INFINITY || (variable && max - min > MAX_BOUNDED_QUANTIFIER_SPAN),
      span,
      optionalOnly: min === 0 && max <= 1,
      repeating: max >= 2,
    };
  }
  return null;
}

function applyAtomQuantifier(
  frame: RegexFrame,
  quant: ParsedQuantifier | null,
  isWildcardDot: boolean
): string | null {
  if (quant?.unboundedOrWide) {
    if (isWildcardDot) {
      frame.unboundedDotCount += 1;
      if (frame.unboundedDotCount >= 2) {
        return 'customPattern contains multiple unbounded wildcard quantifiers (ReDoS risk)';
      }
    }
    if (frame.prevAtomUnboundedQuantified) {
      return 'customPattern contains adjacent unbounded quantifiers (ReDoS risk)';
    }
    frame.prevAtomUnboundedQuantified = true;
    frame.hasQuantifier = true;
    frame.adjacentBoundedStates = 1;
    return null;
  }
  if (quant?.variable) {
    frame.hasQuantifier = true;
    frame.adjacentBoundedStates *= quant.span;
    if (frame.adjacentBoundedStates > MAX_ADJACENT_BOUNDED_STATES) {
      return 'customPattern contains excessive consecutive variable quantifiers (ReDoS risk)';
    }
    return null;
  }
  if (!quant?.optionalOnly) {
    frame.prevAtomUnboundedQuantified = false;
    frame.adjacentBoundedStates = 1;
  }
  return null;
}

function detectBacktrackingRisk(pattern: string): string | null {
  const stack: RegexFrame[] = [makeRegexFrame()];

  let i = 0;
  while (i < pattern.length) {
    const frame = stack[stack.length - 1];
    const ch = pattern[i];

    if (ch === '[') {
      // Consume character class atom and any following quantifier.
      let j = i + 1;
      while (j < pattern.length) {
        if (pattern[j] === '\\') {
          j += 2;
          continue;
        }
        if (pattern[j] === ']') {
          j += 1;
          break;
        }
        j += 1;
      }
      const quant = parseRegexQuantifier(pattern, j);
      i = quant ? quant.nextIndex : j;
      const err = applyAtomQuantifier(frame, quant, false);
      if (err !== null) return err;
      continue;
    }

    if (ch === '(') {
      stack.push(makeRegexFrame());
      if (pattern[i + 1] === '?' && pattern[i + 2] === ':') {
        i += 3;
      } else if (pattern[i + 1] === '?' && pattern[i + 2] === '<') {
        const nameEnd = pattern.indexOf('>', i + 3);
        i = nameEnd !== -1 ? nameEnd + 1 : i + 3;
      } else {
        i += 1;
      }
      continue;
    }

    if (ch === ')') {
      const closed = stack.length > 1 ? stack.pop()! : null;
      const parent = stack[stack.length - 1];
      const quant = parseRegexQuantifier(pattern, i + 1);
      i = quant ? quant.nextIndex : i + 1;

      if (!closed) {
        continue;
      }
      if (quant?.repeating) {
        if (closed.hasQuantifier) {
          return 'customPattern contains nested quantifiers (ReDoS risk)';
        }
        if (closed.hasAlternation) {
          return 'customPattern contains a quantified alternation (ReDoS risk)';
        }
      }
      if (closed.hasQuantifier || quant?.variable) {
        parent.hasQuantifier = true;
      }
      if (closed.hasAlternation) {
        parent.hasAlternation = true;
      }
      parent.unboundedDotCount += closed.unboundedDotCount;
      if (parent.unboundedDotCount >= 2) {
        return 'customPattern contains multiple unbounded wildcard quantifiers (ReDoS risk)';
      }

      if (quant !== null) {
        const err = applyAtomQuantifier(parent, quant, false);
        if (err !== null) return err;
      } else {
        const groupEndsUnbounded =
          closed.anyBranchEndedUnbounded || closed.prevAtomUnboundedQuantified;
        const groupEndBoundedStates = Math.max(
          closed.maxBranchEndBoundedStates,
          closed.adjacentBoundedStates
        );
        if (groupEndsUnbounded) {
          if (parent.prevAtomUnboundedQuantified) {
            return 'customPattern contains adjacent unbounded quantifiers (ReDoS risk)';
          }
          parent.prevAtomUnboundedQuantified = true;
          parent.adjacentBoundedStates = 1;
        } else if (groupEndBoundedStates > 1) {
          parent.adjacentBoundedStates *= groupEndBoundedStates;
          if (parent.adjacentBoundedStates > MAX_ADJACENT_BOUNDED_STATES) {
            return 'customPattern contains excessive consecutive variable quantifiers (ReDoS risk)';
          }
        } else {
          parent.prevAtomUnboundedQuantified = false;
          parent.adjacentBoundedStates = 1;
        }
      }
      continue;
    }

    if (ch === '|') {
      frame.hasAlternation = true;
      if (frame.prevAtomUnboundedQuantified) {
        frame.anyBranchEndedUnbounded = true;
      }
      frame.maxBranchEndBoundedStates = Math.max(
        frame.maxBranchEndBoundedStates,
        frame.adjacentBoundedStates
      );
      frame.prevAtomUnboundedQuantified = false;
      frame.adjacentBoundedStates = 1;
      frame.unboundedDotCount = 0;
      i += 1;
      continue;
    }

    // Zero-width anchors preserve adjacency state across themselves so patterns
    // like `\w+\b\w+` do not bypass adjacent quantifier checks.
    if (ch === '^' || ch === '$') {
      i += 1;
      continue;
    }

    let atomEnd = i + 1;
    let isZeroWidthEscape = false;
    let isWildcardDot = false;
    if (ch === '\\') {
      const esc = pattern[i + 1] ?? '';
      if (esc === 'b' || esc === 'B') {
        isZeroWidthEscape = true;
      }
      atomEnd = Math.min(pattern.length, i + 2);
    } else if (ch === '.') {
      isWildcardDot = true;
    }

    if (isZeroWidthEscape) {
      i = atomEnd;
      continue;
    }

    const quant = parseRegexQuantifier(pattern, atomEnd);
    i = quant ? quant.nextIndex : atomEnd;
    const err = applyAtomQuantifier(frame, quant, isWildcardDot);
    if (err !== null) return err;
  }

  return null;
}

export function truncateUtf8ToMaxBytes(
  text: string,
  maxBytes: number
): { text: string; truncated: boolean } {
  const encoder = new TextEncoder();
  const totalBytes = encoder.encode(text).byteLength;
  if (totalBytes <= maxBytes) {
    return { text, truncated: false };
  }
  if (maxBytes <= 0) {
    return { text: '', truncated: text.length > 0 };
  }

  // Binary search UTF-16 offset without splitting surrogate pairs.
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const rawMid = (lo + hi + 1) >> 1;
    let mid = rawMid;
    if (mid > 0 && mid < text.length) {
      const prev = text.charCodeAt(mid - 1);
      const curr = text.charCodeAt(mid);
      if (prev >= 0xd800 && prev <= 0xdbff && curr >= 0xdc00 && curr <= 0xdfff) {
        mid = mid + 1 <= hi ? mid + 1 : mid - 1;
      }
    }
    if (mid <= lo) {
      break;
    }
    if (encoder.encode(text.slice(0, mid)).byteLength <= maxBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return { text: text.slice(0, lo), truncated: true };
}

function validateCustomPatternSafety(pattern: unknown): string | null {
  if (typeof pattern !== 'string' || pattern.length === 0) {
    return 'customPattern is required for custom_regex';
  }
  if (pattern.length > DLP_CUSTOM_PATTERN_MAX_LENGTH) {
    return `customPattern must be ${DLP_CUSTOM_PATTERN_MAX_LENGTH} characters or fewer`;
  }
  // Backreferences and lookarounds enable super-linear matching.
  if (/\\[1-9]|\(\?<?[=!]/.test(pattern)) {
    return 'customPattern must not use backreferences or lookarounds';
  }
  try {
    new RegExp(pattern, 'g');
  } catch {
    return 'customPattern is not a valid regular expression';
  }
  const backtrackingErr = detectBacktrackingRisk(pattern);
  if (backtrackingErr !== null) {
    return backtrackingErr;
  }
  return null;
}

/** Returns an error message when the custom pattern is unsafe/invalid or matches empty text, else null. */
export function validateCustomPattern(pattern: unknown): string | null {
  const safetyErr = validateCustomPatternSafety(pattern);
  if (safetyErr !== null) {
    return safetyErr;
  }
  const str = pattern as string;
  const emptyCheckRe = new RegExp(str, 'g');
  if (emptyCheckRe.test('')) {
    return 'customPattern must not match empty string';
  }
  for (const probe of ['a', 'a b 123', '\n']) {
    for (const match of probe.matchAll(new RegExp(str, 'g'))) {
      if (match[0].length === 0) {
        return 'customPattern must not produce zero-length matches';
      }
    }
  }
  return null;
}

const RUST_COMPAT_ESCAPES_OUTSIDE_CLASS = new Set([
  '\\',
  '.',
  '*',
  '+',
  '?',
  '(',
  ')',
  '[',
  ']',
  '{',
  '}',
  '|',
  '^',
  '$',
  '/',
  'n',
  'r',
  't',
]);

const RUST_COMPAT_MAX_QUANTIFIER = 256;

function isStrictlyRustEquivalentCustomPattern(pattern: string, text?: string): boolean {
  if (/[\uD800-\uDFFF]/.test(pattern)) {
    return false;
  }
  if (text !== undefined && /[\uD800-\uDFFF]/.test(text)) {
    return false;
  }
  // Compiling with `/u` rejects Annex B syntax accepted by legacy non-`/u` RegExp
  // (e.g. identity escapes like `\q`, octal escapes, lone quantifiers, `\-` outside `[...]`).
  try {
    new RegExp(pattern, 'gu');
  } catch {
    return false;
  }

  let inCharClass = false;
  let charClassStart = -1;
  let hasDot = false;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '\\') {
      if (i + 1 >= pattern.length) {
        return false;
      }
      const esc = pattern[i + 1];
      if (!RUST_COMPAT_ESCAPES_OUTSIDE_CLASS.has(esc) && !(inCharClass && esc === '-')) {
        return false;
      }
      i += 1;
      continue;
    }

    if (inCharClass) {
      if (ch === ']') {
        if (i === charClassStart || (i === charClassStart + 1 && pattern[charClassStart] === '^')) {
          return false;
        }
        inCharClass = false;
        continue;
      }
      if (ch === '[') {
        return false;
      }
      if ((ch === '-' || ch === '&' || ch === '~') && pattern[i + 1] === ch) {
        return false;
      }
      continue;
    }

    if (ch === '[') {
      inCharClass = true;
      charClassStart = i + 1;
      continue;
    }
    if (ch === '(' && pattern[i + 1] === '?') {
      if (pattern[i + 2] !== ':') {
        return false;
      }
      continue;
    }
    if (ch === '.') {
      hasDot = true;
      continue;
    }
    if (ch === '{') {
      const closeIdx = pattern.indexOf('}', i + 1);
      if (closeIdx === -1) {
        return false;
      }
      const quantMatch = /^(\d+)(?:,(\d*))?$/.exec(pattern.slice(i + 1, closeIdx));
      if (!quantMatch) {
        return false;
      }
      const min = Number(quantMatch[1]);
      const max = quantMatch[2] ? Number(quantMatch[2]) : null;
      if (
        !Number.isSafeInteger(min) ||
        min > RUST_COMPAT_MAX_QUANTIFIER ||
        (max !== null && (!Number.isSafeInteger(max) || max > RUST_COMPAT_MAX_QUANTIFIER))
      ) {
        return false;
      }
      i = closeIdx;
    }
  }

  if (inCharClass) {
    return false;
  }
  if (hasDot && (text === undefined || /[\r\u2028\u2029]/.test(text))) {
    return false;
  }
  return true;
}

export function partitionDlpRulesForEngine(
  rules: readonly DlpRuleSpec[],
  text?: string
): {
  engineRules: DlpRuleSpec[];
  legacyZeroLengthRules: DlpRuleSpec[];
} {
  const engineRules: DlpRuleSpec[] = [];
  const legacyZeroLengthRules: DlpRuleSpec[] = [];
  for (const rule of rules) {
    if (rule.patternType !== 'custom_regex') {
      engineRules.push(rule);
      continue;
    }
    if (
      validateCustomPattern(rule.customPattern) === null &&
      isStrictlyRustEquivalentCustomPattern(rule.customPattern ?? '', text)
    ) {
      engineRules.push(rule);
    } else if (validateCustomPatternSafety(rule.customPattern) === null) {
      legacyZeroLengthRules.push(rule);
    } else {
      // Malformed / unsafe syntax stays on the fail-closed engine path rather than silently bypassed.
      engineRules.push(rule);
    }
  }
  return { engineRules, legacyZeroLengthRules };
}

export function scanLegacyCustomPattern(
  pattern: string,
  rawText: string,
  maxScanChars: number | null = null
): number {
  const safetyErr = validateCustomPatternSafety(pattern);
  if (safetyErr !== null) {
    throw new ContentEngineError(
      'INVALID_REQUEST',
      400,
      `Legacy custom_regex failed safety validation: ${safetyErr}`
    );
  }
  const text = maxScanChars === null ? rawText : rawText.slice(0, maxScanChars);
  const re = new RegExp(pattern, 'g');
  let count = 0;
  for (const m of text.matchAll(re)) {
    if (m[0].length === 0) {
      continue;
    }
    count += 1;
    if (count >= 1000) break;
  }
  return count;
}

function scanCustom(pattern: string, text: string): number {
  return scanLegacyCustomPattern(pattern, text, DLP_MAX_SCAN_CHARS);
}

export function scanText(
  patternType: DlpPatternType,
  customPattern: string | null | undefined,
  rawText: string
): DlpScanResult {
  const text = rawText.slice(0, DLP_MAX_SCAN_CHARS);
  let count = 0;
  switch (patternType) {
    case 'builtin_credit_card':
      count = scanCreditCards(text);
      break;
    case 'builtin_mynumber':
      count = scanMyNumbers(text);
      break;
    case 'builtin_email_bulk': {
      const distinct = scanDistinctEmails(text);
      count = distinct >= DLP_EMAIL_BULK_THRESHOLD ? distinct : 0;
      break;
    }
    case 'custom_regex':
      count = scanCustom(customPattern ?? '', text);
      break;
  }
  return { matched: count > 0, matchCount: count };
}

interface DlpRuleRow {
  id: string;
  name: string;
  pattern_type: DlpPatternType;
  custom_pattern: string | null;
  action: DlpAction;
}

interface DlpMatchedRuleRecord {
  ruleId: string;
  ruleName: string;
  patternType: DlpPatternType;
  action: DlpAction;
  matchCount: number;
}

export async function buildMatchedDlpStatements(
  db: D1Database,
  tenantId: string,
  input: { fileId: string; actorId: string | null },
  matches: DlpMatchedRuleRecord[],
  nowIso: string,
  actorIp = 'queue-worker'
): Promise<{ stmts: D1PreparedStatement[]; escalated: boolean }> {
  const stmts: D1PreparedStatement[] = [];
  let escalate = false;

  for (const m of matches) {
    if (m.action === 'escalate_confidential') escalate = true;
    stmts.push(
      db
        .prepare(
          `INSERT INTO security_alerts
             (id, tenant_id, alert_type, severity, title, details_json, target_type, target_id, actor_id)
           VALUES (?, ?, 'dlp_match', ?, ?, ?, 'file', ?, ?)`
        )
        .bind(
          crypto.randomUUID(),
          tenantId,
          m.action === 'escalate_confidential' ? 'high' : 'medium',
          `DLP rule matched: ${m.ruleName}`.slice(0, 200),
          JSON.stringify({
            ruleId: m.ruleId,
            ruleName: m.ruleName,
            patternType: m.patternType,
            action: m.action,
            matchCount: m.matchCount,
          }),
          input.fileId,
          input.actorId
        ),
      buildAuditLogStmt(db, {
        tenantId,
        actorId: input.actorId,
        actorEmail: 'dlp-scanner@system',
        actorIp,
        action: 'dlp.rule_matched',
        targetType: 'file',
        targetId: input.fileId,
        metadata: {
          ruleId: m.ruleId,
          ruleName: m.ruleName,
          patternType: m.patternType,
          matchCount: m.matchCount,
          action: m.action,
        },
        nowIso,
      })
    );
  }

  let escalated = false;
  if (escalate && stmts.length > 0) {
    const file = await db
      .prepare(
        `SELECT folder_id, size_bytes, classification FROM files
          WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`
      )
      .bind(tenantId, input.fileId)
      .first<{ folder_id: string | null; size_bytes: number; classification: string }>();
    if (file && file.classification !== 'confidential') {
      stmts.push(
        ...buildClassificationChangeStatements(db, {
          tenantId,
          fileId: input.fileId,
          folderId: file.folder_id,
          fromClassification: file.classification as never,
          toClassification: 'confidential',
          sizeBytes: file.size_bytes,
          clearSuggestion: true,
          actorId: null,
          actorEmail: 'dlp-scanner@system',
          actorIp,
          auditAction: 'dlp.classification_escalated',
          auditMetadata: { reason: 'DLP rule escalate_confidential' },
          nowIso,
        })
      );
      escalated = true;
    }
  }

  return { stmts, escalated };
}

export async function evaluateDlpRulesForFile(
  db: D1Database,
  tenantId: string,
  input: {
    fileId: string;
    fileName: string;
    excerpt: string | null | undefined;
    actorId: string | null;
  },
  options?: {
    env?: ContentEngineEnvLike;
    profile?: InspectionProfile;
    operationId?: string;
    classification?: ClassificationLabel;
  }
): Promise<{ matchedRuleIds: string[]; escalated: boolean }> {
  const result = { matchedRuleIds: [] as string[], escalated: false };
  const envProfileRaw = options?.env?.CONTENT_ENGINE_DLP_PROFILE;
  const hasEngineBaseUrl = Boolean(options?.env?.CONTENT_ENGINE_BASE_URL?.trim());
  const useEngine =
    options?.profile !== undefined || Boolean(envProfileRaw?.trim()) || hasEngineBaseUrl;

  const effectiveProfile: InspectionProfile = useEngine
    ? options?.profile ??
      resolveContentEngineDlpProfile(
        envProfileRaw,
        hasEngineBaseUrl ? 'advisory' : 'not-required'
      )
    : 'not-required';

  if (useEngine && effectiveProfile === 'not-required') {
    return result;
  }

  const rules = await db
    .prepare(
      `SELECT id, name, pattern_type, custom_pattern, action
         FROM dlp_rules WHERE tenant_id = ? AND enabled = 1`
    )
    .bind(tenantId)
    .all<DlpRuleRow>();

  const rawText = `${input.fileName}\n${input.excerpt ?? ''}`;
  const text =
    effectiveProfile === 'advisory'
      ? truncateUtf8ToMaxBytes(rawText, DLP_MAX_SCAN_UTF8_BYTES).text
      : rawText;
  const nowIso = new Date().toISOString();

  if (useEngine) {
    if (rules.results.length === 0 && effectiveProfile !== 'required') {
      return result;
    }
    const ruleSpecs: DlpRuleSpec[] = rules.results.map((r) => ({
      ruleId: r.id,
      ruleName: r.name,
      patternType: r.pattern_type,
      ...(r.pattern_type === 'custom_regex' && r.custom_pattern
        ? { customPattern: r.custom_pattern }
        : {}),
      action: r.action,
    }));

    const { engineRules, legacyZeroLengthRules } = partitionDlpRulesForEngine(ruleSpecs, text);

    let scanRes;
    try {
      scanRes = await scanDlpWithProfile(options?.env ?? {}, {
        tenantId,
        operationId: options?.operationId ?? crypto.randomUUID(),
        classification: options?.classification ?? 'unset',
        profile: effectiveProfile,
        text,
        rules: engineRules,
      });
    } catch (err) {
      if (effectiveProfile === 'required' && err instanceof ContentEngineError) {
        await db.batch([
          buildAuditLogStmt(db, {
            tenantId,
            actorId: input.actorId,
            actorEmail: 'dlp-scanner@system',
            actorIp: 'queue-worker',
            action: 'dlp.inspection_failed',
            targetType: 'file',
            targetId: input.fileId,
            status: 'blocked',
            metadata: { profile: 'required', errorCode: err.code },
            nowIso,
          }),
        ]);
      }
      throw err;
    }

    if (!scanRes.ok) {
      return result;
    }

    const matches: DlpMatchedRuleRecord[] = scanRes.response.findings.map((f) => ({
      ruleId: f.ruleId,
      ruleName: f.ruleName,
      patternType: f.patternType,
      action: f.action,
      matchCount: f.matchCount,
    }));
    for (const legacyRule of legacyZeroLengthRules) {
      if (!legacyRule.customPattern) continue;
      const matchCount = scanLegacyCustomPattern(legacyRule.customPattern, text);
      if (matchCount > 0) {
        matches.push({
          ruleId: legacyRule.ruleId,
          ruleName: legacyRule.ruleName,
          patternType: legacyRule.patternType,
          action: legacyRule.action,
          matchCount,
        });
      }
    }

    if (matches.length === 0) {
      return result;
    }

    result.matchedRuleIds = matches.map((m) => m.ruleId);

    const built = await buildMatchedDlpStatements(db, tenantId, input, matches, nowIso);
    if (built.stmts.length > 0) {
      await db.batch(built.stmts);
    }
    result.escalated = built.escalated;
    return result;
  }

  if (rules.results.length === 0) return result;

  const matches: DlpMatchedRuleRecord[] = [];
  const rejectedRules: Array<{ ruleId: string; ruleName: string }> = [];
  for (const rule of rules.results) {
    if (
      rule.pattern_type === 'custom_regex' &&
      validateCustomPatternSafety(rule.custom_pattern) !== null
    ) {
      rejectedRules.push({ ruleId: rule.id, ruleName: rule.name });
      continue;
    }
    const scan = scanText(rule.pattern_type, rule.custom_pattern, text);
    if (!scan.matched) continue;
    result.matchedRuleIds.push(rule.id);
    matches.push({
      ruleId: rule.id,
      ruleName: rule.name,
      patternType: rule.pattern_type,
      action: rule.action,
      matchCount: scan.matchCount,
    });
  }

  const stmts: D1PreparedStatement[] = [];
  if (matches.length > 0) {
    const built = await buildMatchedDlpStatements(db, tenantId, input, matches, nowIso);
    stmts.push(...built.stmts);
    result.escalated = built.escalated;
  }
  for (const r of rejectedRules) {
    stmts.push(
      buildAuditLogStmt(db, {
        tenantId,
        actorId: input.actorId,
        actorEmail: 'dlp-scanner@system',
        actorIp: 'queue-worker',
        action: 'dlp.inspection_failed',
        targetType: 'file',
        targetId: input.fileId,
        status: 'blocked',
        metadata: {
          mode: 'legacy_edge',
          reason: 'unsafe_custom_pattern',
          ruleId: r.ruleId,
          ruleName: r.ruleName,
        },
        nowIso,
      })
    );
  }
  if (stmts.length > 0) {
    await db.batch(stmts);
  }
  if (rejectedRules.length > 0) {
    throw new ContentEngineError(
      'INVALID_REQUEST',
      400,
      `Legacy Edge DLP inspection failed: ${rejectedRules.length} stored custom_regex rule(s) failed safety validation`
    );
  }
  return result;
}

export async function detectDownloadAnomaly(
  db: D1Database,
  tenantId: string,
  actorId: string
): Promise<{ alerted: boolean; downloadCount: number }> {
  const since = new Date(Date.now() - DOWNLOAD_WINDOW_MS).toISOString();
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM audit_logs
        WHERE tenant_id = ? AND actor_id = ? AND created_at >= ?
          AND action IN ('file.download', 'shared_link.download', 'workspace.download_zip')
          AND status = 'allowed'`
    )
    .bind(tenantId, actorId, since)
    .first<{ cnt: number }>();
  const downloadCount = row?.cnt ?? 0;
  if (downloadCount < DOWNLOAD_ANOMALY_THRESHOLD) return { alerted: false, downloadCount };

  const dedupeSince = new Date(Date.now() - ANOMALY_DEDUPE_MS)
    .toISOString()
    .replace('T', ' ')
    .slice(0, 19);
  const existing = await db
    .prepare(
      `SELECT 1 AS x FROM security_alerts
        WHERE tenant_id = ? AND alert_type = 'bulk_download_anomaly'
          AND actor_id = ? AND status = 'open' AND created_at >= ?
        LIMIT 1`
    )
    .bind(tenantId, actorId, dedupeSince)
    .first();
  if (existing) return { alerted: false, downloadCount };

  await db
    .prepare(
      `INSERT INTO security_alerts
         (id, tenant_id, alert_type, severity, title, details_json, target_type, target_id, actor_id)
       VALUES (?, ?, 'bulk_download_anomaly', 'high', ?, ?, 'user', ?, ?)`
    )
    .bind(
      crypto.randomUUID(),
      tenantId,
      'Bulk download anomaly detected',
      JSON.stringify({
        downloadCount,
        windowMinutes: DOWNLOAD_WINDOW_MS / 60000,
        threshold: DOWNLOAD_ANOMALY_THRESHOLD,
      }),
      actorId,
      actorId
    )
    .run();
  return { alerted: true, downloadCount };
}
