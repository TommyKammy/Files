export const DEFAULT_MOCK_IDP_IMAGE =
  'ghcr.io/ssojet/mock-idp@sha256:d92068e81b94fe465953dc198080ce9005a53518a3e1637bb953349deab76f14';

export const DEFAULT_KNOWN_SCIM_GAPS = Object.freeze([
  'Update persisted',
  'Deleted user is 404',
]);

/**
 * Extract cookie name -> decoded value pairs from a Fetch Response `Headers`.
 * Uses `getSetCookie()` when available (Node 20+/undici), with a safe fallback.
 */
export function extractSetCookieValues(headers) {
  const cookies = new Map();
  if (!headers || typeof headers.get !== 'function') {
    return cookies;
  }

  let rawHeaders = [];
  if (typeof headers.getSetCookie === 'function') {
    rawHeaders = headers.getSetCookie();
  } else {
    const combined = headers.get('set-cookie');
    if (combined) {
      rawHeaders = combined.split(/,(?=\s*[^;,=\s]+=)/);
    }
  }

  for (const header of rawHeaders) {
    if (typeof header !== 'string') continue;
    const firstPart = header.split(';')[0]?.trim() ?? '';
    const eqIdx = firstPart.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = firstPart.slice(0, eqIdx).trim();
    const rawValue = firstPart.slice(eqIdx + 1).trim();
    if (!name) continue;
    try {
      cookies.set(name, decodeURIComponent(rawValue));
    } catch {
      cookies.set(name, rawValue);
    }
  }

  return cookies;
}

/**
 * Classify a `ssojet/mock-idp` SCIM conformance `ScimRun` into passed, warned,
 * known intentional/tracked gap failures, and unexpected failures.
 */
export function classifyScimConformanceRun(run, knownGapNames = DEFAULT_KNOWN_SCIM_GAPS) {
  const knownSet = new Set(knownGapNames);
  const checks = Array.isArray(run?.checks) ? run.checks : [];

  const passedChecks = [];
  const warnedChecks = [];
  const knownGapFailures = [];
  const unexpectedFailures = [];

  for (const check of checks) {
    const result = typeof check?.result === 'string' ? check.result.toLowerCase() : 'fail';
    const name = typeof check?.name === 'string' ? check.name : '(unnamed)';
    if (result === 'pass') {
      passedChecks.push(check);
    } else if (result === 'warn') {
      warnedChecks.push(check);
    } else if (knownSet.has(name)) {
      knownGapFailures.push(check);
    } else {
      unexpectedFailures.push(check);
    }
  }

  return {
    ok: checks.length > 0 && unexpectedFailures.length === 0,
    flavor: typeof run?.flavor === 'string' ? run.flavor : 'unknown',
    totalChecks: checks.length,
    passedChecks,
    warnedChecks,
    knownGapFailures,
    unexpectedFailures,
  };
}
