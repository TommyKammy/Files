import { describe, expect, it } from 'vitest';
import {
  DEFAULT_KNOWN_SCIM_GAPS,
  DEFAULT_MOCK_IDP_IMAGE,
  classifyScimConformanceRun,
  extractSetCookieValues,
} from '../../scripts/lib/mock-idp-utils.mjs';

describe('mock-idp-utils', () => {
  it('pins mock-idp to an immutable sha256 multi-arch digest', () => {
    expect(DEFAULT_MOCK_IDP_IMAGE).toMatch(
      /^ghcr\.io\/ssojet\/mock-idp@sha256:[a-f0-9]{64}$/
    );
    expect(DEFAULT_KNOWN_SCIM_GAPS).toEqual([
      'Update persisted',
      'Deleted user is 404',
    ]);
  });

  it('extracts decoded Set-Cookie values from Response Headers', () => {
    const headers = new Headers();
    headers.append(
      'Set-Cookie',
      'files_oidc_local=abc%2Bdef%3D%3D; Path=/; HttpOnly; SameSite=Lax'
    );
    headers.append(
      'Set-Cookie',
      'files_session_local=tok_12345; Path=/; Max-Age=3600; HttpOnly'
    );

    const parsed = extractSetCookieValues(headers);
    expect(parsed.get('files_oidc_local')).toBe('abc+def==');
    expect(parsed.get('files_session_local')).toBe('tok_12345');
    expect(parsed.has('missing')).toBe(false);
    expect(extractSetCookieValues(new Headers()).size).toBe(0);
  });

  it('passes conformance classification when only known gaps fail', () => {
    const classified = classifyScimConformanceRun({
      flavor: 'entra',
      checks: [
        { name: 'GET /ServiceProviderConfig', result: 'pass' },
        { name: 'Content-Type', result: 'warn', detail: 'ok' },
        { name: 'Update persisted', result: 'fail', detail: 'name.givenName is <nil>' },
        { name: 'Deleted user is 404', result: 'fail', detail: 'HTTP 200' },
      ],
    });

    expect(classified.ok).toBe(true);
    expect(classified.flavor).toBe('entra');
    expect(classified.totalChecks).toBe(4);
    expect(classified.passedChecks).toHaveLength(1);
    expect(classified.warnedChecks).toHaveLength(1);
    expect(classified.knownGapFailures).toHaveLength(2);
    expect(classified.unexpectedFailures).toHaveLength(0);
  });

  it('fails classification on unexpected failures or empty check lists', () => {
    const withUnexpected = classifyScimConformanceRun({
      flavor: 'okta',
      checks: [
        { name: 'Create user', result: 'pass' },
        { name: 'Duplicate userName is 409', result: 'fail', detail: 'HTTP 500' },
      ],
    });
    expect(withUnexpected.ok).toBe(false);
    expect(withUnexpected.unexpectedFailures.map((c) => c.name)).toEqual([
      'Duplicate userName is 409',
    ]);

    const empty = classifyScimConformanceRun({ flavor: 'okta', checks: [] });
    expect(empty.ok).toBe(false);
    expect(empty.totalChecks).toBe(0);
  });
});
