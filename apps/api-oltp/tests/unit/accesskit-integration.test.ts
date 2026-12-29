import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';
import {
  authorize,
  compilePolicy,
  type PrincipalSnapshot,
  type ResourceSnapshot,
  type RuleMatchProvider,
} from '@accesskit/core';
import { compileDlpProfile, createScanner } from '@accesskit/dlp';
import { enforceRead, enforceWrite, listPresenterOf } from '@accesskit/enforcement';
import {
  compileProtectionProfile,
  projectRead,
  protectRead,
  validateWrite,
} from '@accesskit/protector-json';
import { createCaslProvider } from '@accesskit/provider-casl';
import {
  buildTenantGovernancePolicy,
  compileTenantAccessKitBundle,
  createGovernanceViewCoordinator,
  FILES_ACCESSKIT_CATALOG,
  FILES_CATALOG_REF,
  toPrincipalSnapshot,
} from '../../src/security/accesskit-policy.js';

const require = createRequire(import.meta.url);

function makePrincipal(
  overrides: Partial<PrincipalSnapshot> = {}
): PrincipalSnapshot {
  return {
    id: 'user-1',
    kind: 'human',
    tenantId: 'tenant-1',
    active: true,
    membershipActive: true,
    roles: ['sec_admin'],
    accessEpoch: '1:1',
    ...overrides,
  };
}

function makeDlpRuleResource(
  overrides: Partial<ResourceSnapshot> = {}
): ResourceSnapshot {
  return {
    type: 'dlp_rule',
    id: 'rule-1',
    tenantId: 'tenant-1',
    version: '1',
    attributes: {
      enabled: true,
      severity: 'high',
      systemManaged: false,
      ownerId: 'user-1',
    },
    ...overrides,
  };
}

describe('Phase 2 Issue 2.3: AccessKit vendored contract, negative authz, protector-json, enforcement, and DLP separation', () => {
  it('AC-03 / AC-40: imports real vendored @accesskit/* packages with pure zero-third-party core/protector/enforcement/dlp boundaries', () => {
    const purePackages = [
      '@accesskit/core',
      '@accesskit/protector-json',
      '@accesskit/dlp',
      '@accesskit/enforcement',
    ];
    for (const pkgName of purePackages) {
      const pkgJsonPath = require.resolve(`${pkgName}/package.json`);
      const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')) as {
        version?: string;
        dependencies?: Record<string, string>;
        license?: string;
      };
      expect(pkgJson.version).toBe('0.1.0');
      expect(pkgJson.license).toBe('MIT');
      expect(Object.keys(pkgJson.dependencies ?? {})).toEqual([]);
      expect(pkgJsonPath).toContain(path.join('node_modules', '@accesskit'));
    }

    const caslPkgJson = JSON.parse(
      fs.readFileSync(require.resolve('@accesskit/provider-casl/package.json'), 'utf8')
    ) as { version?: string; dependencies?: Record<string, string>; license?: string };
    expect(caslPkgJson.version).toBe('0.1.0');
    expect(caslPkgJson.license).toBe('MIT');
    expect(Object.keys(caslPkgJson.dependencies ?? {})).toEqual(['@casl/ability']);
  });

  it('AC-05: enforces default-deny and fail-closed on cross-tenant, inactive principal/membership, unknown role/action, missing/wrong attribute, mandatory deny override, principalKind, and throwing provider', () => {
    const bundle = compileTenantAccessKitBundle('tenant-1', { bypassCache: true });

    // Cross-tenant principal
    const crossTenant = authorize(bundle.compiled, {
      principal: makePrincipal({ tenantId: 'tenant-2' }),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_read',
      expectedAccessEpoch: '1:1',
    });
    expect(crossTenant.outcome).toBe('deny');

    // Inactive user
    const inactiveUser = authorize(bundle.compiled, {
      principal: makePrincipal({ active: false }),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_read',
      expectedAccessEpoch: '1:1',
    });
    expect(inactiveUser.outcome).toBe('deny');

    // Inactive membership
    const inactiveMember = authorize(bundle.compiled, {
      principal: makePrincipal({ membershipActive: false }),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_read',
      expectedAccessEpoch: '1:1',
    });
    expect(inactiveMember.outcome).toBe('deny');

    // Unknown role
    const unknownRole = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['super_root'] }),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_read',
      expectedAccessEpoch: '1:1',
    });
    expect(unknownRole.outcome).toBe('deny');

    // Unknown action
    const unknownAction = authorize(bundle.compiled, {
      principal: makePrincipal(),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_delete_forever',
      expectedAccessEpoch: '1:1',
    });
    expect(unknownAction.outcome).not.toBe('allow');

    // Missing attribute needed by mandatory deny on systemManaged:
    // Sec admin grant still matches, wait — test wrong attribute type on rule!
    const wrongAttrType = authorize(bundle.compiled, {
      principal: makePrincipal(),
      resource: makeDlpRuleResource({
        attributes: {
          enabled: true,
          severity: 'high',
          // Catalog declares systemManaged as boolean; string must fail closed.
          systemManaged: 'true',
          ownerId: 'user-1',
        },
      }),
      action: 'dlp_rule_update',
      expectedAccessEpoch: '1:1',
    });
    expect(wrongAttrType.outcome).toBe('error');

    // Missing required attribute under a condition fails closed when evaluating rule with condition
    const missingAttrDeny = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['guest'] }),
      resource: {
        type: 'file_governance_record',
        id: 'file-1',
        tenantId: 'tenant-1',
        version: '1',
        attributes: {
          // Unknown key not in catalog triggers strict attribute check failure
          unregisteredKey: 'val',
        },
      },
      action: 'file_governance_read',
      expectedAccessEpoch: '1:1',
    });
    expect(missingAttrDeny.outcome).not.toBe('allow');

    // Mandatory deny overrides grant: systemManaged=true blocks sec_admin dlp_rule_update
    const mandatoryDeny = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['sec_admin'] }),
      resource: makeDlpRuleResource({
        attributes: {
          enabled: true,
          severity: 'high',
          systemManaged: true,
          ownerId: 'user-1',
        },
      }),
      action: 'dlp_rule_update',
      expectedAccessEpoch: '1:1',
    });
    expect(mandatoryDeny.outcome).toBe('deny');
    if (mandatoryDeny.outcome === 'deny') {
      expect(mandatoryDeny.reasonCode).toBe('MANDATORY_DENY');
    }

    // principalKind isolation: human cannot use service_governance grant, service cannot use sec_admin grant
    const humanAsService = authorize(bundle.compiled, {
      principal: makePrincipal({ kind: 'human', roles: ['service_governance'] }),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_read',
      expectedAccessEpoch: '1:1',
    });
    expect(humanAsService.outcome).toBe('deny');

    const serviceAsHuman = authorize(bundle.compiled, {
      principal: makePrincipal({ kind: 'service', roles: ['sec_admin'] }),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_update',
      expectedAccessEpoch: '1:1',
    });
    expect(serviceAsHuman.outcome).toBe('deny');

    const serviceAllowed = authorize(bundle.compiled, {
      principal: makePrincipal({ kind: 'service', roles: ['service_governance'] }),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_read',
      expectedAccessEpoch: '1:1',
    });
    expect(serviceAllowed.outcome).toBe('allow');

    // Throwing RuleMatchProvider fails closed at compile and/or evaluation time
    const throwingProvider: RuleMatchProvider = {
      version: '1.0.0',
      prepare() {
        throw new Error('simulated provider crash');
      },
      matchRules() {
        return { status: 'ok', matchedRuleIds: [] };
      },
    };
    const policy = buildTenantGovernancePolicy('tenant-1');
    const failedCompile = compilePolicy(
      policy,
      bundle.policyRef,
      FILES_ACCESSKIT_CATALOG,
      FILES_CATALOG_REF,
      throwingProvider
    );
    expect(failedCompile.status).toBe('error');

    const evalThrowingProvider: RuleMatchProvider = {
      version: '1.0.0',
      prepare() {
        return { status: 'ok', handle: {} };
      },
      matchRules() {
        throw new Error('boom during match');
      },
    };
    const compiledWithBoom = compilePolicy(
      policy,
      bundle.policyRef,
      FILES_ACCESSKIT_CATALOG,
      FILES_CATALOG_REF,
      evalThrowingProvider
    );
    expect(compiledWithBoom.status).toBe('ok');
    if (compiledWithBoom.status === 'ok') {
      const boomDecision = authorize(compiledWithBoom.compiled, {
        principal: makePrincipal(),
        resource: makeDlpRuleResource(),
        action: 'dlp_rule_read',
        expectedAccessEpoch: '1:1',
      });
      expect(boomDecision.outcome).toBe('error');
    }
  });

  it('AC-11: projects allow-list DTOs, strips unknown & hardProhibitedFields, masks read-only fields, enforces maxOutputBytes, returns defensive bytes, and rejects non-writable write fields', () => {
    const bundle = compileTenantAccessKitBundle('tenant-1', { bypassCache: true });

    // sys_admin dlp_rule_read omits `pattern`, masks `diagnosticHint`, strips `webhookSecretHash` and unknown fields
    const sysAdminDecision = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['sys_admin'] }),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_read',
      expectedAccessEpoch: '1:1',
    });
    expect(sysAdminDecision.outcome).toBe('allow');
    if (sysAdminDecision.outcome !== 'allow') return;

    const rawCatalogValues = {
      id: 'rule-1',
      name: 'Credit Card Rule',
      pattern: '\\d{16}',
      action: 'block',
      severity: 'high',
      enabled: true,
      systemManaged: false,
      ownerId: 'user-1',
      diagnosticHint: 'Matches internal regex bucket 42',
      version: 1,
      webhookSecretHash: 'super-secret-hash',
    };

    // Unregistered keys in source.values fail closed with INVALID_SOURCE
    const invalidSourceProj = projectRead(bundle.compiled, sysAdminDecision, {
      type: 'dlp_rule',
      id: 'rule-1',
      tenantId: 'tenant-1',
      version: '1',
      values: {
        ...rawCatalogValues,
        unknownShadowColumn: 'must-never-leak',
      },
    });
    expect(invalidSourceProj).toEqual({ status: 'error', reasonCode: 'INVALID_SOURCE' });

    const proj = projectRead(bundle.compiled, sysAdminDecision, {
      type: 'dlp_rule',
      id: 'rule-1',
      tenantId: 'tenant-1',
      version: '1',
      values: rawCatalogValues,
    });
    expect(proj.status).toBe('ok');
    if (proj.status === 'ok') {
      expect(proj.dto).not.toHaveProperty('pattern');
      expect(proj.dto).not.toHaveProperty('webhookSecretHash');
    }

    const prot = protectRead(bundle.dlpRuleReadProtection, sysAdminDecision, {
      type: 'dlp_rule',
      id: 'rule-1',
      tenantId: 'tenant-1',
      version: '1',
      values: rawCatalogValues,
    });
    expect(prot.status).toBe('protected');
    if (prot.status === 'protected') {
      const bytes1 = prot.response.copyBytes();
      const parsed = JSON.parse(Buffer.from(bytes1).toString('utf8')) as Record<string, unknown>;
      expect(parsed.diagnosticHint).toBe('[REDACTED]');
      expect(parsed).not.toHaveProperty('pattern');
      expect(parsed).not.toHaveProperty('webhookSecretHash');

      // Defensive copy guarantee
      bytes1[0] = 0;
      const bytes2 = prot.response.copyBytes();
      expect(() => JSON.parse(Buffer.from(bytes2).toString('utf8'))).not.toThrow();
    }

    // maxOutputBytes limit enforcement
    const tinyProtCompile = compileProtectionProfile(
      bundle.compiled,
      {
        profileId: 'tiny-dlp-rule-read',
        revision: 1,
        resourceType: 'dlp_rule',
        action: 'dlp_rule_read',
        rules: [{ field: 'diagnosticHint', effect: 'remove' }],
      },
      { maxOutputBytes: 16 }
    );
    expect(tinyProtCompile.status).toBe('ok');
    if (tinyProtCompile.status === 'ok') {
      const tooBig = protectRead(tinyProtCompile.protection, sysAdminDecision, {
        type: 'dlp_rule',
        id: 'rule-1',
        tenantId: 'tenant-1',
        version: '1',
        values: rawCatalogValues,
      });
      expect(tooBig.status).toBe('error');
      if (tooBig.status !== 'protected') {
        expect(tooBig.reasonCode).toBe('LIMIT_EXCEEDED');
      }
    }

    // validateWrite rejects unknown, non-writable, and hardProhibited fields
    const secAdminWrite = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['sec_admin'] }),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_update',
      expectedAccessEpoch: '1:1',
    });
    expect(secAdminWrite.outcome).toBe('allow');
    if (secAdminWrite.outcome !== 'allow') return;

    const target = {
      type: 'dlp_rule',
      id: 'rule-1',
      tenantId: 'tenant-1',
      version: '1',
      action: 'dlp_rule_update',
    } as const;

    expect(
      validateWrite(bundle.compiled, secAdminWrite, target, { unknownField: 'x' })
    ).toMatchObject({ status: 'error', reasonCode: 'UNKNOWN_FIELD' });

    expect(
      validateWrite(bundle.compiled, secAdminWrite, target, { ownerId: 'attacker' })
    ).toMatchObject({ status: 'error', reasonCode: 'FIELD_NOT_ALLOWED' });

    expect(
      validateWrite(bundle.compiled, secAdminWrite, target, { diagnosticHint: 'hijack' })
    ).toMatchObject({ status: 'error', reasonCode: 'FIELD_NOT_ALLOWED' });

    expect(
      validateWrite(bundle.compiled, secAdminWrite, target, { webhookSecretHash: 'hijack' })
    ).toMatchObject({ status: 'error', reasonCode: 'FIELD_NOT_ALLOWED' });
  });

  it('AC-12: createOwner discards stale/out-of-order completions & supports re-entrant settle; enforceRead bounds STALE_CONTEXT retry to once', async () => {
    const owner = createGovernanceViewCoordinator();
    const ac1 = new AbortController();
    const ac2 = new AbortController();

    const claim1 = owner.claim(() => ac1.abort());
    expect(claim1.isCurrent()).toBe(true);

    const claim2 = owner.claim(() => ac2.abort());
    expect(ac1.signal.aborted).toBe(true);
    expect(claim1.isCurrent()).toBe(false);
    expect(claim2.isCurrent()).toBe(true);

    let applied1 = 0;
    expect(owner.settle(claim1, () => { applied1 += 1; })).toBe(false);
    expect(applied1).toBe(0);

    let applied2 = 0;
    expect(
      owner.settle(claim2, () => {
        applied2 += 1;
        // Re-entrant settle inside apply must be ignored.
        owner.settle(claim2, () => {
          applied2 += 100;
        });
      })
    ).toBe(true);
    expect(applied2).toBe(1);

    const ac3 = new AbortController();
    owner.claim(() => ac3.abort());
    owner.release();
    expect(ac3.signal.aborted).toBe(true);

    // enforceRead limits STALE_CONTEXT refresh retries to 1
    const bundle = compileTenantAccessKitBundle('tenant-1', { bypassCache: true });
    let refreshCalls = 0;
    const readAlwaysStale = await enforceRead({
      compiled: bundle.compiled,
      protection: bundle.tenantPolicyReadProtection,
      resourceId: 'tenant-1',
      principal: makePrincipal({ roles: ['sys_admin'], accessEpoch: '1:1' }),
      expectedAccessEpoch: '0:0',
      load: () => ({
        resource: {
          type: 'tenant_policy',
          id: 'tenant-1',
          tenantId: 'tenant-1',
          version: '1',
          attributes: { locked: false },
        },
        values: {
          tenantId: 'tenant-1',
          advancedRolesEnabled: false,
          enforceCompanyOnlyLinks: false,
          requireWatermarkConfidential: true,
          maxLinkExpirationDays: 30,
          trashRetentionDays: 30,
          updatedBy: 'user-1',
          version: 1,
        },
      }),
      refreshPrincipal: () => {
        refreshCalls += 1;
        // Return mismatched epoch again -> must stop after 1 retry.
        return {
          principal: makePrincipal({ roles: ['sys_admin'], accessEpoch: '2:1' }),
          expectedAccessEpoch: '1:1',
        };
      },
    });
    expect(refreshCalls).toBe(1);
    expect(readAlwaysStale.status).toBe('refused');
    if (readAlwaysStale.status === 'refused') {
      expect(readAlwaysStale.staleRetry).toBe(true);
      expect(readAlwaysStale.reasonCode).toBe('STALE_CONTEXT');
    }
  });

  it('AC-15: keeps authorization independent of DLP while enforcing standalone @accesskit/dlp and required fail-closed read/write DLP', async () => {
    const bundle = compileTenantAccessKitBundle('tenant-1', { bypassCache: true });
    const ac = new AbortController();

    // 1. Authz + enforceRead succeeds with zero DLP scanner
    const readWithoutDlp = await enforceRead({
      compiled: bundle.compiled,
      protection: bundle.tenantPolicyReadProtection,
      resourceId: 'tenant-1',
      principal: makePrincipal({ roles: ['sys_admin'], accessEpoch: '1:1' }),
      expectedAccessEpoch: '1:1',
      signal: ac.signal,
      load: () => ({
        resource: {
          type: 'tenant_policy',
          id: 'tenant-1',
          tenantId: 'tenant-1',
          version: '1',
          attributes: { locked: false },
        },
        values: {
          tenantId: 'tenant-1',
          advancedRolesEnabled: false,
          enforceCompanyOnlyLinks: false,
          requireWatermarkConfidential: true,
          maxLinkExpirationDays: 30,
          trashRetentionDays: 30,
          updatedBy: 'user-1',
          version: 1,
        },
      }),
    });
    expect(readWithoutDlp.status).toBe('deliver');

    // 2. Standalone @accesskit/dlp works without @accesskit/core authz
    const outProfileRes = compileDlpProfile({
      profileId: 'files-out-dlp',
      revision: 1,
      direction: 'output',
      detectors: [{ id: 'secret-det', version: '1.0.0', required: true }],
      classifications: { 'pii.secret': 'redact', 'pii.blocked': 'block' },
      mask: '[MASKED]',
    });
    expect(outProfileRes.status).toBe('ok');
    if (outProfileRes.status !== 'ok') return;

    const failingScanner = createScanner(outProfileRes.profile, [
      {
        id: 'secret-det',
        version: '1.0.0',
        port: {
          async detect() {
            return { status: 'error', code: 'DETECTOR_DOWN' };
          },
        },
      },
    ]);
    const standaloneBlocked = await failingScanner.scan('some sensitive text', {
      signal: ac.signal,
    });
    expect(standaloneBlocked.status).toBe('blocked');
    expect(standaloneBlocked.evidence.outcome).toBe('blocked');

    // 3. Required DLP failure inside enforceRead refuses delivery with 0 bytes
    const readBlockedByDlp = await enforceRead({
      compiled: bundle.compiled,
      protection: bundle.tenantPolicyReadProtection,
      resourceId: 'tenant-1',
      principal: makePrincipal({ roles: ['sys_admin'], accessEpoch: '1:1' }),
      expectedAccessEpoch: '1:1',
      signal: ac.signal,
      dlp: failingScanner,
      load: () => ({
        resource: {
          type: 'tenant_policy',
          id: 'tenant-1',
          tenantId: 'tenant-1',
          version: '1',
          attributes: { locked: false },
        },
        values: {
          tenantId: 'tenant-1',
          advancedRolesEnabled: false,
          enforceCompanyOnlyLinks: false,
          requireWatermarkConfidential: true,
          maxLinkExpirationDays: 30,
          trashRetentionDays: 30,
          updatedBy: 'user-1',
          version: 1,
        },
      }),
    });
    expect(readBlockedByDlp.status).toBe('refused');
    if (readBlockedByDlp.status === 'refused') {
      expect(readBlockedByDlp.stage).toBe('dlp_output');
      expect(readBlockedByDlp.reasonCode).toBe('DETECTOR_FAILED');
    }

    // 4. Write input DLP redaction/blocking respects writable field contract (0 bytes committed on required failure)
    const inProfileRes = compileDlpProfile({
      profileId: 'files-in-dlp',
      revision: 1,
      direction: 'input',
      detectors: [{ id: 'secret-det', version: '1.0.0', required: true }],
      classifications: { 'pii.secret': 'block' },
      mask: '[MASKED]',
    });
    expect(inProfileRes.status).toBe('ok');
    if (inProfileRes.status !== 'ok') return;

    let commitCalled = 0;
    const inputScanner = createScanner(inProfileRes.profile, [
      {
        id: 'secret-det',
        version: '1.0.0',
        port: {
          async detect(text) {
            if (text.includes('AKIA_SECRET')) {
              return {
                status: 'ok',
                findings: [
                  {
                    detectorId: 'secret-det',
                    detectorVersion: '1.0.0',
                    classification: 'pii.secret',
                    start: 0,
                    end: text.length,
                  },
                ],
              };
            }
            return { status: 'ok', findings: [] };
          },
        },
      },
    ]);

    const blockedWrite = await enforceWrite({
      compiled: bundle.compiled,
      resourceType: 'dlp_rule',
      action: 'dlp_rule_update',
      resourceId: 'rule-1',
      principal: makePrincipal({ roles: ['sec_admin'], accessEpoch: '1:1' }),
      expectedAccessEpoch: '1:1',
      input: { name: 'AKIA_SECRET' },
      signal: ac.signal,
      inputDlp: inputScanner,
      load: () => makeDlpRuleResource(),
      commit: () => {
        commitCalled += 1;
        return { status: 'committed' };
      },
    });
    expect(blockedWrite.status).toBe('refused');
    expect(commitCalled).toBe(0);
  });

  it('0.1.0: supports listPresenterOf sealed row projection and rejects unsatisfiable mandatory DLP before invoking optional detectors (0ffb6d1)', async () => {
    const bundle = compileTenantAccessKitBundle('tenant-1', { bypassCache: true });

    // 1. listPresenterOf delivers sealed bytes with allow-listed fields only
    const presenter = listPresenterOf({
      protection: bundle.dlpRuleReadProtection,
    });
    expect(presenter.shownFields).not.toContain('webhookSecretHash');
    expect(presenter.shownFields).not.toContain('diagnosticHint');

    const sysAdminDecision = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['sys_admin'], accessEpoch: '1:1' }),
      resource: makeDlpRuleResource(),
      action: 'dlp_rule_read',
      expectedAccessEpoch: '1:1',
    });
    expect(sysAdminDecision.outcome).toBe('allow');

    const presented = await presenter.present({
      decision: sysAdminDecision,
      source: {
        type: 'dlp_rule',
        id: 'rule-1',
        tenantId: 'tenant-1',
        version: '1',
        values: {
          id: 'rule-1',
          name: 'Credit Card Rule',
          pattern: 'SECRET_REGEX_PATTERN',
          action: 'alert',
          severity: 'high',
          enabled: true,
          systemManaged: false,
          ownerId: 'user-1',
          diagnosticHint: 'raw sensitive hint',
          version: 1,
          webhookSecretHash: 'TOP_SECRET_HASH',
        },
      },
    });
    expect(presented.status).toBe('deliver');
    if (presented.status === 'deliver') {
      const jsonText = new TextDecoder().decode(presented.item.copyBytes());
      expect(jsonText).not.toContain('TOP_SECRET_HASH');
      expect(jsonText).not.toContain('SECRET_REGEX_PATTERN');
      expect(jsonText).not.toContain('raw sensitive hint');
      expect(JSON.parse(jsonText)).toEqual({
        id: 'rule-1',
        name: 'Credit Card Rule',
        action: 'alert',
        severity: 'high',
        enabled: true,
        systemManaged: false,
        ownerId: 'user-1',
        diagnosticHint: '[REDACTED]',
        version: 1,
      });
    }

    // 2. Structured free-text read rejects optional-only DLP profile before invoking detectors (0ffb6d1)
    const freeTextCatalog = {
      catalogVersion: 1 as const,
      id: 'files-mcp-note-catalog',
      revision: 1,
      roles: [{ id: 'member' }],
      resourceTypes: [
        {
          type: 'mcp_note',
          attributes: [],
          fields: [
            { name: 'id', type: 'string' as const },
            { name: 'summary', type: 'string' as const },
          ],
          hardProhibitedFields: [],
          actions: [
            {
              id: 'mcp_note_read',
              direction: 'read' as const,
              fields: ['id', 'summary'],
            },
          ],
        },
      ],
    };
    const freeTextPolicy = {
      schemaVersion: 1 as const,
      semanticsVersion: 'strict/1' as const,
      id: 'files-mcp-note-policy',
      tenantId: 'tenant-1',
      revision: 1,
      mandatoryDenies: [],
      grants: [
        {
          id: 'grant_member_mcp_note_read',
          principalKinds: ['human' as const],
          roles: ['member'],
          action: 'mcp_note_read',
          subjectType: 'mcp_note',
          conditions: [],
          fields: ['id', 'summary'],
        },
      ],
    };
    const compiledFreeText = compilePolicy(
      freeTextPolicy,
      {
        id: freeTextPolicy.id,
        revision: 1,
        digest: 'sha256:' + '0'.repeat(64),
        semanticsVersion: 'strict/1',
      },
      freeTextCatalog,
      {
        id: freeTextCatalog.id,
        revision: 1,
        digest: 'sha256:' + '1'.repeat(64),
      },
      createCaslProvider()
    );
    expect(compiledFreeText.status).toBe('ok');
    if (compiledFreeText.status !== 'ok') return;

    const noteMetaId = {
      sensitivity: 'PUBLIC',
      mask: 'none',
      freeText: false,
      writable: false,
      auditAccess: false,
    } as const;
    const noteMetaSummary = {
      sensitivity: 'INTERNAL',
      mask: 'none',
      freeText: true,
      writable: false,
      auditAccess: false,
    } as const;

    const structuredProtection = compileProtectionProfile(
      compiledFreeText.compiled,
      {
        profileId: 'files-mcp-note-structured-v1',
        revision: 1,
        resourceType: 'mcp_note',
        action: 'mcp_note_read',
        rules: [],
      },
      {
        structured: {
          version: '1',
          contract: {
            name: 'mcp_note',
            version: '1',
            schema: {
              type: 'object',
              additionalProperties: false,
              required: ['id', 'summary'],
              properties: {
                id: { type: 'string', 'x-ak': noteMetaId },
                summary: { type: 'string', 'x-ak': noteMetaSummary },
              },
            },
            index: {
              id: { path: 'id', id: 'id', column: 'id', type: 'string', meta: noteMetaId },
              summary: {
                path: 'summary',
                id: 'summary',
                column: 'summary',
                type: 'string',
                meta: noteMetaSummary,
              },
            },
          },
        },
      }
    );
    expect(structuredProtection.status).toBe('ok');
    if (structuredProtection.status !== 'ok') return;

    let optionalDetectorCalls = 0;
    const optionalOnlyProfile = compileDlpProfile({
      profileId: 'optional-only-output',
      revision: 1,
      direction: 'output',
      detectors: [{ id: 'opt-det', version: '1.0.0', required: false }],
      classifications: { 'pii.note': 'redact' },
      mask: '[REDACTED]',
    });
    expect(optionalOnlyProfile.status).toBe('ok');
    if (optionalOnlyProfile.status !== 'ok') return;

    const optionalOnlyScanner = createScanner(optionalOnlyProfile.profile, [
      {
        id: 'opt-det',
        version: '1.0.0',
        port: {
          async detect() {
            optionalDetectorCalls += 1;
            return { status: 'ok', findings: [] };
          },
        },
      },
    ]);

    const ac = new AbortController();
    const structuredReadResult = await enforceRead({
      compiled: compiledFreeText.compiled,
      protection: structuredProtection.protection,
      resourceId: 'note-1',
      principal: makePrincipal({ roles: ['member'], accessEpoch: '1:1' }),
      expectedAccessEpoch: '1:1',
      signal: ac.signal,
      dlp: optionalOnlyScanner,
      load: () => ({
        resource: {
          type: 'mcp_note',
          id: 'note-1',
          tenantId: 'tenant-1',
          version: '1',
          attributes: {},
        },
        values: {
          id: 'note-1',
          summary: 'Contains sensitive text',
        },
      }),
    });
    expect(structuredReadResult.status).toBe('refused');
    if (structuredReadResult.status === 'refused') {
      expect(structuredReadResult.stage).toBe('dlp_output');
      expect(structuredReadResult.reasonCode).toBe('DETECTOR_FAILED');
    }
    expect(optionalDetectorCalls).toBe(0);
  });

  it('Issue #3: restricts folder_ai_policy to sys_admin/sec_admin, masks hardProhibitedFields, and rejects unknown writes', () => {
    const bundle = compileTenantAccessKitBundle('tenant-1', { bypassCache: true });
    const resource: ResourceSnapshot = {
      type: 'folder_ai_policy',
      id: 'folder-1',
      tenantId: 'tenant-1',
      version: '1',
      attributes: {
        folderId: 'folder-1',
        hasOwnPolicy: true,
      },
    };

    for (const role of ['sys_admin', 'sec_admin'] as const) {
      const principal = makePrincipal({ roles: [role] });
      expect(
        authorize(bundle.compiled, {
          principal,
          resource,
          action: 'folder_ai_policy_read',
          expectedAccessEpoch: '1:1',
        }).outcome
      ).toBe('allow');
      expect(
        authorize(bundle.compiled, {
          principal,
          resource,
          action: 'folder_ai_policy_upsert',
          expectedAccessEpoch: '1:1',
        }).outcome
      ).toBe('allow');
      expect(
        authorize(bundle.compiled, {
          principal,
          resource,
          action: 'folder_ai_policy_delete',
          expectedAccessEpoch: '1:1',
        }).outcome
      ).toBe('allow');
    }

    for (const role of ['member', 'guest'] as const) {
      const principal = makePrincipal({ roles: [role] });
      for (const action of [
        'folder_ai_policy_read',
        'folder_ai_policy_upsert',
        'folder_ai_policy_delete',
      ] as const) {
        expect(
          authorize(bundle.compiled, {
            principal,
            resource,
            action,
            expectedAccessEpoch: '1:1',
          }).outcome
        ).toBe('deny');
      }
    }

    const adminRead = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['sec_admin'] }),
      resource,
      action: 'folder_ai_policy_read',
      expectedAccessEpoch: '1:1',
    });
    const protectedRes = protectRead(bundle.folderAiPolicyReadProtection, adminRead, {
      type: 'folder_ai_policy',
      id: 'folder-1',
      tenantId: 'tenant-1',
      version: '1',
      values: {
        folderId: 'folder-1',
        policyVersion: '1',
        classificationRequirement: 'explicit_required',
        unsetFallbackAction: 'reject',
        aiMode: 'disabled',
        allowedRouteIdsJson: '[]',
        autoEnqueueOnUpload: false,
        updatedBy: 'user-1',
        updatedAt: '2026-12-25T00:00:00Z',
        providerApiKey: 'sk-super-secret',
        signedUrl: 'https://storage.example/secret',
        objectKey: 'tenants/t/secret',
      },
    });
    expect(protectedRes.status).toBe('protected');
    if (protectedRes.status === 'protected') {
      const raw = Buffer.from(protectedRes.response.copyBytes()).toString('utf8');
      expect(raw).not.toContain('sk-super-secret');
      expect(raw).not.toContain('storage.example');
      expect(raw).not.toContain('tenants/t/secret');
    }

    const adminWrite = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['sys_admin'] }),
      resource,
      action: 'folder_ai_policy_upsert',
      expectedAccessEpoch: '1:1',
    });
    expect(
      validateWrite(
        bundle.compiled,
        adminWrite,
        {
          type: 'folder_ai_policy',
          id: 'folder-1',
          tenantId: 'tenant-1',
          version: '1',
          action: 'folder_ai_policy_upsert',
        },
        {
          classificationRequirement: 'explicit_required',
          unsetFallbackAction: 'reject',
          aiMode: 'disabled',
          allowedRouteIdsJson: '[]',
          autoEnqueueOnUpload: false,
          providerApiKey: 'injected',
        }
      ).status
    ).toBe('error');
  });

  it('protects version_retention_record and rejects hard-prohibited storage keys (Issue #4)', () => {
    const bundle = compileTenantAccessKitBundle('tenant-1');
    const principal = toPrincipalSnapshot(
      {
        id: 'u-member',
        tenantId: 'tenant-1',
        role: 'member',
        userType: 'member',
        status: 'active',
      },
      '1:1'
    );
    const decision = authorize(bundle.compiled, {
      principal,
      resource: {
        type: 'version_retention_record',
        id: 'f-1:v-1',
        tenantId: 'tenant-1',
        version: '1',
        attributes: {
          fileId: 'f-1',
          versionId: 'v-1',
          status: 'protected',
          classification: 'internal',
        },
      },
      action: 'version_retention_read',
      expectedAccessEpoch: '1:1',
    });
    expect(decision.outcome).toBe('allow');

    // Guest is denied version_retention_read on confidential files (H-6)
    const guestPrincipal = toPrincipalSnapshot(
      {
        id: 'u-guest',
        tenantId: 'tenant-1',
        role: 'member',
        userType: 'guest',
        status: 'active',
      },
      '1:1'
    );
    const guestDenied = authorize(bundle.compiled, {
      principal: guestPrincipal,
      resource: {
        type: 'version_retention_record',
        id: 'f-2:v-1',
        tenantId: 'tenant-1',
        version: '1',
        attributes: {
          fileId: 'f-2',
          versionId: 'v-1',
          status: 'protected',
          classification: 'confidential',
        },
      },
      action: 'version_retention_read',
      expectedAccessEpoch: '1:1',
    });
    expect(guestDenied.outcome).toBe('deny');

    const ok = protectRead(bundle.versionRetentionReadProtection, decision, {
      type: 'version_retention_record',
      id: 'f-1:v-1',
      tenantId: 'tenant-1',
      version: '1',
      values: {
        fileId: 'f-1',
        versionId: 'v-1',
        versionNum: '1',
        status: 'protected',
        policyId: 'p-1',
        policyName: '90d',
        policyVersion: '1',
        policySource: 'folder_policy',
        anchoredAt: '2026-12-25T00:00:00.000Z',
        retainUntil: '2027-03-25T00:00:00.000Z',
        objectKey: 't/tenant-1/secret-key',
      },
    });
    expect(ok.status).toBe('protected');
    if (ok.status === 'protected') {
      const json = JSON.parse(Buffer.from(ok.response.copyBytes()).toString('utf8')) as Record<
        string,
        unknown
      >;
      expect(json.retainUntil).toBe('2027-03-25T00:00:00.000Z');
      expect(json.objectKey).toBeUndefined();
      expect(json.signedUrl).toBeUndefined();
      expect(json.storageBucket).toBeUndefined();
    }
  });

  it('R3-P2-04: defines external_share_expiry_policy AccessKit contract (sys_admin r/w, sec_admin r/o, member/guest denied, hardProhibitedFields blocked)', () => {
    const bundle = compileTenantAccessKitBundle('tenant-1', { bypassCache: true });
    const resource = {
      type: 'external_share_expiry_policy',
      id: 'tenant-1',
      tenantId: 'tenant-1',
      version: '1',
      attributes: { locked: false },
    };

    const sysRead = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['sys_admin'] }),
      resource,
      action: 'external_share_expiry_policy_read',
      expectedAccessEpoch: '1:1',
    });
    expect(sysRead.outcome).toBe('allow');

    const sysWrite = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['sys_admin'] }),
      resource,
      action: 'external_share_expiry_policy_update',
      expectedAccessEpoch: '1:1',
    });
    expect(sysWrite.outcome).toBe('allow');

    const secRead = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['sec_admin'] }),
      resource,
      action: 'external_share_expiry_policy_read',
      expectedAccessEpoch: '1:1',
    });
    expect(secRead.outcome).toBe('allow');

    const secWrite = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['sec_admin'] }),
      resource,
      action: 'external_share_expiry_policy_update',
      expectedAccessEpoch: '1:1',
    });
    expect(secWrite.outcome).toBe('deny');

    const memberRead = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['member'] }),
      resource,
      action: 'external_share_expiry_policy_read',
      expectedAccessEpoch: '1:1',
    });
    expect(memberRead.outcome).toBe('deny');

    const guestRead = authorize(bundle.compiled, {
      principal: makePrincipal({ roles: ['guest'] }),
      resource,
      action: 'external_share_expiry_policy_read',
      expectedAccessEpoch: '1:1',
    });
    expect(guestRead.outcome).toBe('deny');

    if (sysRead.outcome === 'allow') {
      const protectedRes = protectRead(bundle.externalShareExpiryPolicyReadProtection, sysRead, {
        type: 'external_share_expiry_policy',
        id: 'tenant-1',
        tenantId: 'tenant-1',
        version: '1',
        values: {
          tenantId: 'tenant-1',
          mode: 'required',
          maxDays: 30,
          version: '1',
          updatedBy: 'user-1',
          updatedAt: '2026-12-28T00:00:00.000Z',
          recentHistoryJson: '[]',
          siemHmacKeyEncrypted: 'SECRET-NEVER-LEAK',
        },
      });
      expect(protectedRes.status).toBe('protected');
      if (protectedRes.status === 'protected') {
        const parsed = JSON.parse(
          Buffer.from(protectedRes.response.copyBytes()).toString('utf8')
        ) as Record<string, unknown>;
        expect(parsed.mode).toBe('required');
        expect(parsed.maxDays).toBe(30);
        expect(parsed.siemHmacKeyEncrypted).toBeUndefined();
      }
    }

    // R5-P3-03: Catalog and tenant governance policy revisions bumped to 3 for external_share_expiry_policy
    expect(bundle.catalogRef.revision).toBe(3);
    expect(bundle.policyRef.revision).toBe(3);
  });
});
