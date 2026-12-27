import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import type { Kysely } from 'kysely';
import type { OltpDatabase } from '../../src/db/types.js';
import { createOltpApp } from '../../src/app.js';
import {
  createOidcConfigFromEnv,
  validateOidcConfig,
} from '../../src/domain/oidc.js';
import { loadFilesMcpConfigFromEnv } from '../../src/mcp/config.js';
import { hasConfiguredCursorSigningSecret } from '../../src/repositories/authorization-repository.js';
import {
  AUDITED_NON_DEV_ALLOW_ENV_VARS,
  DEV_ONLY_SETTINGS_CATALOG,
  StartupConfigurationError,
  assertOidcTestIdpAllowed,
  assertStrongProductionSecret,
  checkProductionSecretWeakness,
  isLoopbackHostname,
  resolveEffectiveStartupEnvironment,
  resolveRuntimeEnvironment,
  validateStartupEnvironment,
} from '../../src/security/startup-guards.js';

const require = createRequire(import.meta.url);
const ts = require('typescript') as typeof import('typescript');

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_ROOT = path.resolve(__dirname, '../../src');

const STRONG_32_A = 'R4tY8uI2oP6aS9dF3gH7jK1lZ5xC0vBn';
const STRONG_32_B = 'M7nB3vC9xZ2lK6jH4gF8dS1aP5oI0uYt';
const STRONG_32_C = 'Q3wE7rT1yU5iO9pA2sD6fG8hJ4kL0zXc';
const STRONG_32_D = 'W8eR2tY6uI4oP0aS3dF7gH1jK5lZ9xCv';
const STRONG_24_A = 'K9mP2xQ7vL4nR8wT1yU6zB3c';
const STRONG_24_B = 'N5bV9cX3zL7kJ2hG6fD8sA4p';
const STRONG_AK = 'AKIA2I3J4K5L6M7N8O9P';

function makeValidProdEnv(overrides: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'production',
    OLTP_DATABASE_URL: `postgres://files_app:${STRONG_24_A}@db.internal:5432/files`,
    OLTP_CURSOR_SIGNING_SECRET: STRONG_32_A,
    ...overrides,
  };
}

function makeUnsetEnv(overrides: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    OLTP_DATABASE_URL: `postgres://files_app:${STRONG_24_A}@db.internal:5432/files`,
    OLTP_CURSOR_SIGNING_SECRET: STRONG_32_A,
    ...overrides,
  };
  delete env.NODE_ENV;
  return env;
}

describe('startup-guards (Issue #48 / C-09d)', () => {
  const originalNodeEnv = process.env.NODE_ENV;

  afterEach(() => {
    if (originalNodeEnv === undefined) {
      delete process.env.NODE_ENV;
    } else {
      process.env.NODE_ENV = originalNodeEnv;
    }
  });

  describe('runtime environment resolution (fail-closed)', () => {
    it.each([
      [undefined, 'production'],
      ['', 'production'],
      ['   ', 'production'],
      ['production', 'production'],
      ['PRODUCTION', 'production'],
      ['staging', 'production'],
      ['prod', 'production'],
      ['unknown', 'production'],
      ['development', 'development'],
      ['DEVELOPMENT', 'development'],
      ['  development  ', 'development'],
      ['test', 'test'],
      ['TEST', 'test'],
    ] as const)('resolves NODE_ENV=%s to %s', (raw, expected) => {
      const env: NodeJS.ProcessEnv = raw === undefined ? {} : { NODE_ENV: raw };
      expect(resolveRuntimeEnvironment(env)).toBe(expected);
    });

    it('forces production strictness when OLTP_ALLOW_NON_LOOPBACK is enabled', () => {
      expect(
        resolveEffectiveStartupEnvironment({
          NODE_ENV: 'development',
          OLTP_ALLOW_NON_LOOPBACK: 'true',
        })
      ).toBe('production');
      expect(
        resolveEffectiveStartupEnvironment({
          NODE_ENV: 'test',
          OLTP_ALLOW_NON_LOOPBACK: '1',
        })
      ).toBe('production');
      expect(
        resolveEffectiveStartupEnvironment({
          NODE_ENV: 'development',
          OLTP_ALLOW_NON_LOOPBACK: 'false',
        })
      ).toBe('development');
    });

    it('identifies loopback hostnames accurately', () => {
      expect(isLoopbackHostname('localhost')).toBe(true);
      expect(isLoopbackHostname('app.localhost')).toBe(true);
      expect(isLoopbackHostname('127.0.0.1')).toBe(true);
      expect(isLoopbackHostname('127.0.0.9')).toBe(true);
      expect(isLoopbackHostname('::1')).toBe(true);
      expect(isLoopbackHostname('[::1]')).toBe(true);
      expect(isLoopbackHostname('127.999.0.1')).toBe(false);
      expect(isLoopbackHostname('127.0.1')).toBe(false);
      expect(isLoopbackHostname('idp.example.com')).toBe(false);
    });
  });

  describe('dev-only settings catalog enforcement', () => {
    const devFlagCases: Array<[string, string]> = [
      ['ALLOW_DEV_AUTH', 'true'],
      ['ALLOW_DEV_AUTH', '1'],
      ['ALLOW_DEV_AUTH', 'maybe'],
      ['OIDC_ALLOW_INSECURE_LOCAL_COOKIES', 'true'],
      ['OLTP_ALLOW_INSECURE_LOCAL_COOKIES', 'true'],
      ['OLTP_ALLOW_PRIVILEGED_DB_ROLE', 'true'],
      ['RETRACED_ALLOW_NOOP_SINK', 'true'],
      ['S3_ALLOW_INSECURE_HTTP', 'true'],
      ['OLTP_AUDIT_ENFORCE_WRITE_HALT', 'false'],
      ['OLTP_AUDIT_ENFORCE_WRITE_HALT', '0'],
      ['OLTP_AUDIT_ENFORCE_WRITE_HALT', 'maybe'],
      ['OLTP_MCP_SYNTHETIC_TENANT_IDS', 'tenant-synth-1'],
      ['MOCK_IDP_IMAGE', 'ghcr.io/ssojet/mock-idp:v0.1.0'],
      ['MOCK_IDP_URL', 'http://127.0.0.1:7070'],
      ['MOCK_IDP_BASE_URL', 'http://127.0.0.1:7070'],
    ];

    it.each(devFlagCases)(
      'refuses startup in NODE_ENV=production when %s=%s is set alone',
      (key, value) => {
        let caught: unknown;
        try {
          validateStartupEnvironment(makeValidProdEnv({ [key]: value }));
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(StartupConfigurationError);
        const err = caught as StartupConfigurationError;
        expect(err.offendingSettings).toContain(key);
        expect(err.message).toContain(key);
      }
    );

    it.each(devFlagCases)(
      'refuses startup when NODE_ENV is unset and %s=%s is set alone',
      (key, value) => {
        let caught: unknown;
        try {
          validateStartupEnvironment(makeUnsetEnv({ [key]: value }));
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(StartupConfigurationError);
        const err = caught as StartupConfigurationError;
        expect(err.offendingSettings).toContain(key);
        expect(err.message).toContain(key);
      }
    );

    it('accepts explicitly safe values and comma-only empty synthetic tenant list in production', () => {
      const res = validateStartupEnvironment(
        makeValidProdEnv({
          ALLOW_DEV_AUTH: 'false',
          OIDC_ALLOW_INSECURE_LOCAL_COOKIES: '0',
          OLTP_ALLOW_INSECURE_LOCAL_COOKIES: 'no',
          OLTP_ALLOW_PRIVILEGED_DB_ROLE: 'off',
          RETRACED_ALLOW_NOOP_SINK: 'false',
          S3_ALLOW_INSECURE_HTTP: 'false',
          OLTP_AUDIT_ENFORCE_WRITE_HALT: 'true',
          OLTP_MCP_SYNTHETIC_TENANT_IDS: ' ,  , ',
        })
      );
      expect(res.effectiveEnv).toBe('production');
    });

    it('allows dev login flags in NODE_ENV=development while keeping test-only MOCK_IDP_* blocked', () => {
      const devOk = validateStartupEnvironment({
        NODE_ENV: 'development',
        ALLOW_DEV_AUTH: 'true',
        OIDC_ALLOW_INSECURE_LOCAL_COOKIES: 'true',
        OLTP_ALLOW_INSECURE_LOCAL_COOKIES: 'true',
        OLTP_ALLOW_PRIVILEGED_DB_ROLE: 'true',
        RETRACED_ALLOW_NOOP_SINK: 'true',
        S3_ALLOW_INSECURE_HTTP: 'true',
        OLTP_AUDIT_ENFORCE_WRITE_HALT: 'false',
        OLTP_MCP_SYNTHETIC_TENANT_IDS: 'tenant-dev',
      });
      expect(devOk.effectiveEnv).toBe('development');

      for (const mockKey of ['MOCK_IDP_IMAGE', 'MOCK_IDP_URL', 'MOCK_IDP_BASE_URL']) {
        expect(() =>
          validateStartupEnvironment({
            NODE_ENV: 'development',
            [mockKey]: 'http://127.0.0.1:7070',
          })
        ).toThrow(new RegExp(mockKey));
      }

      const testOk = validateStartupEnvironment({
        NODE_ENV: 'test',
        MOCK_IDP_IMAGE: 'ghcr.io/ssojet/mock-idp',
        MOCK_IDP_URL: 'http://127.0.0.1:7070',
        MOCK_IDP_BASE_URL: 'http://127.0.0.1:7070',
      });
      expect(testOk.runtimeEnv).toBe('test');
    });
  });

  describe('secret strength, placeholder rejection, and zero value leakage', () => {
    it('classifies weak secret patterns accurately without leaking values', () => {
      expect(
        checkProductionSecretWeakness('', { settingName: 'S', minBytes: 16 })
      ).toMatch(/control characters/);
      expect(
        checkProductionSecretWeakness('has\nnewlineSecretValueX9', { settingName: 'S', minBytes: 16 })
      ).toMatch(/control characters/);
      expect(
        checkProductionSecretWeakness('shortZ9!', { settingName: 'S', minBytes: 16 })
      ).toMatch(/too short/);
      expect(
        checkProductionSecretWeakness('postgres', { settingName: 'S', minBytes: 4 })
      ).toMatch(/placeholder/);
      expect(
        checkProductionSecretWeakness('dev-Q9mP2xL4nR8wT1yU6zB3c', { settingName: 'S', minBytes: 16 })
      ).toMatch(/placeholder/);
      expect(
        checkProductionSecretWeakness('replace-Q9mP2xL4nR8wT1yU6', { settingName: 'S', minBytes: 16 })
      ).toMatch(/placeholder/);
      expect(
        checkProductionSecretWeakness('replace_Q9mP2xL4nR8wT1yU6', { settingName: 'S', minBytes: 16 })
      ).toMatch(/placeholder/);
      expect(
        checkProductionSecretWeakness('K9mP2xQ7_changeme_L4nR8w', { settingName: 'S', minBytes: 16 })
      ).toMatch(/placeholder/);
      expect(
        checkProductionSecretWeakness('K9mP2xQ7-example-L4nR8wT1', { settingName: 'S', minBytes: 16 })
      ).toMatch(/placeholder/);
      expect(
        checkProductionSecretWeakness('a1b2c3d4a1b2c3d4a1b2c3d4', { settingName: 'S', minBytes: 16 })
      ).toMatch(/repeating pattern/);
      expect(
        checkProductionSecretWeakness('A1b2c3A2b3c1A3b1c2', { settingName: 'S', minBytes: 16 })
      ).toMatch(/too few distinct characters/);
      expect(
        checkProductionSecretWeakness('AbCdEfGhAbCdEfGh', { settingName: 'S', minBytes: 16 })
      ).toMatch(/repeating pattern/);
      expect(
        checkProductionSecretWeakness('Z9!0123456789abcdefQ', { settingName: 'S', minBytes: 16 })
      ).toMatch(/sequential pattern/);
      expect(
        checkProductionSecretWeakness('Z9!fedcba9876543210Q', { settingName: 'S', minBytes: 16 })
      ).toMatch(/sequential pattern/);
      expect(
        checkProductionSecretWeakness(STRONG_32_A, { settingName: 'S', minBytes: 32, kind: 'signing_or_token' })
      ).toBeNull();
      expect(
        checkProductionSecretWeakness('AbCdEfGhAbCdEfGhAbCdEfGh', { settingName: 'S', minBytes: 16, kind: 'access_key_id' })
      ).toBeNull();
      expect(
        checkProductionSecretWeakness('AKIAIOSFODNN7EXAMPLE', { settingName: 'S', minBytes: 8, kind: 'access_key_id' })
      ).toMatch(/placeholder/);
    });

    it('assertStrongProductionSecret throws without leaking secret value', () => {
      const canary = 'CanaryZZ99';
      expect(() =>
        assertStrongProductionSecret(undefined, { settingName: 'MY_SECRET', minBytes: 16 })
      ).toThrow(/MY_SECRET is required/);

      let message = '';
      try {
        assertStrongProductionSecret(`dev-${canary}-X8kQ2mP4`, {
          settingName: 'MY_SECRET',
          minBytes: 16,
        });
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).toContain('MY_SECRET');
      expect(message).not.toContain(canary);
    });

    const weakSecretCases: Array<{
      name: string;
      envOverrides: NodeJS.ProcessEnv;
      expectedSetting: string;
      canary: string;
      expectedReason?: RegExp;
    }> = [
      {
        name: 'OLTP_DATABASE_URL missing password',
        envOverrides: { OLTP_DATABASE_URL: 'postgres://files_app@db.internal:5432/files' },
        expectedSetting: 'OLTP_DATABASE_URL (password)',
        canary: 'NO_PASSWORD_CANARY',
      },
      {
        name: 'OLTP_DATABASE_URL short password',
        envOverrides: { OLTP_DATABASE_URL: 'postgres://files_app:pw9X7kQ@db.internal:5432/files' },
        expectedSetting: 'OLTP_DATABASE_URL (password)',
        canary: 'pw9X7kQ',
      },
      {
        name: 'OLTP_DATABASE_URL placeholder password',
        envOverrides: {
          OLTP_DATABASE_URL: 'postgres://files_app:ci_migrator_password@db.internal:5432/files',
        },
        expectedSetting: 'OLTP_DATABASE_URL (password)',
        canary: 'ci_migrator_password',
      },
      {
        name: 'OLTP_DATABASE_URL invalid URL',
        envOverrides: { OLTP_DATABASE_URL: 'not-a-valid-url-CanaryBadUrl99' },
        expectedSetting: 'OLTP_DATABASE_URL',
        canary: 'CanaryBadUrl99',
      },
      {
        name: 'OLTP_DATABASE_URL invalid URL-encoded password',
        envOverrides: { OLTP_DATABASE_URL: 'postgres://files_app:%ZZ%20CanaryEnc99@db.internal:5432/files' },
        expectedSetting: 'OLTP_DATABASE_URL (password)',
        canary: 'CanaryEnc99',
        expectedReason: /invalid URL encoding/,
      },
      {
        name: 'OLTP_DATABASE_URL valid percent-encoded short password',
        envOverrides: { OLTP_DATABASE_URL: 'postgres://files_app:%E0%A4%ACanarySh@db.internal:5432/files' },
        expectedSetting: 'OLTP_DATABASE_URL (password)',
        canary: 'anarySh',
        expectedReason: /too short/,
      },
      {
        name: 'OLTP_CURSOR_SIGNING_SECRET repeated',
        envOverrides: { OLTP_CURSOR_SIGNING_SECRET: 'c'.repeat(32) },
        expectedSetting: 'OLTP_CURSOR_SIGNING_SECRET',
        canary: 'cccccccc',
      },
      {
        name: 'OLTP_CURSOR_SIGNING_SECRET sample',
        envOverrides: {
          OLTP_CURSOR_SIGNING_SECRET: 'change-me-CanaryCursor99-x7Q2mP4',
        },
        expectedSetting: 'OLTP_CURSOR_SIGNING_SECRET',
        canary: 'CanaryCursor99',
        expectedReason: /placeholder/,
      },
      {
        name: 'OLTP_CURSOR_SIGNING_SECRET multibyte >= 32 bytes but < 32 chars',
        envOverrides: {
          OLTP_CURSOR_SIGNING_SECRET: 'あいうえおかきくけこさし',
        },
        expectedSetting: 'OLTP_CURSOR_SIGNING_SECRET',
        canary: 'あいうえお',
        expectedReason: /minimum 32 characters/,
      },
      {
        name: 'OIDC_STATE_COOKIE_KEY missing when OIDC configured',
        envOverrides: { APP_ORIGIN: 'https://files.company.example' },
        expectedSetting: 'OIDC_STATE_COOKIE_KEY',
        canary: 'NO_KEY_CANARY',
      },
      {
        name: 'OIDC_STATE_COOKIE_KEY short',
        envOverrides: {
          APP_ORIGIN: 'https://files.company.example',
          OIDC_STATE_COOKIE_KEY: 'CanaryOidcShort99',
        },
        expectedSetting: 'OIDC_STATE_COOKIE_KEY',
        canary: 'CanaryOidcShort99',
      },
      {
        name: 'OKTA_CLIENT_SECRET placeholder',
        envOverrides: {
          APP_ORIGIN: 'https://files.company.example',
          OIDC_STATE_COOKIE_KEY: STRONG_32_B,
          OKTA_CLIENT_SECRET: 'sample-CanaryOkta88-Q2mP9x',
        },
        expectedSetting: 'OKTA_CLIENT_SECRET',
        canary: 'CanaryOkta88',
      },
      {
        name: 'ENTRA_CLIENT_SECRET short',
        envOverrides: {
          APP_ORIGIN: 'https://files.company.example',
          OIDC_STATE_COOKIE_KEY: STRONG_32_B,
          ENTRA_CLIENT_SECRET: 'CanaryEntra77',
        },
        expectedSetting: 'ENTRA_CLIENT_SECRET',
        canary: 'CanaryEntra77',
      },
      {
        name: 'OIDC_PROVIDERS_JSON clientSecret placeholder',
        envOverrides: {
          APP_ORIGIN: 'https://files.company.example',
          OIDC_STATE_COOKIE_KEY: STRONG_32_B,
          OIDC_PROVIDERS_JSON: JSON.stringify([
            {
              id: 'corp-sso',
              provider: 'generic',
              issuer: 'https://sso.company.example',
              audience: 'files-prod',
              clientSecret: 'mock-CanaryJsonSso66-Q2mP9',
            },
          ]),
        },
        expectedSetting: 'OIDC_PROVIDERS_JSON[corp-sso].clientSecret',
        canary: 'CanaryJsonSso66',
      },
      {
        name: 'S3_SECRET_ACCESS_KEY minioadmin',
        envOverrides: {
          S3_ENDPOINT: 'https://s3.company.example',
          S3_BUCKET: 'files-prod',
          S3_ACCESS_KEY_ID: STRONG_AK,
          S3_SECRET_ACCESS_KEY: 'minioadmin',
        },
        expectedSetting: 'S3_SECRET_ACCESS_KEY',
        canary: 'minioadmin',
      },
      {
        name: 'S3_ACCESS_KEY_ID AWS sample key',
        envOverrides: {
          S3_ENDPOINT: 'https://s3.company.example',
          S3_BUCKET: 'files-prod',
          S3_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE',
          S3_SECRET_ACCESS_KEY: STRONG_24_B,
        },
        expectedSetting: 'S3_ACCESS_KEY_ID',
        canary: 'AKIAIOSFODNN7EXAMPLE',
      },
      {
        name: 'DATA_PLANE_TICKET_SECRET placeholder',
        envOverrides: {
          DATA_PLANE_GATEWAY_URL: 'https://dp.company.example',
          DATA_PLANE_TICKET_SECRET: `local-CanaryDpTicket55-${STRONG_24_B}`,
          DATA_PLANE_INTERNAL_TOKEN: STRONG_32_C,
        },
        expectedSetting: 'DATA_PLANE_TICKET_SECRET',
        canary: 'CanaryDpTicket55',
      },
      {
        name: 'DATA_PLANE_INTERNAL_TOKEN short',
        envOverrides: {
          DATA_PLANE_GATEWAY_URL: 'https://dp.company.example',
          DATA_PLANE_TICKET_SECRET: STRONG_32_C,
          DATA_PLANE_INTERNAL_TOKEN: 'CanaryDpTok44',
        },
        expectedSetting: 'DATA_PLANE_INTERNAL_TOKEN',
        canary: 'CanaryDpTok44',
      },
      {
        name: 'CONTENT_ENGINE_INTERNAL_TOKEN placeholder',
        envOverrides: {
          CONTENT_ENGINE_BASE_URL: 'https://ce.company.example',
          CONTENT_ENGINE_INTERNAL_TOKEN: `dev-CanaryCeTok33-${STRONG_24_B}`,
        },
        expectedSetting: 'CONTENT_ENGINE_INTERNAL_TOKEN',
        canary: 'CanaryCeTok33',
      },
      {
        name: 'RETRACED_PUBLISHER_TOKEN placeholder',
        envOverrides: {
          RETRACED_BASE_URL: 'https://audit.company.example',
          RETRACED_PROJECT_ID: 'proj-1',
          RETRACED_PUBLISHER_TOKEN: 'placeholder-CanaryRet22-Q9m',
        },
        expectedSetting: 'RETRACED_PUBLISHER_TOKEN',
        canary: 'CanaryRet22',
      },
      {
        name: 'AI_LOCAL_LLM_API_KEY placeholder',
        envOverrides: {
          AI_LOCAL_LLM_BASE_URL: 'https://llm.internal.example',
          AI_LOCAL_LLM_MODEL: 'llama-3',
          AI_LOCAL_LLM_API_KEY: 'test-CanaryAiLoc11-Q9mP2x',
        },
        expectedSetting: 'AI_LOCAL_LLM_API_KEY',
        canary: 'CanaryAiLoc11',
      },
      {
        name: 'AI_EXTERNAL_LLM_API_KEY missing in production',
        envOverrides: {
          AI_EXTERNAL_LLM_BASE_URL: 'https://api.llm.example',
          AI_EXTERNAL_LLM_MODEL: 'gpt-x',
          AI_EXTERNAL_LLM_REGION: 'ap-northeast-1',
          AI_EXTERNAL_LLM_CONTRACT_ID: 'ctr-1',
          AI_EXTERNAL_ZERO_DATA_RETENTION: 'true',
        },
        expectedSetting: 'AI_EXTERNAL_LLM_API_KEY',
        canary: 'NO_EXT_KEY_CANARY',
      },
      {
        name: 'OLTP_MCP_API_TOKEN weak body with fls_ prefix',
        envOverrides: {
          OLTP_MCP_API_TOKEN: 'fls_sample-CanaryMcp00-x7Q',
        },
        expectedSetting: 'OLTP_MCP_API_TOKEN',
        canary: 'CanaryMcp00',
      },
      {
        name: 'OLTP_MCP_API_TOKEN weak body without fls_ prefix',
        envOverrides: {
          OLTP_MCP_API_TOKEN: 'dummy-CanaryMcpRaw99-x7Q',
        },
        expectedSetting: 'OLTP_MCP_API_TOKEN',
        canary: 'CanaryMcpRaw99',
      },
    ];

    it.each(weakSecretCases)(
      'rejects $name in both production and unset NODE_ENV without leaking secret value',
      ({ envOverrides, expectedSetting, canary, expectedReason }) => {
        for (const base of [makeValidProdEnv(envOverrides), makeUnsetEnv(envOverrides)]) {
          let caught: unknown;
          try {
            validateStartupEnvironment(base);
          } catch (err) {
            caught = err;
          }
          expect(caught).toBeInstanceOf(StartupConfigurationError);
          const err = caught as StartupConfigurationError;
          expect(err.offendingSettings).toContain(expectedSetting);
          expect(err.message).toContain(expectedSetting);
          if (expectedReason) {
            expect(err.message).toMatch(expectedReason);
          }
          expect(err.message).not.toContain(canary);
        }
      }
    );

    it('allows explicitly disabled unconfigured external AI in production while still checking supplied keys', () => {
      expect(
        validateStartupEnvironment(
          makeValidProdEnv({ AI_EXTERNAL_ZERO_DATA_RETENTION: 'false' })
        ).effectiveEnv
      ).toBe('production');

      expect(() =>
        validateStartupEnvironment(
          makeValidProdEnv({
            AI_EXTERNAL_ZERO_DATA_RETENTION: 'false',
            AI_EXTERNAL_LLM_API_KEY: 'sample-CanaryExtDis99',
          })
        )
      ).toThrow(/AI_EXTERNAL_LLM_API_KEY/);
    });

    it('accepts strong random production secrets across all subsystems', () => {
      const env = makeValidProdEnv({
        APP_ORIGIN: 'https://files.company.example',
        OIDC_STATE_COOKIE_KEY: STRONG_32_B,
        OKTA_ISSUER: 'https://corp.okta.example/oauth2/default',
        OKTA_CLIENT_ID: 'files-okta-prod',
        OKTA_CLIENT_SECRET: STRONG_24_A,
        ENTRA_CLIENT_SECRET: STRONG_24_B,
        OIDC_PROVIDERS_JSON: JSON.stringify([
          {
            id: 'corp-oidc',
            provider: 'generic',
            issuer: 'https://idp.company.example',
            audience: 'files-prod',
            clientSecret: STRONG_24_A,
          },
        ]),
        OLTP_OBJECT_STORE_BACKEND: 's3',
        S3_ENDPOINT: 'https://s3.company.example',
        S3_BUCKET: 'files-prod',
        S3_ACCESS_KEY_ID: STRONG_AK,
        S3_SECRET_ACCESS_KEY: STRONG_24_B,
        DATA_PLANE_GATEWAY_URL: 'https://dp.company.example',
        DATA_PLANE_TICKET_SECRET: STRONG_32_C,
        DATA_PLANE_INTERNAL_TOKEN: STRONG_32_D,
        CONTENT_ENGINE_BASE_URL: 'https://ce.company.example',
        CONTENT_ENGINE_INTERNAL_TOKEN: STRONG_32_B,
        RETRACED_BASE_URL: 'https://audit.company.example',
        RETRACED_PROJECT_ID: 'proj-prod',
        RETRACED_PUBLISHER_TOKEN: STRONG_24_A,
        AI_LOCAL_LLM_API_KEY: STRONG_24_B,
        AI_EXTERNAL_LLM_BASE_URL: 'https://llm.company.example',
        AI_EXTERNAL_LLM_MODEL: 'model-prod',
        AI_EXTERNAL_LLM_REGION: 'ap-northeast-1',
        AI_EXTERNAL_LLM_CONTRACT_ID: 'ctr-prod',
        AI_EXTERNAL_ZERO_DATA_RETENTION: 'true',
        AI_EXTERNAL_LLM_API_KEY: STRONG_24_A,
        OLTP_MCP_API_TOKEN: `fls_${STRONG_24_B}`,
      });
      expect(validateStartupEnvironment(env).effectiveEnv).toBe('production');
    });
  });

  describe('mock/test IdP, createOltpApp, and MCP restrictions', () => {
    it('restricts assertOidcTestIdpAllowed strictly to NODE_ENV=test', () => {
      expect(() => assertOidcTestIdpAllowed('test', 'mockIdp')).not.toThrow();
      expect(() => assertOidcTestIdpAllowed('development', 'mockIdp')).toThrow(/mockIdp/);
      expect(() => assertOidcTestIdpAllowed('production', 'mockIdp')).toThrow(/mockIdp/);
    });

    it('rejects malformed or non-array OIDC_PROVIDERS_JSON without leaking raw JSON secret', () => {
      const canary = 'CanaryJsonLeak77';
      let msg = '';
      try {
        validateStartupEnvironment(
          makeValidProdEnv({
            APP_ORIGIN: 'https://files.company.example',
            OIDC_STATE_COOKIE_KEY: STRONG_32_B,
            OIDC_PROVIDERS_JSON: `{bad:"${canary}"`,
          })
        );
      } catch (err) {
        msg = (err as Error).message;
      }
      expect(msg).toContain('OIDC_PROVIDERS_JSON');
      expect(msg).not.toContain(canary);

      expect(() =>
        validateStartupEnvironment(
          makeValidProdEnv({
            APP_ORIGIN: 'https://files.company.example',
            OIDC_STATE_COOKIE_KEY: STRONG_32_B,
            OIDC_PROVIDERS_JSON: '{}',
          })
        )
      ).toThrow(/must be a JSON array/);

      expect(() =>
        validateStartupEnvironment(
          makeValidProdEnv({
            APP_ORIGIN: 'https://files.company.example',
            OIDC_STATE_COOKIE_KEY: STRONG_32_B,
            OIDC_PROVIDERS_JSON: '[null]',
          })
        )
      ).toThrow(/must be an object/);
    });

    it('rejects loopback/HTTP test IdP configs in production, unset NODE_ENV, and development, allowing only test', () => {
      const providersJson = JSON.stringify([
        {
          id: 'test-idp',
          provider: 'generic',
          issuer: 'http://127.0.0.1:7070',
          jwksUri: 'http://127.0.0.1:7070/jwks',
          authorizationEndpoint: 'http://127.0.0.1:7070/auth',
          tokenEndpoint: 'http://127.0.0.1:7070/token',
          audience: 'files-test',
          allowLoopbackHttp: true,
        },
      ]);

      for (const nodeEnv of ['production', undefined, 'development'] as const) {
        const env: NodeJS.ProcessEnv = {
          OLTP_DATABASE_URL: `postgres://files_app:${STRONG_24_A}@db.internal:5432/files`,
          OLTP_CURSOR_SIGNING_SECRET: STRONG_32_A,
          APP_ORIGIN: 'https://files.company.example',
          OIDC_STATE_COOKIE_KEY: STRONG_32_B,
          OIDC_PROVIDERS_JSON: providersJson,
          OKTA_ISSUER: 'http://127.0.0.1:7070/oauth2/default',
        };
        if (nodeEnv !== undefined) env.NODE_ENV = nodeEnv;
        expect(() => validateStartupEnvironment(env)).toThrow(/integration test environment/);
      }

      const testEnv: NodeJS.ProcessEnv = {
        NODE_ENV: 'test',
        APP_ORIGIN: 'http://127.0.0.1:13001',
        OIDC_STATE_COOKIE_KEY: STRONG_32_B,
        OIDC_ALLOW_INSECURE_LOCAL_COOKIES: 'true',
        OIDC_PROVIDERS_JSON: providersJson,
        OKTA_ISSUER: 'http://127.0.0.1:7070/oauth2/default',
        OKTA_CLIENT_ID: 'files-okta-test',
      };
      expect(validateStartupEnvironment(testEnv).runtimeEnv).toBe('test');
      const oktaCfg = createOidcConfigFromEnv(testEnv);
      expect(oktaCfg?.providers.find((p) => p.id === 'okta')?.allowLoopbackHttp).toBe(true);

      // In development, OIDC_ALLOW_INSECURE_LOCAL_COOKIES must NOT enable allowLoopbackHttp
      expect(() =>
        createOidcConfigFromEnv({
          NODE_ENV: 'development',
          APP_ORIGIN: 'http://localhost:3000',
          OIDC_STATE_COOKIE_KEY: STRONG_32_B,
          OIDC_ALLOW_INSECURE_LOCAL_COOKIES: 'true',
          OKTA_ISSUER: 'http://127.0.0.1:7070/oauth2/default',
          OKTA_CLIENT_ID: 'files-okta-dev',
        })
      ).toThrow(/HTTPS is required/);

      // validateOidcConfig rejects allowInsecureLocalCookies in production
      expect(() =>
        validateOidcConfig(
          {
            appOrigin: 'http://localhost:3000',
            stateCookieKey: STRONG_32_B,
            allowInsecureLocalCookies: true,
            providers: [],
          },
          { NODE_ENV: 'production' }
        )
      ).toThrow(/OIDC_ALLOW_INSECURE_LOCAL_COOKIES/);

      // validateOidcConfig rejects HTTPS loopback test IdP outside test
      expect(() =>
        validateOidcConfig(
          {
            appOrigin: 'https://files.company.example',
            stateCookieKey: STRONG_32_B,
            providers: [
              {
                id: 'local-https',
                provider: 'generic',
                issuer: 'https://localhost:8443',
                audience: 'files',
              },
            ],
          },
          { NODE_ENV: 'development' }
        )
      ).toThrow(/loopback test IdP URL/);

      // createOidcConfigFromEnv catches JSON syntax errors without leaking raw JSON
      expect(() =>
        createOidcConfigFromEnv({
          NODE_ENV: 'test',
          APP_ORIGIN: 'http://localhost:3000',
          OIDC_STATE_COOKIE_KEY: STRONG_32_B,
          OIDC_PROVIDERS_JSON: '{bad-secret-CanaryRaw}',
        })
      ).toThrow(/^OIDC_PROVIDERS_JSON must be valid JSON$/);
    });

    it('restricts createOltpApp allowTestHeaderAuth to NODE_ENV=test and blocks allowDevAuth in production', () => {
      const dummyDb = {} as Kysely<OltpDatabase>;
      for (const nodeEnv of ['production', undefined, 'development'] as const) {
        if (nodeEnv === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = nodeEnv;
        expect(() => createOltpApp({ db: dummyDb, allowTestHeaderAuth: true })).toThrow(
          /allowTestHeaderAuth/
        );
      }

      for (const nodeEnv of ['production', undefined] as const) {
        if (nodeEnv === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = nodeEnv;
        expect(() => createOltpApp({ db: dummyDb, allowDevAuth: true })).toThrow(/allowDevAuth/);
      }

      process.env.NODE_ENV = 'development';
      expect(() => createOltpApp({ db: dummyDb, allowDevAuth: true })).not.toThrow();

      process.env.NODE_ENV = 'test';
      expect(() => createOltpApp({ db: dummyDb, allowTestHeaderAuth: true })).not.toThrow();
    });

    it('enforces HTTPS and strong token in loadFilesMcpConfigFromEnv during production and unset NODE_ENV', () => {
      for (const nodeEnv of ['production', undefined] as const) {
        const env: NodeJS.ProcessEnv = {
          OLTP_MCP_ENABLED: 'true',
          OLTP_MCP_SYNTHETIC_ONLY: 'true',
          OLTP_MCP_BASE_URL: 'http://127.0.0.1:8791',
          OLTP_MCP_API_TOKEN: `fls_${STRONG_24_B}`,
        };
        if (nodeEnv !== undefined) env.NODE_ENV = nodeEnv;
        expect(() => loadFilesMcpConfigFromEnv(env)).toThrow(/https in production/);

        const weakEnv: NodeJS.ProcessEnv = {
          ...env,
          OLTP_MCP_BASE_URL: 'https://files.company.example',
          OLTP_MCP_API_TOKEN: 'fls_sample-CanaryMcpCfg88',
        };
        let msg = '';
        try {
          loadFilesMcpConfigFromEnv(weakEnv);
        } catch (err) {
          msg = (err as Error).message;
        }
        expect(msg).toContain('OLTP_MCP_API_TOKEN');
        expect(msg).not.toContain('CanaryMcpCfg88');
      }

      const testCfg = loadFilesMcpConfigFromEnv({
        NODE_ENV: 'test',
        OLTP_MCP_ENABLED: 'true',
        OLTP_MCP_SYNTHETIC_ONLY: 'true',
        OLTP_MCP_BASE_URL: 'http://127.0.0.1:8791',
        OLTP_MCP_API_TOKEN: `fls_${STRONG_24_B}`,
      });
      expect(testCfg.enabled).toBe(true);
    });

    it('loads the documented synthetic MCP config example from oltp-readonly-mcp-contract.md', () => {
      const runbookPath = path.resolve(
        __dirname,
        '../../../../docs/runbooks/oltp-readonly-mcp-contract.md'
      );
      const md = fs.readFileSync(runbookPath, 'utf8');
      const match = md.match(/```json\s*([\s\S]*?)```/);
      expect(match).not.toBeNull();
      const parsed = JSON.parse(match![1]) as {
        mcpServers: { 'files-readonly': { env: Record<string, string> } };
      };
      const exampleEnv = parsed.mcpServers['files-readonly'].env;
      expect(exampleEnv.NODE_ENV).toBe('test');
      const loaded = loadFilesMcpConfigFromEnv(exampleEnv);
      expect(loaded.enabled).toBe(true);
      expect(loaded.baseUrl).toBe('http://127.0.0.1:4100');

      // With HTTPS but the unchanged documented placeholder token, production and unset NODE_ENV MUST reject.
      for (const nodeEnv of ['production', undefined] as const) {
        const prodExample: NodeJS.ProcessEnv = {
          ...exampleEnv,
          OLTP_MCP_BASE_URL: 'https://files.company.example',
        };
        if (nodeEnv === undefined) delete prodExample.NODE_ENV;
        else prodExample.NODE_ENV = nodeEnv;
        expect(() => loadFilesMcpConfigFromEnv(prodExample)).toThrow(/placeholder/);
        expect(() =>
          validateStartupEnvironment({
            ...makeValidProdEnv(),
            ...(nodeEnv === undefined ? { NODE_ENV: undefined } : { NODE_ENV: nodeEnv }),
            OLTP_MCP_API_TOKEN: exampleEnv.OLTP_MCP_API_TOKEN,
          })
        ).toThrow(/OLTP_MCP_API_TOKEN.*placeholder/);
      }
    });

    it('keeps cursor signing secret length check aligned across validator and signer for multibyte inputs', () => {
      const multibyte = 'あいうえおかきくけこさし'; // 12 chars, 36 UTF-8 bytes
      expect(Buffer.byteLength(multibyte, 'utf8')).toBe(36);
      expect(multibyte.length).toBe(12);
      const prev = process.env.OLTP_CURSOR_SIGNING_SECRET;
      process.env.OLTP_CURSOR_SIGNING_SECRET = multibyte;
      try {
        expect(hasConfiguredCursorSigningSecret(32)).toBe(false);
        expect(() =>
          validateStartupEnvironment(
            makeValidProdEnv({ OLTP_CURSOR_SIGNING_SECRET: multibyte })
          )
        ).toThrow(/minimum 32 characters/);
      } finally {
        if (prev === undefined) delete process.env.OLTP_CURSOR_SIGNING_SECRET;
        else process.env.OLTP_CURSOR_SIGNING_SECRET = prev;
      }
    });
  });

  describe('AST drift prevention for dev-only env catalog', () => {
    const SUSPICIOUS_ENV_NAME_RE =
      /(?:ALLOW|DEV|INSECURE|MOCK|TEST|NOOP|BYPASS|SKIP|DISABLE|SYNTHETIC|PRIVILEGED|LOOPBACK)/i;

    function walkTs(dir: string, acc: string[] = []): string[] {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walkTs(full, acc);
        } else if (entry.name.endsWith('.ts')) {
          const rel = path.relative(SRC_ROOT, full).split(path.sep).join('/');
          if (rel.startsWith('db/migrations/') || rel === 'db/types.ts') continue;
          acc.push(full);
        }
      }
      return acc;
    }

    it('registers every dev/allow/insecure/mock/synthetic env var referenced in apps/api-oltp/src/', () => {
      const registered = new Set<string>([
        ...DEV_ONLY_SETTINGS_CATALOG.map((s) => s.envVar),
        ...Object.keys(AUDITED_NON_DEV_ALLOW_ENV_VARS),
      ]);
      // Ensure catalog itself has no duplicate entries.
      expect(new Set(DEV_ONLY_SETTINGS_CATALOG.map((s) => s.envVar)).size).toBe(
        DEV_ONLY_SETTINGS_CATALOG.length
      );

      const discovered = new Set<string>();
      for (const file of walkTs(SRC_ROOT)) {
        const sourceText = fs.readFileSync(file, 'utf8');
        const sf = ts.createSourceFile(file, sourceText, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
        const visit = (node: import('typescript').Node): void => {
          if (ts.isPropertyAccessExpression(node)) {
            const exprText = node.expression.getText(sf);
            if (exprText === 'process.env' || exprText === 'env') {
              const name = node.name.text;
              if (SUSPICIOUS_ENV_NAME_RE.test(name)) {
                discovered.add(name);
              }
            }
          }
          ts.forEachChild(node, visit);
        };
        visit(sf);
      }

      const unregistered = [...discovered].filter((name) => !registered.has(name)).sort();
      expect(unregistered).toEqual([]);
    });
  });
});
