/**
 * Fail-closed production startup guards (`C-09d` / Issue #48).
 *
 * - Treats unset, empty, or unknown `NODE_ENV` as `'production'`.
 * - Maintains an authoritative catalog of dev/test-only settings so production
 *   refuses startup if ANY single dev flag or tenant-isolation override remains set.
 * - Restricts mock/loopback HTTP OIDC IdP settings strictly to `NODE_ENV=test`.
 * - Rejects short, low-entropy, local/dev, or sample/placeholder secrets across
 *   all runtime secrets without ever including secret values in error messages.
 */

export type RuntimeEnvironment = 'production' | 'development' | 'test';

export type DevSettingTriggerKind = 'boolean_enable' | 'boolean_disable' | 'non_empty';

export interface DevOnlySettingSpec {
  readonly envVar: string;
  readonly kind: DevSettingTriggerKind;
  readonly allowedIn: readonly ('development' | 'test')[];
  readonly summary: string;
}

export interface SecretValidationSpec {
  readonly settingName: string;
  readonly minBytes: number;
  readonly minChars?: number;
  readonly kind?: 'signing_or_token' | 'credential' | 'access_key_id';
}

export const MIN_CURSOR_SIGNING_SECRET_LENGTH = 32;

export function hasValidCursorSigningSecretLength(
  secret: string | undefined | null,
  minLength = MIN_CURSOR_SIGNING_SECRET_LENGTH
): boolean {
  const configured = secret?.trim() ?? '';
  return configured.length >= minLength && Buffer.byteLength(configured, 'utf8') >= minLength;
}

export class StartupConfigurationError extends Error {
  readonly code = 'STARTUP_CONFIGURATION_ERROR';
  readonly offendingSettings: readonly string[];

  constructor(message: string, offendingSettings: readonly string[]) {
    super(message);
    this.name = 'StartupConfigurationError';
    this.offendingSettings = [...offendingSettings];
  }
}

/**
 * Authoritative registry of development/test-only environment variables (`C-09d`).
 * CI AST drift test asserts every matching env reference under `apps/api-oltp/src/`
 * appears in either this catalog or `AUDITED_NON_DEV_ALLOW_ENV_VARS`.
 */
export const DEV_ONLY_SETTINGS_CATALOG: readonly DevOnlySettingSpec[] = [
  {
    envVar: 'ALLOW_DEV_AUTH',
    kind: 'boolean_enable',
    allowedIn: ['development', 'test'],
    summary: 'Enables local dev quick-login routes (/auth/dev-accounts, /auth/dev-login)',
  },
  {
    envVar: 'OIDC_ALLOW_INSECURE_LOCAL_COOKIES',
    kind: 'boolean_enable',
    allowedIn: ['development', 'test'],
    summary: 'Disables Secure/__Host- cookie prefix requirements for local HTTP',
  },
  {
    envVar: 'OLTP_ALLOW_INSECURE_LOCAL_COOKIES',
    kind: 'boolean_enable',
    allowedIn: ['development', 'test'],
    summary: 'Alias disabling Secure cookie requirements for local HTTP',
  },
  {
    envVar: 'OLTP_ALLOW_PRIVILEGED_DB_ROLE',
    kind: 'boolean_enable',
    allowedIn: ['development', 'test'],
    summary: 'Bypasses PostgreSQL non-privileged role / tenant-isolation startup check',
  },
  {
    envVar: 'RETRACED_ALLOW_NOOP_SINK',
    kind: 'boolean_enable',
    allowedIn: ['development', 'test'],
    summary: 'Drops audit outbox events to a noop sink instead of delivering to Retraced',
  },
  {
    envVar: 'S3_ALLOW_INSECURE_HTTP',
    kind: 'boolean_enable',
    allowedIn: ['development', 'test'],
    summary: 'Allows plain HTTP to non-loopback S3-compatible object store endpoints',
  },
  {
    envVar: 'OLTP_AUDIT_ENFORCE_WRITE_HALT',
    kind: 'boolean_disable',
    allowedIn: ['development', 'test'],
    summary: 'Disables AUDIT_CAPACITY_HALT write-halt protection when set to false/0',
  },
  {
    envVar: 'OLTP_MCP_SYNTHETIC_TENANT_IDS',
    kind: 'non_empty',
    allowedIn: ['development', 'test'],
    summary: 'Enables synthetic-only tenant allow-list for read-only MCP delivery',
  },
  {
    envVar: 'MOCK_IDP_IMAGE',
    kind: 'non_empty',
    allowedIn: ['test'],
    summary: 'Integration-test mock IdP container image override',
  },
  {
    envVar: 'MOCK_IDP_URL',
    kind: 'non_empty',
    allowedIn: ['test'],
    summary: 'Integration-test mock IdP endpoint URL',
  },
  {
    envVar: 'MOCK_IDP_BASE_URL',
    kind: 'non_empty',
    allowedIn: ['test'],
    summary: 'Integration-test mock IdP base URL',
  },
];

/**
 * Audited non-dev environment variables whose names match the drift-detection
 * pattern (e.g. `ALLOW`, `SYNTHETIC`). Kept distinct from `DEV_ONLY_SETTINGS_CATALOG`.
 */
export const AUDITED_NON_DEV_ALLOW_ENV_VARS: Readonly<Record<string, string>> = {
  OLTP_ALLOW_NON_LOOPBACK:
    'Explicit production opt-in to bind non-loopback interfaces; forces production strictness',
  AI_LOCAL_ALLOW_PRIVATE_NET:
    'Permits closed on-prem/VPC local LLM endpoints on private RFC1918 networks (AI-01)',
  OLTP_MCP_ALLOW_DISPLAY_NAME:
    'Read-only MCP display-name projection opt-in',
  OLTP_MCP_SYNTHETIC_ONLY:
    'Fail-closed safety gate required to be true whenever read-only MCP CLI is enabled',
  OLTP_OUTBOX_WORKER_ENABLED:
    'Operational split-topology toggle for outbox worker process',
  OLTP_CAS_GC_WORKER_ENABLED:
    'Operational split-topology toggle for CAS GC worker process',
  OLTP_AI_CLASSIFY_WORKER_ENABLED:
    'Operational split-topology toggle for AI classification worker process',
  OLTP_RETENTION_PURGE_WORKER_ENABLED:
    'Operational split-topology toggle for retention purge worker process',
  OLTP_PG_BOSS_SUPERVISE:
    'Operational split-topology toggle for pg-boss queue supervision',
};

const TRUE_TOKENS = new Set(['true', '1', 'yes', 'on']);
const FALSE_TOKENS = new Set(['false', '0', 'no', 'off']);
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const SEQUENTIAL_ALNUM = '0123456789abcdefghijklmnopqrstuvwxyz';
const SEQUENTIAL_ALNUM_REV = SEQUENTIAL_ALNUM.split('').reverse().join('');

const EXACT_PLACEHOLDER_SECRETS = new Set([
  'postgres',
  'password',
  'passwd',
  'secret',
  'admin',
  'root',
  'minioadmin',
  'changeme',
  'change-me',
  'change_me',
  'default',
  'example',
  'sample',
  'placeholder',
  'dummy',
  'test',
  'testing',
  'local',
  'localhost',
  'development',
  'dev',
  'dev-secret',
  'local-dev',
  'insecure',
  'todo',
  'fixme',
  'replace-me',
  'replace_me',
  'your-secret-here',
  'your_secret_here',
  'akiaiosfodnn7example',
  'wjalrxutnfemi/k7mdeng/bpxrficyexamplekey',
  'ci_migrator_password',
  'e2e-mock-secret',
]);

const FORBIDDEN_SECRET_WORDS = new Set([
  'changeme',
  'placeholder',
  'example',
  'sample',
  'dummy',
  'replaceme',
  'todo',
  'fixme',
  'insecure',
  'mock',
  'fake',
  'notasecret',
  'supersecret',
  'mysecret',
  'devsecret',
  'localsecret',
  'testsecret',
  'minioadmin',
  'password',
  'passwd',
  'qwerty',
  'letmein',
  'welcome',
]);

const DISALLOWED_SECRET_PREFIX_RE =
  /^(?:dev|local|test|ci|e2e|demo|sample|example|mock|fake|dummy|change[-_]?me|replace|your)[-_]/i;

const DISALLOWED_SECRET_SUBSTRINGS = [
  'changeme',
  'change-me',
  'change_me',
  'replace-me',
  'replace_me',
  'replace-with',
  'replace_with',
  'placeholder',
  'minioadmin',
  'examplekey',
  'your-secret',
  'your_secret',
  'not-a-secret',
  'not_a_secret',
  'dev-secret',
  'dev_secret',
  'local-dev',
  'local_dev',
  'test-secret',
  'test_secret',
  'mock-secret',
  'mock_secret',
  'e2e-mock',
  'ci_migrator',
];

/**
 * Resolves runtime environment fail-closed: only explicit `'development'` or `'test'`
 * opt out of production mode. Unset, empty, `'production'`, and unknown values are
 * treated as `'production'`.
 */
export function resolveRuntimeEnvironment(
  env: NodeJS.ProcessEnv = process.env
): RuntimeEnvironment {
  const raw = env.NODE_ENV?.trim().toLowerCase() ?? '';
  if (raw === 'development') return 'development';
  if (raw === 'test') return 'test';
  return 'production';
}

/**
 * Resolves effective startup strictness: non-loopback binds (`OLTP_ALLOW_NON_LOOPBACK=true`)
 * are always enforced at production strictness regardless of `NODE_ENV`.
 */
export function resolveEffectiveStartupEnvironment(
  env: NodeJS.ProcessEnv = process.env
): RuntimeEnvironment {
  const allowNonLoopback = env.OLTP_ALLOW_NON_LOOPBACK?.trim().toLowerCase() ?? '';
  if (TRUE_TOKENS.has(allowNonLoopback)) {
    return 'production';
  }
  return resolveRuntimeEnvironment(env);
}

export function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase();
  if (
    lower === 'localhost' ||
    lower === '127.0.0.1' ||
    lower === '::1' ||
    lower === '[::1]' ||
    lower.endsWith('.localhost')
  ) {
    return true;
  }
  if (lower.startsWith('127.')) {
    const parts = lower.split('.');
    if (
      parts.length === 4 &&
      parts.every((p) => /^[0-9]{1,3}$/.test(p) && Number(p) <= 255)
    ) {
      return true;
    }
  }
  return false;
}

function hasRepeatingShortPattern(value: string): boolean {
  const maxUnit = Math.min(8, Math.floor(value.length / 2));
  for (let unitLen = 1; unitLen <= maxUnit; unitLen += 1) {
    const unit = value.slice(0, unitLen);
    if (value === unit.repeat(Math.ceil(value.length / unitLen)).slice(0, value.length)) {
      return true;
    }
  }
  return false;
}

function hasSequentialAlnumRun(lowerValue: string, minRun = 12): boolean {
  if (lowerValue.length < minRun) return false;
  for (let i = 0; i <= lowerValue.length - minRun; i += 1) {
    const slice = lowerValue.slice(i, i + minRun);
    if (SEQUENTIAL_ALNUM.includes(slice) || SEQUENTIAL_ALNUM_REV.includes(slice)) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether a secret violates production strength or placeholder policies.
 * Returns `null` when acceptable, or a static reason string that NEVER includes
 * the secret value or any substring of it.
 */
export function checkProductionSecretWeakness(
  value: string,
  spec: SecretValidationSpec
): string | null {
  if (typeof value !== 'string' || value.trim().length === 0 || CONTROL_CHARS_RE.test(value)) {
    return 'missing or contains control characters';
  }
  const kind = spec.kind ?? 'credential';
  const trimmed = value.trim();
  if (spec.minChars !== undefined && trimmed.length < spec.minChars) {
    return `too short (minimum ${spec.minChars} characters)`;
  }
  const byteLen = Buffer.byteLength(trimmed, 'utf8');
  if (byteLen < spec.minBytes) {
    return `too short (minimum ${spec.minBytes} bytes)`;
  }

  const lower = trimmed.toLowerCase();
  if (EXACT_PLACEHOLDER_SECRETS.has(lower)) {
    return 'matches disallowed local/dev/sample placeholder value';
  }
  if (DISALLOWED_SECRET_PREFIX_RE.test(lower)) {
    return 'matches disallowed local/dev/sample placeholder value';
  }
  if (DISALLOWED_SECRET_SUBSTRINGS.some((marker) => lower.includes(marker))) {
    return 'matches disallowed local/dev/sample placeholder value';
  }
  const tokens = lower.split(/[^a-z0-9]+/).filter((t) => t.length > 0);
  if (tokens.some((t) => FORBIDDEN_SECRET_WORDS.has(t))) {
    return 'matches disallowed local/dev/sample placeholder value';
  }

  if (kind !== 'access_key_id') {
    if (hasRepeatingShortPattern(trimmed)) {
      return 'insufficient entropy (repeating pattern)';
    }
    const distinctChars = new Set(trimmed).size;
    if (distinctChars < 8) {
      return 'insufficient entropy (too few distinct characters)';
    }
    if (hasSequentialAlnumRun(lower)) {
      return 'insufficient entropy (sequential pattern)';
    }
  }

  return null;
}

export function assertStrongProductionSecret(
  value: string | undefined,
  spec: SecretValidationSpec
): void {
  if (!value || value.trim().length === 0) {
    throw new StartupConfigurationError(
      `Refusing startup: ${spec.settingName} is required in production`,
      [spec.settingName]
    );
  }
  const reason = checkProductionSecretWeakness(value, spec);
  if (reason) {
    throw new StartupConfigurationError(
      `Refusing startup: ${spec.settingName} failed production secret policy (${reason})`,
      [spec.settingName]
    );
  }
}

export function assertOidcTestIdpAllowed(
  runtimeEnv: RuntimeEnvironment,
  settingName: string
): void {
  if (runtimeEnv !== 'test') {
    throw new StartupConfigurationError(
      `Refusing startup: ${settingName} is restricted to integration test environment (NODE_ENV=test)`,
      [settingName]
    );
  }
}

function isDevSettingViolated(
  spec: DevOnlySettingSpec,
  env: NodeJS.ProcessEnv,
  effectiveEnv: RuntimeEnvironment
): boolean {
  if (effectiveEnv !== 'production' && spec.allowedIn.includes(effectiveEnv)) {
    return false;
  }
  const raw = env[spec.envVar]?.trim() ?? '';
  if (!raw) return false;
  const lower = raw.toLowerCase();
  if (spec.kind === 'boolean_enable') {
    return !FALSE_TOKENS.has(lower);
  }
  if (spec.kind === 'boolean_disable') {
    return !TRUE_TOKENS.has(lower);
  }
  if (spec.envVar === 'OLTP_MCP_SYNTHETIC_TENANT_IDS') {
    return raw.split(',').some((part) => part.trim().length > 0);
  }
  return true;
}

function isInsecureOrLoopbackOidcUrl(rawUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  return parsed.protocol === 'http:' || isLoopbackHostname(parsed.hostname);
}

/**
 * Shared detection of whether an external AI provider is configured via env vars.
 * Keeps `createAiModelRuntimeFromEnv` and `validateStartupEnvironment` in lockstep
 * so setting `AI_EXTERNAL_ZERO_DATA_RETENTION=false` alone does not trigger a false
 * missing-key error.
 */
export function hasExternalAiProviderConfig(
  env: NodeJS.ProcessEnv = process.env
): boolean {
  return Boolean(
    env.AI_EXTERNAL_LLM_BASE_URL?.trim() ||
      env.AI_EXTERNAL_LLM_MODEL?.trim() ||
      env.AI_EXTERNAL_LLM_REGION?.trim() ||
      env.AI_EXTERNAL_LLM_CONTRACT_ID?.trim()
  );
}

/**
 * Validates all dev-only flags, mock/test IdP restrictions, and production secrets
 * across `env`. Throws a single `StartupConfigurationError` naming every offending
 * setting without ever printing secret values.
 */
export function validateStartupEnvironment(
  env: NodeJS.ProcessEnv = process.env
): { runtimeEnv: RuntimeEnvironment; effectiveEnv: RuntimeEnvironment } {
  const runtimeEnv = resolveRuntimeEnvironment(env);
  const effectiveEnv = resolveEffectiveStartupEnvironment(env);
  const offending: string[] = [];
  const details: string[] = [];

  const addViolation = (settingName: string, reason: string): void => {
    offending.push(settingName);
    details.push(`${settingName}: ${reason}`);
  };

  // 1. Check all cataloged dev/test-only settings.
  for (const spec of DEV_ONLY_SETTINGS_CATALOG) {
    if (isDevSettingViolated(spec, env, effectiveEnv)) {
      addViolation(spec.envVar, `dev/test-only setting is disallowed in ${effectiveEnv} (${spec.summary})`);
    }
  }

  // 2. Restrict mock / loopback HTTP OIDC IdP strictly to integration test environment (`NODE_ENV=test`).
  const oidcProvidersRaw = env.OIDC_PROVIDERS_JSON?.trim();
  if (oidcProvidersRaw) {
    let parsedProviders: unknown;
    try {
      parsedProviders = JSON.parse(oidcProvidersRaw);
    } catch {
      addViolation('OIDC_PROVIDERS_JSON', 'must be valid JSON');
      parsedProviders = null;
    }
    if (parsedProviders !== null) {
      if (!Array.isArray(parsedProviders)) {
        addViolation('OIDC_PROVIDERS_JSON', 'must be a JSON array');
      } else {
        for (let idx = 0; idx < parsedProviders.length; idx += 1) {
          const entry = parsedProviders[idx];
          if (!entry || typeof entry !== 'object') {
            addViolation(`OIDC_PROVIDERS_JSON[${idx}]`, 'must be an object');
            continue;
          }
          const provider = entry as Record<string, unknown>;
          const label =
            typeof provider.id === 'string' && provider.id.trim().length > 0
              ? provider.id.trim()
              : String(idx);
          const prefix = `OIDC_PROVIDERS_JSON[${label}]`;
          if (provider.allowLoopbackHttp === true && runtimeEnv !== 'test') {
            addViolation(
              `${prefix}.allowLoopbackHttp`,
              'restricted to integration test environment (NODE_ENV=test)'
            );
          }
          for (const urlField of ['issuer', 'jwksUri', 'authorizationEndpoint', 'tokenEndpoint'] as const) {
            const urlVal = provider[urlField];
            if (typeof urlVal === 'string' && urlVal.trim().length > 0) {
              if (runtimeEnv !== 'test' && isInsecureOrLoopbackOidcUrl(urlVal.trim())) {
                addViolation(
                  `${prefix}.${urlField}`,
                  'loopback/HTTP test IdP URL is restricted to integration test environment (NODE_ENV=test)'
                );
              }
            }
          }
          if (effectiveEnv === 'production' && typeof provider.clientSecret === 'string' && provider.clientSecret.length > 0) {
            const weakness = checkProductionSecretWeakness(provider.clientSecret, {
              settingName: `${prefix}.clientSecret`,
              minBytes: 16,
              kind: 'credential',
            });
            if (weakness) {
              addViolation(`${prefix}.clientSecret`, weakness);
            }
          }
        }
      }
    }
  }

  const oktaIssuer = env.OKTA_ISSUER?.trim();
  if (oktaIssuer && runtimeEnv !== 'test' && isInsecureOrLoopbackOidcUrl(oktaIssuer)) {
    addViolation(
      'OKTA_ISSUER',
      'loopback/HTTP test IdP URL is restricted to integration test environment (NODE_ENV=test)'
    );
  }

  // 3. Enforce strong, non-placeholder secrets across ALL secrets in production.
  if (effectiveEnv === 'production') {
    const checkOptionalOrRequired = (
      settingName: string,
      value: string | undefined,
      required: boolean,
      minBytes: number,
      kind: 'signing_or_token' | 'credential' | 'access_key_id',
      minChars?: number
    ): void => {
      if (!value || value.trim().length === 0) {
        if (required) {
          addViolation(settingName, 'is required in production');
        }
        return;
      }
      const weakness = checkProductionSecretWeakness(value, {
        settingName,
        minBytes,
        ...(minChars !== undefined ? { minChars } : {}),
        kind,
      });
      if (weakness) {
        addViolation(settingName, weakness);
      }
    };

    // Database password in OLTP_DATABASE_URL
    const dbUrlRaw = env.OLTP_DATABASE_URL?.trim();
    if (dbUrlRaw) {
      let parsedDbUrl: URL | null = null;
      try {
        parsedDbUrl = new URL(dbUrlRaw);
      } catch {
        addViolation('OLTP_DATABASE_URL', 'must be a valid URL');
      }
      if (parsedDbUrl) {
        let decodedPassword = '';
        let decodeFailed = false;
        try {
          decodedPassword = decodeURIComponent(parsedDbUrl.password);
        } catch {
          decodeFailed = true;
        }
        if (decodeFailed) {
          addViolation('OLTP_DATABASE_URL (password)', 'contains invalid URL encoding');
        } else {
          checkOptionalOrRequired('OLTP_DATABASE_URL (password)', decodedPassword, true, 16, 'credential');
        }
      }
    }

    // Cursor signing secret (require both 32 UTF-8 bytes and 32 JS string units to match cursor signer)
    checkOptionalOrRequired(
      'OLTP_CURSOR_SIGNING_SECRET',
      env.OLTP_CURSOR_SIGNING_SECRET,
      true,
      MIN_CURSOR_SIGNING_SECRET_LENGTH,
      'signing_or_token',
      MIN_CURSOR_SIGNING_SECRET_LENGTH
    );

    // OIDC state cookie key & enterprise IdP client secrets
    const hasOidcConfig = Boolean(
      env.OIDC_STATE_COOKIE_KEY?.trim() ||
        env.APP_ORIGIN?.trim() ||
        env.OIDC_PROVIDERS_JSON?.trim() ||
        env.OKTA_ISSUER?.trim() ||
        env.ENTRA_TENANT_ID?.trim()
    );
    checkOptionalOrRequired(
      'OIDC_STATE_COOKIE_KEY',
      env.OIDC_STATE_COOKIE_KEY,
      hasOidcConfig,
      32,
      'signing_or_token'
    );
    checkOptionalOrRequired('OKTA_CLIENT_SECRET', env.OKTA_CLIENT_SECRET, false, 16, 'credential');
    checkOptionalOrRequired('ENTRA_CLIENT_SECRET', env.ENTRA_CLIENT_SECRET, false, 16, 'credential');

    // Object storage (S3 / R2)
    const objectStoreBackend = env.OLTP_OBJECT_STORE_BACKEND?.trim().toLowerCase() ?? '';
    const hasS3Config =
      objectStoreBackend === 's3' ||
      Boolean(
        env.S3_SECRET_ACCESS_KEY ||
          env.S3_ACCESS_KEY_ID?.trim() ||
          env.S3_ENDPOINT?.trim() ||
          env.S3_BUCKET?.trim()
      );
    checkOptionalOrRequired('S3_SECRET_ACCESS_KEY', env.S3_SECRET_ACCESS_KEY, hasS3Config, 16, 'credential');
    checkOptionalOrRequired('S3_ACCESS_KEY_ID', env.S3_ACCESS_KEY_ID, hasS3Config, 8, 'access_key_id');

    // Data plane ticket & internal token
    const hasDataPlaneConfig = Boolean(
      env.DATA_PLANE_GATEWAY_URL?.trim() ||
        env.DATA_PLANE_TICKET_SECRET ||
        env.DATA_PLANE_INTERNAL_TOKEN
    );
    checkOptionalOrRequired(
      'DATA_PLANE_TICKET_SECRET',
      env.DATA_PLANE_TICKET_SECRET,
      hasDataPlaneConfig,
      32,
      'signing_or_token'
    );
    checkOptionalOrRequired(
      'DATA_PLANE_INTERNAL_TOKEN',
      env.DATA_PLANE_INTERNAL_TOKEN,
      hasDataPlaneConfig,
      32,
      'signing_or_token'
    );

    // Rust Content Engine internal token
    const hasContentEngineConfig = Boolean(
      env.CONTENT_ENGINE_BASE_URL?.trim() || env.CONTENT_ENGINE_INTERNAL_TOKEN
    );
    checkOptionalOrRequired(
      'CONTENT_ENGINE_INTERNAL_TOKEN',
      env.CONTENT_ENGINE_INTERNAL_TOKEN,
      hasContentEngineConfig,
      32,
      'signing_or_token'
    );

    // Retraced publisher token
    const hasRetracedConfig = Boolean(
      env.RETRACED_BASE_URL?.trim() ||
        env.RETRACED_PROJECT_ID?.trim() ||
        env.RETRACED_PUBLISHER_TOKEN?.trim()
    );
    checkOptionalOrRequired(
      'RETRACED_PUBLISHER_TOKEN',
      env.RETRACED_PUBLISHER_TOKEN,
      hasRetracedConfig,
      16,
      'credential'
    );

    // AI provider API keys
    checkOptionalOrRequired('AI_LOCAL_LLM_API_KEY', env.AI_LOCAL_LLM_API_KEY, false, 16, 'credential');
    const hasExternalAiConfig = hasExternalAiProviderConfig(env);
    checkOptionalOrRequired(
      'AI_EXTERNAL_LLM_API_KEY',
      env.AI_EXTERNAL_LLM_API_KEY,
      hasExternalAiConfig,
      16,
      'credential'
    );

    // MCP API token (strip fls_ prefix before strength evaluation)
    const mcpTokenRaw = env.OLTP_MCP_API_TOKEN?.trim();
    if (mcpTokenRaw) {
      const mcpTokenBody = mcpTokenRaw.startsWith('fls_') ? mcpTokenRaw.slice(4) : mcpTokenRaw;
      checkOptionalOrRequired('OLTP_MCP_API_TOKEN', mcpTokenBody, true, 16, 'credential');
    }
  }

  if (offending.length > 0) {
    throw new StartupConfigurationError(
      `Refusing startup due to ${offending.length} invalid setting(s) in ${effectiveEnv}: ${details.join('; ')}`,
      offending
    );
  }

  return { runtimeEnv, effectiveEnv };
}
