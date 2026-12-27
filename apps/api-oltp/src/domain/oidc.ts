import crypto, { type webcrypto } from 'node:crypto';
import type { UserRole } from './capabilities.js';
import {
  isLoopbackHostname,
  resolveRuntimeEnvironment,
} from '../security/startup-guards.js';

export const SESSION_COOKIE = '__Host-files_session';
export const LOCAL_DEV_SESSION_COOKIE = 'files_session_local';
export const OIDC_STATE_COOKIE = '__Host-files_oidc';
export const LOCAL_DEV_OIDC_STATE_COOKIE = 'files_oidc_local';
export const OIDC_STATE_TTL_MS = 10 * 60 * 1000;
export const DEFAULT_SESSION_TTL_SECONDS = 8 * 60 * 60;

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const CLOCK_SKEW_SEC = 60;
const MEMORY_CACHE_TTL_MS = 15 * 60 * 1000;
const REFRESH_COOLDOWN_MS = 30 * 1000;
const MAX_IDP_RESPONSE_BYTES = 128 * 1024;
const MAX_IDP_TIMEOUT_MS = 10_000;

export type OidcProviderKind = 'okta' | 'entra_id' | 'generic';

export interface OidcProviderConfig {
  id: string;
  provider: OidcProviderKind;
  issuer: string;
  audience: string;
  clientSecret?: string;
  jwksUri?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  expectedEntraTenantId?: string;
  tenantId?: string;
  allowedTenantIds?: string[];
  sysAdminGroups?: string[];
  secAdminGroups?: string[];
  allowLoopbackHttp?: boolean;
}

export interface OidcConfig {
  providers: OidcProviderConfig[];
  stateCookieKey: string;
  appOrigin: string;
  sessionTtlSeconds?: number;
  defaultTenantId?: string;
  allowInsecureLocalCookies?: boolean;
  fetch?: typeof globalThis.fetch;
}

export interface OidcStatePayload {
  state: string;
  nonce: string;
  codeVerifier: string;
  providerId: string;
  tenantId: string;
  returnTo: string;
  exp: number;
}

export interface NormalizedOidcClaims {
  provider: OidcProviderKind;
  providerId: string;
  issuer: string;
  externalIdpId: string;
  email: string;
  emailVerified: boolean;
  displayName: string;
  department: string | null;
  resolvedRole: UserRole | null;
}

export interface OidcDiscoveryDocument {
  issuer?: string;
  jwks_uri?: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  end_session_endpoint?: string;
}

export class OidcConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OidcConfigurationError';
  }
}

export class OidcVerificationError extends Error {
  constructor(
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'OidcVerificationError';
  }
}

// ---------------------------------------------------------------------------
// Crypto & Cookie helpers (Node Web Crypto API, zero external dependencies)
// ---------------------------------------------------------------------------

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function bytesToBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

export function base64UrlToBytes(b64url: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(b64url)) {
    throw new OidcVerificationError('MALFORMED_JWT', 'Invalid base64url segment');
  }
  const buf = Buffer.from(b64url, 'base64url');
  const out = new ArrayBuffer(buf.byteLength);
  new Uint8Array(out).set(buf);
  return new Uint8Array(out);
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.webcrypto.subtle.digest('SHA-256', textEncoder.encode(input));
  return Buffer.from(digest).toString('hex');
}

export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.webcrypto.subtle.digest('SHA-256', textEncoder.encode(input));
  return bytesToBase64Url(new Uint8Array(digest));
}

export function generateRandomToken(byteLength = 32): string {
  return bytesToBase64Url(crypto.randomBytes(byteLength));
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Still run a fixed-length compare against itself to reduce timing leakage.
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

async function deriveAesGcmKey(
  secret: string,
  usages: Array<'encrypt' | 'decrypt'>
): Promise<webcrypto.CryptoKey> {
  const keyMaterial = await crypto.webcrypto.subtle.digest('SHA-256', textEncoder.encode(secret));
  return crypto.webcrypto.subtle.importKey('raw', keyMaterial, { name: 'AES-GCM' }, false, usages);
}

export async function encryptCookiePayload(secret: string, payload: unknown): Promise<string> {
  if (secret.length < 16) {
    throw new OidcConfigurationError('OIDC state cookie key must be at least 16 characters');
  }
  const key = await deriveAesGcmKey(secret, ['encrypt']);
  const iv = crypto.randomBytes(12);
  const plaintext = textEncoder.encode(JSON.stringify(payload));
  const ciphertext = new Uint8Array(
    await crypto.webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext)
  );
  return `v1.${bytesToBase64Url(iv)}.${bytesToBase64Url(ciphertext)}`;
}

export async function decryptCookiePayload<T>(
  secret: string,
  sealed: string
): Promise<T | null> {
  const parts = sealed.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1' || secret.length < 16) {
    return null;
  }
  try {
    const iv = base64UrlToBytes(parts[1]);
    const ciphertext = base64UrlToBytes(parts[2]);
    if (iv.length !== 12) return null;
    const key = await deriveAesGcmKey(secret, ['decrypt']);
    const plaintext = await crypto.webcrypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      ciphertext
    );
    return JSON.parse(textDecoder.decode(plaintext)) as T;
  } catch {
    return null;
  }
}

export function shouldUseSecureHostCookie(
  requestUrl: string,
  allowInsecureLocalCookies = false
): boolean {
  if (!allowInsecureLocalCookies) {
    return true;
  }
  try {
    const parsed = new URL(requestUrl);
    if (parsed.protocol === 'https:') return true;
    return !LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return true;
  }
}

export function getSessionCookieName(
  requestUrl: string,
  allowInsecureLocalCookies = false
): string {
  return shouldUseSecureHostCookie(requestUrl, allowInsecureLocalCookies)
    ? SESSION_COOKIE
    : LOCAL_DEV_SESSION_COOKIE;
}

export function getOidcStateCookieName(
  requestUrl: string,
  allowInsecureLocalCookies = false
): string {
  return shouldUseSecureHostCookie(requestUrl, allowInsecureLocalCookies)
    ? OIDC_STATE_COOKIE
    : LOCAL_DEV_OIDC_STATE_COOKIE;
}

export function sanitizeReturnTo(raw: string | undefined | null): string {
  if (!raw || typeof raw !== 'string') return '/workspace';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/')) return '/workspace';
  if (trimmed.startsWith('//') || trimmed.includes('\\') || CONTROL_CHARS_RE.test(trimmed)) {
    return '/workspace';
  }
  try {
    const resolved = new URL(trimmed, 'https://files.invalid');
    if (resolved.origin !== 'https://files.invalid') return '/workspace';
    if (!resolved.pathname.startsWith('/') || resolved.pathname.startsWith('//')) {
      return '/workspace';
    }
    return `${resolved.pathname}${resolved.search}${resolved.hash}`;
  } catch {
    return '/workspace';
  }
}

export function isSsoEmailDomainAllowed(
  email: string,
  allowedDomains: readonly string[]
): boolean {
  if (allowedDomains.length === 0) return false;
  const atIdx = email.lastIndexOf('@');
  if (atIdx <= 0 || atIdx === email.length - 1) return false;
  const domain = email.slice(atIdx + 1).trim().toLowerCase();
  return allowedDomains.some((raw) => raw.trim().toLowerCase().replace(/^@/, '') === domain);
}

/**
 * Enforce strict binding between an OIDC provider and the requested tenant (`C-1`).
 * Fail-closed: if neither `tenantId`, `allowedTenantIds`, nor `defaultTenantId` binds the provider,
 * deny access instead of allowing arbitrary cross-tenant JIT login.
 */
export function isOidcProviderAllowedForTenant(
  provider: OidcProviderConfig,
  tenantId: string,
  defaultTenantId?: string
): boolean {
  const target = tenantId.trim();
  if (!target) return false;
  if (provider.tenantId && provider.tenantId.trim().length > 0) {
    return provider.tenantId.trim() === target;
  }
  if (provider.allowedTenantIds && provider.allowedTenantIds.length > 0) {
    return provider.allowedTenantIds.map((t) => t.trim()).includes(target);
  }
  if (defaultTenantId && defaultTenantId.trim().length > 0) {
    return defaultTenantId.trim() === target;
  }
  return false;
}

export function isOriginAllowed(
  expectedOrigin: string | undefined,
  actualOrigin: string | undefined,
  allowLoopbackAliases = false
): boolean {
  if (!expectedOrigin) return false;
  if (!actualOrigin) return false;
  if (actualOrigin === expectedOrigin) return true;
  if (allowLoopbackAliases) {
    try {
      const exp = new URL(expectedOrigin);
      const act = new URL(actualOrigin);
      if (
        LOOPBACK_HOSTS.has(exp.hostname.toLowerCase()) &&
        LOOPBACK_HOSTS.has(act.hostname.toLowerCase()) &&
        exp.protocol === act.protocol &&
        exp.port === act.port
      ) {
        return true;
      }
    } catch {
      return false;
    }
  }
  return false;
}

export function verifyCsrfOrigin(input: {
  method: string;
  origin: string | undefined;
  expectedOrigin: string | undefined;
  allowLoopbackAliases?: boolean;
  requireOriginHeader?: boolean;
}): { ok: true } | { ok: false; status: 403 | 500; code: string; error: string } {
  if (!UNSAFE_METHODS.has(input.method.toUpperCase())) {
    return { ok: true };
  }
  if (!input.expectedOrigin) {
    return {
      ok: false,
      status: 500,
      code: 'APP_ORIGIN_UNCONFIGURED',
      error: 'APP_ORIGIN is not configured for CSRF verification',
    };
  }
  if (input.origin === undefined) {
    if (input.requireOriginHeader !== false) {
      return {
        ok: false,
        status: 403,
        code: 'CSRF_ORIGIN_REQUIRED',
        error: 'Origin header is required for state-changing session requests',
      };
    }
    return { ok: true };
  }
  if (!isOriginAllowed(input.expectedOrigin, input.origin, input.allowLoopbackAliases)) {
    return {
      ok: false,
      status: 403,
      code: 'CSRF_ORIGIN_INVALID',
      error: 'Invalid request origin',
    };
  }
  return { ok: true };
}

export function parseCookieValue(cookieHeader: string | undefined, name: string): string | undefined {
  if (!cookieHeader) return undefined;
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) {
      const value = part.slice(idx + 1).trim();
      if (!value) return undefined;
      try {
        return decodeURIComponent(value);
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Provider URL validation & OIDC Discovery / JWKS / ID Token Verification
// ---------------------------------------------------------------------------

function validateEndpointUrl(
  rawUrl: string,
  label: string,
  allowLoopbackHttp = false
): string {
  if (!rawUrl || CONTROL_CHARS_RE.test(rawUrl)) {
    throw new OidcConfigurationError(`Invalid ${label}: empty or contains control characters`);
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new OidcConfigurationError(`Invalid ${label}: malformed URL`);
  }
  if (parsed.username || parsed.password) {
    throw new OidcConfigurationError(`Invalid ${label}: embedded credentials are forbidden`);
  }
  if (parsed.protocol === 'https:') {
    return parsed.toString().replace(/\/$/, '');
  }
  if (
    parsed.protocol === 'http:' &&
    allowLoopbackHttp &&
    LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())
  ) {
    return parsed.toString().replace(/\/$/, '');
  }
  throw new OidcConfigurationError(
    `Invalid ${label}: HTTPS is required (loopback HTTP allowed only with allowLoopbackHttp=true)`
  );
}

export function validateOidcConfig(
  config: OidcConfig,
  env: NodeJS.ProcessEnv = process.env
): OidcConfig {
  const runtimeEnv = resolveRuntimeEnvironment(env);
  if (!config.stateCookieKey || config.stateCookieKey.length < 32) {
    throw new OidcConfigurationError('OIDC stateCookieKey must be at least 32 characters');
  }
  if (config.allowInsecureLocalCookies && runtimeEnv === 'production') {
    throw new OidcConfigurationError('OIDC_ALLOW_INSECURE_LOCAL_COOKIES is forbidden in production');
  }
  const appOriginParsed = new URL(
    validateEndpointUrl(config.appOrigin, 'appOrigin', config.allowInsecureLocalCookies)
  );
  const normalizedOrigin = appOriginParsed.origin;
  const seenIds = new Set<string>();
  const normalizedProviders: OidcProviderConfig[] = config.providers.map((p) => {
    const id = p.id.trim();
    if (!id || seenIds.has(id)) {
      throw new OidcConfigurationError(`Duplicate or empty OIDC provider id: ${id}`);
    }
    seenIds.add(id);
    if (!p.audience || !p.audience.trim()) {
      throw new OidcConfigurationError(`OIDC provider ${id} requires non-empty audience/clientId`);
    }
    if (p.allowLoopbackHttp && runtimeEnv !== 'test') {
      throw new OidcConfigurationError(
        `OIDC provider(${id}).allowLoopbackHttp is only permitted in integration test environment (NODE_ENV=test)`
      );
    }
    const assertNotTestIdpOutsideTest = (normalizedUrl: string, field: string): string => {
      if (runtimeEnv !== 'test') {
        const parsed = new URL(normalizedUrl);
        if (isLoopbackHostname(parsed.hostname)) {
          throw new OidcConfigurationError(
            `OIDC provider(${id}).${field} loopback test IdP URL is only permitted in integration test environment (NODE_ENV=test)`
          );
        }
      }
      return normalizedUrl;
    };
    return {
      ...p,
      id,
      issuer: assertNotTestIdpOutsideTest(
        validateEndpointUrl(p.issuer, `provider(${id}).issuer`, p.allowLoopbackHttp),
        'issuer'
      ),
      audience: p.audience.trim(),
      ...(p.jwksUri
        ? {
            jwksUri: assertNotTestIdpOutsideTest(
              validateEndpointUrl(
                p.jwksUri,
                `provider(${id}).jwksUri`,
                p.allowLoopbackHttp
              ),
              'jwksUri'
            ),
          }
        : {}),
      ...(p.authorizationEndpoint
        ? {
            authorizationEndpoint: assertNotTestIdpOutsideTest(
              validateEndpointUrl(
                p.authorizationEndpoint,
                `provider(${id}).authorizationEndpoint`,
                p.allowLoopbackHttp
              ),
              'authorizationEndpoint'
            ),
          }
        : {}),
      ...(p.tokenEndpoint
        ? {
            tokenEndpoint: assertNotTestIdpOutsideTest(
              validateEndpointUrl(
                p.tokenEndpoint,
                `provider(${id}).tokenEndpoint`,
                p.allowLoopbackHttp
              ),
              'tokenEndpoint'
            ),
          }
        : {}),
    };
  });

  const sessionTtlSeconds = Math.min(
    Math.max(Math.floor(config.sessionTtlSeconds ?? DEFAULT_SESSION_TTL_SECONDS), 300),
    7 * 24 * 60 * 60
  );

  return {
    ...config,
    appOrigin: normalizedOrigin,
    providers: normalizedProviders,
    sessionTtlSeconds,
  };
}

export function createOidcConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env
): OidcConfig | undefined {
  const stateCookieKey = env.OIDC_STATE_COOKIE_KEY?.trim();
  const appOrigin = env.APP_ORIGIN?.trim();
  if (!stateCookieKey && !appOrigin && !env.OIDC_PROVIDERS_JSON && !env.OKTA_ISSUER && !env.ENTRA_TENANT_ID) {
    return undefined;
  }
  if (!stateCookieKey || !appOrigin) {
    throw new OidcConfigurationError(
      'OIDC_STATE_COOKIE_KEY and APP_ORIGIN are required when OIDC is configured'
    );
  }

  const runtimeEnv = resolveRuntimeEnvironment(env);
  const allowInsecureLocalCookies = env.OIDC_ALLOW_INSECURE_LOCAL_COOKIES === 'true';
  const providers: OidcProviderConfig[] = [];

  if (env.OIDC_PROVIDERS_JSON?.trim()) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(env.OIDC_PROVIDERS_JSON) as unknown;
    } catch {
      throw new OidcConfigurationError('OIDC_PROVIDERS_JSON must be valid JSON');
    }
    if (!Array.isArray(parsed)) {
      throw new OidcConfigurationError('OIDC_PROVIDERS_JSON must be a JSON array');
    }
    for (const item of parsed) {
      if (!item || typeof item !== 'object') {
        throw new OidcConfigurationError('Invalid entry in OIDC_PROVIDERS_JSON');
      }
      providers.push(item as OidcProviderConfig);
    }
  }

  const defaultTenantId = env.DEFAULT_TENANT_ID?.trim() || undefined;
  if (env.OKTA_ISSUER?.trim() && env.OKTA_CLIENT_ID?.trim()) {
    providers.push({
      id: 'okta',
      provider: 'okta',
      issuer: env.OKTA_ISSUER.trim(),
      audience: env.OKTA_CLIENT_ID.trim(),
      clientSecret: env.OKTA_CLIENT_SECRET?.trim() || undefined,
      tenantId: env.OKTA_TENANT_ID?.trim() || defaultTenantId,
      sysAdminGroups: env.OKTA_SYS_ADMIN_GROUPS?.split(',').map((s) => s.trim()).filter(Boolean),
      secAdminGroups: env.OKTA_SEC_ADMIN_GROUPS?.split(',').map((s) => s.trim()).filter(Boolean),
      allowLoopbackHttp: runtimeEnv === 'test' && allowInsecureLocalCookies,
    });
  }

  if (env.ENTRA_TENANT_ID?.trim() && env.ENTRA_CLIENT_ID?.trim()) {
    const tenant = env.ENTRA_TENANT_ID.trim();
    providers.push({
      id: 'entra_id',
      provider: 'entra_id',
      issuer: `https://login.microsoftonline.com/${tenant}/v2.0`,
      audience: env.ENTRA_CLIENT_ID.trim(),
      clientSecret: env.ENTRA_CLIENT_SECRET?.trim() || undefined,
      jwksUri: `https://login.microsoftonline.com/${tenant}/discovery/v2.0/keys`,
      expectedEntraTenantId: tenant,
      tenantId: env.ENTRA_FILES_TENANT_ID?.trim() || defaultTenantId,
      sysAdminGroups: env.ENTRA_SYS_ADMIN_GROUPS?.split(',').map((s) => s.trim()).filter(Boolean),
      secAdminGroups: env.ENTRA_SEC_ADMIN_GROUPS?.split(',').map((s) => s.trim()).filter(Boolean),
    });
  }

  const ttlRaw = env.OIDC_SESSION_TTL_SECONDS ? Number(env.OIDC_SESSION_TTL_SECONDS) : undefined;
  return validateOidcConfig(
    {
      providers,
      stateCookieKey,
      appOrigin,
      sessionTtlSeconds: Number.isFinite(ttlRaw) ? ttlRaw : undefined,
      defaultTenantId,
      allowInsecureLocalCookies,
    },
    env
  );
}

interface JwtHeader {
  alg: string;
  kid?: string;
  typ?: string;
}

interface JwtPayload {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  azp?: string;
  exp?: number;
  nbf?: number;
  nonce?: string;
  oid?: string;
  tid?: string;
  email?: string;
  email_verified?: boolean;
  xms_edov?: string | number | boolean;
  preferred_username?: string;
  upn?: string;
  name?: string;
  given_name?: string;
  family_name?: string;
  department?: string;
  groups?: string[];
  roles?: string[];
  _claim_names?: Record<string, string>;
}

interface JwkKey extends webcrypto.JsonWebKey {
  kid?: string;
  use?: string;
  alg?: string;
}

interface CachedCryptoKeyEntry {
  cryptoKey: webcrypto.CryptoKey;
  alg: 'RS256' | 'ES256';
  expiresAtMs: number;
}

interface CachedDiscoveryEntry {
  doc: OidcDiscoveryDocument;
  expiresAtMs: number;
}

const memoryKeyCache = new Map<string, CachedCryptoKeyEntry>();
const discoveryCache = new Map<string, CachedDiscoveryEntry>();
const lastJwksRefreshMap = new Map<string, number>();

export function clearOidcCachesForTests(): void {
  memoryKeyCache.clear();
  discoveryCache.clear();
  lastJwksRefreshMap.clear();
}

async function readBoundedJsonResponse<T>(res: Response, label: string): Promise<T> {
  const reader = res.body?.getReader();
  if (!reader) {
    throw new OidcVerificationError('INVALID_IDP_RESPONSE', `${label} returned empty body`);
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_IDP_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      throw new OidcVerificationError('INVALID_IDP_RESPONSE', `${label} response exceeded size limit`);
    }
    chunks.push(value);
  }
  const combined = Buffer.concat(chunks);
  try {
    return JSON.parse(combined.toString('utf8')) as T;
  } catch {
    throw new OidcVerificationError('INVALID_IDP_RESPONSE', `${label} returned invalid JSON`);
  }
}

export async function fetchBoundedIdpJson<T>(
  url: string,
  init: RequestInit | undefined,
  label: string,
  fetchFn: typeof globalThis.fetch = globalThis.fetch
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), MAX_IDP_TIMEOUT_MS);
  try {
    const res = await fetchFn(url, {
      ...init,
      redirect: 'manual',
      signal: controller.signal,
    });
    if (res.status >= 300 && res.status < 400) {
      throw new OidcVerificationError('IDP_REDIRECT_BLOCKED', `${label} redirected unexpectedly`);
    }
    if (!res.ok) {
      throw new OidcVerificationError('IDP_HTTP_ERROR', `${label} returned HTTP ${res.status}`);
    }
    return await readBoundedJsonResponse<T>(res, label);
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchOidcDiscovery(
  provider: OidcProviderConfig,
  fetchFn: typeof globalThis.fetch = globalThis.fetch,
  bypassCache = false
): Promise<OidcDiscoveryDocument> {
  if (provider.authorizationEndpoint && provider.tokenEndpoint && provider.jwksUri) {
    return {
      issuer: provider.issuer,
      authorization_endpoint: provider.authorizationEndpoint,
      token_endpoint: provider.tokenEndpoint,
      jwks_uri: provider.jwksUri,
    };
  }
  const normalizedIssuer = provider.issuer.replace(/\/$/, '');
  const now = Date.now();
  if (!bypassCache) {
    const hit = discoveryCache.get(normalizedIssuer);
    if (hit && hit.expiresAtMs > now) {
      return hit.doc;
    }
  }
  const discoveryUrl = validateEndpointUrl(
    `${normalizedIssuer}/.well-known/openid-configuration`,
    'discovery URL',
    provider.allowLoopbackHttp
  );
  const doc = await fetchBoundedIdpJson<OidcDiscoveryDocument>(
    discoveryUrl,
    { method: 'GET', headers: { Accept: 'application/json' } },
    'OIDC discovery',
    fetchFn
  );
  if (doc.issuer) {
    const docIssuer = doc.issuer.replace(/\/$/, '');
    if (docIssuer !== normalizedIssuer) {
      throw new OidcVerificationError(
        'UNTRUSTED_DISCOVERY_ISSUER',
        'OIDC discovery issuer does not match configured provider issuer'
      );
    }
  } else {
    throw new OidcVerificationError(
      'MISSING_DISCOVERY_ISSUER',
      'OIDC discovery document missing required issuer claim'
    );
  }
  const validatedDoc: OidcDiscoveryDocument = {
    issuer: normalizedIssuer,
    authorization_endpoint: doc.authorization_endpoint
      ? validateEndpointUrl(doc.authorization_endpoint, 'authorization_endpoint', provider.allowLoopbackHttp)
      : undefined,
    token_endpoint: doc.token_endpoint
      ? validateEndpointUrl(doc.token_endpoint, 'token_endpoint', provider.allowLoopbackHttp)
      : undefined,
    jwks_uri: doc.jwks_uri
      ? validateEndpointUrl(doc.jwks_uri, 'jwks_uri', provider.allowLoopbackHttp)
      : undefined,
    end_session_endpoint: doc.end_session_endpoint,
  };
  discoveryCache.set(normalizedIssuer, {
    doc: validatedDoc,
    expiresAtMs: now + MEMORY_CACHE_TTL_MS,
  });
  return validatedDoc;
}

function decodeJsonSegment<T>(b64url: string, label: string): T {
  try {
    const bytes = base64UrlToBytes(b64url);
    return JSON.parse(textDecoder.decode(bytes)) as T;
  } catch {
    throw new OidcVerificationError('MALFORMED_JWT', `Failed to decode JWT ${label}`);
  }
}

function findMatchingJwk(
  jwks: JwkKey[],
  kid: string,
  alg: 'RS256' | 'ES256'
): JwkKey | undefined {
  return jwks.find(
    (k) =>
      k.kid === kid &&
      (k.use === 'sig' || !k.use) &&
      (!k.alg || k.alg === alg)
  );
}

const jwksDocumentCache = new Map<string, { keys: JwkKey[]; expiresAtMs: number }>();

async function fetchJwksKeys(
  provider: OidcProviderConfig,
  fetchFn: typeof globalThis.fetch,
  bypassCache: boolean
): Promise<JwkKey[]> {
  const normalizedIssuer = provider.issuer.replace(/\/$/, '');
  const now = Date.now();
  if (!bypassCache) {
    const cached = jwksDocumentCache.get(normalizedIssuer);
    if (cached && cached.expiresAtMs > now) {
      return cached.keys;
    }
  }
  let jwksUri = provider.jwksUri;
  if (!jwksUri) {
    const discovery = await fetchOidcDiscovery(provider, fetchFn, bypassCache);
    if (!discovery.jwks_uri) {
      throw new OidcVerificationError('MISSING_JWKS_URI', 'Discovery missing jwks_uri');
    }
    jwksUri = discovery.jwks_uri;
  }
  const jwksDoc = await fetchBoundedIdpJson<{ keys?: unknown }>(
    jwksUri,
    { method: 'GET', headers: { Accept: 'application/json' } },
    'OIDC JWKS',
    fetchFn
  );
  if (!Array.isArray(jwksDoc.keys)) {
    throw new OidcVerificationError('INVALID_JWKS', 'JWKS keys array missing');
  }
  const keys = jwksDoc.keys as JwkKey[];
  jwksDocumentCache.set(normalizedIssuer, {
    keys,
    expiresAtMs: now + MEMORY_CACHE_TTL_MS,
  });
  return keys;
}

async function resolveVerificationKey(
  provider: OidcProviderConfig,
  kid: string,
  alg: 'RS256' | 'ES256',
  fetchFn: typeof globalThis.fetch
): Promise<webcrypto.CryptoKey> {
  const cacheKey = `${provider.issuer}::${kid}::${alg}`;
  const now = Date.now();
  const memHit = memoryKeyCache.get(cacheKey);
  if (memHit && memHit.expiresAtMs > now) {
    return memHit.cryptoKey;
  }

  let jwks = await fetchJwksKeys(provider, fetchFn, false);
  let matchedJwk = findMatchingJwk(jwks, kid, alg);
  if (!matchedJwk) {
    const lastRefresh = lastJwksRefreshMap.get(provider.issuer) ?? 0;
    if (now - lastRefresh > REFRESH_COOLDOWN_MS) {
      lastJwksRefreshMap.set(provider.issuer, now);
      jwks = await fetchJwksKeys(provider, fetchFn, true);
      matchedJwk = findMatchingJwk(jwks, kid, alg);
    }
  }
  if (!matchedJwk) {
    throw new OidcVerificationError('KEY_NOT_FOUND', `Signing key kid=${kid} not found`);
  }

  const cryptoKey = await crypto.webcrypto.subtle.importKey(
    'jwk',
    matchedJwk,
    alg === 'RS256'
      ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }
      : { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );

  memoryKeyCache.set(cacheKey, {
    cryptoKey,
    alg,
    expiresAtMs: now + MEMORY_CACHE_TTL_MS,
  });
  return cryptoKey;
}

function resolveRoleFromClaims(
  provider: OidcProviderConfig,
  payload: JwtPayload
): UserRole | null {
  if (payload._claim_names && Object.prototype.hasOwnProperty.call(payload._claim_names, 'groups')) {
    return null;
  }
  const hasGroupClaim = Array.isArray(payload.groups);
  const hasRoleClaim = Array.isArray(payload.roles);
  if (!hasGroupClaim && !hasRoleClaim) {
    return null;
  }
  const claimsSet = new Set<string>([
    ...(payload.groups ?? []),
    ...(payload.roles ?? []),
  ]);
  const sysAdmins = provider.sysAdminGroups ?? [];
  const secAdmins = provider.secAdminGroups ?? [];
  if (sysAdmins.length === 0 && secAdmins.length === 0) {
    return null;
  }
  if (sysAdmins.some((g) => claimsSet.has(g))) return 'sys_admin';
  if (secAdmins.some((g) => claimsSet.has(g))) return 'sec_admin';
  return 'member';
}

export async function verifyOidcIdToken(
  token: string,
  provider: OidcProviderConfig,
  expectedNonce: string,
  fetchFn: typeof globalThis.fetch = globalThis.fetch,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<NormalizedOidcClaims> {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new OidcVerificationError('MALFORMED_JWT', 'Malformed JWT structure');
  }
  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeJsonSegment<JwtHeader>(headerB64, 'HEADER');
  const payload = decodeJsonSegment<JwtPayload>(payloadB64, 'PAYLOAD');

  if (!header.kid || typeof header.kid !== 'string') {
    throw new OidcVerificationError('MISSING_KID', 'JWT header missing kid');
  }
  if (header.alg !== 'RS256' && header.alg !== 'ES256') {
    throw new OidcVerificationError('UNSUPPORTED_ALG', `Unsupported JWT alg: ${header.alg}`);
  }
  if (typeof payload.exp !== 'number' || payload.exp + CLOCK_SKEW_SEC < nowSec) {
    throw new OidcVerificationError('TOKEN_EXPIRED', 'ID token has expired');
  }
  if (typeof payload.nbf === 'number' && payload.nbf - CLOCK_SKEW_SEC > nowSec) {
    throw new OidcVerificationError('TOKEN_NOT_YET_VALID', 'ID token is not yet valid');
  }
  if (
    !expectedNonce ||
    typeof payload.nonce !== 'string' ||
    !timingSafeEqualStrings(payload.nonce, expectedNonce)
  ) {
    throw new OidcVerificationError('INVALID_NONCE', 'ID token nonce mismatch');
  }

  const normalizedExpectedIssuer = provider.issuer.replace(/\/$/, '');
  const normalizedTokenIssuer = (payload.iss ?? '').replace(/\/$/, '');
  if (!normalizedTokenIssuer || normalizedTokenIssuer !== normalizedExpectedIssuer) {
    throw new OidcVerificationError('UNTRUSTED_ISSUER', 'Untrusted ID token issuer');
  }

  const audiences = Array.isArray(payload.aud)
    ? payload.aud
    : typeof payload.aud === 'string'
      ? [payload.aud]
      : [];
  if (!audiences.includes(provider.audience)) {
    throw new OidcVerificationError('INVALID_AUDIENCE', 'ID token audience mismatch');
  }
  if (
    (audiences.length > 1 && payload.azp !== provider.audience) ||
    (payload.azp !== undefined && payload.azp !== provider.audience)
  ) {
    throw new OidcVerificationError('INVALID_AZP', 'ID token authorized party (azp) mismatch');
  }

  if (
    provider.provider === 'entra_id' &&
    provider.expectedEntraTenantId &&
    payload.tid !== provider.expectedEntraTenantId
  ) {
    throw new OidcVerificationError('INVALID_ENTRA_TENANT', 'Entra ID tenant (tid) mismatch');
  }

  const cryptoKey = await resolveVerificationKey(provider, header.kid, header.alg, fetchFn);
  const signingInput = textEncoder.encode(`${headerB64}.${payloadB64}`);
  const signatureBytes = base64UrlToBytes(signatureB64);

  const isValid = await crypto.webcrypto.subtle.verify(
    header.alg === 'RS256'
      ? { name: 'RSASSA-PKCS1-v1_5' }
      : { name: 'ECDSA', hash: 'SHA-256' },
    cryptoKey,
    signatureBytes,
    signingInput
  );
  if (!isValid) {
    throw new OidcVerificationError('INVALID_SIGNATURE', 'ID token signature verification failed');
  }

  const externalIdpId = (
    provider.provider === 'entra_id' ? (payload.oid ?? payload.sub ?? '') : (payload.sub ?? '')
  ).trim();
  if (!externalIdpId) {
    throw new OidcVerificationError('MISSING_SUBJECT', 'ID token missing sub/oid claim');
  }

  const rawEmail = (payload.email ?? payload.preferred_username ?? payload.upn ?? '')
    .trim()
    .toLowerCase();
  if (!rawEmail || !rawEmail.includes('@')) {
    throw new OidcVerificationError('MISSING_EMAIL', 'ID token missing valid email claim');
  }

  // Strictly prevent Entra ID nOAuth account takeover: require explicit email_verified === true
  // or Microsoft's verified-domain claim xms_edov (never treat missing email_verified as verified).
  const emailVerified =
    payload.email_verified === true ||
    (provider.provider === 'entra_id' &&
      payload.email_verified !== false &&
      Boolean(payload.tid && payload.tid === provider.expectedEntraTenantId) &&
      (payload.xms_edov === '1' || payload.xms_edov === 1 || payload.xms_edov === true));

  const combinedName = `${payload.given_name?.trim() ?? ''} ${payload.family_name?.trim() ?? ''}`.trim();
  const displayName = (payload.name?.trim() || combinedName || rawEmail).slice(0, 200);
  const department =
    typeof payload.department === 'string' && payload.department.trim()
      ? payload.department.trim().slice(0, 120)
      : null;

  return {
    provider: provider.provider,
    providerId: provider.id,
    issuer: normalizedTokenIssuer,
    externalIdpId,
    email: rawEmail,
    emailVerified,
    displayName,
    department,
    resolvedRole: resolveRoleFromClaims(provider, payload),
  };
}
