import crypto from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { assertOutsideDbTransaction } from '../db/connection.js';
import {
  createFsNoteAttachmentStore,
  createFsSyncObjectStore,
  ObjectStorePreconditionError,
  validateObjectKey,
  type NoteAttachmentStore,
  type ObjectSliceOptions,
  type SyncObjectStore,
} from './sync-object-store.js';

export type { NoteAttachmentStore };

const EMPTY_PAYLOAD_SHA256 =
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const DEFAULT_S3_REGION = 'auto';
const DEFAULT_S3_TIMEOUT_MS = 10_000;
const DELETE_CONCURRENCY = 4;
const MAX_LIST_PAGES = 1000;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const BUCKET_NAME_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

export interface S3ObjectStoreConfig {
  endpoint: string;
  bucket: string;
  region?: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  forcePathStyle?: boolean;
  timeoutMs?: number;
  allowInsecureHttpNonLoopback?: boolean;
  fetchFn?: typeof fetch;
}

export interface S3ObjectMetadata {
  sizeBytes: number;
  mimeType: string;
  etag?: string;
}

export interface S3ObjectStoreBundle {
  syncObjectStore: SyncObjectStore;
  noteAttachmentStore: NoteAttachmentStore;
  headObject: (objectKey: string) => Promise<S3ObjectMetadata | null>;
  listKeysByPrefix: (prefix: string) => Promise<string[]>;
}

function hmacSha256(key: Uint8Array | string, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString(); // YYYY-MM-DDTHH:MM:SS.sssZ
  const dateStamp = `${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}`;
  const timeStamp = `${iso.slice(11, 13)}${iso.slice(14, 16)}${iso.slice(17, 19)}`;
  return { amzDate: `${dateStamp}T${timeStamp}Z`, dateStamp };
}

/** AWS SigV4 RFC 3986 URI encoding. Unreserved: A-Z a-z 0-9 - _ . ~ */
export function awsUriEncode(input: string, encodeSlash: boolean): string {
  const bytes = Buffer.from(input, 'utf8');
  let out = '';
  for (const b of bytes) {
    const isUnreserved =
      (b >= 0x41 && b <= 0x5a) ||
      (b >= 0x61 && b <= 0x7a) ||
      (b >= 0x30 && b <= 0x39) ||
      b === 0x2d ||
      b === 0x5f ||
      b === 0x2e ||
      b === 0x7e;
    if (isUnreserved || (!encodeSlash && b === 0x2f)) {
      out += String.fromCharCode(b);
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
    }
  }
  return out;
}

function isLoopbackHost(rawHost: string): boolean {
  const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
  if (host.toLowerCase() === 'localhost') {
    return true;
  }
  const ipVersion = net.isIP(host);
  if (ipVersion === 4) {
    return host.startsWith('127.');
  }
  if (ipVersion === 6) {
    const lower = host.toLowerCase();
    return lower === '::1' || lower === '0:0:0:0:0:0:0:1';
  }
  return false;
}

function validateEndpointUrl(raw: string, allowInsecureHttpNonLoopback: boolean): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error('S3_ENDPOINT must be a valid http or https URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('S3_ENDPOINT must use http or https protocol');
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('S3_ENDPOINT must not contain credentials, query, or hash');
  }
  if (parsed.protocol === 'http:' && !allowInsecureHttpNonLoopback && !isLoopbackHost(parsed.hostname)) {
    throw new Error(
      `Refusing insecure non-loopback HTTP S3_ENDPOINT "${parsed.hostname}"; use HTTPS or set S3_ALLOW_INSECURE_HTTP=true`
    );
  }
  return parsed;
}

function validateBucketName(bucket: string): string {
  const trimmed = bucket.trim();
  if (!BUCKET_NAME_RE.test(trimmed) || trimmed.includes('..')) {
    throw new Error('S3_BUCKET must be a valid S3 bucket name (3..63 lowercase DNS characters)');
  }
  return trimmed;
}

function decodeXmlEntities(raw: string): string {
  return raw.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|lt|gt|amp|quot|apos);/g, (_match, ent: string) => {
    if (ent === 'lt') return '<';
    if (ent === 'gt') return '>';
    if (ent === 'amp') return '&';
    if (ent === 'quot') return '"';
    if (ent === 'apos') return "'";
    if (ent.startsWith('#x')) {
      return String.fromCodePoint(Number.parseInt(ent.slice(2), 16));
    }
    if (ent.startsWith('#')) {
      return String.fromCodePoint(Number.parseInt(ent.slice(1), 10));
    }
    return _match;
  });
}

export function signS3Request(params: {
  method: string;
  canonicalUri: string;
  query?: ReadonlyArray<readonly [string, string]>;
  hostHeader: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  contentType?: string;
  range?: string;
  ifMatch?: string;
  payloadSha256: string;
  now?: Date;
}): Record<string, string> {
  const { amzDate, dateStamp } = formatAmzDate(params.now ?? new Date());
  const canonicalQuery = [...(params.query ?? [])]
    .map(([k, v]) => [awsUriEncode(k, true), awsUriEncode(v, true)] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join('&');

function trimAllHeaderValue(value: string): string {
  return value.trim().replace(/\s+/g, ' ');
}

  const headerPairs: Array<[string, string]> = [
    ['host', trimAllHeaderValue(params.hostHeader)],
    ['x-amz-content-sha256', params.payloadSha256],
    ['x-amz-date', amzDate],
  ];
  if (params.contentType) {
    headerPairs.push(['content-type', trimAllHeaderValue(params.contentType)]);
  }
  if (params.range) {
    headerPairs.push(['range', trimAllHeaderValue(params.range)]);
  }
  if (params.ifMatch) {
    headerPairs.push(['if-match', trimAllHeaderValue(params.ifMatch)]);
  }
  if (params.sessionToken) {
    headerPairs.push(['x-amz-security-token', trimAllHeaderValue(params.sessionToken)]);
  }
  headerPairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const canonicalHeaders = headerPairs.map(([k, v]) => `${k}:${v}\n`).join('');
  const signedHeaders = headerPairs.map(([k]) => k).join(';');

  const canonicalRequest = [
    params.method.toUpperCase(),
    params.canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    params.payloadSha256,
  ].join('\n');

  const scope = `${dateStamp}/${params.region}/s3/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    scope,
    sha256Hex(Buffer.from(canonicalRequest, 'utf8')),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, 's3');
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = hmacSha256(kSigning, stringToSign).toString('hex');

  const authorization = `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const out: Record<string, string> = {
    authorization,
    'x-amz-content-sha256': params.payloadSha256,
    'x-amz-date': amzDate,
  };
  if (params.contentType) {
    out['content-type'] = params.contentType.trim();
  }
  if (params.range) {
    out.range = params.range.trim();
  }
  if (params.ifMatch) {
    out['if-match'] = params.ifMatch.trim();
  }
  if (params.sessionToken) {
    out['x-amz-security-token'] = params.sessionToken.trim();
  }
  return out;
}

function parseListObjectsV2Xml(xml: string): {
  keys: string[];
  isTruncated: boolean;
  nextContinuationToken: string | null;
} {
  const keys: string[] = [];
  const keyRe = /<Key>([\s\S]*?)<\/Key>/g;
  let match: RegExpExecArray | null;
  while ((match = keyRe.exec(xml)) !== null) {
    keys.push(decodeXmlEntities(match[1]!));
  }
  const truncatedMatch = xml.match(/<IsTruncated>\s*(true|false)\s*<\/IsTruncated>/i);
  const isTruncated = truncatedMatch?.[1]?.toLowerCase() === 'true';
  const tokenMatch = xml.match(/<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/);
  const nextContinuationToken = tokenMatch ? decodeXmlEntities(tokenMatch[1]!) : null;
  return { keys, isTruncated, nextContinuationToken };
}

async function runWithConcurrency<T>(
  items: readonly T[],
  limit: number,
  fn: (item: T) => Promise<void>
): Promise<void> {
  let cursor = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      await fn(items[idx]!);
    }
  });
  await Promise.all(workers);
}

/**
 * Pure Node.js (`node:crypto` + `fetch`) AWS SigV4 S3/R2-compatible object store
 * implementing both `SyncObjectStore` and `NoteAttachmentStore` with zero extra npm deps.
 */
export function createS3ObjectStore(config: S3ObjectStoreConfig): S3ObjectStoreBundle {
  const allowInsecure = Boolean(config.allowInsecureHttpNonLoopback);
  const endpointUrl = validateEndpointUrl(config.endpoint, allowInsecure);
  const bucket = validateBucketName(config.bucket);
  const region = (config.region?.trim() || DEFAULT_S3_REGION);
  if (!region || CONTROL_CHAR_RE.test(region)) {
    throw new Error('Invalid S3_REGION');
  }
  const accessKeyId = config.accessKeyId.trim();
  if (!accessKeyId || CONTROL_CHAR_RE.test(accessKeyId)) {
    throw new Error('S3_ACCESS_KEY_ID is required and must not contain control characters');
  }
  const secretAccessKey = config.secretAccessKey;
  if (!secretAccessKey || CONTROL_CHAR_RE.test(secretAccessKey)) {
    throw new Error('S3_SECRET_ACCESS_KEY is required and must not contain control characters');
  }
  const sessionToken = config.sessionToken || undefined;
  if (sessionToken && CONTROL_CHAR_RE.test(sessionToken)) {
    throw new Error('S3_SESSION_TOKEN must not contain control characters');
  }
  const forcePathStyle = config.forcePathStyle ?? true;
  if (!forcePathStyle) {
    const rawHost = endpointUrl.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(rawHost) !== 0) {
      throw new Error('Virtual-hosted S3 addressing (forcePathStyle=false) cannot use an IP literal endpoint');
    }
  }
  const timeoutMs = Math.max(100, Math.min(120_000, Math.floor(config.timeoutMs ?? DEFAULT_S3_TIMEOUT_MS)));
  const fetchFn = config.fetchFn ?? fetch;
  const basePath = endpointUrl.pathname.replace(/\/+$/, '');

  const buildTarget = (
    objectKey: string | null,
    query?: ReadonlyArray<readonly [string, string]>
  ): { url: string; hostHeader: string; canonicalUri: string } => {
    const encodedKey = objectKey !== null ? awsUriEncode(objectKey, false) : '';
    const hostHeader = forcePathStyle ? endpointUrl.host : `${bucket}.${endpointUrl.host}`;
    const canonicalUri = forcePathStyle
      ? `${basePath}/${awsUriEncode(bucket, true)}${encodedKey ? `/${encodedKey}` : ''}`
      : `${basePath}/${encodedKey}`;
    const qs =
      query && query.length > 0
        ? `?${[...query]
            .map(([k, v]) => [awsUriEncode(k, true), awsUriEncode(v, true)] as const)
            .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
            .map(([k, v]) => `${k}=${v}`)
            .join('&')}`
        : '';
    const origin = `${endpointUrl.protocol}//${hostHeader}`;
    return {
      url: `${origin}${canonicalUri}${qs}`,
      hostHeader,
      canonicalUri,
    };
  };

  const readBoundedBytes = async (
    res: Response,
    maxBytes: number,
    label: string
  ): Promise<Uint8Array> => {
    const rawLen = Number.parseInt(res.headers.get('content-length') ?? '', 10);
    if (Number.isFinite(rawLen) && rawLen > maxBytes) {
      await res.body?.cancel().catch(() => undefined);
      throw new Error(`${label} exceeded maximum allowed bytes (${maxBytes})`);
    }
    if (!res.body) {
      return new Uint8Array(0);
    }
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new Error(`${label} exceeded maximum allowed bytes (${maxBytes})`);
      }
      chunks.push(value);
    }
    if (chunks.length === 0) return new Uint8Array(0);
    if (chunks.length === 1) return chunks[0]!;
    const out = new Uint8Array(total);
    let pos = 0;
    for (const ch of chunks) {
      out.set(ch, pos);
      pos += ch.byteLength;
    }
    return out;
  };

  const readPrefixBytes = async (res: Response, maxBytes: number): Promise<Uint8Array> => {
    if (!res.body || maxBytes <= 0) {
      await res.body?.cancel().catch(() => undefined);
      return new Uint8Array(0);
    }
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (total < maxBytes) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        const remaining = maxBytes - total;
        if (value.byteLength >= remaining) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
          await reader.cancel().catch(() => undefined);
          break;
        }
        chunks.push(value);
        total += value.byteLength;
      }
    } finally {
      reader.releaseLock();
    }
    if (chunks.length === 0) return new Uint8Array(0);
    if (chunks.length === 1) return chunks[0]!;
    const out = new Uint8Array(total);
    let pos = 0;
    for (const ch of chunks) {
      out.set(ch, pos);
      pos += ch.byteLength;
    }
    return out;
  };

  const cancelBody = async (res: Response): Promise<void> => {
    await res.body?.cancel().catch(() => undefined);
  };

  const execute = async (input: {
    method: 'GET' | 'PUT' | 'HEAD' | 'DELETE';
    objectKey: string | null;
    query?: ReadonlyArray<readonly [string, string]>;
    body?: Uint8Array;
    contentType?: string;
    range?: string;
    ifMatch?: string;
  }): Promise<Response> => {
    const target = buildTarget(input.objectKey, input.query);
    const payloadSha256 = input.body ? sha256Hex(input.body) : EMPTY_PAYLOAD_SHA256;
    const headers = signS3Request({
      method: input.method,
      canonicalUri: target.canonicalUri,
      query: input.query,
      hostHeader: target.hostHeader,
      region,
      accessKeyId,
      secretAccessKey,
      sessionToken,
      contentType: input.contentType,
      range: input.range,
      ifMatch: input.ifMatch,
      payloadSha256,
    });
    const res = await fetchFn(target.url, {
      method: input.method,
      headers,
      body: input.body ? Buffer.from(input.body.buffer, input.body.byteOffset, input.body.byteLength) : undefined,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.status >= 300 && res.status < 400) {
      await cancelBody(res);
      throw new Error(`S3 redirect rejected fail-closed (HTTP ${res.status})`);
    }
    return res;
  };

  const headObjectInternal = async (
    objectKey: string,
    ifMatch?: string
  ): Promise<S3ObjectMetadata | null> => {
    const safeKey = validateObjectKey(objectKey);
    const res = await execute({ method: 'HEAD', objectKey: safeKey, ifMatch });
    await cancelBody(res);
    if (res.status === 412) {
      throw new ObjectStorePreconditionError();
    }
    if (res.status === 404) return null;
    if (!res.ok) {
      throw new Error(`S3 HEAD failed for object (HTTP ${res.status})`);
    }
    const rawLen = res.headers.get('content-length');
    const sizeBytes = rawLen !== null ? Number.parseInt(rawLen, 10) : NaN;
    if (!Number.isSafeInteger(sizeBytes) || sizeBytes < 0) {
      throw new Error('S3 HEAD response missing valid Content-Length');
    }
    const etag = res.headers.get('etag') ?? undefined;
    if (ifMatch && etag && etag.trim() !== ifMatch.trim()) {
      throw new ObjectStorePreconditionError();
    }
    return {
      sizeBytes,
      mimeType: res.headers.get('content-type') ?? 'application/octet-stream',
      etag,
    };
  };

  const headObject = async (
    objectKey: string,
    ifMatch?: string
  ): Promise<S3ObjectMetadata | null> => {
    assertOutsideDbTransaction('s3.headObject');
    return headObjectInternal(objectKey, ifMatch);
  };

  const putObjectInternal = async (
    objectKey: string,
    bytes: Uint8Array,
    mimeType = 'application/octet-stream'
  ): Promise<void> => {
    assertOutsideDbTransaction('s3.putObject');
    const safeKey = validateObjectKey(objectKey);
    const res = await execute({
      method: 'PUT',
      objectKey: safeKey,
      body: bytes,
      contentType: mimeType,
    });
    await cancelBody(res);
    if (!res.ok) {
      throw new Error(`S3 PUT failed (HTTP ${res.status})`);
    }
  };

  const MAX_WHOLE_OBJECT_BYTES = 128 * 1024 * 1024;
  const MAX_LIST_XML_BYTES = 4 * 1024 * 1024;

  const getObjectInternal = async (
    objectKey: string
  ): Promise<{ bytes: Uint8Array; mimeType: string } | null> => {
    assertOutsideDbTransaction('s3.getObject');
    const safeKey = validateObjectKey(objectKey);
    const res = await execute({ method: 'GET', objectKey: safeKey });
    if (res.status === 404) {
      await cancelBody(res);
      return null;
    }
    if (!res.ok) {
      await cancelBody(res);
      throw new Error(`S3 GET failed (HTTP ${res.status})`);
    }
    const arr = await readBoundedBytes(res, MAX_WHOLE_OBJECT_BYTES, 'S3 GET response');
    return {
      bytes: arr,
      mimeType: res.headers.get('content-type') ?? 'application/octet-stream',
    };
  };

  const deleteObjectInternal = async (objectKey: string): Promise<void> => {
    assertOutsideDbTransaction('s3.deleteObject');
    const safeKey = validateObjectKey(objectKey);
    const res = await execute({ method: 'DELETE', objectKey: safeKey });
    await cancelBody(res);
    if (res.status === 404) return;
    if (!res.ok) {
      throw new Error(`S3 DELETE failed (HTTP ${res.status})`);
    }
  };

  const listKeysByPrefix = async (prefix: string): Promise<string[]> => {
    assertOutsideDbTransaction('s3.listKeysByPrefix');
    const keys: string[] = [];
    let continuationToken: string | null = null;
    for (let page = 0; page < MAX_LIST_PAGES; page += 1) {
      const query: Array<[string, string]> = [
        ['list-type', '2'],
        ['prefix', prefix],
      ];
      if (continuationToken) {
        query.push(['continuation-token', continuationToken]);
      }
      const res = await execute({ method: 'GET', objectKey: null, query });
      if (!res.ok) {
        await cancelBody(res);
        throw new Error(`S3 ListObjectsV2 failed (HTTP ${res.status})`);
      }
      const xmlBytes = await readBoundedBytes(res, MAX_LIST_XML_BYTES, 'S3 ListObjectsV2 XML');
      const xml = Buffer.from(xmlBytes).toString('utf8');
      const parsed = parseListObjectsV2Xml(xml);
      keys.push(...parsed.keys);
      if (!parsed.isTruncated || !parsed.nextContinuationToken) {
        return keys;
      }
      continuationToken = parsed.nextContinuationToken;
    }
    throw new Error(`S3 ListObjectsV2 exceeded ${MAX_LIST_PAGES} pages`);
  };

  const syncObjectStore: SyncObjectStore = {
    async putChunk(sessionKey: string, chunkIndex: number, bytes: Uint8Array): Promise<string> {
      assertOutsideDbTransaction('s3.sync.putChunk');
      if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0) {
        throw new Error('Invalid chunk index');
      }
      const chunkKey = validateObjectKey(`_chunks/${validateObjectKey(sessionKey)}/${chunkIndex}.part`);
      await putObjectInternal(chunkKey, bytes, 'application/octet-stream');
      return chunkKey;
    },

    async getChunk(chunkKey: string): Promise<Uint8Array | null> {
      assertOutsideDbTransaction('s3.sync.getChunk');
      const obj = await getObjectInternal(chunkKey);
      return obj ? obj.bytes : null;
    },

    async deleteSessionChunks(sessionKey: string): Promise<void> {
      assertOutsideDbTransaction('s3.sync.deleteSessionChunks');
      const prefix = `${validateObjectKey(`_chunks/${validateObjectKey(sessionKey)}`)}/`;
      const keys = await listKeysByPrefix(prefix);
      await runWithConcurrency(keys, DELETE_CONCURRENCY, async (key) => {
        await deleteObjectInternal(key).catch(() => undefined);
      });
    },

    async putObject(objectKey: string, bytes: Uint8Array): Promise<void> {
      assertOutsideDbTransaction('s3.sync.putObject');
      await putObjectInternal(objectKey, bytes, 'application/octet-stream');
    },

    async deleteObject(objectKey: string): Promise<void> {
      assertOutsideDbTransaction('s3.sync.deleteObject');
      await deleteObjectInternal(objectKey);
    },

    async getObjectSlice(
      objectKey: string,
      offset: number,
      length: number,
      options?: ObjectSliceOptions
    ): Promise<Uint8Array | null> {
      // TODO(Issue #44 PR 2/2): Add assertOutsideDbTransaction('s3.sync.getObjectSlice') once delivery paths move outside tx.
      if (
        !Number.isSafeInteger(offset) ||
        offset < 0 ||
        !Number.isSafeInteger(length) ||
        length < 0
      ) {
        throw new Error('Invalid slice offset or length');
      }
      const safeKey = validateObjectKey(objectKey);
      const ifMatch = options?.ifMatchEtag?.trim() || undefined;
      if (length === 0) {
        // TODO(Issue #44 PR 2/2): switch back to guarded headObject once delivery paths move outside tx.
        const meta = await headObjectInternal(safeKey, ifMatch);
        if (!meta || offset > meta.sizeBytes) return null;
        if (ifMatch && !meta.etag) {
          throw new ObjectStorePreconditionError(
            'S3 HEAD response omitted ETag required for inspected-version binding'
          );
        }
        return new Uint8Array(0);
      }
      const endInclusive = offset + length - 1;
      const res = await execute({
        method: 'GET',
        objectKey: safeKey,
        range: `bytes=${offset}-${endInclusive}`,
        ifMatch,
      });
      if (res.status === 412) {
        await cancelBody(res);
        throw new ObjectStorePreconditionError();
      }
      if (res.status === 404) {
        await cancelBody(res);
        return null;
      }
      if (res.status === 416) {
        await cancelBody(res);
        // TODO(Issue #44 PR 2/2): switch back to guarded headObject once delivery paths move outside tx.
        const meta = await headObjectInternal(safeKey, ifMatch);
        if (!meta) {
          return null;
        }
        if (ifMatch && !meta.etag) {
          throw new ObjectStorePreconditionError(
            'S3 HEAD response omitted ETag required for inspected-version binding'
          );
        }
        if (offset === meta.sizeBytes) {
          return new Uint8Array(0);
        }
        return null;
      }
      if (ifMatch && (res.status === 200 || res.status === 206)) {
        const actualEtag = res.headers.get('etag')?.trim();
        if (!actualEtag || actualEtag !== ifMatch) {
          await cancelBody(res);
          throw new ObjectStorePreconditionError();
        }
      }
      if (res.status === 206) {
        const contentRange = res.headers.get('content-range')?.trim() ?? '';
        const crMatch = /^bytes\s+(\d+)-(\d+)\/(?:\d+|\*)$/i.exec(contentRange);
        if (!crMatch || Number.parseInt(crMatch[1]!, 10) !== offset) {
          await cancelBody(res);
          throw new Error(`S3 Range 206 Content-Range mismatch: "${contentRange}"`);
        }
        return readBoundedBytes(res, length, 'S3 Range 206 response');
      }
      if (res.status === 200) {
        const requiredBytes = offset + length;
        if (requiredBytes > MAX_WHOLE_OBJECT_BYTES) {
          await cancelBody(res);
          throw new Error(
            `S3 full-body response to Range GET exceeded maximum allowed bytes (${MAX_WHOLE_OBJECT_BYTES})`
          );
        }
        const body = await readPrefixBytes(res, requiredBytes);
        if (offset > body.byteLength) {
          return null;
        }
        return body.subarray(offset, offset + length);
      }
      await cancelBody(res);
      throw new Error(`S3 Range GET failed (HTTP ${res.status})`);
    },
  };

  const noteAttachmentStore: NoteAttachmentStore = {
    async putObject(objectKey: string, bytes: Uint8Array, mimeType: string): Promise<void> {
      assertOutsideDbTransaction('s3.noteAttachment.putObject');
      await putObjectInternal(objectKey, bytes, mimeType);
    },
    async getObject(objectKey: string): Promise<{ bytes: Uint8Array; mimeType: string } | null> {
      assertOutsideDbTransaction('s3.noteAttachment.getObject');
      return getObjectInternal(objectKey);
    },
    async deleteObject(objectKey: string): Promise<void> {
      assertOutsideDbTransaction('s3.noteAttachment.deleteObject');
      await deleteObjectInternal(objectKey);
    },
  };

  return {
    syncObjectStore,
    noteAttachmentStore,
    headObject,
    listKeysByPrefix,
  };
}

export interface OltpObjectStoreResolution {
  backend: 'fs' | 's3';
  syncObjectStore: SyncObjectStore;
  noteAttachmentStore?: NoteAttachmentStore;
}

/**
 * Resolves the OLTP object store backend from environment variables, failing closed on
 * unknown backends, mixed FS+S3 variables, or partial S3 configuration.
 */
export function createOltpObjectStoresFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  fetchFn?: typeof fetch
): OltpObjectStoreResolution | undefined {
  const explicitBackend = env.OLTP_OBJECT_STORE_BACKEND?.trim().toLowerCase() || '';
  const fsDir = env.SYNC_OBJECT_STORE_DIR?.trim() || '';

  const s3Endpoint = env.S3_ENDPOINT?.trim() || '';
  const s3Bucket = env.S3_BUCKET?.trim() || '';
  const s3Region = env.S3_REGION?.trim() || '';
  const s3AccessKeyId = env.S3_ACCESS_KEY_ID?.trim() || '';
  const s3SecretAccessKey = env.S3_SECRET_ACCESS_KEY || '';
  const s3SessionToken = env.S3_SESSION_TOKEN || '';
  const s3ForcePathStyleRaw = env.S3_FORCE_PATH_STYLE?.trim().toLowerCase() || '';
  const s3TimeoutRaw = env.S3_TIMEOUT_MS?.trim() || '';
  const s3AllowInsecureRaw = env.S3_ALLOW_INSECURE_HTTP?.trim().toLowerCase() || '';

  const hasAnyS3 = Boolean(
    s3Endpoint ||
      s3Bucket ||
      s3Region ||
      s3AccessKeyId ||
      s3SecretAccessKey ||
      s3SessionToken ||
      s3ForcePathStyleRaw ||
      s3TimeoutRaw ||
      s3AllowInsecureRaw
  );

  if (fsDir && hasAnyS3) {
    throw new Error('Cannot configure both SYNC_OBJECT_STORE_DIR and S3_* environment variables');
  }

  let backend: 'fs' | 's3' | null = null;
  if (explicitBackend) {
    if (explicitBackend !== 'fs' && explicitBackend !== 's3') {
      throw new Error(
        `Unsupported OLTP_OBJECT_STORE_BACKEND "${explicitBackend}" (expected "fs" or "s3")`
      );
    }
    backend = explicitBackend;
  } else if (fsDir) {
    backend = 'fs';
  } else if (hasAnyS3) {
    backend = 's3';
  }

  if (!backend) {
    return undefined;
  }

  if (backend === 'fs') {
    if (hasAnyS3) {
      throw new Error('S3_* environment variables cannot be set when OLTP_OBJECT_STORE_BACKEND=fs');
    }
    if (!fsDir) {
      throw new Error('SYNC_OBJECT_STORE_DIR is required when OLTP_OBJECT_STORE_BACKEND=fs');
    }
    return {
      backend: 'fs',
      syncObjectStore: createFsSyncObjectStore(fsDir),
      noteAttachmentStore: createFsNoteAttachmentStore(path.join(fsDir, 'note-attachments')),
    };
  }

  if (fsDir) {
    throw new Error('SYNC_OBJECT_STORE_DIR cannot be set when OLTP_OBJECT_STORE_BACKEND=s3');
  }
  if (!s3Endpoint || !s3Bucket || !s3AccessKeyId || !s3SecretAccessKey) {
    throw new Error(
      'Partial S3 configuration: S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY_ID, and S3_SECRET_ACCESS_KEY must all be set together'
    );
  }
  let forcePathStyle = true;
  if (s3ForcePathStyleRaw) {
    if (s3ForcePathStyleRaw === 'true' || s3ForcePathStyleRaw === '1') {
      forcePathStyle = true;
    } else if (s3ForcePathStyleRaw === 'false' || s3ForcePathStyleRaw === '0') {
      forcePathStyle = false;
    } else {
      throw new Error(`Invalid S3_FORCE_PATH_STYLE: ${s3ForcePathStyleRaw}`);
    }
  }
  let timeoutMs = DEFAULT_S3_TIMEOUT_MS;
  if (s3TimeoutRaw) {
    const parsed = Number.parseInt(s3TimeoutRaw, 10);
    if (!Number.isSafeInteger(parsed) || parsed < 100 || parsed > 120_000) {
      throw new Error(`Invalid S3_TIMEOUT_MS: ${s3TimeoutRaw}`);
    }
    timeoutMs = parsed;
  }
  const allowInsecureHttpNonLoopback =
    s3AllowInsecureRaw === 'true' || s3AllowInsecureRaw === '1';

  const bundle = createS3ObjectStore({
    endpoint: s3Endpoint,
    bucket: s3Bucket,
    region: s3Region || DEFAULT_S3_REGION,
    accessKeyId: s3AccessKeyId,
    secretAccessKey: s3SecretAccessKey,
    sessionToken: s3SessionToken || undefined,
    forcePathStyle,
    timeoutMs,
    allowInsecureHttpNonLoopback,
    fetchFn,
  });

  return {
    backend: 's3',
    syncObjectStore: bundle.syncObjectStore,
    noteAttachmentStore: bundle.noteAttachmentStore,
  };
}
