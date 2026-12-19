import crypto from 'node:crypto';
import http from 'node:http';
import { awsUriEncode, signS3Request } from '../../src/repositories/s3-object-store.js';

export interface S3TestServerOptions {
  accessKeyId: string;
  secretAccessKey: string;
  region?: string;
  bucket?: string;
  listPageSize?: number;
  verifySignature?: boolean;
}

export interface S3TestServerHandle {
  endpoint: string;
  bucket: string;
  objects: Map<string, { bytes: Buffer; contentType: string; etag: string }>;
  requestLog: Array<{ method: string; url: string; range?: string }>;
  close: () => Promise<void>;
}

function escapeXml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function sha256Hex(bytes: Buffer): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function parseAmzDateHeader(raw: string): Date | null {
  const m = raw.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/);
  if (!m) return null;
  return new Date(
    `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`
  );
}

/**
 * In-process HTTP/1.1 S3-compatible test server verifying AWS SigV4 signatures,
 * supporting PUT/GET/HEAD/DELETE, byte-range GET (`206`/`416`), and paginated `ListObjectsV2`.
 */
export async function startSigV4S3TestServer(
  options: S3TestServerOptions
): Promise<S3TestServerHandle> {
  const region = options.region ?? 'us-east-1';
  const bucket = options.bucket ?? 'files-test';
  const listPageSize = options.listPageSize ?? 100;
  const verifySignature = options.verifySignature ?? true;

  const objects = new Map<string, { bytes: Buffer; contentType: string; etag: string }>();
  const requestLog: Array<{ method: string; url: string; range?: string }> = [];

  const server = http.createServer(async (req, res) => {
    const method = (req.method ?? 'GET').toUpperCase();
    const rawUrl = req.url ?? '/';
    const parsed = new URL(rawUrl, `http://${req.headers.host ?? '127.0.0.1'}`);

    requestLog.push({
      method,
      url: rawUrl,
      range: typeof req.headers.range === 'string' ? req.headers.range : undefined,
    });

    const bodyChunks: Buffer[] = [];
    for await (const chunk of req) {
      bodyChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const bodyBuf = Buffer.concat(bodyChunks);

    if (verifySignature) {
      const auth = req.headers.authorization ?? '';
      const amzDate = typeof req.headers['x-amz-date'] === 'string' ? req.headers['x-amz-date'] : '';
      const payloadSha =
        typeof req.headers['x-amz-content-sha256'] === 'string'
          ? req.headers['x-amz-content-sha256']
          : '';
      const parsedDate = parseAmzDateHeader(amzDate);
      if (!auth.startsWith('AWS4-HMAC-SHA256 ') || !parsedDate || !payloadSha) {
        res.statusCode = 403;
        res.end('Missing SigV4 headers');
        return;
      }

      const queryPairs: Array<[string, string]> = [];
      for (const [k, v] of parsed.searchParams.entries()) {
        queryPairs.push([k, v]);
      }
      const signed = signS3Request({
        method,
        canonicalUri: parsed.pathname,
        query: queryPairs,
        hostHeader: req.headers.host ?? '127.0.0.1',
        region,
        accessKeyId: options.accessKeyId,
        secretAccessKey: options.secretAccessKey,
        sessionToken:
          typeof req.headers['x-amz-security-token'] === 'string'
            ? req.headers['x-amz-security-token']
            : undefined,
        contentType:
          typeof req.headers['content-type'] === 'string' ? req.headers['content-type'] : undefined,
        range: typeof req.headers.range === 'string' ? req.headers.range : undefined,
        ifMatch: typeof req.headers['if-match'] === 'string' ? req.headers['if-match'] : undefined,
        payloadSha256: payloadSha,
        now: parsedDate,
      });

      const actualSigBuf = Buffer.from(auth, 'utf8');
      const expectedSigBuf = Buffer.from(signed.authorization, 'utf8');
      if (
        actualSigBuf.length !== expectedSigBuf.length ||
        !crypto.timingSafeEqual(actualSigBuf, expectedSigBuf)
      ) {
        res.statusCode = 403;
        res.end('SignatureDoesNotMatch');
        return;
      }

      if (payloadSha !== 'UNSIGNED-PAYLOAD') {
        const bodySha = sha256Hex(bodyBuf);
        if (bodySha !== payloadSha) {
          res.statusCode = 400;
          res.end('XAmzContentSHA256Mismatch');
          return;
        }
      }
    }

    // Path-style routing: /<bucket> or /<bucket>/<key>
    const decodedPath = parsed.pathname
      .split('/')
      .filter((s) => s.length > 0)
      .map((s) => decodeURIComponent(s));

    if (decodedPath.length === 0 || decodedPath[0] !== bucket) {
      res.statusCode = 404;
      res.end('NoSuchBucket');
      return;
    }

    const key = decodedPath.slice(1).join('/');

    // Special redirect test route
    if (key === '__test_redirect__') {
      res.statusCode = 302;
      res.setHeader('Location', 'http://127.0.0.1:9/evil');
      res.end('redirect');
      return;
    }

    // ListObjectsV2
    if (method === 'GET' && key === '' && parsed.searchParams.get('list-type') === '2') {
      const prefix = parsed.searchParams.get('prefix') ?? '';
      const token = parsed.searchParams.get('continuation-token');
      const matching = [...objects.keys()].filter((k) => k.startsWith(prefix)).sort();
      const startIndex = token ? Number.parseInt(token, 10) : 0;
      const safeStart = Number.isSafeInteger(startIndex) && startIndex >= 0 ? startIndex : 0;
      const page = matching.slice(safeStart, safeStart + listPageSize);
      const nextIndex = safeStart + page.length;
      const isTruncated = nextIndex < matching.length;
      const contentsXml = page
        .map((k) => {
          const obj = objects.get(k)!;
          return `<Contents><Key>${escapeXml(k)}</Key><Size>${obj.bytes.length}</Size><ETag>"${escapeXml(obj.etag)}"</ETag></Contents>`;
        })
        .join('');
      const nextTokenXml = isTruncated
        ? `<NextContinuationToken>${escapeXml(String(nextIndex))}</NextContinuationToken>`
        : '';
      const xml =
        `<?xml version="1.0" encoding="UTF-8"?>` +
        `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
        `<Name>${escapeXml(bucket)}</Name>` +
        `<Prefix>${escapeXml(prefix)}</Prefix>` +
        `<IsTruncated>${isTruncated ? 'true' : 'false'}</IsTruncated>` +
        `${nextTokenXml}${contentsXml}</ListBucketResult>`;
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/xml');
      res.end(xml);
      return;
    }

    if (!key) {
      res.statusCode = 400;
      res.end('MissingKey');
      return;
    }

    if (method === 'PUT') {
      const contentType =
        typeof req.headers['content-type'] === 'string'
          ? req.headers['content-type']
          : 'application/octet-stream';
      const etag = sha256Hex(bodyBuf).slice(0, 32);
      objects.set(key, { bytes: bodyBuf, contentType, etag });
      res.statusCode = 200;
      res.setHeader('ETag', `"${etag}"`);
      res.end();
      return;
    }

    if (method === 'DELETE') {
      const existed = objects.delete(key);
      res.statusCode = existed ? 204 : 404;
      res.end();
      return;
    }

    const stored = objects.get(key);
    if (!stored) {
      res.statusCode = 404;
      res.end('NoSuchKey');
      return;
    }

    const ifMatchHeader =
      typeof req.headers['if-match'] === 'string' ? req.headers['if-match'].trim() : null;
    if (ifMatchHeader && ifMatchHeader !== `"${stored.etag}"`) {
      res.statusCode = 412;
      res.end('PreconditionFailed');
      return;
    }

    if (method === 'HEAD') {
      res.statusCode = 200;
      res.setHeader('Content-Type', stored.contentType);
      res.setHeader('Content-Length', String(stored.bytes.length));
      res.setHeader('ETag', `"${stored.etag}"`);
      res.end();
      return;
    }

    if (method === 'GET') {
      const rangeHeader = typeof req.headers.range === 'string' ? req.headers.range : null;
      if (rangeHeader) {
        const m = rangeHeader.match(/^bytes=(\d+)-(\d*)$/);
        if (!m) {
          res.statusCode = 416;
          res.end();
          return;
        }
        const start = Number.parseInt(m[1]!, 10);
        const end = m[2] ? Number.parseInt(m[2], 10) : stored.bytes.length - 1;
        if (start >= stored.bytes.length || start > end) {
          res.statusCode = 416;
          res.setHeader('Content-Range', `bytes */${stored.bytes.length}`);
          res.end();
          return;
        }
        const clampedEnd = Math.min(end, stored.bytes.length - 1);
        const slice = stored.bytes.subarray(start, clampedEnd + 1);
        res.statusCode = 206;
        res.setHeader('Content-Type', stored.contentType);
        res.setHeader('Content-Length', String(slice.length));
        res.setHeader(
          'Content-Range',
          `bytes ${start}-${clampedEnd}/${stored.bytes.length}`
        );
        res.setHeader('ETag', `"${stored.etag}"`);
        res.end(slice);
        return;
      }

      res.statusCode = 200;
      res.setHeader('Content-Type', stored.contentType);
      res.setHeader('Content-Length', String(stored.bytes.length));
      res.setHeader('ETag', `"${stored.etag}"`);
      res.end(stored.bytes);
      return;
    }

    res.statusCode = 405;
    res.end('MethodNotAllowed');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind S3 test server');
  }
  const endpoint = `http://127.0.0.1:${addr.port}`;

  // Touch awsUriEncode so unused-import checks never trigger if refactored
  void awsUriEncode;

  return {
    endpoint,
    bucket,
    objects,
    requestLog,
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
