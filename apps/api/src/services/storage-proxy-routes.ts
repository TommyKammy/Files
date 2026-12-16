import { Hono } from 'hono';
import type { Env } from '../types/api';
import type { OidcHonoEnv } from '../types/oidc';
import { timingSafeEqual } from './crypto-utils';
import {
  computeProxyHmacSignature,
  getLocalProxySecret,
  resolveSafeDisposition,
  verifyPreviewStreamToken,
} from './storage-url-signing';

export const storageProxyRoutes = new Hono<OidcHonoEnv>();

function isR2ObjectBody(obj: R2Object | R2ObjectBody): obj is R2ObjectBody {
  return 'body' in obj && obj.body !== undefined && obj.body !== null;
}

async function verifyProxyRequest(
  c: { env: Env; req: { method: string; query: (k: string) => string | undefined } },
  expectedMethod: 'PUT' | 'GET'
): Promise<
  | {
      ok: true;
      objectKey: string;
      tenantId: string;
      maxSizeBytes: number | null;
      disposition: 'inline' | 'attachment';
      filename: string;
      contentType: string;
      expectedEtag: string | null;
    }
  | { ok: false; status: 400 | 403; error: string }
> {
  if (c.env.STORAGE_MODE !== 'local_proxy') {
    return { ok: false, status: 403, error: 'Local storage proxy is disabled' };
  }

  const objectKey = c.req.query('key') ?? '';
  const tenantId = c.req.query('tenantId') ?? '';
  const expiresAt = c.req.query('expires') ?? '';
  const maxSizeStr = c.req.query('maxSize') ?? '';
  const dispositionRaw = c.req.query('disposition') ?? '';
  const filename = c.req.query('filename') ?? '';
  const contentType = c.req.query('contentType') ?? '';
  const expectedEtag = expectedMethod === 'GET' ? (c.req.query('etag') ?? '') : '';
  const sig = c.req.query('sig') ?? '';

  if (!objectKey || !tenantId || !expiresAt || !sig) {
    return { ok: false, status: 400, error: 'Missing signed proxy parameters' };
  }
  // Uploads stay inside `tenants/<tenant>/...`. Generated admin report CSVs
  // live under `reports/<tenant>/...`; the HMAC still binds the tenant, so a
  // GET-only signature for that prefix is safe and keeps the same proxy path.
  const tenantScoped =
    objectKey.startsWith(`tenants/${tenantId}/`) ||
    (expectedMethod === 'GET' && objectKey.startsWith(`reports/${tenantId}/`));
  if (!tenantScoped) {
    return { ok: false, status: 403, error: 'Object key tenant mismatch' };
  }
  const expiresMs = Date.parse(expiresAt);
  if (Number.isNaN(expiresMs) || expiresMs <= Date.now()) {
    return { ok: false, status: 403, error: 'Signed proxy URL expired' };
  }

  const expectedSig = await computeProxyHmacSignature(getLocalProxySecret(c.env), {
    method: expectedMethod,
    objectKey,
    tenantId,
    expiresAt,
    maxSizeBytes: maxSizeStr,
    disposition: dispositionRaw,
    filename,
    contentType,
    ...(expectedEtag ? { expectedEtag } : {}),
  });
  if (!timingSafeEqual(sig, expectedSig)) {
    return { ok: false, status: 403, error: 'Invalid proxy signature' };
  }

  const maxSizeBytes = maxSizeStr ? Number.parseInt(maxSizeStr, 10) : null;
  const disposition = resolveSafeDisposition(
    dispositionRaw === 'inline' ? 'inline' : 'attachment',
    filename,
    contentType
  );

  return {
    ok: true,
    objectKey,
    tenantId,
    maxSizeBytes: maxSizeBytes !== null && Number.isFinite(maxSizeBytes) ? maxSizeBytes : null,
    disposition,
    filename: filename || objectKey.split('/').pop() || 'file',
    contentType: contentType || 'application/octet-stream',
    expectedEtag: expectedEtag || null,
  };
}

storageProxyRoutes.put('/proxy', async (c) => {
  const verified = await verifyProxyRequest(c, 'PUT');
  if (!verified.ok) {
    return c.json({ error: verified.error }, verified.status);
  }

  const contentLenHeader = c.req.header('Content-Length');
  if (
    verified.maxSizeBytes !== null &&
    contentLenHeader &&
    Number(contentLenHeader) > verified.maxSizeBytes
  ) {
    return c.json({ error: 'Payload exceeds signed max size limit' }, 413);
  }

  const bodyBytes = await c.req.arrayBuffer();
  if (verified.maxSizeBytes !== null && bodyBytes.byteLength > verified.maxSizeBytes) {
    return c.json({ error: 'Payload exceeds signed max size limit' }, 413);
  }

  const stored = await c.env.BUCKET.put(verified.objectKey, bodyBytes, {
    httpMetadata: verified.contentType ? { contentType: verified.contentType } : undefined,
  });

  return c.json(
    {
      ok: true,
      key: verified.objectKey,
      size: bodyBytes.byteLength,
      etag: stored?.etag ?? null,
    },
    200
  );
});

/**
 * GET /api/storage/preview-stream?token=...
 *
 * Preview-only delivery path. The HMAC token is bound to a single D1 nonce that
 * is removed atomically before any bytes are streamed, so replaying the exact
 * URL (browser reload, copied link, curl) always yields HTTP 410.
 */
storageProxyRoutes.get('/preview-stream', async (c) => {
  const token = c.req.query('token') ?? '';
  const claims = await verifyPreviewStreamToken(c.env, token);
  if (!claims) {
    return c.json(
      { error: 'Invalid preview stream token', code: 'PREVIEW_TOKEN_INVALID' },
      403
    );
  }
  if (!claims.objectKey.startsWith(`tenants/${claims.tenantId}/`)) {
    return c.json(
      { error: 'Object key tenant mismatch', code: 'PREVIEW_TOKEN_INVALID' },
      403
    );
  }

  const consumed = await c.env.DB.prepare(
    `DELETE FROM preview_stream_tokens
      WHERE nonce = ? AND tenant_id = ? AND object_key = ? AND expires_at > ?
      RETURNING nonce`
  )
    .bind(claims.nonce, claims.tenantId, claims.objectKey, new Date().toISOString())
    .first<{ nonce: string }>();

  if (!consumed) {
    return c.json(
      {
        error: 'Preview stream token expired or already used',
        code: 'PREVIEW_TOKEN_CONSUMED',
      },
      410
    );
  }

  const object = claims.expectedEtag
    ? await c.env.BUCKET.get(claims.objectKey, {
        onlyIf: { etagMatches: claims.expectedEtag },
      })
    : await c.env.BUCKET.get(claims.objectKey);
  if (!object) {
    return c.json({ error: 'Object not found' }, 404);
  }
  if (
    !isR2ObjectBody(object) ||
    (claims.expectedEtag && object.etag !== claims.expectedEtag)
  ) {
    if (claims.expectedEtag) {
      return c.json(
        {
          error: 'File content changed after required security inspection',
          code: 'OBJECT_MODIFIED_AFTER_INSPECTION',
        },
        409
      );
    }
    return c.json({ error: 'Object not found' }, 404);
  }

  const disposition = resolveSafeDisposition(
    claims.disposition,
    claims.filename,
    claims.contentType
  );
  const headers = new Headers();
  headers.set('Content-Type', claims.contentType || object.httpMetadata?.contentType || 'application/octet-stream');
  headers.set(
    'Content-Disposition',
    `${disposition}; filename*=UTF-8''${encodeURIComponent(claims.filename)}`
  );
  headers.set('Content-Security-Policy', "sandbox; default-src 'none'");
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Cache-Control', 'no-store');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Accept-Ranges', 'none');
  headers.set('Content-Length', String(object.size));

  return new Response(object.body, { status: 200, headers });
});

storageProxyRoutes.get('/proxy', async (c) => {
  const verified = await verifyProxyRequest(c, 'GET');
  if (!verified.ok) {
    return c.json({ error: verified.error }, verified.status);
  }

  const object = verified.expectedEtag
    ? await c.env.BUCKET.get(verified.objectKey, {
        onlyIf: { etagMatches: verified.expectedEtag },
      })
    : await c.env.BUCKET.get(verified.objectKey);
  if (!object) {
    return c.json({ error: 'Object not found' }, 404);
  }
  if (
    !isR2ObjectBody(object) ||
    (verified.expectedEtag && object.etag !== verified.expectedEtag)
  ) {
    if (verified.expectedEtag) {
      return c.json(
        {
          error: 'File content changed after required security inspection',
          code: 'OBJECT_MODIFIED_AFTER_INSPECTION',
        },
        409
      );
    }
    return c.json({ error: 'Object not found' }, 404);
  }

  const headers = new Headers();
  headers.set('Content-Security-Policy', "sandbox; default-src 'none'");
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Cache-Control', 'no-store');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set(
    'Content-Type',
    verified.contentType || object.httpMetadata?.contentType || 'application/octet-stream'
  );
  headers.set(
    'Content-Disposition',
    `${verified.disposition}; filename*=UTF-8''${encodeURIComponent(verified.filename)}`
  );
  headers.set('Content-Length', String(object.size));

  return new Response(object.body, {
    status: 200,
    headers,
  });
});

storageProxyRoutes.put('/multipart-part', async (c) => {
  if (c.env.STORAGE_MODE !== 'local_proxy') {
    return c.json({ error: 'Local storage proxy is disabled' }, 403);
  }

  const objectKey = c.req.query('key') ?? '';
  const tenantId = c.req.query('tenantId') ?? '';
  const uploadId = c.req.query('uploadId') ?? '';
  const partNumberStr = c.req.query('partNumber') ?? '';
  const maxSizeStr = c.req.query('maxSize') ?? '';
  const expiresAt = c.req.query('expires') ?? '';
  const sig = c.req.query('sig') ?? '';

  if (!objectKey || !tenantId || !uploadId || !partNumberStr || !expiresAt || !sig) {
    return c.json({ error: 'Missing signed multipart parameters' }, 400);
  }
  if (!objectKey.startsWith(`tenants/${tenantId}/`)) {
    return c.json({ error: 'Object key tenant mismatch' }, 403);
  }
  const expiresMs = Date.parse(expiresAt);
  if (Number.isNaN(expiresMs) || expiresMs <= Date.now()) {
    return c.json({ error: 'Signed part URL expired' }, 403);
  }

  const expectedSig = await computeProxyHmacSignature(getLocalProxySecret(c.env), {
    method: 'PUT_PART',
    objectKey,
    tenantId,
    expiresAt,
    maxSizeBytes: maxSizeStr,
    disposition: partNumberStr,
    filename: uploadId,
    contentType: '',
  });
  if (!timingSafeEqual(sig, expectedSig)) {
    return c.json({ error: 'Invalid multipart signature' }, 403);
  }

  const partNumber = Number.parseInt(partNumberStr, 10);
  const maxSizeBytes = Number.parseInt(maxSizeStr, 10);
  if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10000) {
    return c.json({ error: 'Invalid partNumber' }, 400);
  }

  const bodyBytes = await c.req.arrayBuffer();
  if (Number.isFinite(maxSizeBytes) && bodyBytes.byteLength > maxSizeBytes) {
    return c.json({ error: 'Part payload exceeds signed max size' }, 413);
  }

  const mpu = c.env.BUCKET.resumeMultipartUpload(objectKey, uploadId);
  const uploadedPart = await mpu.uploadPart(partNumber, bodyBytes);

  return c.json(
    {
      ok: true,
      partNumber: uploadedPart.partNumber,
      etag: uploadedPart.etag,
    },
    200,
    { ETag: uploadedPart.etag }
  );
});
