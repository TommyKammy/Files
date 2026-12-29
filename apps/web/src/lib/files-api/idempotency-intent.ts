import { ApiClientError } from './core';
import { createIdempotencyKey } from './sharing';

export interface PendingIdempotencyIntent {
  signature: string;
  key: string;
}

/**
 * Returns true for deterministic 4xx client errors where retrying the same
 * payload cannot succeed without changing the request or state.
 * Transient errors (5xx, 408 Request Timeout, 429 Too Many Requests, network
 * TypeError / aborted fetch) return false so the caller keeps its intent key.
 */
export function isDeterministicClientError(err: unknown): boolean {
  if (!(err instanceof ApiClientError)) {
    return false;
  }
  return (
    err.status >= 400 &&
    err.status < 500 &&
    err.status !== 408 &&
    err.status !== 429
  );
}

/**
 * Reuses the existing idempotency key when the logical intent signature matches,
 * and mints a fresh key when there is no active intent or the signature changed.
 */
export function getOrCreateIntentKey(
  current: PendingIdempotencyIntent | null,
  signature: string,
  createKey: () => string = createIdempotencyKey
): PendingIdempotencyIntent {
  if (current && current.signature === signature) {
    return current;
  }
  return { signature, key: createKey() };
}

function fnv1aFallbackHex(bytes: Uint8Array): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i]!;
    h1 ^= b;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= b ^ (i & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return `fnv-${bytes.byteLength}-${h1.toString(16).padStart(8, '0')}${h2
    .toString(16)
    .padStart(8, '0')}`;
}

/**
 * Computes a deterministic content fingerprint for an attachment file so two
 * files with identical `(name, size, type, lastModified)` but different bytes
 * never share an idempotency intent signature.
 */
export async function computeAttachmentContentFingerprint(
  file: Blob
): Promise<string> {
  const buf = await file.arrayBuffer();
  const subtle = globalThis.crypto?.subtle;
  if (subtle && typeof subtle.digest === 'function') {
    const digest = await subtle.digest('SHA-256', buf);
    const bytes = new Uint8Array(digest);
    let hex = '';
    for (let i = 0; i < bytes.length; i += 1) {
      hex += bytes[i]!.toString(16).padStart(2, '0');
    }
    return `sha256:${hex}`;
  }
  return fnv1aFallbackHex(new Uint8Array(buf));
}

export async function computeAttachmentIntentSignature(
  loadGen: number,
  fileId: string,
  file: File
): Promise<string> {
  const contentFingerprint = await computeAttachmentContentFingerprint(file);
  return JSON.stringify([
    loadGen,
    fileId,
    file.name,
    file.size,
    file.type,
    contentFingerprint,
  ]);
}

export interface ConcurrentIdempotentIntentRegistry {
  begin(signature: string): string;
  markSuccess(signature: string, key: string): void;
  markError(signature: string, key: string, err: unknown): void;
  clearAll(): void;
  size(): number;
}

/**
 * Tracks multiple concurrent in-flight or retryable idempotent operations
 * independently so completing or failing one operation never clears another
 * concurrent or subsequent operation's key.
 */
export function createConcurrentIdempotentIntentRegistry(
  createKey: () => string = createIdempotencyKey
): ConcurrentIdempotentIntentRegistry {
  const entries = new Map<string, string>();
  return {
    begin(signature: string): string {
      const existing = entries.get(signature);
      if (existing) {
        return existing;
      }
      const next = createKey();
      entries.set(signature, next);
      return next;
    },
    markSuccess(signature: string, key: string): void {
      if (entries.get(signature) === key) {
        entries.delete(signature);
      }
    },
    markError(signature: string, key: string, err: unknown): void {
      if (isDeterministicClientError(err) && entries.get(signature) === key) {
        entries.delete(signature);
      }
    },
    clearAll(): void {
      entries.clear();
    },
    size(): number {
      return entries.size;
    },
  };
}

/**
 * Aborts all in-flight attachment uploads and clears every pending intent key.
 */
export function abortPendingAttachmentUploads(
  controllers: Set<AbortController>,
  registry: ConcurrentIdempotentIntentRegistry
): void {
  for (const controller of controllers) {
    controller.abort();
  }
  controllers.clear();
  registry.clearAll();
}

export interface FencedAttachmentUploadParams<T> {
  fileId: string;
  file: File;
  controllers: Set<AbortController>;
  registry: ConcurrentIdempotentIntentRegistry;
  getLoadGen: () => number;
  canEdit: () => boolean;
  computeSignature?: (loadGen: number, fileId: string, file: File) => Promise<string>;
  upload: (opts: { signal: AbortSignal; idempotencyKey: string }) => Promise<T>;
}

/**
 * Executes a note attachment upload with strict generation fencing across the
 * async content-digest computation and HTTP request lifecycle.
 */
export async function runFencedAttachmentUpload<T>(
  params: FencedAttachmentUploadParams<T>
): Promise<{ result: T; controller: AbortController; opLoadGen: number }> {
  if (!params.canEdit()) {
    throw new Error('編集権限がないため画像をアップロードできません。');
  }
  const opLoadGen = params.getLoadGen();
  const controller = new AbortController();
  params.controllers.add(controller);
  let signature: string | undefined;
  let idempotencyKey: string | undefined;
  try {
    const compute = params.computeSignature ?? computeAttachmentIntentSignature;
    signature = await compute(opLoadGen, params.fileId, params.file);
    if (
      controller.signal.aborted ||
      opLoadGen !== params.getLoadGen() ||
      !params.canEdit()
    ) {
      throw new Error('編集権限または表示対象が変更されたため画像挿入を中断しました。');
    }
    idempotencyKey = params.registry.begin(signature);
    const result = await params.upload({
      signal: controller.signal,
      idempotencyKey,
    });
    params.registry.markSuccess(signature, idempotencyKey);
    if (
      controller.signal.aborted ||
      opLoadGen !== params.getLoadGen() ||
      !params.canEdit()
    ) {
      throw new Error('編集権限または表示対象が変更されたため画像挿入を中断しました。');
    }
    return { result, controller, opLoadGen };
  } catch (err) {
    if (signature && idempotencyKey) {
      params.registry.markError(signature, idempotencyKey, err);
    }
    throw err;
  } finally {
    params.controllers.delete(controller);
  }
}
