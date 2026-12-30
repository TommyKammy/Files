import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { assertOutsideDbTransaction } from '../db/connection.js';

export class ObjectStorePreconditionError extends Error {
  constructor(message = 'Stored object ETag did not match inspected version') {
    super(message);
    this.name = 'ObjectStorePreconditionError';
  }
}

export interface ObjectSliceOptions {
  ifMatchEtag?: string;
}

export interface SyncObjectStore {
  putChunk(sessionKey: string, chunkIndex: number, bytes: Uint8Array): Promise<string>;
  getChunk(chunkKey: string): Promise<Uint8Array | null>;
  deleteSessionChunks(sessionKey: string): Promise<void>;
  putObject(objectKey: string, bytes: Uint8Array): Promise<void>;
  deleteObject(objectKey: string): Promise<void>;
  getObjectSlice(
    objectKey: string,
    offset: number,
    length: number,
    options?: ObjectSliceOptions
  ): Promise<Uint8Array | null>;
}

export interface NoteAttachmentStore {
  putObject: (objectKey: string, bytes: Uint8Array, mimeType: string) => Promise<void>;
  getObject: (objectKey: string) => Promise<{ bytes: Uint8Array; mimeType: string } | null>;
  deleteObject?: (objectKey: string) => Promise<void>;
}

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export function validateObjectKey(raw: string): string {
  if (!raw || raw.length > 1024) {
    throw new Error('Object key must be 1..1024 characters');
  }
  if (raw.startsWith('/') || raw.includes('\\') || CONTROL_CHAR_RE.test(raw)) {
    throw new Error('Object key contains disallowed characters');
  }
  const segments = raw.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error('Object key contains invalid path segment');
    }
  }
  return segments.join('/');
}

async function assertWithinRoot(rootReal: string, candidatePath: string): Promise<void> {
  const rootPrefix = rootReal.endsWith(path.sep) ? rootReal : `${rootReal}${path.sep}`;
  let probe = path.resolve(candidatePath);
  const missingTail: string[] = [];

  while (probe !== rootReal) {
    try {
      const lst = await fs.lstat(probe);
      if (lst.isSymbolicLink()) {
        throw new Error('Symlink path is disallowed in sync object store');
      }
      const real = await fs.realpath(probe);
      if (real !== rootReal && !real.startsWith(rootPrefix)) {
        throw new Error('Resolved path escapes sync object store root');
      }
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        const parent = path.dirname(probe);
        if (parent === probe) {
          throw new Error('Resolved path escapes sync object store root');
        }
        missingTail.push(path.basename(probe));
        probe = parent;
        continue;
      }
      throw err;
    }
  }

  for (const seg of missingTail.reverse()) {
    probe = path.join(probe, seg);
    if (!probe.startsWith(rootPrefix)) {
      throw new Error('Target path escapes sync object store root');
    }
  }
}

export function createFsSyncObjectStore(rootDir: string): SyncObjectStore {
  const resolvedRoot = path.resolve(rootDir);
  let rootRealPromise: Promise<string> | null = null;

  const ensureRootReal = (): Promise<string> => {
    if (!rootRealPromise) {
      rootRealPromise = (async () => {
        await fs.mkdir(resolvedRoot, { recursive: true });
        return fs.realpath(resolvedRoot);
      })();
    }
    return rootRealPromise;
  };

  const resolveSafeTarget = async (key: string): Promise<{ rootReal: string; absPath: string }> => {
    const safeKey = validateObjectKey(key);
    const rootReal = await ensureRootReal();
    const absPath = path.resolve(rootReal, ...safeKey.split('/'));
    const rootPrefix = rootReal.endsWith(path.sep) ? rootReal : `${rootReal}${path.sep}`;
    if (!absPath.startsWith(rootPrefix)) {
      throw new Error('Target path escapes sync object store root');
    }
    await assertWithinRoot(rootReal, absPath);
    return { rootReal, absPath };
  };

  const writeAtomic = async (absPath: string, rootReal: string, bytes: Uint8Array): Promise<void> => {
    const dir = path.dirname(absPath);
    await fs.mkdir(dir, { recursive: true });
    await assertWithinRoot(rootReal, dir);
    const tmpPath = path.join(dir, `.sync-tmp-${crypto.randomUUID()}`);
    await fs.writeFile(tmpPath, bytes, { mode: 0o600 });
    try {
      await fs.rename(tmpPath, absPath);
    } catch (err) {
      await fs.rm(tmpPath, { force: true }).catch(() => undefined);
      throw err;
    }
  };

  return {
    async putChunk(sessionKey: string, chunkIndex: number, bytes: Uint8Array): Promise<string> {
      assertOutsideDbTransaction('fs.sync.putChunk');
      if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0) {
        throw new Error('Invalid chunk index');
      }
      const chunkKey = validateObjectKey(`_chunks/${validateObjectKey(sessionKey)}/${chunkIndex}.part`);
      const { rootReal, absPath } = await resolveSafeTarget(chunkKey);
      await writeAtomic(absPath, rootReal, bytes);
      return chunkKey;
    },

    async getChunk(chunkKey: string): Promise<Uint8Array | null> {
      assertOutsideDbTransaction('fs.sync.getChunk');
      const { absPath } = await resolveSafeTarget(chunkKey);
      try {
        const st = await fs.lstat(absPath);
        if (!st.isFile() || st.isSymbolicLink()) {
          return null;
        }
        const buf = await fs.readFile(absPath);
        return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
          return null;
        }
        throw err;
      }
    },

    async deleteSessionChunks(sessionKey: string): Promise<void> {
      assertOutsideDbTransaction('fs.sync.deleteSessionChunks');
      const dirKey = validateObjectKey(`_chunks/${validateObjectKey(sessionKey)}`);
      const { absPath } = await resolveSafeTarget(dirKey);
      await fs.rm(absPath, { recursive: true, force: true }).catch(() => undefined);
    },

    async putObject(objectKey: string, bytes: Uint8Array): Promise<void> {
      assertOutsideDbTransaction('fs.sync.putObject');
      const { rootReal, absPath } = await resolveSafeTarget(objectKey);
      await writeAtomic(absPath, rootReal, bytes);
    },

    async deleteObject(objectKey: string): Promise<void> {
      assertOutsideDbTransaction('fs.sync.deleteObject');
      const { absPath } = await resolveSafeTarget(objectKey);
      try {
        await fs.unlink(absPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
          throw err;
        }
      }
    },

    async getObjectSlice(
      objectKey: string,
      offset: number,
      length: number,
      options?: ObjectSliceOptions
    ): Promise<Uint8Array | null> {
      // TODO(Issue #44 PR 2/2): Add assertOutsideDbTransaction('fs.sync.getObjectSlice') once delivery paths move outside tx.
      if (
        !Number.isSafeInteger(offset) ||
        offset < 0 ||
        !Number.isSafeInteger(length) ||
        length < 0
      ) {
        throw new Error('Invalid slice offset or length');
      }
      const { absPath } = await resolveSafeTarget(objectKey);
      let handle: fs.FileHandle | null = null;
      try {
        const lst = await fs.lstat(absPath);
        if (!lst.isFile() || lst.isSymbolicLink()) {
          return null;
        }
        handle = await fs.open(absPath, 'r');
        const st = await handle.stat();
        if (options?.ifMatchEtag) {
          const hasher = crypto.createHash('sha256');
          const probeBuf = Buffer.allocUnsafe(64 * 1024);
          let pos = 0;
          while (pos < st.size) {
            const { bytesRead } = await handle.read(probeBuf, 0, Math.min(probeBuf.length, st.size - pos), pos);
            if (bytesRead === 0) break;
            hasher.update(probeBuf.subarray(0, bytesRead));
            pos += bytesRead;
          }
          const actualEtag = `"${hasher.digest('hex')}"`;
          if (actualEtag !== options.ifMatchEtag.trim()) {
            throw new ObjectStorePreconditionError();
          }
        }
        if (offset > st.size) {
          return null;
        }
        const toRead = Math.min(length, st.size - offset);
        if (toRead === 0) {
          return new Uint8Array(0);
        }
        const buf = Buffer.allocUnsafe(toRead);
        let filled = 0;
        while (filled < toRead) {
          const { bytesRead } = await handle.read(buf, filled, toRead - filled, offset + filled);
          if (bytesRead === 0) {
            break;
          }
          filled += bytesRead;
        }
        return new Uint8Array(buf.buffer, buf.byteOffset, filled);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
          return null;
        }
        throw err;
      } finally {
        await handle?.close().catch(() => undefined);
      }
    },
  };
}

/**
 * Local filesystem `NoteAttachmentStore` for dev/E2E/FS-backend deployments.
 * Reuses strict `validateObjectKey`, symlink/escape guards, and atomic writes (`0o600`).
 */
export function createFsNoteAttachmentStore(rootDir: string): NoteAttachmentStore {
  const resolvedRoot = path.resolve(rootDir);
  let rootRealPromise: Promise<string> | null = null;

  const ensureRootReal = (): Promise<string> => {
    if (!rootRealPromise) {
      rootRealPromise = (async () => {
        await fs.mkdir(resolvedRoot, { recursive: true });
        return fs.realpath(resolvedRoot);
      })();
    }
    return rootRealPromise;
  };

  const resolveSafeTarget = async (key: string): Promise<{ rootReal: string; absPath: string }> => {
    const safeKey = validateObjectKey(key);
    const rootReal = await ensureRootReal();
    const absPath = path.resolve(rootReal, ...safeKey.split('/'));
    const rootPrefix = rootReal.endsWith(path.sep) ? rootReal : `${rootReal}${path.sep}`;
    if (!absPath.startsWith(rootPrefix)) {
      throw new Error('Target path escapes note attachment store root');
    }
    await assertWithinRoot(rootReal, absPath);
    return { rootReal, absPath };
  };

  const writeAtomic = async (absPath: string, rootReal: string, bytes: Uint8Array): Promise<void> => {
    const dir = path.dirname(absPath);
    await fs.mkdir(dir, { recursive: true });
    await assertWithinRoot(rootReal, dir);
    const tmpPath = path.join(dir, `.note-att-tmp-${crypto.randomUUID()}`);
    await fs.writeFile(tmpPath, bytes, { mode: 0o600 });
    try {
      await fs.rename(tmpPath, absPath);
    } catch (err) {
      await fs.unlink(tmpPath).catch(() => undefined);
      throw err;
    }
  };

  return {
    async putObject(objectKey: string, bytes: Uint8Array, mimeType: string): Promise<void> {
      assertOutsideDbTransaction('fs.noteAttachment.putObject');
      const { rootReal, absPath } = await resolveSafeTarget(objectKey);
      const { absPath: metaPath } = await resolveSafeTarget(`${objectKey}.meta.json`);
      await writeAtomic(absPath, rootReal, bytes);
      const metaBytes = Buffer.from(JSON.stringify({ mimeType }), 'utf8');
      try {
        await writeAtomic(metaPath, rootReal, metaBytes);
      } catch (err) {
        await fs.unlink(absPath).catch(() => undefined);
        throw err;
      }
    },

    async getObject(objectKey: string): Promise<{ bytes: Uint8Array; mimeType: string } | null> {
      assertOutsideDbTransaction('fs.noteAttachment.getObject');
      const { absPath } = await resolveSafeTarget(objectKey);
      const { absPath: metaPath } = await resolveSafeTarget(`${objectKey}.meta.json`);
      try {
        const lst = await fs.lstat(absPath);
        if (!lst.isFile() || lst.isSymbolicLink()) {
          return null;
        }
        const bytes = new Uint8Array(await fs.readFile(absPath));
        let mimeType = 'application/octet-stream';
        try {
          const metaLst = await fs.lstat(metaPath);
          if (metaLst.isFile() && !metaLst.isSymbolicLink()) {
            const parsed = JSON.parse(await fs.readFile(metaPath, 'utf8')) as {
              mimeType?: unknown;
            };
            if (typeof parsed.mimeType === 'string' && parsed.mimeType.trim()) {
              mimeType = parsed.mimeType.trim();
            }
          }
        } catch (metaErr) {
          if ((metaErr as NodeJS.ErrnoException)?.code !== 'ENOENT') {
            throw metaErr;
          }
        }
        return { bytes, mimeType };
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
          return null;
        }
        throw err;
      }
    },

    async deleteObject(objectKey: string): Promise<void> {
      assertOutsideDbTransaction('fs.noteAttachment.deleteObject');
      const { absPath } = await resolveSafeTarget(objectKey);
      const { absPath: metaPath } = await resolveSafeTarget(`${objectKey}.meta.json`);
      for (const target of [absPath, metaPath]) {
        try {
          await fs.unlink(target);
        } catch (err) {
          if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
            throw err;
          }
        }
      }
    },
  };
}
