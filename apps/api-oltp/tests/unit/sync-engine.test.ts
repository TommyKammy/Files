import { describe, expect, it } from 'vitest';
import { resolveRetracedCrud } from '../../src/observability/retraced-publisher.js';
import { normalizeHttpRoute, sanitizeMetricLabels } from '../../src/observability/telemetry-sanitizer.js';
import { validateObjectKey } from '../../src/repositories/sync-object-store.js';
import { validateSyncRelativePath } from '../../src/repositories/sync-repository.js';

describe('OLTP sync engine unit guards', () => {
  it('validates sync relative paths strictly', () => {
    expect(validateSyncRelativePath('docs/q4/report.pdf')).toEqual({
      normalized: 'docs/q4/report.pdf',
      segments: ['docs', 'q4', 'report.pdf'],
      dirSegments: ['docs', 'q4'],
      fileName: 'report.pdf',
    });

    const invalid = [
      '',
      '/abs/file.txt',
      'dir/',
      'a\\b.txt',
      '../escape.txt',
      'a/../../escape.txt',
      'a/./b.txt',
      ' reports/a.txt',
      'reports /a.txt',
      `${'あ'.repeat(100)}.txt`,
      '.files-sync-state.json',
      '.FILES-SYNC-STATE.JSON',
      '.Files-Sync-State.Journal.ndjson',
      '.FILES-SYNC.LOCK',
      'sub/.files-sync-tmp.1234',
      'sub/.FILES-SYNC-TMP.1234',
      'bad\u0000name.txt',
      Array.from({ length: 17 }, (_, i) => `d${i}`).join('/'),
    ];
    for (const raw of invalid) {
      expect(() => validateSyncRelativePath(raw)).toThrow();
    }
  });

  it('validates object store keys strictly', () => {
    expect(validateObjectKey('tenant-1/file-1/v1.bin')).toBe('tenant-1/file-1/v1.bin');
    expect(() => validateObjectKey('')).toThrow();
    expect(() => validateObjectKey('/leading')).toThrow();
    expect(() => validateObjectKey('a/../b')).toThrow();
    expect(() => validateObjectKey('a\\b')).toThrow();
    expect(() => validateObjectKey('a//b')).toThrow();
  });

  it('normalizes all 6 sync routes to low-cardinality templates', () => {
    const cases: Array<[string, string]> = [
      ['/v1/oltp/sync/bootstrap?folderId=abc', '/v1/oltp/sync/bootstrap'],
      ['/v1/oltp/sync/delta?sinceSeq=12', '/v1/oltp/sync/delta'],
      ['/v1/oltp/sync/uploads/init', '/v1/oltp/sync/uploads/init'],
      [
        '/v1/oltp/sync/uploads/11111111-1111-1111-1111-111111111111/chunks/3',
        '/v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex',
      ],
      [
        '/v1/oltp/sync/uploads/11111111-1111-1111-1111-111111111111/commit',
        '/v1/oltp/sync/uploads/:sessionId/commit',
      ],
      [
        '/v1/oltp/sync/files/22222222-2222-2222-2222-222222222222/chunks?offset=0&length=4096',
        '/v1/oltp/sync/files/:fileId/chunks',
      ],
    ];
    for (const [raw, expected] of cases) {
      expect(normalizeHttpRoute('GET', raw)).toBe(expected);
      expect(sanitizeMetricLabels({ 'http.route': expected })['http.route']).toBe(expected);
    }
  });

  it('maps sync.file.uploaded to Retraced CRUD "c"', () => {
    expect(resolveRetracedCrud('sync.file.uploaded')).toBe('c');
  });
});
