import { describe, expect, it } from 'vitest';
import {
  extractExplainMetrics,
  parsePeakRssMiB,
  percentile,
  summarizeLatencies,
} from '../../scripts/lib/bench-utils.mjs';

describe('AC-25 bench-utils', () => {
  it('computes nearest-rank percentiles and summary statistics accurately', () => {
    expect(percentile([], 95)).toBe(0);
    expect(percentile([10, 20, 30, 40, 50], 50)).toBe(30);
    expect(percentile([10, 20, 30, 40, 50], 95)).toBe(50);

    const summary = summarizeLatencies([12.3456, 2.0, 5.5, 8.2, 4.1]);
    expect(summary.count).toBe(5);
    expect(summary.minMs).toBe(2);
    expect(summary.maxMs).toBe(12.346);
    expect(summary.p50Ms).toBe(5.5);
    expect(summary.p95Ms).toBe(12.346);
    expect(summary.meanMs).toBe(6.429);
  });

  it('parses peak RSS from macOS (/usr/bin/time -l) and Linux (/usr/bin/time -v)', () => {
    const darwinStderr = `
        0.42 real         0.18 user         0.09 sys
            20971520  maximum resident set size
    `;
    expect(parsePeakRssMiB(darwinStderr, 'darwin')).toBe(20);

    const linuxStderr = `
\tUser time (seconds): 0.18
\tMaximum resident set size (kbytes): 15360
    `;
    expect(parsePeakRssMiB(linuxStderr, 'linux')).toBe(15);
    expect(parsePeakRssMiB('', 'darwin')).toBeNull();
    expect(parsePeakRssMiB('no rss info', 'linux')).toBeNull();
  });

  it('extracts execution metrics and index names from EXPLAIN FORMAT JSON output', () => {
    const explainJson = [
      {
        'Planning Time': 0.4567,
        'Execution Time': 2.3456,
        Plan: {
          'Node Type': 'Limit',
          'Shared Hit Blocks': 120,
          'Shared Read Blocks': 8,
          Plans: [
            {
              'Node Type': 'Index Scan',
              'Relation Name': 'files',
              'Index Name': 'idx_files_keyset',
              'Actual Rows': 50,
              'Actual Loops': 1,
              Plans: [
                {
                  'Node Type': 'Index Only Scan',
                  'Relation Name': 'folder_closures',
                  'Index Name': 'folder_closures_pkey',
                  'Actual Rows': 1,
                  'Actual Loops': 50,
                },
              ],
            },
          ],
        },
      },
    ];

    const metrics = extractExplainMetrics(explainJson);
    expect(metrics.planningTimeMs).toBe(0.457);
    expect(metrics.executionTimeMs).toBe(2.346);
    expect(metrics.sharedHitBlocks).toBe(120);
    expect(metrics.sharedReadBlocks).toBe(8);
    expect(metrics.topNodeType).toBe('Limit');
    expect(metrics.indexNames).toEqual(['idx_files_keyset', 'folder_closures_pkey']);
    expect(metrics.summary).toContain('Index Scan on files using idx_files_keyset');
  });
});
