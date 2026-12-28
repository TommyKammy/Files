import assert from 'node:assert/strict';
import test from 'node:test';
import { grantPermission, revokePermission } from '@/lib/files-api/sharing';

test('grantPermission sends expectedVersion and revokePermission appends expectedVersion query param', async () => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string; body: string | null }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({
      url: String(input),
      method: init?.method ?? 'GET',
      body: typeof init?.body === 'string' ? init.body : null,
    });
    return new Response(JSON.stringify({ ok: true, version: 2 }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    await grantPermission({
      targetType: 'folder',
      targetId: 'fld-1',
      granteeType: 'user',
      granteeId: 'usr-1',
      role: 'editor',
      expectedPermissionId: 'perm-1',
      expectedVersion: 1,
    });
    await revokePermission('perm-1', { expectedVersion: 2 });
    await revokePermission('perm-2');
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(calls.length, 3);
  assert.equal(calls[0]!.method, 'POST');
  assert.equal(calls[0]!.url, '/api/permissions');
  assert.deepEqual(JSON.parse(calls[0]!.body ?? '{}'), {
    targetType: 'folder',
    targetId: 'fld-1',
    granteeType: 'user',
    granteeId: 'usr-1',
    role: 'editor',
    expectedPermissionId: 'perm-1',
    expectedVersion: 1,
  });
  assert.equal(calls[1]!.method, 'DELETE');
  assert.equal(calls[1]!.url, '/api/permissions/perm-1?expectedVersion=2');
  assert.equal(calls[2]!.method, 'DELETE');
  assert.equal(calls[2]!.url, '/api/permissions/perm-2');
});
