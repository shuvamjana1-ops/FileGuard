import test from 'node:test';
import assert from 'node:assert/strict';
import {
  formatBytes,
  formatHashStatus,
  formatUtcTimestamp,
  isDemoModeActive,
  requestJson,
  toManifestRows,
  truncateHash,
} from './format.ts';
import { resetDemoModeForTests } from './demoEngine.ts';

test('formatBytes formats zero, bytes, and KiB/MiB accurately', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(65536), '64.0 KiB');
  assert.equal(formatBytes(1024 * 1024), '1.0 MiB');
  assert.equal(formatBytes(null), '—');
});

test('formatUtcTimestamp renders readable UTC timestamp', () => {
  assert.equal(
    formatUtcTimestamp('2026-12-06T11:30:45.123456+00:00'),
    '2026-12-06 11:30:45 UTC'
  );
  assert.equal(formatUtcTimestamp(null), '—');
});

test('truncateHash shortens 64-char SHA-256 digests cleanly', () => {
  const digest = 'a'.repeat(64);
  assert.equal(truncateHash(digest, 8, 6), 'aaaaaaaa...aaaaaa');
  assert.equal(truncateHash('short'), 'short');
});

test('toManifestRows filters by relative path or SHA-256 prefix and sorts paths', () => {
  const rows = toManifestRows(
    {
      'scripts/check.sh': {
        sha256: '1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff',
        size_bytes: 42,
        modified_time: 100,
        modified_at: '2026-12-06T00:00:00+00:00',
      },
      'config/app.conf': {
        sha256: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
        size_bytes: 120,
        modified_time: 101,
        modified_at: '2026-12-06T00:01:00+00:00',
      },
    },
    ''
  );
  assert.deepEqual(
    rows.map((r) => r.relativePath),
    ['config/app.conf', 'scripts/check.sh']
  );

  const byPath = toManifestRows(
    {
      'config/app.conf': rows[0] ? { sha256: rows[0].sha256, size_bytes: 120, modified_time: 101, modified_at: rows[0].modifiedAt } : { sha256: '', size_bytes: 0, modified_time: 0, modified_at: '' },
      'scripts/check.sh': rows[1] ? { sha256: rows[1].sha256, size_bytes: 42, modified_time: 100, modified_at: rows[1].modifiedAt } : { sha256: '', size_bytes: 0, modified_time: 0, modified_at: '' },
    },
    'abcdef01'
  );
  assert.equal(byPath.length, 1);
  assert.equal(byPath[0].relativePath, 'config/app.conf');
});

test('formatHashStatus maps engine statuses to readable labels', () => {
  assert.equal(formatHashStatus('ok'), 'Verified (SHA-256 computed)');
  assert.equal(formatHashStatus('outside_root'), 'Blocked (outside authorized root)');
  assert.equal(formatHashStatus('skipped_symlink'), 'Skipped (symbolic link)');
  assert.equal(formatHashStatus(null), 'Unknown status');
});

test('requestJson returns parsed JSON on success and surfaces JSON or fallback errors', async () => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ ok: true, count: 3 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    const okData = await requestJson<{ ok: boolean; count: number }>('/api/test');
    assert.deepEqual(okData, { ok: true, count: 3 });

    globalThis.fetch = async () =>
      new Response(JSON.stringify({ ok: false, error: 'Baseline not found.' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      });
    await assert.rejects(
      () => requestJson('/api/test', undefined, 'Load failed'),
      /Baseline not found\./
    );

    globalThis.fetch = async () =>
      new Response('<html>502 Bad Gateway</html>', {
        status: 502,
        headers: { 'Content-Type': 'text/html' },
      });
    await assert.rejects(
      () => requestJson('/api/test', undefined, 'Load failed'),
      /Load failed \(HTTP 502\)/
    );
  } finally {
    resetDemoModeForTests();
    globalThis.fetch = originalFetch;
  }
});

test('requestJson activates Browser Demo Mode on HTML SPA fallback and computes real SHA-256 digests', async () => {
  const originalFetch = globalThis.fetch;
  resetDemoModeForTests();
  try {
    globalThis.fetch = async () =>
      new Response('<!doctype html><html><body>SPA</body></html>', {
        status: 200,
        headers: { 'Content-Type': 'text/html' },
      });

    const ws = await requestJson<{
      app: { name: string };
      baselines: Array<{ name: string }>;
      recent_scans: Array<{ id: number }>;
    }>('/api/workspace', undefined, 'Failed to initialize FileGuard workspace.');

    assert.equal(isDemoModeActive(), true);
    assert.equal(ws.app.name, 'FileGuard');
    assert.ok(ws.baselines.length >= 1);
    assert.ok(ws.recent_scans.length >= 1);

    const hashed = await requestJson<{ ok: boolean; sha256: string | null; status: string }>('/api/hash', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        rootDirectory: '/demo_workspace',
        relativePath: 'config/service.conf',
        followSymlinks: false,
      }),
    });
    assert.equal(hashed.ok, true);
    assert.equal(hashed.status, 'ok');
    assert.match(hashed.sha256 ?? '', /^[a-f0-9]{64}$/);

    const scanResult = await requestJson<{ scan_id: number; report: { status: string } }>('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        directory: '/demo_workspace',
        baselineName: 'demo-baseline',
      }),
    });
    assert.ok(scanResult.scan_id >= 3);
    assert.equal(scanResult.report.status, 'changes_detected');
  } finally {
    resetDemoModeForTests();
    globalThis.fetch = originalFetch;
  }
});
