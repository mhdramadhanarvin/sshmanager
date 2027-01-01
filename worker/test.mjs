// Usage: node test.mjs <baseUrl> <ownerToken>   (or env BASE_URL, OWNER_TOKEN)
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';

const base = (process.argv[2] || process.env.BASE_URL || 'http://127.0.0.1:8799').replace(/\/$/, '');
const token = process.argv[3] || process.env.OWNER_TOKEN;
assert.ok(token, 'owner token required');

const newId = () => randomUUID().replace(/-/g, '');
const blob = () => randomBytes(64).toString('base64');
const auth = { Authorization: `Bearer ${token}` };
const put = (id, body, headers = { ...auth, 'Content-Type': 'application/json' }) =>
  fetch(`${base}/api/shares/${id}`, { method: 'PUT', headers, body: typeof body === 'string' ? body : JSON.stringify(body) });
const redeem = (id) => fetch(`${base}/api/shares/${id}/redeem`, { method: 'POST' });
const del = (id, headers = auth) => fetch(`${base}/api/shares/${id}`, { method: 'DELETE', headers });

const tests = {
  'missing token gives 401': async () => {
    const r = await put(newId(), { blob: blob(), ttlSeconds: 900 }, { 'Content-Type': 'application/json' });
    assert.equal(r.status, 401);
  },
  'wrong token gives 401': async () => {
    const r = await put(newId(), { blob: blob(), ttlSeconds: 900 }, { Authorization: 'Bearer nope', 'Content-Type': 'application/json' });
    assert.equal(r.status, 401);
  },
  'create gives 201 and redeem returns the blob once': async () => {
    const id = newId(), b = blob();
    assert.equal((await put(id, { blob: b, ttlSeconds: 900 })).status, 201);
    const r = await redeem(id);
    assert.equal(r.status, 200);
    assert.equal((await r.json()).blob, b);
  },
  '20 parallel redeems give exactly one 200': async () => {
    const id = newId();
    assert.equal((await put(id, { blob: blob(), ttlSeconds: 900 })).status, 201);
    const statuses = (await Promise.all(Array.from({ length: 20 }, () => redeem(id)))).map((r) => r.status);
    assert.equal(statuses.filter((s) => s === 200).length, 1, `statuses: ${statuses}`);
    assert.equal(statuses.filter((s) => s === 404).length, 19, `statuses: ${statuses}`);
  },
  'redeem after delete gives 404': async () => {
    const id = newId();
    await put(id, { blob: blob(), ttlSeconds: 900 });
    assert.equal((await del(id)).status, 204);
    assert.equal((await redeem(id)).status, 404);
  },
  'DELETE with no auth gives 401 and keeps the share': async () => {
    const id = newId();
    await put(id, { blob: blob(), ttlSeconds: 900 });
    assert.equal((await del(id, {})).status, 401);
    assert.equal((await redeem(id)).status, 200);
  },
  'DELETE of unknown ID gives 204': async () => {
    assert.equal((await del(newId())).status, 204);
  },
  'redeem of unknown ID gives 404': async () => {
    assert.equal((await redeem(newId())).status, 404);
  },
  'duplicate ID gives 409': async () => {
    const id = newId();
    assert.equal((await put(id, { blob: blob(), ttlSeconds: 900 })).status, 201);
    assert.equal((await put(id, { blob: blob(), ttlSeconds: 900 })).status, 409);
  },
  'TTL 3601 gives 400': async () => {
    assert.equal((await put(newId(), { blob: blob(), ttlSeconds: 3601 })).status, 400);
  },
  'TTL 59 and non-integer TTL give 400': async () => {
    assert.equal((await put(newId(), { blob: blob(), ttlSeconds: 59 })).status, 400);
    assert.equal((await put(newId(), { blob: blob(), ttlSeconds: 900.5 })).status, 400);
  },
  'empty or non-base64 blob gives 400': async () => {
    assert.equal((await put(newId(), { blob: '', ttlSeconds: 900 })).status, 400);
    assert.equal((await put(newId(), { blob: 'not base64!', ttlSeconds: 900 })).status, 400);
  },
  'GET /s/:id does not consume the share': async () => {
    const id = newId();
    await put(id, { blob: blob(), ttlSeconds: 900 });
    const page = await fetch(`${base}/s/${id}`);
    assert.equal(page.status, 200);
    await page.text();
    assert.equal((await redeem(id)).status, 200);
  },
  'oversize body gives 413 (Content-Length)': async () => {
    const big = JSON.stringify({ blob: 'A'.repeat(17 * 1024), ttlSeconds: 900 });
    assert.equal((await put(newId(), big)).status, 413);
  },
  'oversize body gives 413 (streamed, no Content-Length)': async () => {
    const big = JSON.stringify({ blob: 'A'.repeat(17 * 1024), ttlSeconds: 900 });
    const stream = new ReadableStream({
      start(c) { c.enqueue(new TextEncoder().encode(big)); c.close(); },
    });
    const r = await fetch(`${base}/api/shares/${newId()}`, {
      method: 'PUT', headers: { ...auth, 'Content-Type': 'application/json' }, body: stream, duplex: 'half',
    });
    assert.equal(r.status, 413);
  },
  'bad ID gives 400 on API and 404 on page': async () => {
    assert.equal((await put('XYZ', { blob: blob(), ttlSeconds: 900 })).status, 400);
    assert.equal((await fetch(`${base}/api/shares/NOTHEX/redeem`, { method: 'POST' })).status, 400);
    assert.equal((await fetch(`${base}/s/NOTHEX`)).status, 404);
  },
  'security headers on API and page': async () => {
    const r = await redeem(newId());
    assert.equal(r.headers.get('cache-control'), 'no-store');
    assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    const id = newId();
    await put(id, { blob: blob(), ttlSeconds: 900 });
    const p = await fetch(`${base}/s/${id}`);
    const html = await p.text();
    const csp = p.headers.get('content-security-policy');
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /base-uri 'none'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.equal(p.headers.get('x-robots-tag'), 'noindex');
    assert.equal(p.headers.get('cache-control'), 'no-store');
    const nonce = /nonce-([A-Za-z0-9+/=]+)/.exec(csp)[1];
    assert.ok(html.includes(`<script nonce="${nonce}">`), 'script nonce matches CSP');
    assert.ok(!html.includes('__NONCE__'));
  },
  'unknown route gives 404': async () => {
    assert.equal((await fetch(`${base}/nope`)).status, 404);
  },
};

let failed = 0;
for (const [name, fn] of Object.entries(tests)) {
  try {
    await fn();
    console.log(`ok   - ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL - ${name}\n       ${e.message.split('\n').join('\n       ')}`);
  }
}
if (failed) {
  console.log(`${failed} failed`);
  process.exit(1);
}
console.log(`PASS: ${Object.keys(tests).length} tests`);
