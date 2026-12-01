// node --test relay/test.mjs : the worker against a fake upstream.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import worker from './worker.js';

const seen = [];
globalThis.fetch = async (url, init) => { seen.push({ url, ...init }); return Response.json({ credit: 11.1 }); };
const call = (method, path, headers = { Authorization: 'Bearer k' }, body) =>
  worker.fetch(new Request('https://relay.example' + path, { method, headers, body }));

test('preflight answers with CORS headers and no upstream call', async () => {
  const r = await call('OPTIONS', '/instances/', { Origin: 'null' });
  assert.equal(r.status, 204);
  assert.equal(r.headers.get('Access-Control-Allow-Origin'), '*');
  assert.match(r.headers.get('Access-Control-Allow-Headers'), /Authorization/);
  assert.equal(seen.length, 0);
});

test('allowed calls go to console.vast.ai with the caller\'s key, answers get CORS headers', async () => {
  const r = await call('GET', '/users/current/');
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('Access-Control-Allow-Origin'), '*');
  assert.equal((await r.json()).credit, 11.1);
  assert.equal(seen.at(-1).url, 'https://console.vast.ai/api/v0/users/current/');
  assert.equal(seen.at(-1).headers.Authorization, 'Bearer k');
  await call('PUT', '/asks/123/', undefined, '{"image":"x"}');
  assert.equal(seen.at(-1).method, 'PUT');
  assert.equal(seen.at(-1).body, '{"image":"x"}');
  await call('PUT', '/instances/9/', undefined, '{"label":"GO 1"}');
  assert.equal(seen.at(-1).url, 'https://console.vast.ai/api/v0/instances/9/');
  await call('PUT', '/instances/request_logs/9/', undefined, '{"tail":"2000"}');
  assert.equal(seen.at(-1).url, 'https://console.vast.ai/api/v0/instances/request_logs/9/');
  await call('GET', '/v1/instances/?limit=25&after_token=t');
  assert.equal(seen.at(-1).url, 'https://console.vast.ai/api/v1/instances/?limit=25&after_token=t');
  await call('DELETE', '/instances/9/');
  assert.equal(seen.at(-1).url, 'https://console.vast.ai/api/v0/instances/9/');
});

test('everything else is refused without reaching vast.ai', async () => {
  const n = seen.length;
  for (const [m, p] of [['GET', '/ssh/'], ['POST', '/users/current/'], ['GET', '/../x'],
    ['GET', '/instances/9/logs/'], ['PUT', '/asks/abc/'], ['PUT', '/instances/'], ['PUT', '/instances/request_logs/x/'], ['GET', 'https://evil.example/']]) {
    assert.equal((await call(m, p)).status, 404, `${m} ${p}`);
  }
  assert.equal((await worker.fetch(new Request('https://relay.example/users/current/'))).status, 401);
  assert.equal(seen.length, n);
});
