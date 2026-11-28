import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { Miniflare, Response, convertV4MiniflareOptions } from 'miniflare';

const issuer = 'https://rustnote-test.cloudflareaccess.com';
const audience = 'rustnote-test';
const api = 'https://api.example.com';

test('signed Access owners sync by cursor and writes are isolated and retry safe', async t => {
  const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const key = { ...keys.publicKey.export({ format: 'jwk' }), kid: 'test-key', alg: 'RS256' };
  const outboundRequests = [];
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: [
      { type: 'ESModule', path: resolve('build/index.js') },
      { type: 'CompiledWasm', path: resolve('build/index_bg.wasm') },
    ],
    modulesRoot: resolve('build'),
    compatibilityDate: '2026-11-28',
    compatibilityFlags: ['nodejs_compat'],
    d1Databases: { DB: 'rustnote-test' },
    r2Buckets: { IMAGES: 'rustnote-images-test' },
    bindings: {
      OWNER_ORIGIN: api,
      SHARE_ORIGIN: 'https://share.example.com',
      ACCESS_ISSUER: issuer,
      ACCESS_AUDIENCE: audience,
    },
    outboundService: (request) => {
      outboundRequests.push(request.url);
      if (request.url !== `${issuer}/cdn-cgi/access/certs`) return new Response(null, { status: 404 });
      return new Response(JSON.stringify({ keys: [key] }), {
        headers: { 'content-type': 'application/json' },
      });
    },
  }));
  t.after(() => mf.dispose());
  const db = await mf.getD1Database('DB');
  const migration = await readFile(new URL('../migrations/0001_initial.sql', import.meta.url), 'utf8');
  const statements = migration.trim().split(/;\r?\n\r?\n/).filter(Boolean);
  await db.batch(statements.map(statement => db.prepare(statement.replace(/;\s*$/, ''))));

  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  function token(subject, options = {}) {
    const claims = {
      sub: subject, email: `${subject}@example.com`, iss: issuer, aud: [audience],
      type: 'app', nbf: now - 1, iat: now - 1, exp: now + 600, ...options,
    };
    const message = `${encode({ alg: 'RS256', kid: key.kid })}.${encode(claims)}`;
    return `${message}.${sign('RSA-SHA256', Buffer.from(message), keys.privateKey).toString('base64url')}`;
  }
  function request(path, assertion, method = 'GET', body) {
    const headers = assertion ? { 'cf-access-jwt-assertion': assertion } : {};
    if (body !== undefined) headers['content-type'] = 'application/json';
    return mf.dispatchFetch(`${api}/api/v1${path}`, { method, headers, body: JSON.stringify(body) });
  }
  async function json(path, assertion, status, method, body) {
    const response = await request(path, assertion, method, body);
    const data = await response.text();
    assert.equal(response.status, status, data);
    return JSON.parse(data);
  }

  const owner = token('owner');
  const other = token('other');
  const notePath = `/notes/${randomUUID()}`;
  assert.equal((await request('/me')).status, 401);
  assert.equal((await request('/me', token('owner', { aud: ['other'] }))).status, 401);
  assert.equal((await request('/me', token('owner', { exp: now - 2 }))).status, 401);
  assert.ok(outboundRequests.includes(`${issuer}/cdn-cgi/access/certs`), JSON.stringify(outboundRequests));
  assert.deepEqual(await json('/me', owner, 200), { subject: 'owner', email: 'owner@example.com' });
  const first = { mutation_id: randomUUID(), base_revision: 0, title: 'Ghi chú', body: 'Ban đầu', attachments: [], deleted: false };
  const created = await json(notePath, owner, 200, 'PUT', first);
  assert.equal(created.revision, 1);
  const page = await json('/notes?after=0', owner, 200);
  assert.deepEqual(page.notes, [created]);
  assert.ok(page.next_cursor > 0);
  assert.deepEqual((await json('/notes?after=0', other, 200)).notes, []);
  assert.equal((await request(notePath, other, 'PUT', { ...first, mutation_id: randomUUID(), base_revision: 1 })).status, 404);

  const newer = { ...first, mutation_id: randomUUID(), base_revision: 1, body: 'Second device' };
  const saved = await json(notePath, owner, 200, 'PUT', newer);
  assert.equal(saved.revision, 2);
  assert.deepEqual(await json(notePath, owner, 200, 'PUT', first), created);
  assert.deepEqual(await json(notePath, owner, 409, 'PUT', { ...newer, mutation_id: randomUUID(), body: 'Stale first device' }), saved);
  const updated = await json(`/notes?after=${page.next_cursor}`, owner, 200);
  assert.deepEqual(updated.notes, [saved]);
  assert.deepEqual((await json(`/notes?after=${updated.next_cursor}`, owner, 200)).notes, []);
});
