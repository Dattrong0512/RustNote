import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

const origin = 'https://rustnote-managed.example.workers.dev';
const token = randomBytes(32).toString('base64url');
const hash = createHash('sha256').update(token).digest('hex');
const subject = 'managed:account-1';

async function setup(t, bindings) {
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: [
      { type: 'ESModule', path: resolve('build/index.js') },
      { type: 'CompiledWasm', path: resolve('build/index_bg.wasm') },
    ],
    modulesRoot: resolve('build'),
    compatibilityDate: '2026-11-28',
    compatibilityFlags: ['nodejs_compat'],
    d1Databases: { DB: 'rustnote-managed-test' },
    r2Buckets: { IMAGES: 'rustnote-managed-images' },
    bindings: {
      OWNER_ORIGIN: origin,
      SHARE_ORIGIN: origin,
      MANAGED_SUBJECT: subject,
      MANAGED_EMAIL: 'owner@example.com',
      MANAGED_SYNC_HASH: hash,
      SHARE_PASSWORD_PEPPER: 'managed-test-pepper',
      SHARE_COOKIE_SECRET: 'managed-test-cookie',
      ...bindings,
    },
  }));
  t.after(() => mf.dispose());
  const db = await mf.getD1Database('DB');
  const migration = await readFile(new URL('../migrations/0001_initial.sql', import.meta.url), 'utf8');
  await db.batch(migration.trim().split(/;\r?\n\r?\n/).filter(Boolean)
    .map(statement => db.prepare(statement.replace(/;\s*$/, ''))));
  return { mf, db, bucket: await mf.getR2Bucket('IMAGES') };
}

test('managed bearer authenticates owner while same-origin shares stay public', async t => {
  const { mf, db, bucket } = await setup(t);
  const request = (path, init = {}) => mf.dispatchFetch(`${origin}${path}`, init);
  const auth = { authorization: `Bearer ${token}` };
  const owner = (path, init = {}) => request(`/api/v1${path}`, {
    ...init, headers: { ...auth, ...init.headers },
  });

  for (const headers of [{}, { authorization: `Bearer ${randomBytes(32).toString('base64url')}` },
    { 'cf-access-jwt-assertion': token }, { authorization: token },
    { authorization: `Bearer ${token}x` }]) {
    assert.equal((await request('/api/v1/me', { headers })).status, 401);
  }
  assert.deepEqual(await (await owner('/me')).json(), {
    subject, email: 'owner@example.com',
  });
  assert.equal((await owner('/me', { headers: { origin: 'https://evil.example' } })).status, 200);

  const id = randomUUID();
  const write = { mutation_id: randomUUID(), base_revision: 0, title: 'Managed note',
    body: 'Public body', attachments: [], deleted: false };
  assert.equal((await owner(`/notes/${id}`, { method: 'PUT',
    headers: { origin: 'https://evil.example', 'content-type': 'application/json' },
    body: JSON.stringify(write) })).status, 403);
  const saved = await owner(`/notes/${id}`, { method: 'PUT',
    headers: { origin, 'content-type': 'application/json' }, body: JSON.stringify(write) });
  assert.equal(saved.status, 200);
  assert.equal((await (await owner('/notes')).json()).notes[0].id, id);

  const image = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/lXcAAAAASUVORK5CYII=', 'base64');
  const digest = createHash('sha256').update(image).digest('hex');
  await bucket.put(`${subject}/${digest}`, image);
  await db.prepare('INSERT INTO image_blobs(owner_sub,digest,media_type,size) VALUES(?,?,?,?)')
    .bind(subject, digest, 'image/png', image.length).run();
  await db.prepare('UPDATE notes SET body=?,attachments_json=? WHERE owner_sub=? AND id=?')
    .bind(`![pixel](attachment:${digest})`, JSON.stringify([{ digest, media_type: 'image/png', size: image.length }]), subject, id).run();
  const link = 'a'.repeat(43);
  await db.prepare("INSERT INTO shares(id,owner_sub,note_id,mode) VALUES(?,?,?,'read_only')")
    .bind(link, subject, id).run();

  assert.equal((await request(`/s/${link}`)).status, 200);
  assert.deepEqual(Buffer.from(await (await request(`/s/${link}/images/${digest}`)).arrayBuffer()), image);
  assert.equal((await request(`/s/${link}/note`, { method: 'PATCH', headers: { origin },
    body: JSON.stringify({ title: 'Unauthorized', body: 'Bad', base_revision: 1 }) })).status, 404);
  assert.equal((await request('/api/v1/me')).status, 401);
  assert.equal((await request('/s/nope')).status, 404);
});

test('managed mode fails closed when the sync hash is absent', async t => {
  const { mf } = await setup(t, { MANAGED_SYNC_HASH: '' });
  assert.equal((await mf.dispatchFetch(`${origin}/api/v1/me`, {
    headers: { authorization: `Bearer ${token}` },
  })).status, 401);
});
