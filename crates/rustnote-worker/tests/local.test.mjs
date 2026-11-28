import assert from 'node:assert/strict';
import { createHash, pbkdf2Sync } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

const noteId = '11111111-1111-4111-8111-111111111111';
const readId = 'a'.repeat(43);
const editId = 'b'.repeat(43);
const passId = 'c'.repeat(43);
const passEditId = 'd'.repeat(43);
const pepper = 'test-only-password-pepper';
const cookieSecret = 'test-only-cookie-secret';
const base = 'https://share.example.com';

async function setup(t) {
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
      OWNER_ORIGIN: 'https://api.example.com',
      SHARE_ORIGIN: base,
      ACCESS_ISSUER: 'https://rustnote-test.cloudflareaccess.com',
      ACCESS_AUDIENCE: 'rustnote-test',
      SHARE_PASSWORD_PEPPER: pepper,
      SHARE_COOKIE_SECRET: cookieSecret,
    },
  }));
  t.after(() => mf.dispose());
  const db = await mf.getD1Database('DB');
  const migration = await readFile(new URL('../migrations/0001_initial.sql', import.meta.url), 'utf8');
  const statements = migration.trim().split(/;\r?\n\r?\n/).filter(Boolean);
  await db.batch(statements.map(statement => db.prepare(statement.replace(/;\s*$/, ''))));
  return { mf, db, bucket: await mf.getR2Bucket('IMAGES') };
}

test('public shares enforce passwords, images, edits, revisions, and revocation', async t => {
  const { mf, db, bucket } = await setup(t);
  const password = 'correct horse battery';
  const salt = 'integration-salt';
  const hash = pbkdf2Sync(password + pepper, salt, 100000, 32, 'sha256').toString('base64url');
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/lXcAAAAASUVORK5CYII=', 'base64');
  const digest = createHash('sha256').update(png).digest('hex');
  const attachments = JSON.stringify([{ digest, media_type: 'image/png', size: png.length }]);
  await bucket.put(`owner/${digest}`, png, { httpMetadata: { contentType: 'image/png' } });
  await db.prepare('INSERT INTO notes(owner_sub,id,title,body,attachments_json,revision,deleted,last_mutation_id) VALUES(?,?,?,?,?,1,0,?)')
    .bind('owner', noteId, 'First', `Hello **world** ![pixel](attachment:${digest})`, attachments, 'seed').run();
  await db.prepare('INSERT INTO image_blobs(owner_sub,digest,media_type,size) VALUES(?,?,?,?)').bind('owner', digest, 'image/png', png.length).run();
  for (const [id, mode, protectedLink] of [
    [readId, 'read_only', false], [editId, 'editable', false],
    [passId, 'read_only', true], [passEditId, 'editable', true],
  ]) {
    await db.prepare('INSERT INTO shares(id,owner_sub,note_id,mode,password_salt,password_hash) VALUES(?,?,?,?,?,?)')
      .bind(id, 'owner', noteId, mode, protectedLink ? salt : null, protectedLink ? hash : null).run();
  }
  const request = (path, init) => mf.dispatchFetch(`${base}${path}`, init);
  const edit = (id, revision, headers = {}, body = `New text ![Image](attachment:${digest})`) => request(`/s/${id}/note`, {
    method: 'PATCH', headers: { origin: base, 'content-type': 'application/json', ...headers },
    body: JSON.stringify({ title: 'Edited', body, base_revision: revision }),
  });
  const unlock = (id, phrase) => request(`/s/${id}/unlock`, {
    method: 'POST', headers: { origin: base, 'content-type': 'application/json' }, body: JSON.stringify({ password: phrase }),
  });

  const read = await request(`/s/${readId}`);
  assert.equal(read.status, 200);
  assert.match(await read.text(), /<strong>world<\/strong>/);
  assert.equal(read.headers.get('cache-control'), 'no-store');
  const image = await request(`/s/${readId}/images/${digest}`);
  assert.equal(image.status, 200);
  assert.equal(image.headers.get('content-type'), 'image/png');
  assert.deepEqual(Buffer.from(await image.arrayBuffer()), png);
  assert.equal((await request('/api/v1/me')).status, 404);
  assert.equal((await edit(readId, 1)).status, 404);
  assert.equal((await request(`/s/${editId}/note`, { method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title: 'Bad', body: 'Bad', base_revision: 1 }) })).status, 403);
  assert.equal((await edit(editId, 1)).status, 200);
  assert.equal((await edit(editId, 1)).status, 409);

  assert.equal((await request(`/s/${passId}`)).status, 401);
  assert.equal((await request(`/s/${passId}/images/${digest}`)).status, 401);
  assert.equal((await unlock(passId, 'incorrect')).status, 401);
  const unlocked = await unlock(passId, password);
  assert.equal(unlocked.status, 204);
  const cookie = unlocked.headers.get('set-cookie')?.split(';')[0];
  assert.ok(cookie);
  assert.equal((await request(`/s/${passId}`, { headers: { cookie } })).status, 200);
  assert.equal((await request(`/s/${passId}/images/${digest}`, { headers: { cookie } })).status, 200);
  assert.equal((await edit(passEditId, 2)).status, 401);
  const unlockedEdit = await unlock(passEditId, password);
  assert.equal(unlockedEdit.status, 204);
  const editCookie = unlockedEdit.headers.get('set-cookie')?.split(';')[0];
  assert.ok(editCookie);
  assert.equal((await edit(passEditId, 2, { cookie: editCookie })).status, 200);

  await db.prepare('UPDATE shares SET revoked=1,version=version+1 WHERE id=?').bind(passId).run();
  assert.equal((await request(`/s/${passId}`, { headers: { cookie } })).status, 404);
  assert.equal((await request(`/s/${passId}/images/${digest}`, { headers: { cookie } })).status, 404);
  assert.equal((await edit(passEditId, 3, { cookie: editCookie }, 'Remove the image')).status, 200);
  assert.equal((await request(`/s/${readId}/images/${digest}`)).status, 404);
  await db.prepare('UPDATE shares SET revoked=1,version=version+1 WHERE id=?').bind(passEditId).run();
  assert.equal((await edit(passEditId, 4, { cookie: editCookie })).status, 404);
});
