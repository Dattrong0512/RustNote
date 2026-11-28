mod auth;

use auth::Principal;
use futures_util::StreamExt;
use rustnote_core::{
    Identity, Note, NotePage, NoteWrite, PasswordChange, ShareInput, ShareLink, ShareMode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasm_bindgen::JsValue;
use worker::*;

// Worst-case JSON escaping of 12 x 256 KiB Markdown bodies remains below the
// desktop client's 24 MiB response cap.
const PAGE_SIZE: u64 = 12;

#[derive(Deserialize)]
struct NoteRow {
    id: String,
    title: String,
    body: String,
    attachments_json: String,
    revision: u64,
    deleted: u8,
}
impl NoteRow {
    fn note(self) -> Result<Note> {
        Ok(Note {
            id: self.id,
            title: self.title,
            body: self.body,
            attachments: serde_json::from_str(&self.attachments_json)
                .map_err(|e| Error::RustError(e.to_string()))?,
            revision: self.revision,
            deleted: self.deleted != 0,
        })
    }
}

#[derive(Deserialize)]
struct ShareRow {
    id: String,
    owner_sub: String,
    note_id: String,
    mode: String,
    password_salt: Option<String>,
    password_hash: Option<String>,
    version: u64,
    revoked: u8,
}

fn bind(db: &D1Database, sql: &str, values: &[JsValue]) -> Result<worker::D1PreparedStatement> {
    db.prepare(sql).bind(values)
}
fn s(value: &str) -> JsValue {
    JsValue::from_str(value)
}
fn n(value: u64) -> JsValue {
    JsValue::from_f64(value as f64)
}
fn bad(status: u16, message: &str) -> Result<Response> {
    let mut r = Response::from_json(&serde_json::json!({ "error": message }))?.with_status(status);
    r.headers_mut().set("Cache-Control", "no-store")?;
    Ok(r)
}
fn json<T: Serialize>(value: &T) -> Result<Response> {
    let mut r = Response::from_json(value)?;
    r.headers_mut().set("Cache-Control", "no-store")?;
    Ok(r)
}
fn empty(status: u16) -> Result<Response> {
    let mut r = Response::empty()?.with_status(status);
    r.headers_mut().set("Cache-Control", "no-store")?;
    Ok(r)
}
fn no_store(mut response: Response) -> Result<Response> {
    response.headers_mut().set("Cache-Control", "no-store")?;
    response
        .headers_mut()
        .set("X-Content-Type-Options", "nosniff")?;
    Ok(response)
}
fn host_origin(req: &Request) -> Result<String> {
    Ok(req.url()?.origin().ascii_serialization())
}
fn env_var(env: &Env, name: &str) -> Result<String> {
    Ok(env.var(name)?.to_string())
}
fn origin_ok(req: &Request, expected: &str) -> bool {
    req.headers()
        .get("origin")
        .ok()
        .flatten()
        .is_none_or(|o| o == expected)
}
fn uuid_ok(value: &str) -> bool {
    uuid::Uuid::parse_str(value)
        .is_ok_and(|id| id.get_version_num() == 4 && id.to_string() == value)
}
fn image_key(owner: &str, digest: &str) -> String {
    format!("{owner}/{digest}")
}

async fn read_body(req: &mut Request, max: usize) -> Result<Option<Vec<u8>>> {
    if let Some(len) = req.headers().get("content-length")? {
        if len.parse::<usize>().unwrap_or(usize::MAX) > max {
            return Ok(None);
        }
    }
    let mut stream = req.stream()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if bytes.len().saturating_add(chunk.len()) > max {
            return Ok(None);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(bytes))
}
async fn read_json<T: for<'de> Deserialize<'de>>(
    req: &mut Request,
    max: usize,
) -> Result<Option<T>> {
    let Some(bytes) = read_body(req, max).await? else {
        return Ok(None);
    };
    Ok(serde_json::from_slice(&bytes).ok())
}
async fn load_note(db: &D1Database, owner: &str, id: &str) -> Result<Option<Note>> {
    let row: Option<NoteRow> = bind(db, "SELECT id,title,body,attachments_json,revision,deleted FROM notes WHERE owner_sub=? AND id=?", &[s(owner), s(id)])?.first(None).await?;
    row.map(NoteRow::note).transpose()
}
async fn load_share(db: &D1Database, id: &str) -> Result<Option<ShareRow>> {
    bind(db, "SELECT id,owner_sub,note_id,mode,password_salt,password_hash,version,revoked FROM shares WHERE id=?", &[s(id)])?.first(None).await
}
fn share_link(row: &ShareRow, origin: &str) -> ShareLink {
    ShareLink {
        id: row.id.clone(),
        url: format!("{origin}/s/{}", row.id),
        mode: if row.mode == "editable" {
            ShareMode::Editable
        } else {
            ShareMode::ReadOnly
        },
        password_protected: row.password_hash.is_some(),
    }
}
async fn rate_limit(db: &D1Database, scope: &str, limit: u64, seconds: u64) -> Result<bool> {
    let now = js_sys::Date::now() as u64 / 1000;
    let window = (now / seconds) * seconds;
    bind(
        db,
        "DELETE FROM rate_limits WHERE window_start<?",
        &[n(now.saturating_sub(86400))],
    )?
    .run()
    .await?;
    let result = bind(db,
        "INSERT INTO rate_limits(scope,window_start,count) VALUES(?,?,1) ON CONFLICT(scope,window_start) DO UPDATE SET count=count+1 WHERE count<? RETURNING count",
        &[s(scope), n(window), n(limit)])?.all().await?;
    Ok(!result.results::<serde_json::Value>()?.is_empty())
}
fn ip(req: &Request) -> String {
    let raw = req
        .headers()
        .get("cf-connecting-ip")
        .ok()
        .flatten()
        .unwrap_or_default();
    hex::encode(Sha256::digest(raw.as_bytes()))[..32].to_owned()
}

#[event(fetch)]
pub async fn fetch(mut req: Request, env: Env, _ctx: worker::Context) -> Result<Response> {
    let owner_origin = env_var(&env, "OWNER_ORIGIN")?;
    let share_origin = env_var(&env, "SHARE_ORIGIN")?;
    let origin = host_origin(&req)?;
    let path = req.url()?.path().to_owned();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    let managed = owner_origin == share_origin;
    if origin == owner_origin {
        if path == "/health" && req.method() == Method::Get {
            return no_store(Response::ok("ok")?);
        }
        if !path.starts_with("/api/v1/") {
            if managed && path.starts_with("/s/") {
                return public_api(&mut req, &env, &segments, &share_origin).await;
            }
            return bad(404, "not_found");
        }
        if !matches!(req.method(), Method::Get) && !origin_ok(&req, &owner_origin) {
            return bad(403, "origin");
        }
        let principal = if managed {
            auth::authenticate_managed(&req, &env)
        } else {
            auth::authenticate_access(&req, &env).await
        };
        let Some(principal) = principal else {
            return bad(401, "unauthorized");
        };
        return owner_api(&mut req, &env, &principal, &segments, &share_origin).await;
    }
    if origin == share_origin {
        return public_api(&mut req, &env, &segments, &share_origin).await;
    }
    bad(404, "not_found")
}

async fn owner_api(
    req: &mut Request,
    env: &Env,
    principal: &Principal,
    p: &[&str],
    share_origin: &str,
) -> Result<Response> {
    let db = env.d1("DB")?;
    let owner = &principal.sub;
    match (req.method(), p) {
        (Method::Get, ["api", "v1", "me"]) => json(&Identity {
            subject: owner.clone(),
            email: principal.email.clone(),
        }),
        (Method::Get, ["api", "v1", "notes"]) => {
            let after = req
                .url()?
                .query_pairs()
                .find(|(k, _)| k == "after")
                .and_then(|(_, v)| v.parse::<u64>().ok())
                .unwrap_or(0);
            let rows = bind(&db, "SELECT c.seq,n.id,n.title,n.body,n.attachments_json,n.revision,n.deleted FROM changes c JOIN notes n ON n.owner_sub=c.owner_sub AND n.id=c.note_id WHERE c.owner_sub=? AND c.seq>? ORDER BY c.seq LIMIT 13", &[s(owner), n(after)])?.all().await?.results::<ChangeRow>()?;
            let has_more = rows.len() > PAGE_SIZE as usize;
            let mut notes = Vec::new();
            let mut next_cursor = after;
            for row in rows.into_iter().take(PAGE_SIZE as usize) {
                next_cursor = row.seq;
                notes.push(row.note.note()?);
            }
            json(&NotePage {
                notes,
                next_cursor,
                has_more,
            })
        }
        (Method::Put, ["api", "v1", "notes", id]) if uuid_ok(id) => {
            let Some(input): Option<NoteWrite> =
                read_json(req, rustnote_core::MAX_BODY_BYTES * 6 + 8192).await?
            else {
                return bad(400, "invalid_json");
            };
            if !uuid_ok(&input.mutation_id) {
                return bad(400, "invalid_mutation_id");
            }
            if let Err(e) = rustnote_core::validate_note_write(&input) {
                return bad(400, e);
            }
            write_note(&db, owner, id, &input).await
        }
        (Method::Put, ["api", "v1", "notes", id, "images", digest])
            if uuid_ok(id) && rustnote_core::valid_digest(digest) =>
        {
            put_image(req, env, owner, id, digest).await
        }
        (Method::Get, ["api", "v1", "notes", id, "images", digest])
            if uuid_ok(id) && rustnote_core::valid_digest(digest) =>
        {
            get_image(env, owner, id, digest).await
        }
        (Method::Get, ["api", "v1", "notes", id, "links"]) if uuid_ok(id) => {
            if load_note(&db, owner, id).await?.is_none() {
                return bad(404, "not_found");
            }
            let rows = bind(&db, "SELECT id,owner_sub,note_id,mode,password_salt,password_hash,version,revoked FROM shares WHERE owner_sub=? AND note_id=? AND revoked=0 ORDER BY created_at", &[s(owner), s(id)])?.all().await?.results::<ShareRow>()?;
            json(
                &rows
                    .iter()
                    .map(|r| share_link(r, share_origin))
                    .collect::<Vec<_>>(),
            )
        }
        (Method::Post, ["api", "v1", "notes", id, "links"]) if uuid_ok(id) => {
            let Some(input): Option<ShareInput> = read_json(req, 2048).await? else {
                return bad(400, "invalid_json");
            };
            create_share(&db, env, owner, id, input, share_origin).await
        }
        (Method::Patch, ["api", "v1", "notes", id, "links", link]) if uuid_ok(id) => {
            let Some(input): Option<ShareInput> = read_json(req, 2048).await? else {
                return bad(400, "invalid_json");
            };
            patch_share(&db, env, owner, id, link, input, share_origin).await
        }
        (Method::Delete, ["api", "v1", "notes", id, "links", link]) if uuid_ok(id) => {
            let result = bind(&db, "UPDATE shares SET revoked=1,version=version+1,updated_at=unixepoch() WHERE owner_sub=? AND note_id=? AND id=? AND revoked=0", &[s(owner), s(id), s(link)])?.run().await?;
            if result.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
                return bad(404, "not_found");
            }
            empty(204)
        }
        _ => bad(404, "not_found"),
    }
}

#[derive(Deserialize)]
struct ChangeRow {
    seq: u64,
    #[serde(flatten)]
    note: NoteRow,
}

async fn write_note(db: &D1Database, owner: &str, id: &str, input: &NoteWrite) -> Result<Response> {
    let input_hash = hex::encode(Sha256::digest(serde_json::to_vec(input)?));
    if let Some(previous) = bind(
        db,
        "SELECT note_id,input_hash,revision FROM mutations WHERE owner_sub=? AND mutation_id=?",
        &[s(owner), s(&input.mutation_id)],
    )?
    .first::<MutationRow>(None)
    .await?
    {
        return if previous.note_id == id && previous.input_hash == input_hash {
            json(&note_from_write(id, input, previous.revision))
        } else {
            bad(409, "mutation_id_reused")
        };
    }
    let current = load_note(db, owner, id).await?;
    if input.base_revision == 0 && current.is_some() {
        return Ok(json(&current.unwrap())?.with_status(409));
    }
    if input.base_revision > 0 && current.is_none() {
        return bad(404, "not_found");
    }
    if current
        .as_ref()
        .is_some_and(|n| n.revision != input.base_revision)
    {
        return Ok(json(&current.unwrap())?.with_status(409));
    }
    let next = note_from_write(id, input, input.base_revision + 1);
    for image in &next.attachments {
        let present: Option<serde_json::Value> = bind(db, "SELECT 1 AS found FROM image_blobs WHERE owner_sub=? AND digest=? AND media_type=? AND size=?", &[s(owner), s(&image.digest), s(&image.media_type), n(image.size)])?.first(None).await?;
        if present.is_none() {
            return bad(400, "missing_image");
        }
    }
    let attachments = serde_json::to_string(&next.attachments)?;
    let write = if input.base_revision == 0 {
        bind(
            db,
            "INSERT OR IGNORE INTO notes(owner_sub,id,title,body,attachments_json,revision,deleted,last_mutation_id) VALUES(?,?,?,?,?,1,?,?)",
            &[
                s(owner),
                s(id),
                s(&next.title),
                s(&next.body),
                s(&attachments),
                n(next.deleted as u64),
                s(&input.mutation_id),
            ],
        )?
    } else {
        bind(
            db,
            "UPDATE notes SET title=?,body=?,attachments_json=?,revision=revision+1,deleted=?,last_mutation_id=?,updated_at=unixepoch() WHERE owner_sub=? AND id=? AND revision=?",
            &[
                s(&next.title),
                s(&next.body),
                s(&attachments),
                n(next.deleted as u64),
                s(&input.mutation_id),
                s(owner),
                s(id),
                n(input.base_revision),
            ],
        )?
    };
    let receipt = bind(
        db,
        "INSERT INTO mutations(owner_sub,mutation_id,note_id,input_hash,revision) SELECT owner_sub,last_mutation_id,id,?,revision FROM notes WHERE owner_sub=? AND id=? AND last_mutation_id=?",
        &[s(&input_hash), s(owner), s(id), s(&input.mutation_id)],
    )?;
    match db.batch(vec![write, receipt]).await {
        Ok(results)
            if results
                .get(1)
                .and_then(|r| r.meta().ok().flatten())
                .and_then(|m| m.changes)
                .unwrap_or(0)
                == 1 =>
        {
            json(&next)
        }
        _ => {
            if let Some(previous) = bind(db, "SELECT note_id,input_hash,revision FROM mutations WHERE owner_sub=? AND mutation_id=?", &[s(owner), s(&input.mutation_id)])?.first::<MutationRow>(None).await? {
                if previous.note_id == id && previous.input_hash == input_hash { return json(&note_from_write(id, input, previous.revision)); }
            }
            match load_note(db, owner, id).await? {
                Some(note) => Ok(json(&note)?.with_status(409)),
                None => bad(404, "not_found"),
            }
        }
    }
}
#[derive(Deserialize)]
struct MutationRow {
    note_id: String,
    input_hash: String,
    revision: u64,
}
fn note_from_write(id: &str, input: &NoteWrite, revision: u64) -> Note {
    Note {
        id: id.to_owned(),
        title: input.title.clone(),
        body: input.body.clone(),
        attachments: input.attachments.clone(),
        revision,
        deleted: input.deleted,
    }
}

async fn put_image(
    req: &mut Request,
    env: &Env,
    owner: &str,
    id: &str,
    digest: &str,
) -> Result<Response> {
    let db = env.d1("DB")?;
    let media_type = req.headers().get("content-type")?.unwrap_or_default();
    if media_type != "image/png" && media_type != "image/jpeg" {
        return bad(415, "invalid_media_type");
    }
    if let Some(len) = req.headers().get("content-length")? {
        if len.parse::<usize>().unwrap_or(usize::MAX) > rustnote_core::MAX_IMAGE_BYTES as usize {
            return bad(413, "too_large");
        }
    }
    let Some(body) = read_body(req, rustnote_core::MAX_IMAGE_BYTES as usize).await? else {
        return bad(413, "too_large");
    };
    if body.is_empty() {
        return bad(400, "empty_image");
    }
    if hex::encode(Sha256::digest(&body)) != digest {
        return bad(400, "digest_mismatch");
    }
    if (media_type == "image/png" && !body.starts_with(b"\x89PNG\r\n\x1a\n"))
        || (media_type == "image/jpeg" && !body.starts_with(b"\xff\xd8\xff"))
    {
        return bad(415, "invalid_image");
    }
    let bucket = env.bucket("IMAGES")?;
    bucket
        .put(image_key(owner, digest), body.clone())
        .execute()
        .await?;
    bind(
        &db,
        "INSERT OR IGNORE INTO image_blobs(owner_sub,digest,media_type,size) VALUES(?,?,?,?)",
        &[s(owner), s(digest), s(&media_type), n(body.len() as u64)],
    )?
    .run()
    .await?;
    let _ = id; // Uploads may be staged before their note is created.
    empty(204)
}
async fn get_image(env: &Env, owner: &str, id: &str, digest: &str) -> Result<Response> {
    let db = env.d1("DB")?;
    let Some(note) = load_note(&db, owner, id).await? else {
        return bad(404, "not_found");
    };
    if note.deleted || !note.attachments.iter().any(|a| a.digest == digest) {
        return bad(404, "not_found");
    }
    image_response(env, owner, digest).await
}
async fn image_response(env: &Env, owner: &str, digest: &str) -> Result<Response> {
    let db = env.d1("DB")?;
    let Some(meta): Option<ImageRow> = bind(
        &db,
        "SELECT media_type FROM image_blobs WHERE owner_sub=? AND digest=?",
        &[s(owner), s(digest)],
    )?
    .first(None)
    .await?
    else {
        return bad(404, "not_found");
    };
    let Some(object) = env
        .bucket("IMAGES")?
        .get(image_key(owner, digest))
        .execute()
        .await?
    else {
        return bad(404, "not_found");
    };
    let mut response = Response::from_bytes(
        object
            .body()
            .ok_or(Error::RustError("missing body".into()))?
            .bytes()
            .await?,
    )?;
    response
        .headers_mut()
        .set("Content-Type", &meta.media_type)?;
    response
        .headers_mut()
        .set("Content-Security-Policy", "default-src 'none'; sandbox")?;
    no_store(response)
}
#[derive(Deserialize)]
struct ImageRow {
    media_type: String,
}

fn mode_str(mode: ShareMode) -> &'static str {
    match mode {
        ShareMode::ReadOnly => "read_only",
        ShareMode::Editable => "editable",
    }
}
async fn password_parts(
    env: &Env,
    input: &PasswordChange,
) -> Result<(Option<String>, Option<String>)> {
    match input {
        PasswordChange::Set(password) => {
            rustnote_core::validate_password(password).map_err(|e| Error::RustError(e.into()))?;
            let salt = auth::random_token(24);
            let pepper = env.secret("SHARE_PASSWORD_PEPPER")?.to_string();
            let hash = auth::password_hash(password, &salt, &pepper).await;
            Ok((Some(salt), Some(hash)))
        }
        _ => Ok((None, None)),
    }
}
async fn create_share(
    db: &D1Database,
    env: &Env,
    owner: &str,
    note_id: &str,
    input: ShareInput,
    share_origin: &str,
) -> Result<Response> {
    if matches!(input.password, PasswordChange::Keep) {
        return bad(400, "password_action");
    }
    let Some(note) = load_note(db, owner, note_id).await? else {
        return bad(404, "not_found");
    };
    if note.deleted {
        return bad(404, "not_found");
    }
    let (salt, hash) = password_parts(env, &input.password).await?;
    let id = auth::random_token(32);
    bind(db, "INSERT INTO shares(id,owner_sub,note_id,mode,password_salt,password_hash) VALUES(?,?,?,?,?,?)",
        &[s(&id), s(owner), s(note_id), s(mode_str(input.mode)), salt.as_deref().map_or(JsValue::NULL, s), hash.as_deref().map_or(JsValue::NULL, s)])?.run().await?;
    let row = load_share(db, &id)
        .await?
        .ok_or(Error::RustError("share missing".into()))?;
    json(&share_link(&row, share_origin))
}
async fn patch_share(
    db: &D1Database,
    env: &Env,
    owner: &str,
    note_id: &str,
    link_id: &str,
    input: ShareInput,
    share_origin: &str,
) -> Result<Response> {
    let Some(row) = load_share(db, link_id).await? else {
        return bad(404, "not_found");
    };
    if row.owner_sub != owner || row.note_id != note_id || row.revoked != 0 {
        return bad(404, "not_found");
    }
    let (salt, hash) = match &input.password {
        PasswordChange::Keep => (row.password_salt.clone(), row.password_hash.clone()),
        PasswordChange::Clear => (None, None),
        PasswordChange::Set(_) => password_parts(env, &input.password).await?,
    };
    bind(db, "UPDATE shares SET mode=?,password_salt=?,password_hash=?,version=version+1,updated_at=unixepoch() WHERE id=? AND owner_sub=? AND note_id=? AND revoked=0",
        &[s(mode_str(input.mode)), salt.as_deref().map_or(JsValue::NULL, s), hash.as_deref().map_or(JsValue::NULL, s), s(link_id), s(owner), s(note_id)])?.run().await?;
    let changed = load_share(db, link_id)
        .await?
        .ok_or(Error::RustError("share missing".into()))?;
    json(&share_link(&changed, share_origin))
}

fn share_cookie(req: &Request, id: &str) -> Option<String> {
    req.headers()
        .get("cookie")
        .ok()
        .flatten()?
        .split(';')
        .find_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            (name == format!("rn_share_{id}")).then(|| value.to_string())
        })
}
async fn share_authorized(req: &Request, env: &Env, share: &ShareRow) -> Result<bool> {
    if share.password_hash.is_none() {
        return Ok(true);
    }
    let Some(cookie) = share_cookie(req, &share.id) else {
        return Ok(false);
    };
    let mut parts = cookie.split('.');
    let (Some(version), Some(exp), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Ok(false);
    };
    if version.parse::<u64>().ok() != Some(share.version)
        || exp
            .parse::<u64>()
            .ok()
            .is_none_or(|e| e < js_sys::Date::now() as u64 / 1000)
    {
        return Ok(false);
    }
    let value = format!("{}.{}.{}", share.id, version, exp);
    let secret = env.secret("SHARE_COOKIE_SECRET")?.to_string();
    Ok(auth::constant_equal(
        mac,
        &auth::cookie_mac(&value, &secret).await,
    ))
}
fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn public_headers(mut response: Response) -> Result<Response> {
    response.headers_mut().set("Cache-Control", "no-store")?;
    response
        .headers_mut()
        .set("Referrer-Policy", "no-referrer")?;
    response
        .headers_mut()
        .set("X-Content-Type-Options", "nosniff")?;
    response.headers_mut().set("X-Frame-Options", "DENY")?;
    response.headers_mut().set("Content-Security-Policy", "default-src 'none'; img-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")?;
    Ok(response)
}

fn public_script(script: &'static str) -> Result<Response> {
    let mut response = Response::ok(script)?;
    response
        .headers_mut()
        .set("Content-Type", "text/javascript; charset=utf-8")?;
    public_headers(response)
}
async fn public_api(
    req: &mut Request,
    env: &Env,
    p: &[&str],
    share_origin: &str,
) -> Result<Response> {
    let db = env.d1("DB")?;
    if matches!(
        req.method(),
        Method::Post | Method::Put | Method::Patch | Method::Delete
    ) && req.headers().get("origin")?.as_deref() != Some(share_origin)
    {
        return bad(403, "origin");
    }
    let id = match p {
        ["s", id, ..]
            if id.len() == 43
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') =>
        {
            *id
        }
        _ => return bad(404, "not_found"),
    };
    let Some(share) = load_share(&db, id).await? else {
        return bad(404, "not_found");
    };
    if share.revoked != 0 {
        return bad(404, "not_found");
    }
    let Some(note) = load_note(&db, &share.owner_sub, &share.note_id).await? else {
        return bad(404, "not_found");
    };
    if note.deleted {
        return bad(404, "not_found");
    }
    if matches!(req.method(), Method::Post) || matches!(req.method(), Method::Patch) {
        let scope = format!(
            "{}:{}:{}",
            id,
            ip(req),
            if p.get(2) == Some(&"unlock") {
                "unlock"
            } else {
                "write"
            }
        );
        if !rate_limit(&db, &scope, 20, 60).await? {
            return bad(429, "rate_limited");
        }
    }
    if matches!((req.method(), p), (Method::Post, ["s", _, "unlock"])) {
        if share.password_hash.is_none() {
            return bad(404, "not_found");
        }
        let Some(body): Option<UnlockInput> = read_json(req, 2048).await? else {
            return bad(400, "invalid_json");
        };
        if body.password.len() > rustnote_core::MAX_SHARE_PASSWORD_BYTES {
            return bad(401, "invalid_password");
        }
        let salt = share.password_salt.as_deref().unwrap_or_default();
        let hash = auth::password_hash(
            &body.password,
            salt,
            &env.secret("SHARE_PASSWORD_PEPPER")?.to_string(),
        )
        .await;
        if !auth::constant_equal(&hash, share.password_hash.as_deref().unwrap_or_default()) {
            return bad(401, "invalid_password");
        }
        let expiry = js_sys::Date::now() as u64 / 1000 + 12 * 3600;
        let value = format!("{}.{}.{}", share.id, share.version, expiry);
        let mac = auth::cookie_mac(&value, &env.secret("SHARE_COOKIE_SECRET")?.to_string()).await;
        let cookie = format!(
            "rn_share_{}={}.{}.{}; Path=/s/{}; Max-Age=43200; HttpOnly; Secure; SameSite=Strict",
            share.id, share.version, expiry, mac, share.id
        );
        let mut response = empty(204)?;
        response.headers_mut().set("Set-Cookie", &cookie)?;
        return public_headers(response);
    }
    if matches!((req.method(), p), (Method::Get, ["s", _, "unlock.js"])) {
        return public_script(include_str!("unlock_note.js"));
    }
    if !share_authorized(req, env, &share).await? {
        if matches!((req.method(), p), (Method::Get, ["s", _])) {
            return public_headers(
                Response::from_html(PASSWORD_PAGE.replace("{link}", id))?.with_status(401),
            );
        }
        return bad(401, "password_required");
    }
    match (req.method(), p) {
        (Method::Get, ["s", _]) => {
            let rendered = rustnote_core::render_markdown(&note.body, |digest| {
                note.attachments
                    .iter()
                    .any(|a| a.digest == digest)
                    .then(|| format!("/s/{id}/images/{digest}"))
            });
            let editable = share.mode == "editable";
            let mut page = format!(
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Shared RustNote</title><style>body{{font:16px system-ui;max-width:48rem;margin:2rem auto;padding:0 1rem;color:#20242a}}main{{line-height:1.6}}img{{max-width:100%}}textarea,input{{box-sizing:border-box;width:100%;padding:.6rem;margin:.4rem 0}}textarea{{min-height:15rem}}button{{padding:.6rem 1rem}}small{{color:#666}}</style></head><body data-revision=\"{}\" data-share-version=\"{}\"><main>",
                note.revision, share.version
            );
            page.push_str(&format!(
                "<h1>{}</h1><article>{}</article>",
                html_escape(&note.title),
                rendered
            ));
            if editable {
                page.push_str(&format!(
                    r#"<section><h2>Edit note</h2>
<form id="edit" method="post" action="/s/{id}/note">
<label>Title<input name="title" maxlength="512" value="{}"></label>
<label>Markdown<textarea name="body">{}</textarea></label>
<button>Save</button> <small id="status" role="status"></small>
</form></section>"#,
                    html_escape(&note.title),
                    html_escape(&note.body),
                ));
            }
            page.push_str(&format!(
                r#"</main><script src="/s/{id}/shared.js"></script></body></html>"#
            ));
            public_headers(Response::from_html(page)?)
        }
        (Method::Get, ["s", _, "shared.js"]) => public_script(include_str!("shared_note.js")),
        (Method::Get, ["s", _, "status"]) => {
            json(&serde_json::json!({ "revision": note.revision, "share_version": share.version }))
        }
        (Method::Get, ["s", _, "images", digest])
            if rustnote_core::valid_digest(digest)
                && note.attachments.iter().any(|a| a.digest == *digest) =>
        {
            image_response(env, &share.owner_sub, digest).await
        }
        (Method::Patch, ["s", _, "note"]) if share.mode == "editable" => {
            let Some(input): Option<PublicEdit> =
                read_json(req, rustnote_core::MAX_BODY_BYTES * 6 + 4096).await?
            else {
                return bad(400, "invalid_json");
            };
            if let Err(e) = rustnote_core::validate_note_text(&input.title, &input.body) {
                return bad(400, e);
            }
            if input.base_revision != note.revision {
                return bad(409, "note_changed");
            }
            let digests = rustnote_core::attachment_digests(&input.body);
            let attachments: Vec<_> = note
                .attachments
                .iter()
                .filter(|attachment| digests.contains(&attachment.digest))
                .collect();
            let attachments_json = serde_json::to_string(&attachments)?;
            let result = bind(&db, "UPDATE notes SET title=?,body=?,attachments_json=?,revision=revision+1,last_mutation_id=?,updated_at=unixepoch() WHERE owner_sub=? AND id=? AND revision=? AND deleted=0 AND EXISTS(SELECT 1 FROM shares WHERE id=? AND version=? AND revoked=0 AND mode='editable')",
                &[s(&input.title), s(&input.body), s(&attachments_json), s(&format!("share:{}", auth::random_token(12))), s(&share.owner_sub), s(&share.note_id), n(input.base_revision), s(id), n(share.version)])?.run().await?;
            if result.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
                return bad(409, "note_or_link_changed");
            }
            json(&serde_json::json!({ "revision": input.base_revision + 1 }))
        }
        _ => bad(404, "not_found"),
    }
}
#[derive(Deserialize)]
struct UnlockInput {
    password: String,
}
#[derive(Deserialize)]
struct PublicEdit {
    title: String,
    body: String,
    base_revision: u64,
}
const PASSWORD_PAGE: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Password required</title>
<meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body><main><h1>Password required</h1>
<form id="unlock" method="post" action="/s/{link}/unlock">
<label>Password <input name="password" type="password" required autocomplete="current-password"></label>
<button>Open note</button><p id="status" role="status"></p>
</form></main><script src="/s/{link}/unlock.js"></script></body></html>"#;
