use serde::Deserialize;
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use worker::{Env, Request};

#[derive(Clone, Debug, Deserialize)]
pub struct Principal {
    pub sub: String,
    #[serde(default)]
    pub email: String,
}

#[wasm_bindgen(inline_js = r#"
const utf8 = new TextEncoder();
const b64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), c => c.charCodeAt(0));
const b64url = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
function decode(s) { return JSON.parse(new TextDecoder().decode(b64(s))); }
export async function verify_access_jwt(token, issuer, audience) {
  try {
    if (!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer)) return null;
    if (token.length > 16384) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const header = decode(parts[0]);
    if (header.alg !== 'RS256' || typeof header.kid !== 'string' || header.kid.length > 256) return null;
    const response = await fetch(issuer + '/cdn-cgi/access/certs', { redirect: 'manual', cf: { cacheTtl: 300 } });
    if (!response.ok) return null;
    const jwks = await response.json();
    const key = jwks.keys?.find(k => k.kid === header.kid && k.kty === 'RSA' && (!k.alg || k.alg === 'RS256') && (!k.use || k.use === 'sig'));
    if (!key) return null;
    const cryptoKey = await crypto.subtle.importKey('jwk', key, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, b64(parts[2]), utf8.encode(parts[0] + '.' + parts[1]))) return null;
    const p = decode(parts[1]), now = Math.floor(Date.now() / 1000);
    if (p.iss !== issuer || p.type !== 'app' || !Array.isArray(p.aud) || !p.aud.includes(audience)) return null;
    if (!Number.isSafeInteger(p.exp) || p.exp <= now || !Number.isSafeInteger(p.nbf) || p.nbf > now || !Number.isSafeInteger(p.iat) || p.iat > now) return null;
    if (typeof p.sub !== 'string' || !p.sub || p.sub.length > 256 || typeof p.email !== 'string') return null;
    return JSON.stringify({ sub: p.sub, email: p.email });
  } catch { return null; }
}
export function random_token(bytes) { return b64url(crypto.getRandomValues(new Uint8Array(bytes))); }
export async function password_hash(password, salt, pepper) {
  const material = await crypto.subtle.importKey('raw', utf8.encode(password + pepper), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: utf8.encode(salt), iterations: 100000, hash: 'SHA-256' }, material, 256);
  return b64url(new Uint8Array(bits));
}
export async function cookie_mac(value, secret) {
  const key = await crypto.subtle.importKey('raw', utf8.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8.encode(value))));
}
export function constant_equal(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = utf8.encode(a), y = utf8.encode(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0;
}
"#)]
extern "C" {
    #[wasm_bindgen(catch)]
    async fn verify_access_jwt(
        token: &str,
        issuer: &str,
        audience: &str,
    ) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = random_token)]
    pub fn random_token(bytes: u32) -> String;
    #[wasm_bindgen(js_name = password_hash)]
    pub async fn password_hash(password: &str, salt: &str, pepper: &str) -> String;
    #[wasm_bindgen(js_name = cookie_mac)]
    pub async fn cookie_mac(value: &str, secret: &str) -> String;
    #[wasm_bindgen(js_name = constant_equal)]
    pub fn constant_equal(a: &str, b: &str) -> bool;
}

pub async fn authenticate_access(req: &Request, env: &Env) -> Option<Principal> {
    let issuer = env.var("ACCESS_ISSUER").ok()?.to_string();
    let audience = env.var("ACCESS_AUDIENCE").ok()?.to_string();
    let token = req.headers().get("cf-access-jwt-assertion").ok()??;
    let json = verify_access_jwt(&token, &issuer, &audience)
        .await
        .ok()?
        .as_string()?;
    serde_json::from_str(&json).ok()
}

pub fn authenticate_managed(req: &Request, env: &Env) -> Option<Principal> {
    let subject = env.var("MANAGED_SUBJECT").ok()?.to_string();
    let email = env.var("MANAGED_EMAIL").ok()?.to_string();
    let expected = env.secret("MANAGED_SYNC_HASH").ok()?.to_string();
    if subject.is_empty()
        || subject.len() > 256
        || email.is_empty()
        || email.len() > 320
        || expected.len() != 64
        || !expected.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let header = req.headers().get("authorization").ok()??;
    let token = header.strip_prefix("Bearer ")?;
    // The provisioner issues a canonical 256-bit base64url token. Restricting its
    // shape prevents arbitrary or malformed Authorization values being accepted.
    if token.len() != 43
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let digest = hex::encode(Sha256::digest(token.as_bytes()));
    if !constant_equal(&digest, &expected.to_ascii_lowercase()) {
        return None;
    }
    Some(Principal {
        sub: subject,
        email,
    })
}
