use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustnote_core::Identity;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ureq::Agent;
use ureq::http::Method;

use crate::{Client, Error, Result, decode, encode, managed_grant, other, send, wrangler};

const API: &str = "https://api.cloudflare.com/client/v4";
const WORKER_JS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/index.js"));
const WORKER_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/index_bg.wasm"));
const SCHEMA: &str = include_str!("../../rustnote-worker/migrations/0001_initial.sql");
const BOOTSTRAP_TABLE: &str = "CREATE TABLE IF NOT EXISTS rustnote_bootstrap (slot INTEGER PRIMARY KEY CHECK(slot=1), subject TEXT NOT NULL, sync_key TEXT NOT NULL, cookie_secret TEXT NOT NULL, password_pepper TEXT NOT NULL)";

pub enum SignIn {
    Connected {
        client: Client,
        identity: Identity,
        account_id: String,
    },
    ChooseAccount(Vec<Account>),
}

#[derive(Clone, Deserialize)]
pub struct Account {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize)]
struct CloudUser {
    id: String,
    email: String,
}

#[derive(Deserialize)]
struct Database {
    uuid: String,
    name: String,
}

#[derive(Deserialize)]
struct Subdomain {
    subdomain: String,
}

#[derive(Deserialize)]
struct WorkerRoute {
    enabled: bool,
}

#[derive(Deserialize)]
struct QueryResult<T> {
    success: bool,
    results: Option<Vec<T>>,
}

#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    result: Option<T>,
    #[serde(default)]
    errors: Vec<ApiError>,
}

#[derive(Deserialize)]
struct ApiError {
    code: u64,
}

#[derive(Deserialize)]
struct WorkspaceKeys {
    subject: String,
    sync_key: String,
    cookie_secret: String,
    password_pepper: String,
}

pub enum LoginProgress {
    Url(String),
    Authorized,
}

pub fn sign_in(
    tool_dir: &Path,
    preferred_account: Option<&str>,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(LoginProgress),
) -> Result<Option<SignIn>> {
    let result = (|| {
        let Some(token) =
            wrangler::login(tool_dir, cancelled, |url| progress(LoginProgress::Url(url)))?
        else {
            return Ok(None);
        };
        if cancelled.load(Ordering::Relaxed) {
            return Ok(None);
        }
        progress(LoginProgress::Authorized);
        select_account(
            &CloudApi::new(token).with_cancellation(cancelled),
            preferred_account,
        )
        .map(Some)
    })();
    if !matches!(result, Ok(Some(SignIn::ChooseAccount(_)))) {
        wrangler::logout(tool_dir);
    }
    result
}

fn select_account(api: &CloudApi<'_>, preferred_account: Option<&str>) -> Result<SignIn> {
    let user = api.user()?;
    let accounts = api.accounts()?;
    if let Some(account) = accounts
        .iter()
        .find(|account| Some(account.id.as_str()) == preferred_account)
    {
        return api.provision(&user, account);
    }
    if let [account] = accounts.as_slice() {
        return api.provision(&user, account);
    }
    let resource = resource_name(&user.id);
    let existing: Vec<_> = accounts
        .iter()
        .filter(|account| {
            api.find_database(&account.id, &resource)
                .is_ok_and(|db| db.is_some())
        })
        .collect();
    if let [account] = existing.as_slice() {
        return api.provision(&user, account);
    }
    Ok(SignIn::ChooseAccount(accounts))
}

pub fn connect(
    tool_dir: &Path,
    account_id: &str,
    cancelled: &AtomicBool,
) -> Result<Option<SignIn>> {
    let result = (|| {
        if cancelled.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let api = CloudApi::new(wrangler::token(tool_dir)?).with_cancellation(cancelled);
        let user = api.user()?;
        let accounts = api.accounts()?;
        let account = accounts
            .iter()
            .find(|account| account.id == account_id)
            .ok_or_else(|| other("This Cloudflare login did not grant access to that account"))?;
        api.provision(&user, account).map(Some)
    })();
    wrangler::logout(tool_dir);
    result
}

pub fn logout(tool_dir: &Path) {
    wrangler::logout(tool_dir);
}

struct CloudApi<'a> {
    agent: Agent,
    base: String,
    token: String,
    cancelled: Option<&'a AtomicBool>,
}

impl<'a> CloudApi<'a> {
    fn new(token: String) -> Self {
        Self {
            agent: Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .timeout_global(Some(Duration::from_secs(45)))
                .build()
                .into(),
            base: API.into(),
            token,
            cancelled: None,
        }
    }

    fn with_cancellation(mut self, cancelled: &'a AtomicBool) -> Self {
        self.cancelled = Some(cancelled);
        self
    }

    fn check_active(&self) -> Result<()> {
        if self
            .cancelled
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            return Err(other("Cloudflare sign-in was canceled"));
        }
        Ok(())
    }

    fn user(&self) -> Result<CloudUser> {
        let user: CloudUser = self.get("/user", "read your Cloudflare identity")?;
        if !valid_cf_id(&user.id) {
            return Err(other("Cloudflare returned an invalid user ID"));
        }
        Ok(user)
    }

    fn accounts(&self) -> Result<Vec<Account>> {
        let mut accounts: Vec<Account> = Vec::new();
        for page in 1..=20 {
            let current: Vec<Account> = self.get(
                &format!("/accounts?per_page=50&page={page}"),
                "list authorized Cloudflare accounts",
            )?;
            let complete = current.len() < 50;
            accounts.extend(
                current
                    .into_iter()
                    .filter(|account| valid_cf_id(&account.id)),
            );
            if complete {
                if accounts.is_empty() {
                    return Err(other(
                        "Cloudflare did not grant access to a Workers account",
                    ));
                }
                accounts.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
                accounts.dedup_by(|a, b| a.id == b.id);
                return Ok(accounts);
            }
        }
        Err(other(
            "Cloudflare returned too many accounts to select automatically",
        ))
    }

    fn provision(&self, user: &CloudUser, account: &Account) -> Result<SignIn> {
        let (endpoint, keys, enabled_route) = self.ensure_workspace(user, account)?;
        self.check_active()?;
        let mut client = Client::new(&endpoint)?;
        let grant = managed_grant(&keys.sync_key)?;
        let mut response = client.identity(&grant);
        if !enabled_route {
            // The Workers API can complete before the new URL resolves at the edge.
            for delay in [1, 2, 4, 8, 15] {
                if !matches!(response, Err(Error::NotFound | Error::Other(_))) {
                    break;
                }
                self.check_active()?;
                std::thread::sleep(Duration::from_secs(delay));
                self.check_active()?;
                response = client.identity(&grant);
            }
        }
        let identity = response?;
        if identity.subject != keys.subject {
            return Err(other(
                "The existing Worker does not match this Cloudflare user",
            ));
        }
        self.check_active()?;
        client.set_session(&identity, None, grant);
        Ok(SignIn::Connected {
            client,
            identity,
            account_id: account.id.clone(),
        })
    }

    fn ensure_workspace(
        &self,
        user: &CloudUser,
        account: &Account,
    ) -> Result<(String, WorkspaceKeys, bool)> {
        let account_id = &account.id;
        let name = resource_name(&user.id);
        let prefix = format!("/accounts/{account_id}");
        let script = format!("{prefix}/workers/scripts/{name}");
        let route_path = format!("{script}/subdomain");
        let mut route = self.optional::<WorkerRoute>(&route_path, "find the RustNote Worker")?;
        if route.is_none() && (WORKER_JS.is_empty() || !WORKER_WASM.starts_with(b"\0asm")) {
            return Err(other("This build is missing the RustNote Worker bundle"));
        }
        self.ensure_bucket(&prefix, &name)?;
        let database = match self.find_database(account_id, &name)? {
            Some(database) => database,
            None if route.is_some() => {
                return Err(other(
                    "An existing Worker has this name, but its RustNote database could not be found",
                ));
            }
            None => {
                let path = format!("{prefix}/d1/database");
                match self.json::<Database>(
                    Method::POST,
                    &path,
                    json!({"name":name}),
                    "create the RustNote D1 database",
                ) {
                    Ok(database) => database,
                    Err(error) => self.find_database(account_id, &name)?.ok_or(error)?,
                }
            }
        };
        if !valid_database_id(&database.uuid) || database.name != name {
            return Err(other("Cloudflare returned an unexpected RustNote database"));
        }
        let db_path = format!("{prefix}/d1/database/{}/query", database.uuid);
        let keys = self.workspace_keys(&db_path, &user.id, route.is_none())?;
        let subdomain = self.workers_subdomain(account_id)?;
        let endpoint = format!("https://{name}.{subdomain}.workers.dev");
        if route.is_none() {
            route = self.optional::<WorkerRoute>(
                &route_path,
                "check for a Worker created on another device",
            )?;
            if route.is_none() {
                self.upload(&script, &name, &database.uuid, &endpoint, user, &keys)?;
            }
        }
        let enabled_route = route.is_some_and(|route| route.enabled);
        if !enabled_route {
            let _: Value = self.json(
                Method::POST,
                &route_path,
                json!({
                    "enabled": true, "previews_enabled": false
                }),
                "enable the RustNote Worker URL",
            )?;
        }
        Ok((endpoint, keys, enabled_route))
    }

    fn find_database(&self, account: &str, name: &str) -> Result<Option<Database>> {
        let matches: Vec<Database> = self.get(
            &format!("/accounts/{account}/d1/database?name={name}"),
            "find the RustNote D1 database",
        )?;
        Ok(matches.into_iter().find(|db| db.name == name))
    }

    fn workspace_keys(&self, path: &str, subject: &str, create: bool) -> Result<WorkspaceKeys> {
        #[derive(Deserialize)]
        struct Table {
            name: String,
        }
        let tables = self.query::<Table>(path, json!({
            "sql": "SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB '_cf_*' AND name NOT GLOB 'sqlite_*'"
        }))?;
        if !tables
            .iter()
            .any(|table| table.name == "rustnote_bootstrap")
        {
            if !create || !tables.is_empty() {
                return Err(other("The database does not contain a RustNote workspace"));
            }
            let schema = SCHEMA.replace("\r\n", "\n");
            let mut batch: Vec<_> = schema
                .trim()
                .split(";\n\n")
                .map(|sql| json!({"sql":sql.trim_end_matches(';')}))
                .collect();
            batch.push(json!({"sql":BOOTSTRAP_TABLE}));
            batch.push(json!({
                "sql":"INSERT OR IGNORE INTO rustnote_bootstrap(slot,subject,sync_key,cookie_secret,password_pepper) VALUES(1,?,?,?,?)",
                "params":[subject, random_key()?, random_key()?, random_key()?],
            }));
            self.query::<Value>(path, json!({"batch":batch}))?;
        }
        let keys = self.query::<WorkspaceKeys>(path, json!({
            "sql": "SELECT subject,sync_key,cookie_secret,password_pepper FROM rustnote_bootstrap WHERE slot=1"
        }))?.pop().ok_or_else(|| other("Could not read the existing RustNote workspace keys"))?;
        if keys.subject != subject
            || [&keys.sync_key, &keys.cookie_secret, &keys.password_pepper]
                .iter()
                .any(|key| managed_grant(key).is_err())
        {
            return Err(other(
                "The existing database does not match this RustNote user",
            ));
        }
        Ok(keys)
    }

    fn workers_subdomain(&self, account: &str) -> Result<String> {
        let path = format!("/accounts/{account}/workers/subdomain");
        let domain = match self.optional::<Subdomain>(&path, "find the Workers subdomain")? {
            Some(existing) => existing,
            None => match self.json(
                Method::PUT,
                &path,
                json!({"subdomain":format!("rustnote-{account}")}),
                "create the account's Workers subdomain",
            ) {
                Ok(domain) => domain,
                Err(error) => self
                    .optional(&path, "check whether the Workers subdomain was created")?
                    .ok_or(error)?,
            },
        };
        if !valid_dns_label(&domain.subdomain) {
            return Err(other("Cloudflare returned an invalid Workers subdomain"));
        }
        Ok(domain.subdomain)
    }

    fn ensure_bucket(&self, prefix: &str, name: &str) -> Result<()> {
        let collection = format!("{prefix}/r2/buckets");
        let bucket = format!("{collection}/{name}");
        if self
            .optional::<Value>(&bucket, "find the private RustNote R2 bucket")?
            .is_none()
        {
            if let Err(error) = self.json::<Value>(
                Method::POST,
                &collection,
                json!({"name":name}),
                "create the private RustNote R2 bucket",
            ) && self
                .optional::<Value>(&bucket, "check whether R2 created the bucket")?
                .is_none()
            {
                return Err(error);
            }
        }
        Ok(())
    }

    fn upload(
        &self,
        path: &str,
        name: &str,
        db_id: &str,
        origin: &str,
        user: &CloudUser,
        keys: &WorkspaceKeys,
    ) -> Result<()> {
        let metadata = encode(&json!({
            "main_module": "index.js",
            "compatibility_date": "2026-11-28",
            "compatibility_flags": ["nodejs_compat"],
            "observability": { "enabled": false },
            "bindings": [
                {"name":"DB","type":"d1","database_id":db_id},
                {"name":"IMAGES","type":"r2_bucket","bucket_name":name},
                {"name":"OWNER_ORIGIN","type":"plain_text","text":origin},
                {"name":"SHARE_ORIGIN","type":"plain_text","text":origin},
                {"name":"MANAGED_SUBJECT","type":"plain_text","text":keys.subject},
                {"name":"MANAGED_EMAIL","type":"plain_text","text":user.email},
                {"name":"MANAGED_SYNC_HASH","type":"secret_text","text":digest(&keys.sync_key)},
                {"name":"SHARE_COOKIE_SECRET","type":"secret_text","text":keys.cookie_secret},
                {"name":"SHARE_PASSWORD_PEPPER","type":"secret_text","text":keys.password_pepper},
            ],
        }))?;
        let boundary = random_key()?;
        let mut body =
            Vec::with_capacity(metadata.len() + WORKER_JS.len() + WORKER_WASM.len() + 512);
        part(
            &mut body,
            &boundary,
            "metadata",
            "application/json",
            &metadata,
        );
        part(
            &mut body,
            &boundary,
            "index.js",
            "application/javascript+module",
            WORKER_JS,
        );
        part(
            &mut body,
            &boundary,
            "index_bg.wasm",
            "application/wasm",
            WORKER_WASM,
        );
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        let _: Value = self
            .call(
                Method::PUT,
                path,
                &format!("multipart/form-data; boundary={boundary}"),
                &body,
                "deploy the RustNote Worker",
                false,
            )?
            .ok_or_else(|| other("Cloudflare did not return the deployed Worker"))?;
        Ok(())
    }

    fn query<T: DeserializeOwned>(&self, path: &str, body: Value) -> Result<Vec<T>> {
        let results: Vec<QueryResult<T>> = self.json(
            Method::POST,
            path,
            body,
            "initialize or read the RustNote database",
        )?;
        if results.iter().any(|result| !result.success) {
            return Err(other(
                "Cloudflare could not complete the RustNote database operation",
            ));
        }
        Ok(results
            .into_iter()
            .filter_map(|result| result.results)
            .flatten()
            .collect())
    }

    fn get<T: DeserializeOwned>(&self, path: &str, action: &str) -> Result<T> {
        self.call(Method::GET, path, "", &[], action, false)?
            .ok_or_else(|| other(format!("Cloudflare could not {action}")))
    }

    fn optional<T: DeserializeOwned>(&self, path: &str, action: &str) -> Result<Option<T>> {
        self.call(Method::GET, path, "", &[], action, true)
    }

    fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Value,
        action: &str,
    ) -> Result<T> {
        self.call(
            method,
            path,
            "application/json",
            &encode(&body)?,
            action,
            false,
        )?
        .ok_or_else(|| other(format!("Cloudflare could not {action}")))
    }

    fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        content_type: &str,
        body: &[u8],
        action: &str,
        missing_ok: bool,
    ) -> Result<Option<T>> {
        self.check_active()?;
        let mut response = send(
            &self.agent,
            method,
            &format!("{}{path}", self.base),
            Some(&self.token),
            content_type,
            body,
        )?;
        let status = response.status().as_u16();
        if status == 404 && missing_ok {
            return Ok(None);
        }
        if status == 401 {
            return Err(Error::Unauthorized);
        }
        let envelope: Envelope<T> = decode(&mut response, 1024 * 1024)
            .map_err(|_| other(format!("Cloudflare could not {action} (HTTP {status})")))?;
        if !(200..300).contains(&status) || !envelope.success {
            if missing_ok
                && path.contains("/workers/")
                && envelope
                    .errors
                    .iter()
                    .any(|error| matches!(error.code, 10007 | 10090))
            {
                return Ok(None);
            }
            if path.contains("/r2/buckets")
                && envelope.errors.iter().any(|error| error.code == 10042)
            {
                return Err(other(
                    "Enable R2 in your Cloudflare dashboard, then sign in again",
                ));
            }
            let codes = envelope
                .errors
                .iter()
                .map(|error| error.code.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(other(format!(
                "Cloudflare could not {action} (HTTP {status}, codes: {codes})"
            )));
        }
        Ok(envelope.result)
    }
}

fn part(body: &mut Vec<u8>, boundary: &str, name: &str, media_type: &str, bytes: &[u8]) {
    body.extend_from_slice(format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{name}\"\r\nContent-Type: {media_type}\r\n\r\n"
    ).as_bytes());
    body.extend_from_slice(bytes);
    body.extend_from_slice(b"\r\n");
}

fn random_key() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| other("Secure randomness is unavailable"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

fn resource_name(subject: &str) -> String {
    format!("rustnote-{}", &digest(subject)[..24])
}

fn valid_cf_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_database_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, byte)| match i {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn valid_dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::time::Instant;

    #[test]
    fn resource_names_are_stable_and_keep_different_users_separate() {
        let first = resource_name("9d748b72c8c346709c43e58474a3ef99");
        assert_eq!(first, resource_name("9d748b72c8c346709c43e58474a3ef99"));
        assert_ne!(first, resource_name("3ce025ab3acc4daa9f37f3ee6da9d829"));
        assert!(valid_dns_label(&first));
        assert!(!valid_dns_label("foo.workers.dev"));
    }

    #[test]
    fn workspace_bearers_are_distinct_from_cloudflare_credentials() {
        let key = random_key().unwrap();
        assert_eq!(key.len(), 43);
        assert!(managed_grant(&key).is_ok());
        assert!(managed_grant(&digest(&key)).is_err());
    }

    #[test]
    fn first_sign_in_provisions_resources_and_second_device_reuses_them() {
        if WORKER_JS.is_empty() {
            return; // Offline source builds do not carry the provisionable Worker.
        }
        let user = CloudUser {
            id: "a".repeat(32),
            email: "owner@example.test".into(),
        };
        let account = Account {
            id: "b".repeat(32),
            name: "Test account".into(),
        };
        let name = resource_name(&user.id);
        let account_path = format!("/accounts/{}", account.id);
        let script = format!("{account_path}/workers/scripts/{name}");
        let route = format!("{script}/subdomain");
        let r2 = format!("{account_path}/r2/buckets");
        let bucket = format!("{r2}/{name}");
        let d1 = format!("{account_path}/d1/database");
        let list = format!("{d1}?name={name}");
        let uuid = "90000000-0000-4000-8000-000000000000";
        let database = json!({"name":name,"uuid":uuid});
        let query = format!("{d1}/{uuid}/query");
        let domain = format!("{account_path}/workers/subdomain");
        let subdomain = json!({"subdomain":"account-test"});
        let enabled = json!({"enabled":true});
        let rows = |results| json!([{"results":results,"success":true}]);
        let key = random_key().unwrap();
        let keys = rows(
            json!([{"subject":user.id,"sync_key":key,"cookie_secret":key,"password_pepper":key}]),
        );
        let responses = [
            ("GET", &route, None),
            ("GET", &bucket, None),
            ("POST", &r2, Some(json!({"name":name}))),
            ("GET", &list, Some(json!([]))),
            ("POST", &d1, Some(database.clone())),
            ("POST", &query, Some(rows(json!([])))),
            ("POST", &query, Some(json!([{"success":true}]))),
            ("POST", &query, Some(keys.clone())),
            ("GET", &domain, None),
            ("PUT", &domain, Some(subdomain.clone())),
            ("GET", &route, None),
            ("PUT", &script, Some(json!({"id":name}))),
            ("POST", &route, Some(enabled.clone())),
            ("GET", &route, Some(enabled)),
            ("GET", &bucket, Some(json!({"name":name}))),
            ("GET", &list, Some(json!([database]))),
            (
                "POST",
                &query,
                Some(rows(json!([{"name":"rustnote_bootstrap"}]))),
            ),
            ("POST", &query, Some(keys)),
            ("GET", &domain, Some(subdomain)),
        ];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for (method, path, result) in responses {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(error) => panic!("Timed out waiting for {method} {path}: {error}"),
                        }
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut request = BufReader::new(&mut stream);
                    let mut line = String::new();
                    request.read_line(&mut line).unwrap();
                    assert_eq!(line.trim(), format!("{method} {path} HTTP/1.1"));
                    let mut length = 0;
                    let mut authorized = false;
                    loop {
                        line.clear();
                        assert_ne!(request.read_line(&mut line).unwrap(), 0);
                        if line == "\r\n" { break; }
                        let lower = line.to_ascii_lowercase();
                        authorized |= lower.trim() == "authorization: bearer test-oauth";
                        if let Some(value) = lower.strip_prefix("content-length:") {
                            length = value.trim().parse().unwrap();
                        }
                    }
                    assert!(authorized);
                    let mut bytes = vec![0; length];
                    request.read_exact(&mut bytes).unwrap();
                    if method == "PUT" && *path == script {
                        let multipart = String::from_utf8_lossy(&bytes);
                        assert!(multipart.contains("\"main_module\":\"index.js\""));
                        assert!(multipart.contains(&digest(&key)));
                        assert!(!multipart.contains("test-oauth"));
                    }
                    let status = if result.is_some() { "200 OK" } else { "404 Not Found" };
                    let body = json!({"success":result.is_some(), "result":result}).to_string();
                    write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                }
            });
            let cancelled = AtomicBool::new(false);
            let mut api = CloudApi::new("test-oauth".into()).with_cancellation(&cancelled);
            api.base = base;
            let (first_url, first_keys, already_enabled) =
                api.ensure_workspace(&user, &account).unwrap();
            assert!(!already_enabled);
            let (second_url, second_keys, already_enabled) =
                api.ensure_workspace(&user, &account).unwrap();
            assert!(already_enabled);
            assert_eq!(first_url, second_url);
            assert_eq!(first_keys.sync_key, second_keys.sync_key);
            cancelled.store(true, Ordering::Relaxed);
            api.base = "invalid base URL".into();
            assert!(
                matches!(api.user(), Err(Error::Other(message)) if message == "Cloudflare sign-in was canceled")
            );
        });
    }
}
