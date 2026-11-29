pub mod managed;
mod oauth;
mod wrangler;

use std::fmt;
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use oauth::{Credentials, Grant};
use rustnote_core::{
    Attachment, Identity, MAX_IMAGE_BYTES, Note, NotePage, NoteWrite, ShareInput, ShareLink,
    valid_id, validate_attachment,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use ureq::http::{Method, Request, Response};
use ureq::{Agent, Body};
use url::Url;

const API_PATH: &str = "/api/v1";
const JSON_LIMIT: u64 = 24 * 1024 * 1024;

#[derive(Debug)]
pub enum Error {
    Conflict(Note),
    Unauthorized,
    NotFound,
    Other(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict(_) => f.write_str("The note changed on another device"),
            Self::Unauthorized => f.write_str("Sign in to Cloudflare again"),
            Self::NotFound => f.write_str("The note, image, or link could not be found"),
            Self::Other(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

pub struct Client {
    origin: String,
    agent: Agent,
    session: Option<Session>,
}

struct Session {
    subject: String,
    credentials: Option<Credentials>,
    access: Grant,
}

impl Client {
    pub fn new(endpoint: &str) -> Result<Self> {
        let origin = parse_origin(endpoint)?;
        let agent = Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(15)))
            .build()
            .into();
        Ok(Self {
            origin,
            agent,
            session: None,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.origin
    }

    pub fn sign_in(&mut self) -> Result<Identity> {
        let (credentials, grant) = oauth::sign_in(&self.agent, self.endpoint())?;
        let identity = self.identity(&grant)?;
        self.start_session(&identity, Some(credentials), grant);
        Ok(identity)
    }

    pub fn restore(&mut self, subject: &str) -> Result<Identity> {
        let credential = self.credential_entry(subject)?;
        let saved = credential.get_password().map_err(|_| Error::Unauthorized)?;
        let stored: serde_json::Value =
            serde_json::from_str(&saved).map_err(|_| Error::Unauthorized)?;
        let (credentials, grant) = if let Some(token) = stored
            .get("managed_token")
            .and_then(serde_json::Value::as_str)
        {
            (None, managed_grant(token)?)
        } else {
            let mut credentials =
                serde_json::from_value::<Credentials>(stored).map_err(|_| Error::Unauthorized)?;
            let grant = oauth::refresh(&self.agent, &mut credentials)?;
            (Some(credentials), grant)
        };
        let identity = self.identity(&grant)?;
        if identity.subject != subject {
            return Err(Error::Unauthorized);
        }
        self.start_session(&identity, credentials, grant);
        Ok(identity)
    }

    pub fn sign_out(&mut self) {
        if let Some(session) = self.session.take() {
            self.forget_credentials(&session.subject);
            if let Some(credentials) = &session.credentials {
                oauth::revoke(&self.agent, credentials);
            }
        }
    }

    pub fn forget_credentials(&self, subject: &str) {
        if let Ok(entry) = self.credential_entry(subject) {
            let _ = entry.delete_credential();
        }
    }

    pub fn notes(&mut self, after: u64) -> Result<NotePage> {
        self.json(Method::GET, &format!("/notes?after={after}"), None)
    }

    pub fn write_note(&mut self, id: &str, write: &NoteWrite) -> Result<Note> {
        let path = note_path(id)?;
        let bytes = encode(write)?;
        let mut response = self.request(Method::PUT, &path, "application/json", &bytes)?;
        if response.status().as_u16() == 409 {
            return Err(Error::Conflict(decode(&mut response, JSON_LIMIT)?));
        }
        check_status(&response)?;
        decode(&mut response, JSON_LIMIT)
    }

    pub fn upload_image(&mut self, note_id: &str, image: &Attachment, bytes: &[u8]) -> Result<()> {
        let path = image_path(note_id, image)?;
        check_image(image, bytes)?;
        let response = self.request(Method::PUT, &path, &image.media_type, bytes)?;
        check_status(&response)
    }

    pub fn download_image(&mut self, note_id: &str, image: &Attachment) -> Result<Vec<u8>> {
        let path = image_path(note_id, image)?;
        let mut response = self.request(Method::GET, &path, "", &[])?;
        check_status(&response)?;
        let bytes = response
            .body_mut()
            .with_config()
            .limit(MAX_IMAGE_BYTES)
            .read_to_vec()
            .map_err(|_| other("Could not read the image"))?;
        check_image(image, &bytes)?;
        Ok(bytes)
    }

    pub fn links(&mut self, note_id: &str) -> Result<Vec<ShareLink>> {
        self.json(Method::GET, &format!("{}/links", note_path(note_id)?), None)
    }

    pub fn create_link(&mut self, note_id: &str, input: &ShareInput) -> Result<ShareLink> {
        self.json(
            Method::POST,
            &format!("{}/links", note_path(note_id)?),
            Some(encode(input)?),
        )
    }

    pub fn update_link(
        &mut self,
        note_id: &str,
        link_id: &str,
        input: &ShareInput,
    ) -> Result<ShareLink> {
        self.json(
            Method::PATCH,
            &link_path(note_id, link_id)?,
            Some(encode(input)?),
        )
    }

    pub fn revoke_link(&mut self, note_id: &str, link_id: &str) -> Result<()> {
        let response = self.request(Method::DELETE, &link_path(note_id, link_id)?, "", &[])?;
        check_status(&response)
    }

    fn identity(&self, grant: &Grant) -> Result<Identity> {
        let mut response = send(
            &self.agent,
            Method::GET,
            &format!("{}{API_PATH}/me", self.origin),
            Some(&grant.token),
            "",
            &[],
        )?;
        check_status(&response)?;
        decode::<Identity>(&mut response, 8192).and_then(|identity| {
            if identity.subject.trim().is_empty() || identity.subject.len() > 256 {
                Err(other("Cloudflare Access returned an invalid identity"))
            } else {
                Ok(identity)
            }
        })
    }

    fn start_session(
        &mut self,
        identity: &Identity,
        credentials: Option<Credentials>,
        access: Grant,
    ) {
        self.set_session(identity, credentials, access);
        self.remember_session();
    }

    fn set_session(
        &mut self,
        identity: &Identity,
        credentials: Option<Credentials>,
        access: Grant,
    ) {
        self.session = Some(Session {
            subject: identity.subject.clone(),
            credentials,
            access,
        });
    }

    pub fn remember_session(&self) {
        if let Some(session) = &self.session {
            self.save_credentials(session);
        }
    }

    fn credential_entry(&self, subject: &str) -> Result<keyring::Entry> {
        let key = format!(
            "{:x}",
            Sha256::digest(format!("{}\0{subject}", self.origin))
        );
        keyring::Entry::new("RustNote", &key)
            .map_err(|_| other("The system credential store is unavailable"))
    }

    fn save_credentials(&self, session: &Session) {
        let value = match &session.credentials {
            Some(credentials) if credentials.refresh_token.is_some() => {
                serde_json::to_string(credentials)
            }
            Some(_) => return,
            None => {
                serde_json::to_string(&serde_json::json!({ "managed_token": session.access.token }))
            }
        };
        if let (Ok(entry), Ok(value)) = (self.credential_entry(&session.subject), value) {
            let _ = entry.set_password(&value);
        }
    }

    fn refresh(&mut self) -> Result<()> {
        let mut session = self.session.take().ok_or(Error::Unauthorized)?;
        let result = session
            .credentials
            .as_mut()
            .ok_or(Error::Unauthorized)
            .and_then(|credentials| oauth::refresh(&self.agent, credentials));
        if let Ok(access) = result {
            session.access = access;
            self.save_credentials(&session);
            self.session = Some(session);
            return Ok(());
        }
        self.session = Some(session);
        result.map(|_| ())
    }

    fn json<T: DeserializeOwned>(
        &mut self,
        method: Method,
        path: &str,
        bytes: Option<Vec<u8>>,
    ) -> Result<T> {
        let (content_type, body) = match bytes.as_deref() {
            Some(bytes) => ("application/json", bytes),
            None => ("", &[][..]),
        };
        let mut response = self.request(method, path, content_type, body)?;
        check_status(&response)?;
        decode(&mut response, JSON_LIMIT)
    }

    fn request(
        &mut self,
        method: Method,
        path: &str,
        content_type: &str,
        bytes: &[u8],
    ) -> Result<Response<Body>> {
        let session = self.session.as_ref().ok_or(Error::Unauthorized)?;
        let refreshable = session.credentials.is_some();
        if refreshable && session.access.expires_at <= Instant::now() + Duration::from_secs(10) {
            self.refresh()?;
        }
        let url = format!("{}{API_PATH}{path}", self.origin);
        let response = self.send_authorized(method.clone(), &url, content_type, bytes)?;
        if refreshable && response.status().as_u16() == 401 {
            self.refresh()?;
            return self.send_authorized(method, &url, content_type, bytes);
        }
        Ok(response)
    }

    fn send_authorized(
        &self,
        method: Method,
        url: &str,
        content_type: &str,
        bytes: &[u8],
    ) -> Result<Response<Body>> {
        let session = self.session.as_ref().ok_or(Error::Unauthorized)?;
        send(
            &self.agent,
            method,
            url,
            Some(&session.access.token),
            content_type,
            bytes,
        )
    }
}

fn managed_grant(token: &str) -> Result<Grant> {
    if !URL_SAFE_NO_PAD
        .decode(token)
        .is_ok_and(|bytes| bytes.len() == 32)
    {
        return Err(Error::Unauthorized);
    }
    Ok(Grant {
        token: token.to_owned(),
        expires_at: Instant::now(),
    })
}

fn parse_origin(endpoint: &str) -> Result<String> {
    let url = Url::parse(endpoint.trim())
        .map_err(|_| other("Enter the full HTTPS address of your RustNote API"))?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(other(
            "Enter an HTTPS address without a path, query, or credentials",
        ));
    }
    Ok(url.origin().ascii_serialization())
}

fn note_path(id: &str) -> Result<String> {
    if !valid_id(id) {
        return Err(other("Invalid note ID"));
    }
    Ok(format!("/notes/{id}"))
}

fn link_path(note_id: &str, link_id: &str) -> Result<String> {
    if link_id.len() != 43
        || !URL_SAFE_NO_PAD
            .decode(link_id)
            .is_ok_and(|bytes| bytes.len() == 32)
    {
        return Err(other("Invalid share link ID"));
    }
    Ok(format!("{}/links/{link_id}", note_path(note_id)?))
}

fn image_path(note_id: &str, image: &Attachment) -> Result<String> {
    validate_attachment(image).map_err(other)?;
    Ok(format!("{}/images/{}", note_path(note_id)?, image.digest))
}

fn check_image(image: &Attachment, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 != image.size || format!("{:x}", Sha256::digest(bytes)) != image.digest {
        return Err(other("The image did not match its saved digest"));
    }
    Ok(())
}

fn other(message: impl Into<String>) -> Error {
    Error::Other(message.into())
}

fn send(
    agent: &Agent,
    method: Method,
    url: &str,
    token: Option<&str>,
    content_type: &str,
    bytes: &[u8],
) -> Result<Response<Body>> {
    let mut request = Request::builder()
        .method(method)
        .uri(url)
        .header(
            "Accept",
            "application/json, application/octet-stream, image/*",
        )
        .header(
            "User-Agent",
            concat!("RustNote/", env!("CARGO_PKG_VERSION")),
        );
    if let Some(token) = token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    if !content_type.is_empty() {
        request = request.header("Content-Type", content_type);
    }
    let request = request
        .body(bytes)
        .map_err(|_| other("Invalid cloud request"))?;
    agent
        .run(request)
        .map_err(|_| other("Could not reach the cloud service"))
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| other("Could not prepare the cloud request"))
}

fn decode<T: DeserializeOwned>(response: &mut Response<Body>, limit: u64) -> Result<T> {
    response
        .body_mut()
        .with_config()
        .limit(limit)
        .read_json()
        .map_err(|_| other("The cloud server sent an invalid response"))
}

fn check_status(response: &Response<Body>) -> Result<()> {
    match response.status().as_u16() {
        200..=299 => Ok(()),
        401 | 403 => Err(Error::Unauthorized),
        404 => Err(Error::NotFound),
        429 => Err(other("Too many requests. RustNote will retry shortly")),
        status => Err(other(format!("The cloud server returned HTTP {status}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_https_origins() {
        assert_eq!(
            parse_origin(" https://API.example.org/ ").unwrap(),
            "https://api.example.org"
        );
        for url in [
            "http://api.example.org",
            "https://api.example.org notes",
            "https://api.example.org/path",
            "https://api.example.org/?query",
            "https://api.example.org/#fragment",
            "https://alice@api.example.org",
        ] {
            assert!(parse_origin(url).is_err(), "{url}");
        }
    }

    #[test]
    fn accepts_worker_share_ids_without_accepting_path_components() {
        let note = "d675476b-9c9a-476c-8d20-2c46dffe2bda";
        let link = URL_SAFE_NO_PAD.encode([42; 32]);
        assert_eq!(
            link_path(note, &link).unwrap(),
            format!("/notes/{note}/links/{link}")
        );
        assert!(link_path(note, "../another-note").is_err());
        assert!(link_path(note, &format!("{link}/../")).is_err());
    }
}
