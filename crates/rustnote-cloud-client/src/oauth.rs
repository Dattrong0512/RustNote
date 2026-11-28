use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ureq::Agent;
use ureq::http::Method;
use url::Url;

use crate::{Error, Result, check_status, decode, encode, other, send};

const METADATA_LIMIT: u64 = 32 * 1024;
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(180);
const CALLBACK_PATH: &str = "/callback";

#[derive(Deserialize)]
struct Resource {
    resource: String,
    protected: bool,
    authorization_servers: Vec<String>,
}

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: String,
    revocation_endpoint: Option<String>,
    code_challenge_methods_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
}

#[derive(Serialize)]
struct RegistrationRequest<'a> {
    redirect_uris: [&'a str; 1],
    token_endpoint_auth_method: &'static str,
    grant_types: [&'static str; 1],
    response_types: [&'static str; 1],
    resource: &'a str,
}

#[derive(Deserialize)]
struct Registration {
    client_id: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Credentials {
    issuer: String,
    token_endpoint: String,
    revocation_endpoint: Option<String>,
    client_id: String,
    pub(super) refresh_token: Option<String>,
}

#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: u64,
    token_type: String,
}

pub(super) struct Grant {
    pub(super) token: String,
    pub(super) expires_at: Instant,
}

pub(super) fn sign_in(agent: &Agent, origin: &str) -> Result<(Credentials, Grant)> {
    let resource: Resource = get_json(
        agent,
        &format!("{origin}/.well-known/cloudflare-access-protected-resource/"),
    )?;
    if !resource.protected || resource.resource.trim_end_matches('/') != origin {
        return Err(other(
            "This HTTPS address is not a Cloudflare Access application",
        ));
    }
    let team = resource
        .authorization_servers
        .first()
        .ok_or_else(|| other("Cloudflare Access did not publish an authorization server"))?;
    let issuer = team_origin(team)?;
    let metadata: Metadata = get_json(
        agent,
        &format!("{issuer}/.well-known/oauth-authorization-server"),
    )?;
    if team_origin(&metadata.issuer)? != issuer
        || !metadata
            .code_challenge_methods_supported
            .iter()
            .any(|value| value == "S256")
        || !metadata
            .token_endpoint_auth_methods_supported
            .iter()
            .any(|value| value == "none")
    {
        return Err(other(
            "Enable Managed OAuth with PKCE and public clients in Cloudflare Access",
        ));
    }
    let mut authorize_url = provider_endpoint(&issuer, &metadata.authorization_endpoint)?;
    let registration_url = provider_endpoint(&issuer, &metadata.registration_endpoint)?;
    provider_endpoint(&issuer, &metadata.token_endpoint)?;
    if let Some(url) = &metadata.revocation_endpoint {
        provider_endpoint(&issuer, url)?;
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| other("Could not open the browser sign-in callback"))?;
    let port = listener
        .local_addr()
        .map_err(|_| other("Could not read the browser callback port"))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}{CALLBACK_PATH}");
    let registration = RegistrationRequest {
        redirect_uris: [&redirect_uri],
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code"],
        response_types: ["code"],
        resource: &resource.resource,
    };
    let bytes = encode(&registration)?;
    let mut response = send(
        agent,
        Method::POST,
        registration_url.as_str(),
        None,
        "application/json",
        &bytes,
    )?;
    check_status(&response)?;
    let registration: Registration = decode(&mut response, METADATA_LIMIT)?;
    if !safe_token(&registration.client_id) {
        return Err(other("Cloudflare Access returned an invalid client ID"));
    }

    let state = nonce()?;
    let (verifier, challenge) = pkce()?;
    authorize_url.query_pairs_mut().extend_pairs([
        ("client_id", registration.client_id.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
        ("response_type", "code"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("resource", resource.resource.as_str()),
        ("state", state.as_str()),
    ]);
    webbrowser::open(authorize_url.as_str())
        .map_err(|_| other("Could not open the system browser for sign-in"))?;
    let code = wait_for_code(listener, &state)?;
    let mut credentials = Credentials {
        issuer,
        token_endpoint: metadata.token_endpoint,
        revocation_endpoint: metadata.revocation_endpoint,
        client_id: registration.client_id,
        refresh_token: None,
    };
    let tokens = token_request(
        agent,
        &credentials,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", &credentials.client_id),
            ("redirect_uri", &redirect_uri),
            ("code_verifier", &verifier),
        ],
    )?;
    let grant = apply_tokens(&mut credentials, tokens)?;
    Ok((credentials, grant))
}

pub(super) fn refresh(agent: &Agent, credentials: &mut Credentials) -> Result<Grant> {
    let refresh = credentials
        .refresh_token
        .as_deref()
        .filter(|value| safe_token(value))
        .ok_or(Error::Unauthorized)?;
    let tokens = token_request(
        agent,
        credentials,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", &credentials.client_id),
        ],
    )?;
    apply_tokens(credentials, tokens)
}

pub(super) fn revoke(agent: &Agent, credentials: &Credentials) {
    if let (Some(endpoint), Some(refresh)) =
        (&credentials.revocation_endpoint, &credentials.refresh_token)
        && let Ok(endpoint) = provider_endpoint(&credentials.issuer, endpoint)
    {
        let body = form(&[
            ("token", refresh),
            ("token_type_hint", "refresh_token"),
            ("client_id", &credentials.client_id),
        ]);
        let _ = send(
            agent,
            Method::POST,
            endpoint.as_str(),
            None,
            "application/x-www-form-urlencoded",
            body.as_bytes(),
        );
    }
}

fn get_json<T: serde::de::DeserializeOwned>(agent: &Agent, url: &str) -> Result<T> {
    let mut response = send(agent, Method::GET, url, None, "", &[])?;
    check_status(&response)?;
    decode(&mut response, METADATA_LIMIT)
}

fn team_origin(value: &str) -> Result<String> {
    let canonical =
        crate::parse_origin(value).or_else(|_| crate::parse_origin(&format!("https://{value}")))?;
    let url = Url::parse(&canonical).map_err(|_| other("Invalid Cloudflare Access team URL"))?;
    if url.port().is_some()
        || !url
            .host_str()
            .is_some_and(|host| host.ends_with(".cloudflareaccess.com"))
    {
        return Err(other("Invalid Cloudflare Access team URL"));
    }
    Ok(canonical)
}

fn provider_endpoint(issuer: &str, value: &str) -> Result<Url> {
    let issuer = team_origin(issuer)?;
    let url = Url::parse(value).map_err(|_| other("Invalid Cloudflare Access OAuth endpoint"))?;
    if url.origin().ascii_serialization() != issuer
        || !url.path().starts_with("/cdn-cgi/access/oauth/")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(other("Invalid Cloudflare Access OAuth endpoint"));
    }
    Ok(url)
}

fn token_request(
    agent: &Agent,
    credentials: &Credentials,
    params: &[(&str, &str)],
) -> Result<Tokens> {
    let endpoint = provider_endpoint(&credentials.issuer, &credentials.token_endpoint)?;
    let mut response = send(
        agent,
        Method::POST,
        endpoint.as_str(),
        None,
        "application/x-www-form-urlencoded",
        form(params).as_bytes(),
    )?;
    if matches!(response.status().as_u16(), 400 | 401 | 403) {
        return Err(Error::Unauthorized);
    }
    check_status(&response)?;
    decode(&mut response, METADATA_LIMIT)
}

fn apply_tokens(credentials: &mut Credentials, tokens: Tokens) -> Result<Grant> {
    if !tokens.token_type.eq_ignore_ascii_case("bearer")
        || !safe_token(&tokens.access_token)
        || tokens.expires_in == 0
        || tokens
            .refresh_token
            .as_deref()
            .is_some_and(|value| !safe_token(value))
    {
        return Err(other("Cloudflare Access returned an invalid token"));
    }
    if tokens.refresh_token.is_some() {
        credentials.refresh_token = tokens.refresh_token;
    }
    Ok(Grant {
        token: tokens.access_token,
        expires_at: Instant::now() + Duration::from_secs(tokens.expires_in.min(86_400)),
    })
}

fn safe_token(value: &str) -> bool {
    !value.is_empty() && value.len() <= 2048 && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn form(params: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish()
}

fn nonce() -> Result<String> {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|_| other("Secure randomness is unavailable"))?;
    Ok(URL_SAFE_NO_PAD.encode(random))
}

fn pkce() -> Result<(String, String)> {
    loop {
        let verifier = nonce()?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        // Cloudflare Access expects an alphanumeric first character for PKCE challenges.
        if challenge.as_bytes()[0].is_ascii_alphanumeric() {
            return Ok((verifier, challenge));
        }
    }
}

fn wait_for_code(listener: TcpListener, expected_state: &str) -> Result<String> {
    listener
        .set_nonblocking(true)
        .map_err(|_| other("Could not start the browser sign-in callback"))?;
    let deadline = Instant::now() + CALLBACK_TIMEOUT;
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((mut socket, _)) => {
                if let Some(result) = read_callback(&mut socket, expected_state) {
                    return result;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return Err(other("Could not receive the browser sign-in response")),
        }
    }
    Err(other("Browser sign-in timed out"))
}

fn read_callback(socket: &mut TcpStream, expected_state: &str) -> Option<Result<String>> {
    socket.set_nonblocking(false).ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .ok()?;
    let mut line = String::new();
    BufReader::new(socket.take(8192))
        .read_line(&mut line)
        .ok()?;
    let result = parse_callback(&line, expected_state);
    let (status, message) = match &result {
        Some(Ok(_)) => ("200 OK", "Sign-in received. You can return to RustNote."),
        Some(Err(_)) => (
            "400 Bad Request",
            "Sign-in canceled. You can return to RustNote.",
        ),
        None => (
            "400 Bad Request",
            "This request did not match the current RustNote sign-in.",
        ),
    };
    let _ = write!(
        socket,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{message}",
        message.len(),
    );
    result
}

fn parse_callback(line: &str, expected_state: &str) -> Option<Result<String>> {
    let mut parts = line.split_ascii_whitespace();
    if parts.next()? != "GET" {
        return None;
    }
    let target = parts.next()?;
    if !target.starts_with("/callback?") {
        return None;
    }
    let url = Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
    let parameter = |key: &str| {
        let mut matches = url.query_pairs().filter(|(name, _)| name == key);
        let (_, value) = matches.next()?;
        matches.next().is_none().then_some(value.into_owned())
    };
    if parameter("state").as_deref() != Some(expected_state) {
        return None;
    }
    if parameter("error").is_some() {
        return Some(Err(other(
            "Cloudflare Access sign-in was canceled or declined",
        )));
    }
    parameter("code").filter(|value| safe_token(value)).map(Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_state_and_the_callback_path() {
        assert_eq!(
            parse_callback("GET /callback?state=abc&code=code HTTP/1.1", "abc")
                .unwrap()
                .unwrap(),
            "code"
        );
        for invalid in [
            "GET /callback?state=wrong&code=code HTTP/1.1",
            "GET /callback?state=abc&state=abc&code=code HTTP/1.1",
            "GET /callback?state=abc&code=x%0Ay HTTP/1.1",
            "GET /missing?state=abc&code=code HTTP/1.1",
            "POST /callback?state=abc&code=code HTTP/1.1",
        ] {
            assert!(parse_callback(invalid, "abc").is_none());
        }
        assert!(
            parse_callback(
                "GET /callback?state=abc&error=access_denied HTTP/1.1",
                "abc"
            )
            .unwrap()
            .is_err()
        );
    }

    #[test]
    fn provider_endpoints_must_match_the_team_origin() {
        let team = "team.cloudflareaccess.com";
        assert!(
            provider_endpoint(
                team,
                "https://team.cloudflareaccess.com/cdn-cgi/access/oauth/token"
            )
            .is_ok()
        );
        assert!(
            provider_endpoint(
                team,
                "https://fake.cloudflareaccess.com/cdn-cgi/access/oauth/token"
            )
            .is_err()
        );
        assert!(
            provider_endpoint(
                team,
                "https://team.cloudflareaccess.com.evil.org/cdn-cgi/access/oauth/token"
            )
            .is_err()
        );
        assert!(provider_endpoint(team, "https://team.cloudflareaccess.com/forward").is_err());
    }
}
