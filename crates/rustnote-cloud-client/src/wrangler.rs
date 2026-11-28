//! An app-private, pinned Wrangler installation used only for Cloudflare OAuth.
//! Nothing is installed or downloaded until a cloud action calls this module.

use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{Error, Result};

const NODE_VERSION: &str = "v24.22.1";
const WRANGLER_VERSION: &str = "4.169.0";
// Wrangler appends offline_access itself. The pinned release has no
// separate r2:write OAuth scope.
const SCOPES: &[&str] = &[
    "account:read",
    "user:read",
    "workers:write",
    "workers_scripts:write",
    "d1:write",
];
const DOWNLOAD_LIMIT: u64 = 100 * 1024 * 1024;
const EXTRACT_LIMIT: u64 = 300 * 1024 * 1024;

#[derive(Deserialize)]
struct AuthToken {
    #[serde(rename = "type")]
    kind: String,
    token: Option<String>,
}

pub(super) fn login(tool_dir: &Path) -> Result<String> {
    let node = ensure_node(tool_dir)?;
    ensure_wrangler(tool_dir, &node)?;
    let mut command = wrangler_command(tool_dir, &node);
    command.arg("login").arg("--scopes").args(SCOPES);
    let status = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| error(format!("Could not start Cloudflare login: {e}")))?;
    if !status.success() {
        return Err(error("Cloudflare login was cancelled or failed"));
    }
    token_with_node(tool_dir, &node)
}

pub(super) fn token(tool_dir: &Path) -> Result<String> {
    let node = ensure_node(tool_dir)?;
    ensure_wrangler(tool_dir, &node)?;
    token_with_node(tool_dir, &node)
}

pub(super) fn logout(tool_dir: &Path) {
    let home = tool_dir.join("home");
    if !home.is_dir() {
        return;
    }
    let node = node_path(tool_dir);
    if node.is_file() && wrangler_js(tool_dir).is_file() && private_environment(tool_dir).is_ok() {
        let _ = wrangler_command(tool_dir, &node)
            .arg("logout")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    // Remove local refresh credentials even if Wrangler could not revoke them.
    if let (Ok(base), Ok(resolved)) = (tool_dir.canonicalize(), home.canonicalize()) {
        if resolved == base.join("home") {
            let _ = fs::remove_dir_all(home);
        }
    }
}

fn token_with_node(tool_dir: &Path, node: &Path) -> Result<String> {
    let output = wrangler_command(tool_dir, node)
        .args(["auth", "token", "--json"])
        .output()
        .map_err(|e| error(format!("Could not read Cloudflare authorization: {e}")))?;
    if !output.status.success() {
        return Err(error("Cloudflare authorization has expired; sign in again"));
    }
    let auth: AuthToken = serde_json::from_slice(&output.stdout)
        .map_err(|_| error("Cloudflare returned an invalid authorization response"))?;
    if auth.kind != "oauth" {
        return Err(error("Cloudflare did not return an OAuth authorization"));
    }
    auth.token
        .filter(|value| !value.is_empty())
        .ok_or_else(|| error("Cloudflare returned an empty OAuth authorization"))
}

fn wrangler_command(tool_dir: &Path, node: &Path) -> Command {
    let mut command = Command::new(node);
    command.arg(wrangler_js(tool_dir));
    configure_environment(&mut command, tool_dir);
    command
}

fn npm_command(tool_dir: &Path, node: &Path) -> Command {
    let mut command = Command::new(node);
    command.arg(npm_js(tool_dir));
    configure_environment(&mut command, tool_dir);
    command
}

fn configure_environment(command: &mut Command, tool_dir: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    // Wrangler uses the user home for its OAuth config. npm uses its own cache.
    // Use a dedicated home even when the caller has a global Wrangler login.
    let home = tool_dir.join("home");
    let cache = tool_dir.join("npm-cache");
    command.current_dir(tool_dir);
    command.env("HOME", &home);
    command.env("USERPROFILE", &home);
    command.env("APPDATA", &home);
    command.env("LOCALAPPDATA", &home);
    command.env("XDG_CONFIG_HOME", home.join("config"));
    command.env("XDG_CACHE_HOME", home.join("cache"));
    command.env("CLOUDFLARE_AUTH_USE_KEYRING", "false");
    command.env("npm_config_cache", cache);
    command.env("WRANGLER_SEND_METRICS", "false");
    command.env("WRANGLER_SEND_ERROR_REPORTS", "false");
    command.env("DO_NOT_TRACK", "1");
    command.env("NO_COLOR", "1");
    for name in [
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_API_KEY",
        "CLOUDFLARE_EMAIL",
        "CF_API_TOKEN",
        "CF_API_KEY",
        "CF_EMAIL",
        "CLOUDFLARE_ACCOUNT_ID",
        "CLOUDFLARE_API_ENVIRONMENT",
        "CLOUDFLARE_API_BASE_URL",
        "CLOUDFLARE_API_HEADERS",
        "WRANGLER_CLIENT_ID",
        "WRANGLER_LOG_PATH",
        "WRANGLER_OUTPUT_FILE_PATH",
        "WRANGLER_OUTPUT_FILE_DIRECTORY",
        "NODE_OPTIONS",
        "NODE_PATH",
        "NPM_CONFIG_PREFIX",
        "npm_config_prefix",
    ] {
        command.env_remove(name);
    }
}

fn ensure_wrangler(tool_dir: &Path, node: &Path) -> Result<()> {
    let ready = tool_dir.join("wrangler/.rustnote-ready");
    let package = tool_dir
        .join("wrangler")
        .join("node_modules")
        .join("wrangler")
        .join("package.json");
    if wrangler_js(tool_dir).is_file()
        && package_version(&package).as_deref() == Some(WRANGLER_VERSION)
        && fs::read_to_string(&ready).ok().as_deref() == Some(WRANGLER_VERSION)
    {
        return Ok(());
    }
    if ready.is_file() {
        fs::remove_file(&ready).map_err(io_error)?;
    }
    let mut command = npm_command(tool_dir, node);
    let status = command
        .args(["install", "--prefix"])
        .arg(tool_dir.join("wrangler"))
        .args([
            "--no-save",
            "--no-audit",
            "--no-fund",
            "--ignore-scripts",
            "--omit=dev",
            "--package-lock=false",
            "--registry=https://registry.npmjs.org/",
        ])
        .arg(format!("wrangler@{WRANGLER_VERSION}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| error(format!("Could not install Wrangler: {e}")))?;
    if !status.success()
        || !wrangler_js(tool_dir).is_file()
        || package_version(&package).as_deref() != Some(WRANGLER_VERSION)
    {
        return Err(error(
            "Could not install the pinned Cloudflare Wrangler release",
        ));
    }
    let version = wrangler_command(tool_dir, node)
        .arg("--version")
        .output()
        .map_err(io_error)?;
    if !version.status.success()
        || !String::from_utf8_lossy(&version.stdout).contains(WRANGLER_VERSION)
    {
        return Err(error(
            "The pinned Cloudflare Wrangler release could not start",
        ));
    }
    fs::write(ready, WRANGLER_VERSION).map_err(io_error)?;
    Ok(())
}

fn package_version(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()?
        .get("version")?
        .as_str()
        .map(str::to_owned)
}

fn ensure_node(tool_dir: &Path) -> Result<PathBuf> {
    private_environment(tool_dir)?;
    let node = node_path(tool_dir);
    if node.is_file()
        && npm_js(tool_dir).is_file()
        && fs::read_to_string(tool_dir.join("node/.rustnote-ready"))
            .ok()
            .as_deref()
            == Some(NODE_VERSION)
    {
        return Ok(node);
    }
    let artifact = node_artifact()?;
    let base = format!("https://nodejs.org/dist/{NODE_VERSION}");
    let checksums = download(&format!("{base}/SHASUMS256.txt"), 2 * 1024 * 1024)?;
    let checksums = std::str::from_utf8(&checksums)
        .map_err(|_| error("Node.js published invalid checksums"))?;
    let expected = checksums
        .lines()
        .find_map(|line| {
            let (hash, file) = line.split_once(char::is_whitespace)?;
            (file.trim() == artifact).then_some(hash)
        })
        .ok_or_else(|| error("Node.js did not publish a checksum for this platform"))?;
    let archive = download(&format!("{base}/{artifact}"), DOWNLOAD_LIMIT)?;
    let actual = format!("{:x}", Sha256::digest(&archive));
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(error("Node.js download failed checksum verification"));
    }
    let target = tool_dir.join("node");
    private_dir(&target)?;
    let ready = target.join(".rustnote-ready");
    if ready.is_file() {
        fs::remove_file(&ready).map_err(io_error)?;
    }
    if artifact.ends_with(".zip") {
        extract_zip(&archive, &target)?;
    } else {
        extract_tgz(&archive, &target)?;
    }
    if !node.is_file() || !npm_js(tool_dir).is_file() {
        return Err(error("Node.js archive did not include Node and npm"));
    }
    let version = Command::new(&node)
        .arg("--version")
        .output()
        .map_err(io_error)?;
    if !version.status.success() || String::from_utf8_lossy(&version.stdout).trim() != NODE_VERSION
    {
        return Err(error("The pinned Node.js release could not start"));
    }
    fs::write(ready, NODE_VERSION).map_err(io_error)?;
    Ok(node)
}

fn node_artifact() -> Result<String> {
    let os = std::env::consts::OS;
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        _ => return Err(error("This CPU is not supported by the Cloudflare helper")),
    };
    let name = match os {
        "windows" => format!("node-{NODE_VERSION}-win-{arch}.zip"),
        "linux" => format!("node-{NODE_VERSION}-linux-{arch}.tar.gz"),
        "macos" => format!("node-{NODE_VERSION}-darwin-{arch}.tar.gz"),
        _ => {
            return Err(error(
                "This platform is not supported by the Cloudflare helper",
            ));
        }
    };
    Ok(name)
}

fn download(url: &str, limit: u64) -> Result<Vec<u8>> {
    // The only caller constructs URLs under the pinned official nodejs.org release.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(90)))
        .build()
        .into();
    let mut response = agent.get(url).call().map_err(|e| {
        error(format!(
            "Could not download the official Node.js helper: {e}"
        ))
    })?;
    response
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|e| error(format!("Could not read the official Node.js helper: {e}")))
}

fn safe_member(path: &Path) -> Result<Option<PathBuf>> {
    let mut parts = path.components();
    match parts.next() {
        Some(Component::Normal(_)) => {}
        _ => return Err(error("Node.js archive contains an unsafe path")),
    }
    let mut relative = PathBuf::new();
    for part in parts {
        match part {
            Component::Normal(segment) => relative.push(segment),
            _ => return Err(error("Node.js archive contains an unsafe path")),
        }
    }
    Ok((!relative.as_os_str().is_empty()).then_some(relative))
}

fn extract_zip(bytes: &[u8], target: &Path) -> Result<()> {
    let reader = io::Cursor::new(bytes);
    let mut zip = zip::ZipArchive::new(reader)
        .map_err(|_| error("Could not open the official Node.js archive"))?;
    let mut total = 0_u64;
    for index in 0..zip.len() {
        let mut entry = zip
            .by_index(index)
            .map_err(|_| error("Could not read the official Node.js archive"))?;
        let Some(path) = safe_member(Path::new(entry.name()))? else {
            continue;
        };
        // Reject symlinks and non-regular Unix entries in a ZIP.
        let mode = entry.unix_mode().unwrap_or(0o100644);
        let kind = mode & 0o170000;
        if kind != 0 && kind != 0o100000 && kind != 0o040000 {
            return Err(error("Node.js archive contains an unsupported file type"));
        }
        let out = target.join(path);
        if entry.is_dir() {
            private_dir(&out)?;
            continue;
        }
        total = total.saturating_add(entry.size());
        if total > EXTRACT_LIMIT {
            return Err(error("Node.js archive exceeds the extraction limit"));
        }
        if let Some(parent) = out.parent() {
            private_dir(parent)?;
        }
        let mut file = File::create(&out).map_err(io_error)?;
        io::copy(&mut entry, &mut file).map_err(io_error)?;
    }
    Ok(())
}

fn extract_tgz(bytes: &[u8], target: &Path) -> Result<()> {
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    let mut total = 0_u64;
    for entry in archive.entries().map_err(io_error)? {
        let mut entry = entry.map_err(io_error)?;
        let path = entry.path().map_err(io_error)?;
        let Some(path) = safe_member(path.as_ref())? else {
            continue;
        };
        let out = target.join(path);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            private_dir(&out)?;
        } else if kind.is_file() {
            total = total.saturating_add(entry.size());
            if total > EXTRACT_LIMIT {
                return Err(error("Node.js archive exceeds the extraction limit"));
            }
            if let Some(parent) = out.parent() {
                private_dir(parent)?;
            }
            let mut file = File::create(&out).map_err(io_error)?;
            io::copy(&mut entry, &mut file).map_err(io_error)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = entry.header().mode().map_err(io_error)? & 0o777;
                fs::set_permissions(&out, fs::Permissions::from_mode(mode)).map_err(io_error)?;
            }
        } else if kind.is_symlink() || kind.is_hard_link() {
            // Official Unix archives include bin/npm and bin/npx links. We
            // invoke npm-cli.js directly and never need those links.
            continue;
        } else {
            return Err(error("Node.js archive contains an unsupported file type"));
        }
    }
    Ok(())
}

fn private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(io_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(io_error)?;
    }
    Ok(())
}

fn private_environment(tool_dir: &Path) -> Result<()> {
    private_dir(tool_dir)?;
    private_dir(&tool_dir.join("home"))?;
    private_dir(&tool_dir.join("home/config"))?;
    private_dir(&tool_dir.join("home/cache"))?;
    private_dir(&tool_dir.join("npm-cache"))
}

fn node_path(tool_dir: &Path) -> PathBuf {
    if cfg!(windows) {
        tool_dir.join("node/node.exe")
    } else {
        tool_dir.join("node/bin/node")
    }
}

fn npm_js(tool_dir: &Path) -> PathBuf {
    if cfg!(windows) {
        tool_dir.join("node/node_modules/npm/bin/npm-cli.js")
    } else {
        tool_dir.join("node/lib/node_modules/npm/bin/npm-cli.js")
    }
}

fn wrangler_js(tool_dir: &Path) -> PathBuf {
    tool_dir.join("wrangler/node_modules/wrangler/bin/wrangler.js")
}

fn io_error(err: io::Error) -> Error {
    error(format!("Could not install the Cloudflare helper: {err}"))
}
fn error(message: impl Into<String>) -> Error {
    Error::Other(message.into())
}

#[cfg(all(test, windows))]
#[test]
#[ignore = "downloads official Node.js and npm packages"]
fn installer_smoke_test() {
    let dir = std::env::temp_dir().join("rustnote-wrangler-installer-smoke");
    let node = ensure_node(&dir).unwrap();
    ensure_wrangler(&dir, &node).unwrap();
    assert!(node.is_file());
    assert!(wrangler_js(&dir).is_file());
}
