mod markdown;

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};

pub use markdown::{attachment_digests, is_safe_link, plain_text, render_markdown};

pub const MIN_SHARE_PASSWORD_CHARS: usize = 8;
pub const MAX_SHARE_PASSWORD_BYTES: usize = 256;
pub const MAX_TITLE_BYTES: usize = 512;
pub const MAX_BODY_BYTES: usize = 256 * 1024;
pub const MAX_IMAGE_BYTES: u64 = 5 * 1024 * 1024;
pub const MAX_ATTACHMENTS: usize = 16;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Attachment {
    pub digest: String,
    pub media_type: String,
    pub size: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Note {
    pub id: String,
    pub title: String,
    pub body: String,
    pub attachments: Vec<Attachment>,
    pub revision: u64,
    pub deleted: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NoteWrite {
    pub mutation_id: String,
    pub base_revision: u64,
    pub title: String,
    pub body: String,
    pub attachments: Vec<Attachment>,
    pub deleted: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NotePage {
    pub notes: Vec<Note>,
    pub next_cursor: u64,
    pub has_more: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Identity {
    pub subject: String,
    pub email: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareMode {
    ReadOnly,
    Editable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ShareLink {
    pub id: String,
    pub url: String,
    pub mode: ShareMode,
    pub password_protected: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ShareInput {
    pub mode: ShareMode,
    pub password: PasswordChange,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "action", content = "value", rename_all = "snake_case")]
pub enum PasswordChange {
    Keep,
    Clear,
    Set(String),
}

impl fmt::Debug for PasswordChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Keep => "Keep",
            Self::Clear => "Clear",
            Self::Set(_) => "Set([redacted])",
        })
    }
}

pub fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 36
        && id.as_bytes()[14] == b'4'
        && matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
        && id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

pub fn validate_attachment(attachment: &Attachment) -> Result<(), &'static str> {
    if !valid_digest(&attachment.digest) {
        return Err("Invalid image digest");
    }
    if !matches!(attachment.media_type.as_str(), "image/png" | "image/jpeg") {
        return Err("Image must be PNG or JPEG");
    }
    if !(1..=MAX_IMAGE_BYTES).contains(&attachment.size) {
        return Err("Image exceeds the supported size");
    }
    Ok(())
}

pub fn validate_note_write(note: &NoteWrite) -> Result<(), &'static str> {
    if !valid_id(&note.mutation_id) {
        return Err("Invalid mutation ID");
    }
    validate_note_text(&note.title, &note.body)?;
    if note.attachments.len() > MAX_ATTACHMENTS {
        return Err("Too many images");
    }
    let mut digests = HashSet::with_capacity(note.attachments.len());
    for attachment in &note.attachments {
        validate_attachment(attachment)?;
        if !digests.insert(&attachment.digest) {
            return Err("Duplicate image");
        }
    }
    Ok(())
}

pub fn validate_note_text(title: &str, body: &str) -> Result<(), &'static str> {
    if title.len() > MAX_TITLE_BYTES || title.contains(['\0', '\r', '\n']) {
        return Err("Invalid note title");
    }
    if body.len() > MAX_BODY_BYTES || body.contains('\0') {
        return Err("Invalid note text");
    }
    Ok(())
}

pub fn validate_password(password: &str) -> Result<(), &'static str> {
    if password.len() > MAX_SHARE_PASSWORD_BYTES
        || password.chars().count() < MIN_SHARE_PASSWORD_CHARS
    {
        return Err("Use at least eight characters and at most 256 UTF-8 bytes");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_contract_and_password_redaction() {
        let input = ShareInput {
            mode: ShareMode::ReadOnly,
            password: PasswordChange::Set("secret phrase".to_owned()),
        };
        let json = serde_json::to_value(&input).unwrap();
        assert_eq!(json["mode"], "read_only");
        assert_eq!(json["password"]["action"], "set");
        assert_eq!(json["password"]["value"], "secret phrase");
        assert!(!format!("{input:?}").contains("secret phrase"));
        assert_eq!(serde_json::from_value::<ShareInput>(json).unwrap(), input);
    }

    #[test]
    fn validators_use_utf8_sizes_and_canonical_ids() {
        assert!(validate_note_text(&"ệ".repeat(170), "").is_ok());
        assert!(validate_note_text(&"ệ".repeat(171), "").is_err());
        assert!(validate_password("tiếng Việt").is_ok());
        assert!(valid_id("d675476b-9c9a-476c-8d20-2c46dffe2bda"));
        assert!(!valid_id("d675476b-9c9a-176c-8d20-2c46dffe2bda"));
        assert!(!valid_digest(&"A".repeat(64)));
    }
}
