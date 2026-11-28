use crate::store::{Asset, Note};
use base64::{engine::general_purpose::STANDARD, Engine};
use pulldown_cmark::{Event, Parser, Tag};
use std::{fs, path::Path};

pub enum Format {
    Markdown,
    Text,
    Html,
}

pub fn export(note: &Note, assets: &[Asset], path: &Path, format: Format) -> Result<(), String> {
    match format {
        Format::Markdown => {
            let asset_dir_name = format!(
                "{}-assets",
                path.file_stem().and_then(|s| s.to_str()).unwrap_or("note")
            );
            let asset_dir = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(&asset_dir_name);
            let mut body = note.body.clone();
            for asset in assets {
                let ext = asset
                    .path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("bin");
                let filename = format!("{}.{}", asset.id, ext);
                fs::create_dir_all(&asset_dir).map_err(|e| e.to_string())?;
                fs::copy(&asset.path, asset_dir.join(&filename)).map_err(|e| e.to_string())?;
                body = body.replace(
                    &format!("attachment:{}", asset.id),
                    &format!(
                        "{}/{}",
                        encode_uri_segment(&asset_dir_name),
                        encode_uri_segment(&filename)
                    ),
                );
            }
            fs::write(
                path,
                format!("# {}\n\n{}", escape_heading(&note.title), body),
            )
            .map_err(|e| e.to_string())
        }
        Format::Text => fs::write(
            path,
            format!(
                "{}\n\n{}",
                note.title,
                rustnote_core::plain_text(&note.body)
            ),
        )
        .map_err(|e| e.to_string()),
        Format::Html => {
            let html = rustnote_core::render_markdown(&note.body, |digest| {
                assets.iter().find(|a| a.id == digest).and_then(|asset| {
                    fs::read(&asset.path).ok().map(|bytes| {
                        format!("data:{};base64,{}", asset.mime, STANDARD.encode(bytes))
                    })
                })
            });
            let title = html_escape::encode_text(&note.title);
            let document = format!("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{title}</title><style>body{{font:16px/1.6 system-ui,sans-serif;max-width:760px;margin:3rem auto;padding:0 1rem;color:#222}}img{{max-width:100%}}pre{{overflow:auto;padding:1rem;background:#f4f4f4}}@media(prefers-color-scheme:dark){{body{{background:#17191e;color:#eee}}pre{{background:#252831}}}}</style></head><body><h1>{title}</h1>{html}</body></html>");
            fs::write(path, document).map_err(|e| e.to_string())
        }
    }
}

fn encode_uri_segment(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn escape_heading(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars() {
        if matches!(ch, '\\' | '*' | '_' | '[' | ']' | '#' | '`' | '<' | '>') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

pub fn attachment_ids(markdown: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for event in Parser::new(markdown) {
        if let Event::Start(Tag::Image { dest_url, .. }) = event {
            if let Some(id) = dest_url.strip_prefix("attachment:") {
                ids.push(id.to_owned());
            }
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    #[test]
    fn markdown_export_keeps_vietnamese_title_and_encodes_image_path() {
        let dir = std::env::temp_dir().join(format!("rustnote-export-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let digest = "a".repeat(64);
        let source = dir.join("source.png");
        fs::write(&source, b"image").unwrap();
        let note = Note {
            id: Uuid::new_v4().to_string(),
            workspace_id: "offline".into(),
            title: "Ghi chú Việt #1".into(),
            body: format!("![ảnh](attachment:{digest})"),
            revision: 1,
            remote_revision: None,
            updated_at: 0,
            deleted: false,
            conflict_of: None,
        };
        let asset = Asset {
            id: digest.clone(),
            note_id: note.id.clone(),
            path: source.clone(),
            mime: "image/png".into(),
        };
        let output = dir.join("Ghi chú Việt #1.md");
        export(&note, &[asset], &output, Format::Markdown).unwrap();
        let content = fs::read_to_string(&output).unwrap();
        assert!(content.starts_with("# Ghi chú Việt \\#1\n\n"));
        assert!(content.contains("Ghi%20ch%C3%BA%20Vi%E1%BB%87t%20%231-assets/"));
        let asset_dir = dir.join("Ghi chú Việt #1-assets");
        assert!(asset_dir.join(format!("{digest}.png")).exists());
        let _ = fs::remove_file(asset_dir.join(format!("{digest}.png")));
        let _ = fs::remove_dir(asset_dir);
        let _ = fs::remove_file(output);
        let _ = fs::remove_file(source);
        let _ = fs::remove_dir(dir);
    }
}
