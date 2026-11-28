use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd, html};
use url::Url;

use crate::valid_digest;

fn events(markdown: &str) -> Parser<'_> {
    Parser::new_ext(
        markdown,
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS,
    )
}

pub fn is_safe_link(destination: &str) -> bool {
    Url::parse(destination).is_ok_and(|url| matches!(url.scheme(), "http" | "https" | "mailto"))
}

pub fn attachment_digests(markdown: &str) -> Vec<String> {
    let mut digests = Vec::new();
    for event in events(markdown) {
        if let Event::Start(Tag::Image { dest_url, .. }) = event
            && let Some(digest) = dest_url.strip_prefix("attachment:")
            && valid_digest(digest)
            && !digests.iter().any(|existing| existing == digest)
        {
            digests.push(digest.to_owned());
        }
    }
    digests
}

pub fn render_markdown(
    markdown: &str,
    mut image_url: impl FnMut(&str) -> Option<String>,
) -> String {
    let mut links = Vec::new();
    let mut images = Vec::new();
    let rendered = events(markdown).filter_map(|event| match event {
        Event::Html(text) | Event::InlineHtml(text) => Some(Event::Text(text)),
        Event::Start(Tag::Link {
            link_type,
            dest_url,
            title,
            id,
        }) => {
            let render = is_safe_link(&dest_url);
            links.push(render);
            render.then_some(Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }))
        }
        Event::End(TagEnd::Link) => links
            .pop()
            .unwrap_or(false)
            .then_some(Event::End(TagEnd::Link)),
        Event::Start(Tag::Image {
            link_type,
            dest_url,
            title,
            id,
        }) => {
            let url = dest_url
                .strip_prefix("attachment:")
                .filter(|digest| valid_digest(digest))
                .and_then(&mut image_url);
            images.push(url.is_some());
            url.map(|url| {
                Event::Start(Tag::Image {
                    link_type,
                    dest_url: url.into(),
                    title,
                    id,
                })
            })
        }
        Event::End(TagEnd::Image) => images
            .pop()
            .unwrap_or(false)
            .then_some(Event::End(TagEnd::Image)),
        other => Some(other),
    });
    let mut output = String::new();
    html::push_html(&mut output, rendered);
    output
}

pub fn plain_text(markdown: &str) -> String {
    let mut text = String::new();
    for event in events(markdown) {
        match event {
            Event::Text(content)
            | Event::Code(content)
            | Event::Html(content)
            | Event::InlineHtml(content) => text.push_str(&content),
            Event::SoftBreak | Event::HardBreak => text.push('\n'),
            Event::Start(Tag::Item) => text.push_str("- "),
            Event::TaskListMarker(checked) => text.push_str(if checked { "[x] " } else { "[ ] " }),
            Event::End(TagEnd::TableCell) => text.push('\t'),
            Event::End(
                TagEnd::Paragraph
                | TagEnd::Heading(_)
                | TagEnd::CodeBlock
                | TagEnd::TableRow
                | TagEnd::Item,
            ) if !text.ends_with('\n') => text.push('\n'),
            _ => {}
        }
    }
    text.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_only_approved_link_and_image_destinations() {
        let digest = "a".repeat(64);
        let source = format!(
            "# Ghi chú\n\n<script>alert(1)</script>\n\n[bad](javascript:alert%281%29) \
             [good](https://example.org) ![remote](https://example.org/tracker) \
             ![ảnh](attachment:{digest})"
        );
        let rendered = render_markdown(&source, |attachment| {
            assert_eq!(attachment, digest);
            Some("/images/known".to_owned())
        });
        assert!(rendered.contains("<h1>Ghi chú</h1>"));
        assert!(rendered.contains("&lt;script&gt;"));
        assert!(rendered.contains("href=\"https://example.org\""));
        assert_eq!(rendered.matches("<img ").count(), 1);
        assert!(rendered.contains("alt=\"ảnh\""));
        assert!(!rendered.contains("javascript:"));
        assert!(!rendered.contains("tracker"));
        assert!(!rendered.contains("<script>"));
    }

    #[test]
    fn preserves_image_descriptions_in_plain_text() {
        assert_eq!(
            plain_text("# Ghi chú\n\n- **Mục** ![ảnh](attachment:abc)"),
            "Ghi chú\n- Mục ảnh"
        );
    }
}
