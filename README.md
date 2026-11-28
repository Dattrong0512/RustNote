# RustNote

RustNote is a small desktop note app written in Rust. Open it and start writing offline. Notes autosave on your device.

- A simple editor with search and an optional Markdown preview
- Paste images into notes with Ctrl+V or Cmd+V
- English and Vietnamese, with light and dark themes
- Markdown, plain text, and HTML exports
- Optional Cloudflare sync and live share links with viewing, editing, and password controls

## Download

Get RustNote for Windows, macOS, or Linux from [GitHub Releases](https://github.com/Dattrong0512/RustNote/releases/latest). The release includes the Windows executable, the macOS app, the Linux archive, and a source ZIP.

## Build and connect

Run `cargo run --locked -p rustnote-desktop` with stable Rust. See [Cloudflare setup](docs/cloudflare.md) to enable sync and sharing with your own Cloudflare deployment.
