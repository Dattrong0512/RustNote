# RustNote

RustNote is a small desktop note app written in Rust. Open it and start writing offline. Notes autosave on your device.

- A simple editor with an optional Markdown preview
- Paste images into notes with Ctrl+V or Cmd+V
- English and Vietnamese, with light and dark themes
- Markdown, plain text, and HTML exports
- Optional Cloudflare sync and live share links with viewing, editing, and password controls

## Download

Get RustNote for Windows, macOS, or Linux from [GitHub Releases](https://github.com/Dattrong0512/RustNote/releases/latest). The release includes the Windows executable, the macOS app, the Linux archive, and a source ZIP.

## Build and connect

Open **⋯ → Cloud account** at the top left, select **Open in browser** beside the sign-in URL, and approve access. RustNote installs Wrangler on first use and sets up the Worker, D1 database, and private R2 bucket in your Cloudflare account. Sign in on another device to open the same notes. [Cloudflare setup](docs/cloudflare.md)

Run `cargo run --locked -p rustnote-desktop` with stable Rust to build from source. To enable one-click setup in a source build, [build the Worker first](docs/cloudflare.md#build-from-source).
