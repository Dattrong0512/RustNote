# Cloudflare setup

The desktop app works offline by default. To enable sync and live links, open **⋯ → Cloud account** at the top left. On first use, RustNote downloads Node.js and installs Cloudflare Wrangler in its own data folder. Select **Open in browser** beside the sign-in URL and approve access to your Cloudflare account. You can also copy the URL into an open browser.

RustNote creates a Worker, a D1 database for text, and a private R2 bucket for images in your Cloudflare account. It reuses the workspace when you sign in with the same Cloudflare user and account on another device. If your login can access several accounts and several are eligible, RustNote asks which one to use. Enable R2 in the Cloudflare dashboard if the account has never used it. [Wrangler login](https://developers.cloudflare.com/workers/wrangler/commands/general/#login) · [Get started with R2](https://developers.cloudflare.com/r2/get-started/)

To move a local note into sync, open it and use **Sync this local note** from the Cloud account panel.

## Build from source

The desktop releases contain the Worker bundle. To embed it in a local build, run the following from `crates/rustnote-worker` before building the desktop app.

```sh
npm ci
rustup target add wasm32-unknown-unknown
cargo install worker-build --version 0.9.0 --locked
npm run build
```

## Custom deployment with Cloudflare Access

For a custom deployment, you need an active Cloudflare zone with two available hostnames, a Zero Trust team with Access, Node.js, and stable Rust.

## Configure Access

1. Choose an API hostname such as `api.notes.example.com` and a share hostname such as `share.notes.example.com`.
2. Enable the One-time PIN identity provider in Zero Trust. Create a self-hosted public Access application for the entire **API hostname**. Add an Allow policy with the email addresses permitted to sign in and select One-time PIN as the application’s identity provider.
3. In the Access application’s Advanced settings, enable Managed OAuth, dynamic client registration, and **Allow loopback clients**. RustNote listens on a temporary `127.0.0.1` port during browser sign-in. Use a short access-token lifetime, such as 15 minutes.
4. Record the team issuer URL, such as `https://your-team.cloudflareaccess.com`, and the Access application’s AUD tag. Keep the share hostname available to browser visitors, including if your account applies Access to Workers by default.

[Create a self-hosted Access application](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/) · [Set up One-time PIN](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/) · [Enable Managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/)

## Provision and deploy

Run these commands from `crates/rustnote-worker`.

```sh
npm ci
rustup target add wasm32-unknown-unknown
cargo install worker-build --version 0.9.0 --locked
npx wrangler login
npx wrangler d1 create rustnote
npx wrangler r2 bucket create rustnote-images
```

Copy `wrangler.jsonc` to `wrangler.operator.jsonc`. Set your Worker name, the D1 database ID and name, and the R2 bucket name. Fill in the following variables.

| Variable | Value |
| --- | --- |
| `OWNER_ORIGIN` | The full HTTPS API origin |
| `SHARE_ORIGIN` | The full HTTPS share origin |
| `ACCESS_ISSUER` | Your Cloudflare Access team URL |
| `ACCESS_AUDIENCE` | The API Access application’s AUD tag |

Use both hostnames as Worker Custom Domains. Replace the placeholder `routes` entries in the operator config. Keep `workers_dev` and `preview_urls` set to `false` and keep the R2 bucket private.

```json
"routes": [
  { "pattern": "api.notes.example.com", "custom_domain": true },
  { "pattern": "share.notes.example.com", "custom_domain": true }
]
```

Apply the schema, deploy, and set the share secrets using the Wrangler prompts.

```sh
npx wrangler d1 migrations apply rustnote --remote --config wrangler.operator.jsonc
npx wrangler deploy --config wrangler.operator.jsonc
npx wrangler secret put SHARE_PASSWORD_PEPPER --config wrangler.operator.jsonc
npx wrangler secret put SHARE_COOKIE_SECRET --config wrangler.operator.jsonc
```

Use a different random value of at least 32 bytes for each secret and store both securely. Rotating the cookie secret signs visitors out of unlocked links. Rotating the password pepper requires owners to set new passwords on protected links. Apply pending D1 migrations when upgrading the Worker.

[Worker Custom Domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/) · [Worker secrets](https://developers.cloudflare.com/workers/configuration/secrets/)

## Connect and verify

1. In RustNote, open **⋯ → Cloud account → Advanced**, enter the API origin, and select **Connect existing Worker**. Complete the email code prompt in your browser.
2. Create a test note with an image in your synced workspace. To sync an existing local note, open it and choose **Sync this local note** under **Cloud account**. Sign in on a second device and confirm you can open it.
3. Create a read-only link and open it in a private browser window. Create an editable link with a password, save a change, and check that both desktop clients receive it.
4. Revoke the links and reload them. Confirm their text and images are inaccessible. Reopen a local note with the network disconnected.

Anyone with an editable link and its password, when set, can modify the shared note’s text. Keep editable links within the intended group and revoke them from RustNote when editing ends.
