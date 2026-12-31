# Darknode — Web

**[darknode.ai](https://darknode.ai)** — defensive cybersecurity. Find and fix weaknesses
in your code, cloud and accounts, detect attacks, and respond, with explainable,
repeatable results. Not a pentest or red-team toolkit.

Start with a free domain check (email authentication, HTTPS, certificates, security headers,
DNSSEC), then find the real risks in your code, dependencies and cloud configuration,
ranked by real exploitation data (CISA KEV and FIRST EPSS), with a concrete fix for
each. Teams work in the Deck, a shared workspace for findings, monitors and reports.
Use it only on systems you own or are authorized to assess.

This repository is the **website and the Deck** (the signed-in app), plus the Cloudflare
Worker behind them. The desktop app and the CLI/Nexus agent live in their own
repositories (see [Ecosystem](#ecosystem)).

## Stack

- **Hosting:** Firebase Hosting (project `sentinel-b4194`) serves the static site at
  `darknode.ai`. The source in `public/` is plain ES modules; a deploy first runs
  `scripts/build.mjs`, which copies it to `dist/` with content-hashed URLs.
- **Accounts and data:** Firebase Authentication (Google, GitHub, email and password) and
  Cloud Firestore, restricted by the rules in `firebase/`.
- **Backend:** a Cloudflare Worker, `darknode-proxy` (`worker/`): AI proxy, monitors and
  alerts, findings API, encrypted vault, account emails, export and deletion. Model keys
  stay in the Worker; the browser never sees them.
- **Local AI option:** the assistant can use [Ollama](https://ollama.com) at
  `127.0.0.1:11434`, so prompts stay on the user's machine.

The Firebase Functions in `functions/` are not deployed; see
[functions/README.md](functions/README.md).

## Scale

Measured 2026-12-26 with `npm run loc` and the generated manifests; third-party code in
`js/vendor/` is not counted.

- About 220,000 lines of JavaScript in some 400 modules, and about 24,000 lines of CSS.
- 764 quick utilities in 16 categories (`public/js/tools-manifest.js`).
- 5,413 automated tests.

## Develop

```bash
npm test                       # the whole suite, with a built-in runner
npx serve public/              # serve the source as is
node scripts/build.mjs         # write the release build to dist/
```

## Deploy

Follow [docs/RELEASE.md](docs/RELEASE.md): run `npm run release:check`, then deploy only what changed, in this order. All docs are indexed in [docs/README.md](docs/README.md).

```bash
npx firebase deploy --only firestore:rules,storage   # 1. rules
# 2. the Cloudflare Worker: cd worker && npx wrangler deploy --env staging, then --env=""
npx firebase deploy --only hosting                   # 3. the site (builds dist/ first)
```

## Ecosystem

| Repo | What it is |
|---|---|
| **darknode-web** (this) | The website, the Deck and the Worker |
| **[darknode-app](https://github.com/Darknode-Official/darknode-app)** | Desktop app: the Deck in its own window, plus native tools |
| **[darknode-cli](https://github.com/Darknode-Official/darknode-cli)** | The `darknode` command and the Nexus agent (`nexus`) |
| **[scan-action](https://github.com/Darknode-Official/scan-action)** | GitHub Action that runs the Darknode code scanner on pull requests |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the module tree and data flow.

## Security

Report vulnerabilities via [SECURITY.md](SECURITY.md).

## License

See [LICENSE](LICENSE). Unauthorized reproduction is prohibited.
