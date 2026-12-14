# Darknode — Web

**[darknode.ai](https://darknode.ai)** — defensive cybersecurity. Find and fix weaknesses
in your code, cloud and accounts, detect attacks, and respond, with explainable,
repeatable results. Not a pentest or red-team toolkit.

Start with a free domain check (email authentication, HTTPS, certificates, security headers,
DNSSEC), then find the real risks in your code, dependencies and cloud configuration,
ranked by live exploitation data (CISA KEV and FIRST EPSS), with a concrete fix for
each. Teams work in the Deck, a shared workspace for findings, monitors and reports.
Use it only on systems you own or are authorized to assess.

This repository is the **website** — a static single-page app plus a thin
serverless backend. The desktop app and the CLI/Nexus agent live in
their own repositories (see [Ecosystem](#ecosystem)).

## Stack (what actually runs)

- **Hosting:** Firebase Hosting (project `sentinel-b4194`), serving `public/`
  as a no-build-step SPA. Custom domain `darknode.ai`.
- **Auth & data:** Firebase Authentication (Google, GitHub, email/password) and
  Cloud Firestore, both scoped per-user by Security Rules in `firebase/`.
- **AI proxy:** a Cloudflare Worker (`worker/`) and a Firebase Function
  (`functions/`, the `chat` endpoint) that hold the free-tier model keys
  server-side; the browser never sees them. A local **Ollama** option
  (`127.0.0.1:11434`) keeps AI fully on-device when the user runs it.
- **No build step** today: `public/index.html` loads one ES-module entry
  (`js/auth.js`) that lazily pulls in the page controllers.

> There is **no** Cloudflare Pages deployment and **no** Fly.io API server for
> the website. (A separate `darknode-api` repo exists for ecosystem licensing;
> the website does not depend on it.)

## Scale (measured, not marketing)

- `public/` ≈ **581K lines** of first-party source (≈531K JS; ≈362K without the `data/`
  reference sets), across **407** JS modules in `js/` — excludes third-party libraries (`js/vendor/`).
- **192** tool platforms (`CATALOG` in `js/toolkit.js`) + **792** visible Toolbox
  mini-tools across 16 categories (`js/tools-manifest.js`). Another 110 retired ids still
  resolve: 99 open the keeper they were merged into and 11 open a full console tool
  (`TOOL_ALIAS` / `ROUTE_ALIAS` in `js/mini-tools.js`).
- "Zero cloud dependency" does **not** apply to the website — it relies on
  Firebase Auth/Firestore and external threat-intel APIs. The *local-first AI*
  claim (Ollama) is the accurate version of that idea.

## Develop

```bash
npm install            # dev/test tooling only (the site itself has no build)
npm test               # zero-dep test runner: node test/run.mjs
npx serve public/      # serve the static site locally
```

## Deploy

Follow [docs/RELEASE.md](docs/RELEASE.md): cut a `release/*` branch, run `npm run release:check`, preview, then deploy in this order. All docs are indexed in [docs/README.md](docs/README.md).

```bash
firebase deploy --only firestore:rules,storage   # 1. rules
# 2. the Cloudflare Worker: cd worker && npx wrangler deploy --env staging, then --env=""
firebase deploy --only hosting      # 3. the static site
```

## Ecosystem

| Repo | What it is |
|---|---|
| **darknode-web** (this) | The website + serverless backend |
| **darknode-app** | Electron desktop workstation (native scanners, terminals, VMs, AI) |
| **nexus** / **darknode-cli** | The Nexus agent engine (`nexus`, 61 `src/` modules) and the `darknode`/`nexus` CLI shell that ships it (`darknode-cli`, 104 `lib/` modules — 44 of them in `lib/nexus`). Counts measured 2026-10-04 via `find … -name '*.js'`. |
| **scan-action** | GitHub Action that runs the Darknode code scanner on pull requests |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the module tree and data flow.

## Security

Report vulnerabilities via [SECURITY.md](SECURITY.md).

## License

See [LICENSE](LICENSE). Unauthorized reproduction is prohibited.
