# Architecture

**Darknode Web** is the public site and the signed-in app (the **Deck**) for
[darknode.ai](https://darknode.ai). Signed-out visitors get the landing page, a free
domain check, docs and downloads. Signed-in users get the Deck: one workspace for
checks, findings, monitors and reports, for businesses and for individuals. Everything
in it is defensive.

Numbers in this file were measured on 2026-12-26. `npm run loc` recounts lines.

## The pieces

| Piece | Where | What it does |
|---|---|---|
| Static site and Deck | `public/`, built into `dist/` | Plain ES modules, no framework and no bundler |
| Cloudflare Worker `darknode-proxy` | `worker/` | The live backend: AI proxy, fetch relay, monitors, ingest API, encrypted vault, emails, account export and deletion |
| Firebase Auth and Firestore | `firebase/` | Accounts, profiles, workspaces, members, settings; access is enforced by the rules |
| Firebase Hosting | `firebase.json` | Serves `dist/` with security headers and explicit routes |
| Firebase Functions | `functions/` | **Not deployed.** Kept as a fallback implementation; see [functions/README.md](functions/README.md) |
| Threat feeds | `public/data/feeds/`, `scripts/refresh-feeds.mjs` | Mirrors of public feeds (CISA KEV, FIRST EPSS, end-of-life dates, threat indicators), refreshed on the release branch before each deploy (`docs/RELEASE.md`). Every view shows the date, with a warning after 7 days (`public/js/core/feed-age.js`) |

## Browser app

`public/index.html` loads one application entry, `js/auth.js`, which handles sign-in and
routing and imports each page when it is opened. `public/js` holds some 400 modules (about
220,000 lines, without third-party code in `js/vendor/`).

```
public/
  index.html            app shell
  css/                  styles.css is the core stylesheet; pro-theme.css is the skin
  data/                 reference data, Learn Hub content, threat feeds
  js/
    auth.js             entry and router: sign-in, terms acceptance, show(sec) dispatch
    landing.js          public pages (home, features, pricing, FAQ)
    site-meta.js        title, description and canonical URL of every public page
    legal.js            text of the Terms of Service
    docs.js, api.js, getapp.js, coder.js   docs, API, download and Nexus pages
    deck-ui.js          the Deck: sidebar (NAV_DEF), scenes, plan gating
    deck/               Deck scenes and native tools; launch.js mounts the Deck
    core/               shared logic: bus, store, entities, findings sink, export
    webai.js            AI assistant client (hosted proxy, own key, or local Ollama)
    ingest/             file parsers shared by the tools that read uploads
    appsec/ codescan/ identity/ infra/ exposure/ dataprotect/ ops/ risk/ compliance/
                        analysis tools by area; most split a pure *-engine.js from its UI
    tools/              764 quick utilities in 16 categories, listed in tools-manifest.js
```

- **The Deck is the only signed-in interface.** The older console pages still exist as
  routes, because the Deck opens many of its tools in same-origin frames with
  `?embed=1`, which strips the page chrome. `console-nav.js` still supplies the Deck's
  Tool Library catalog.
- **Findings** from any tool go through `core/sink.js` into the workspace's Security
  Graph, which feeds the Findings queue, Deadlines, readiness and reports.
- **Plans.** PLAN_GROUP and PLAN_ITEM in `core/entitlements.js` decide what a plan shows. Tools above the plan are hidden. The Worker enforces the plan again for
  sync, monitors, API keys and AI models.
- **Engines are pure.** Analysis modules never touch the DOM or the network, so the tests
  import them directly in Node.

## Worker

`worker/auth.js` declares every route once, with the access it needs (nobody, a signed-in
user, the owner, or a workspace API key). The router authenticates and rate-limits the
caller before a handler runs.

| Area | Modules |
|---|---|
| AI chat | `worker.js`, `plan.js` (models per plan), `quota.js` (daily limits) |
| Fetching sites for tools | `fetch-guard.js`, `net-guard.js` (blocks private addresses), `ownership.js` (proof of domain control), `scan-log.js` |
| Monitors and alerts | `monitor.js`, `monitor-core.js`, `monitor-graph.js`, `checks.js`, `notify.js`, `alert-email.js`, `free-watch.js` |
| Findings API | `ingest.js`, `keys-core.js` |
| Workspace data | `graph.js`, `vault.js`, `vault-auth.js`, `workspace.js`, `plan-share.js`, `audit-chain.js` |
| Accounts | `auth-email.js` (verification and password reset), `account-delete.js`, `gate.js` |
| Scheduled email | `digest.js`, `monthly.js`, `winback.js`, `upgrade-alert.js`, `cron-log.js` |
| Owner page | `admin-users.js`, `usage.js` |

- **State** lives in five Durable Object classes: `VaultDO`, `GraphDO`, `MonitorDO`,
  `IngestDO` and `RateLimiterDO`. Monitors run from Durable Object alarms.
- **Schedules** (UTC): weekly digest Monday 14:00, daily reminder 15:00, monthly summary on
  the 1st at 14:00, upgrade-request check every 15 minutes.
- **Secrets** (model keys, email key) exist only in the Worker's secret store.
- **Staging** is the separate Worker `darknode-proxy-staging`, with its own storage and no
  schedules.

## Accounts and data

- Sign-in is Google, GitHub, or email and password with verification.
- `firebase/firestore.rules` lets each user read and write only their own
  `users/{uid}`; workspace data is limited to members by role. Users cannot write their
  own plan or role fields.
- The owner account is identified by the custom claim `admin: true`, set with
  `scripts/set-admin.mjs`. No email address is hardcoded.
- The client does not use Firebase Storage; `storage.rules` denies by default. App
  installers are on the GitHub Releases of `darknode-app`.
- `js/user-keys.js` separates keys saved in the browser by account.

## Hosting and build

`scripts/build.mjs` copies `public/` to `dist/`, replaces every `?v=` with a content hash,
sets the service-worker cache name, writes the prerendered public pages, and records the
build hash in `/build.json`. Firebase runs it before each hosting deploy. In development
you can serve `public/` directly.

- Two hosting sites serve the same build: `sentinel-b4194` (darknode.ai) and
  `sentinel-b4194-6173e`. `sentinel-b4194` is the original Firebase project id; renaming
  a live project would mean migrating accounts, so it stays.
- Routes are listed explicitly (`scripts/sync-hosting-routes.mjs` generates them from the
  code). Any other path returns a real 404.
- Headers include a strict Content-Security-Policy with no inline scripts, HSTS, and
  `frame-ancestors 'self'`. Markup uses `data-on-*` attributes
  (`core/inline-actions.js`) instead of inline handlers.

## Tests and releases

`npm test` runs the whole suite with a small built-in runner (`test/run.mjs`): engines,
the Worker, rules, the build and UI contracts. CI runs it on every pull request. The path
to production is in [docs/RELEASE.md](docs/RELEASE.md).

## Related repositories

This repository runs no agent. The Nexus agent and the `darknode` command live in
[darknode-cli](https://github.com/Darknode-Official/darknode-cli), the desktop app
(which packages the Deck) in
[darknode-app](https://github.com/Darknode-Official/darknode-app), and the GitHub Action
in [scan-action](https://github.com/Darknode-Official/scan-action). The site shows the
Nexus command list from `public/data/nexus-commands.json`, copied from the CLI by
`scripts/sync-nexus-commands.mjs`.
