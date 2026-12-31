# Release process

Every change reaches production the same way. `docs/SHIP-CHECKLIST.md` covers a single
feature (registry, copy, legal, honesty, plans); this document covers how finished
work becomes a deploy.

## Branch model

| Branch | Purpose | Lifetime |
|---|---|---|
| `main` | What is live, or approved to go live. Also receives the release record after each deploy. | permanent |
| `fix/*`, `feat/*`, `docs/*` | One topic each, branched from `main`, merged through its own pull request. | deleted once merged |
| `release/YYYY-MM-DD` | Used when several topics go out together and need testing as one, or locally to run the release check. | until merged or deployed |
| `archive/*` (tags) | Old unmerged work kept for reference. Not branches, so they don't clutter `git branch`. | permanent |

Rules:
- One topic per branch. Everything goes to `main` through a pull request, the feed refresh and the release record too.
- At most one open `release/*` branch at a time.
- Merge pull requests one at a time, with a merge commit, after CI is green.
- Push only to `origin`, never `def`. No Co-Authored-By or AI trailers.
- Refresh the feeds and release at least once a week, even if nothing else changed. The feeds are fixed files, so without a release the site's vulnerability and blocklist data keeps getting older.
- After a merge, delete its topic branches and their worktrees (`git worktree remove`).

## Steps

1. **Build each change** on its own topic branch and run `docs/SHIP-CHECKLIST.md` for it.
2. **Open a pull request** for each topic. If several must be tested together, cut `git switch -c release/YYYY-MM-DD origin/main` and merge them there first.
3. **Refresh the feeds, then gate.** On the branch that will be released (the topic branch, or `release/*` when several go out together), run `node scripts/refresh-feeds.mjs` and commit `public/data/feeds/`. What is tested is then what goes live. If a feed fails, the script keeps the old copy and prints a line for the release record. Then `npm run release:check` must print `READY`. It refuses to run on `main`, so run it on the topic or release branch; `-- --base <last release tag>` compares against what is live. It checks:
   - the branch, and that the tree is clean;
   - `node --check` on every changed file;
   - secrets, native dialogs and emoji on added lines;
   - commit trailers;
   - that the feeds were refreshed in the last 24 hours (a warning);
   - the release build and the full test suite.

   Then do the browser pass from checklist step 7: a non-owner Free user, desktop and 390px wide.
4. **Ask the owner** to merge and deploy. Nothing below happens without a yes.
5. **Preview.** The Preview workflow posts a channel URL on the pull request once the `FIREBASE_SERVICE_ACCOUNT` secret is set; without it, use `npx firebase hosting:channel:deploy <name> --only sentinel-b4194 --expires 7d`. Check sign-in (Google popup and email), the Deck, two or three changed tools, and the browser console on the preview.
6. **Merge, then deploy from the merged commit**, only the layers that changed, in this order, so each is ready for the next:
   1. Firestore and Storage rules: `npx firebase deploy --only firestore:rules,storage`. If the admin claim logic changed, run `scripts/set-admin.mjs` first.
   2. Worker staging, then production: `cd worker && npx wrangler deploy --env staging`, smoke-test it, then `npx wrangler deploy --env=""`.
   3. Hosting: `npx firebase deploy --only hosting`. It builds `dist/` first.
7. **Verify live.**
   - `curl https://darknode.ai/build.json` matches the build hash from step 3.
   - Security headers are present: `curl -sI https://darknode.ai/ | grep -i content-security`.
   - Sign in, open the Deck and one changed tool.
8. **Record.**
   - Tag `vYYYY.MM.DD` on the merge commit (add `b`, `c`… for more releases on the same day) and push the tag.
   - Add `docs/releases/YYYY-MM-DD.md` (template below).
   - Delete the merged topic branches.

## Rollback

- Hosting: Firebase console → Hosting → Release history → Rollback, or `npx firebase hosting:clone <site>@<previous-version-id> <site>:live` for each site.
- Worker: `npx wrangler rollback` (Cloudflare keeps prior versions).
- Rules: redeploy the previous tag's `firebase/` files from a worktree (`git worktree add /tmp/rb vPREVIOUS`).
- Record the rollback and its cause in that release's record.

## Release record template

```
# Release YYYY-MM-DD
Build: <hash>   Worker: <version id>   Tag: vYYYY.MM.DD
## What changed (user-visible)
## Security / rules / data changes
## Feeds (refreshed on <date>; any that failed, with the date of the copy that went live)
## Verified (how)
## Skipped or known issues
## Owner decisions still open
```

## Other repos

`darknode-cli`, `darknode-app` and `darknode-os` use the same branches, pull requests and
no-trailer rule. Each runs its own `npm test` (and CI) before merge. A web
release that depends on a CLI or app change names that branch in its record.

**When a release changes an engine, re-pin it in the CLI.** `darknode mcp` runs an engine only
if its SHA-256 is on the list in `darknode-cli`. Until that list is updated, the CLI keeps
running the older version, so a fix here does not reach it. After the deploy, in a branch of
`darknode-cli`:

    node scripts/pin-engines.js ../darknode-web <the deployed commit on main>
    npm test

If `lib/nexus/engine-pins.json` lists changed files, read the diff and open a pull request. If
only the commit changed, nothing needs shipping.
