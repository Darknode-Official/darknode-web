// GET /api/admin/users (owner only, role "admin" in the route table): every Firebase Auth
// account, read with the Worker's service account. The admin panel lists Firestore users/{uid}
// docs, and an email sign-up that never verifies never writes one, so those accounts were
// invisible there. Only the fields the panel shows are returned.
import { googleToken } from "./digest.js";

export function authUserRow(u) {
  return {
    uid: u.localId,
    email: u.email || "",
    name: u.displayName || "",
    emailVerified: !!u.emailVerified,
    disabled: !!u.disabled,
    providers: (u.providerUserInfo || []).map((p) => String(p.providerId || "").replace(/\.com$/, "")).filter(Boolean),
    createdAt: Number(u.createdAt) || null,
    lastLoginAt: Number(u.lastLoginAt) || null,
  };
}

// Every Firebase Auth account, one `row(account)` each. Throws on a failed page.
export async function listAuthAccounts(env, token, doFetch = fetch, retryMs = 800, row = authUserRow) {
  const users = [];
  let next = "";
  for (let page = 0; page < 20; page++) { // 20 x 1000 accounts
    const url = "https://identitytoolkit.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/accounts:batchGet?maxResults=1000" + (next ? "&nextPageToken=" + encodeURIComponent(next) : "");
    let r = await doFetch(url, { headers: { Authorization: "Bearer " + token } });
    // Google's Identity Toolkit sometimes answers 429 or 5xx for a moment; one retry rides that out.
    if (r.status === 429 || r.status >= 500) { await new Promise((ok) => setTimeout(ok, retryMs)); r = await doFetch(url, { headers: { Authorization: "Bearer " + token } }); }
    if (!r.ok) throw new Error("Firebase Auth listing failed (HTTP " + r.status + ").");
    const d = await r.json().catch(() => ({}));
    for (const u of d.users || []) users.push(row(u));
    next = d.nextPageToken || "";
    if (!next) break;
  }
  return { users, truncated: !!next };
}

export async function handleAdminUsers(env, json, opts = {}) {
  if (!env.FIREBASE_PROJECT_ID) return json({ error: "FIREBASE_PROJECT_ID is not set" }, 503);
  let token;
  try { token = await (opts.token || googleToken)(env); }
  catch (e) { return json({ error: "Server credentials unavailable: " + e.message }, 503); }
  try { return json(await listAuthAccounts(env, token, opts.fetch || fetch)); }
  catch (e) { return json({ error: e.message }, 502); }
}
