// Signs Nexus in with a one-time code from the Deck (Settings > Nexus CLI).
//
//   POST /api/account/cli-code   (signed in)      -> { code, expiresIn }
//   POST /api/account/cli-login  {code} (anyone)  -> { token, uid, email, name }
//
// The token is a Firebase custom token, valid for five minutes, which Nexus trades with
// Firebase for a sign-in of its own. That sign-in carries `cli: true` and `admin: false`:
// claims in a custom token win over the account's own, so an administrator's Nexus has no
// administrator rights here or in the Firestore rules. authorize() also refuses `cli` on
// administrator routes, and `cli` can't create more codes or use our account deletion.
//
// A code is a credential: only its SHA-256 is stored (pairings/{hash}), it works once, for
// five minutes, and a new one cancels the previous one. Codes and tokens are never logged.
// Rules let clients create only 16-character ids there, so a client can't plant a hash.
import { googleToken, readSA, signJwt } from "./digest.js";
import { firestore } from "./account-delete.js";
import { takeDaily } from "./quota.js";
import { readCapped } from "./body-cap.js";

export const CODE_TTL_S = 300, CODES_PER_DAY = 20, TRIES_PER_IP = 50;
const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 characters, none that look alike
const AUD = "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit";
const BAD_CODE = "That code is wrong, already used or older than 5 minutes. Create a new one in the Deck: Settings, Nexus CLI.";

export const newCode = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => ALPHABET[b & 31]).join("");
// What the user typed -> the code, or "". Spaces, dashes and lower case are fine.
export const cleanCode = (v) => { const c = typeof v === "string" ? v.replace(/[\s-]/g, "").toUpperCase() : ""; return /^[A-HJ-NP-Z2-9]{16}$/.test(c) ? c : ""; };
export const codeId = async (code) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(code))), (b) => b.toString(16).padStart(2, "0")).join("");
const docUrl = (env, id) => "https://firestore.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/databases/(default)/documents/pairings/" + id;

async function account(env, token, uid, f) {
  const r = await f("https://identitytoolkit.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/accounts:lookup", {
    method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify({ localId: [uid] }) });
  if (!r.ok) throw new Error("account lookup " + r.status);
  return ((await r.json()).users || [])[0] || null;
}

const failed = (what, e, json) => { console.error("cli-login: " + what + ": " + String((e && e.message) || e).slice(0, 160)); return json({ error: "Something went wrong on our side. Try again in a moment." }, 502); };

export async function handleCliCode(request, env, json, principal, opts = {}) {
  const f = opts.fetch || fetch, now = opts.now || Date.now();
  if (!principal || principal.kind !== "user") return json({ error: "Sign in required" }, 401);
  if (principal.claims && principal.claims.cli) return json({ error: "Create the code on the website." }, 403);
  let token; try { token = await (opts.token || googleToken)(env); } catch (_) { return json({ error: "Nexus sign-in is not configured on this server." }, 503); }
  try {
    const a = await account(env, token, principal.uid, f);
    if (!a || a.disabled) return json({ error: "Sign in required" }, 401);
    if (!a.emailVerified) return json({ error: "Verify your email address first." }, 403);
    if (!(await (opts.take || takeDaily)(env, "clicode:u:" + principal.uid, CODES_PER_DAY)).ok) return json({ error: "Too many codes today. Try again tomorrow." }, 429);
    const fs = firestore(env, token, f);
    for (const d of await fs.where("pairings", "uid", principal.uid)) await fs.del(d.path);
    const code = newCode();
    const r = await f(docUrl(env, await codeId(code)), { method: "PATCH", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: JSON.stringify({ fields: { uid: { stringValue: principal.uid }, exp: { integerValue: String(now + CODE_TTL_S * 1000) } } }) });
    if (!r.ok) throw new Error("store " + r.status);
    return json({ code, expiresIn: CODE_TTL_S });
  } catch (e) { return failed("code", e, json); }
}

export async function handleCliLogin(request, env, json, ip, opts = {}) {
  const f = opts.fetch || fetch, now = opts.now || Date.now();
  let body = null; try { body = JSON.parse((await readCapped(request, 1024)) || "null"); } catch (_) {}
  const code = cleanCode(body && body.code);
  if (!code) return json({ error: "That is not a Nexus code. Create one in the Deck: Settings, Nexus CLI." }, 400);
  const sa = readSA(env);
  if (!sa) return json({ error: "Nexus sign-in is not configured on this server." }, 503);
  if (!(await (opts.take || takeDaily)(env, "clilogin:ip:" + ip, TRIES_PER_IP)).ok) return json({ error: "Too many tries today. Try again tomorrow." }, 429);
  try {
    const token = await (opts.token || googleToken)(env), H = { Authorization: "Bearer " + token }, url = docUrl(env, await codeId(code));
    const r = await f(url, { headers: H });
    if (r.status === 404) return json({ error: BAD_CODE }, 404);
    if (!r.ok) throw new Error("read " + r.status);
    const fields = (await r.json()).fields || {};
    // Whoever deletes it may use it: of two requests with one code, the second finds nothing to delete.
    const d = await f(url + "?currentDocument.exists=true", { method: "DELETE", headers: H });
    if (d.status === 404 || d.status === 400 || d.status === 409) return json({ error: BAD_CODE }, 404);
    if (!d.ok) throw new Error("use " + d.status);
    const uid = (fields.uid && fields.uid.stringValue) || "";
    if (!uid || !(Number(fields.exp && fields.exp.integerValue) > now)) return json({ error: BAD_CODE }, 404);
    // Firebase would create an account for an unknown uid, so check that this one still exists.
    const a = await account(env, token, uid, f);
    if (!a || a.disabled) return json({ error: BAD_CODE }, 404);
    const iat = Math.floor(now / 1000);
    const custom = await signJwt(sa, { iss: sa.client_email, sub: sa.client_email, aud: AUD, iat, exp: iat + CODE_TTL_S, uid, claims: { cli: true, admin: false } });
    return json({ token: custom, uid, email: a.email || "", name: a.displayName || "" });
  } catch (e) { return failed("login", e, json); }
}
