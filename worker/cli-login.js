// Signs Nexus in with a one-time code from the Deck (Settings > Nexus CLI).
//
//   POST /api/account/cli-code   (signed in)      -> { code, expiresIn }
//   POST /api/account/cli-login  {code, computer?} (anyone) -> { key, email, name }
//     computer: the name the person chose for that computer, or nothing
//
// The key belongs to that one computer and is good for the plan check and the usage ping
// only (nexus-key.js). It is not a Firebase sign-in, and this Worker can't create one.
//
// A code is a credential: only its SHA-256 is stored (pairings/{hash}), it works once, for
// five minutes, and a new one cancels the previous one. Codes and keys are never logged.
// Rules let clients create only 16-character ids there, so a client can't plant a hash.
import { googleToken } from "./digest.js";
import { firestore } from "./account-delete.js";
import { takeDaily } from "./quota.js";
import { readCapped } from "./body-cap.js";
import { account, cleanName, issueKey, sha256hex } from "./nexus-key.js";

export const CODE_TTL_S = 300, CODES_PER_DAY = 20, TRIES_PER_IP = 50;
const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 characters, none that look alike
const BAD_CODE = "That code is wrong, already used or older than 5 minutes. Create a new one in the Deck: Settings, Nexus CLI.";

export const newCode = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => ALPHABET[b & 31]).join("");
// What the user typed -> the code, or "". Spaces, dashes and lower case are fine.
export const cleanCode = (v) => { const c = typeof v === "string" ? v.replace(/[\s-]/g, "").toUpperCase() : ""; return /^[A-HJ-NP-Z2-9]{16}$/.test(c) ? c : ""; };
const docUrl = (env, id) => "https://firestore.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/databases/(default)/documents/pairings/" + id;

const failed = (what, e, json) => { console.error("cli-login: " + what + ": " + String((e && e.message) || e).replace(/[0-9a-f]{64}/g, "(id)").slice(0, 160)); return json({ error: "Something went wrong on our side. Try again in a moment." }, 502); };

export async function handleCliCode(request, env, json, principal, opts = {}) {
  const f = opts.fetch || fetch, now = opts.now || Date.now();
  if (!principal || principal.kind !== "user") return json({ error: "Sign in required" }, 401);
  let token; try { token = await (opts.token || googleToken)(env); } catch (_) { return json({ error: "Nexus sign-in is not configured on this server." }, 503); }
  try {
    const a = await account(env, token, principal.uid, f);
    if (!a || a.disabled) return json({ error: "Sign in required" }, 401);
    if (!a.emailVerified) return json({ error: "Verify your email address first." }, 403);
    if (!(await (opts.take || takeDaily)(env, "clicode:u:" + principal.uid, CODES_PER_DAY)).ok) return json({ error: "Too many codes today. Try again tomorrow." }, 429);
    const fs = firestore(env, token, f);
    for (const d of await fs.where("pairings", "uid", principal.uid)) await fs.del(d.path);
    const code = newCode();
    const r = await f(docUrl(env, await sha256hex(code)), { method: "PATCH", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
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
  if (!env.FIREBASE_SA) return json({ error: "Nexus sign-in is not configured on this server." }, 503);
  if (!(await (opts.take || takeDaily)(env, "clilogin:ip:" + ip, TRIES_PER_IP)).ok) return json({ error: "Too many tries today. Try again tomorrow." }, 429);
  try {
    const token = await (opts.token || googleToken)(env), H = { Authorization: "Bearer " + token }, url = docUrl(env, await sha256hex(code));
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
    const a = await account(env, token, uid, f);
    if (!a || a.disabled) return json({ error: BAD_CODE }, 404);
    return json({ key: await issueKey(env, token, uid, f, now, cleanName(body.computer)), email: a.email || "", name: a.displayName || "" });
  } catch (e) { return failed("login", e, json); }
}
