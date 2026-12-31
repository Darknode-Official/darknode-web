// The key that keeps Nexus signed in on one computer (issued by cli-login.js).
//
// It answers two questions and nothing else: which plan is this account on
// (GET /api/account/cli-plan) and "this account uses Nexus" (POST /api/v1/usage). The router
// refuses it on every other route, whatever that route's own rules say (auth.js, worker.js).
//
// Only its SHA-256 is stored: cliKeys/{hash} = { uid, created, lastUsed, computer? }. No client
// can read or write that collection (firestore.rules has no rule for it). The key is never logged,
// and neither is `computer`, the optional name the person gave that computer. The key
// stops working after 90 days without use, and with the account: the account, its suspension
// and its plan are read again on every call, and a failed read refuses.
import { googleToken } from "./digest.js";
import { firestore } from "./account-delete.js";
import { takeDaily } from "./quota.js";
import { parseBanned } from "./gate.js";
import { planRank } from "./plan.js";
import { readCapped } from "./body-cap.js";

export const IDLE_MS = 90 * 864e5, MAX_KEYS = 10, CALLS_PER_IP = 1000;
const TOUCH_MS = 3600e3; // lastUsed is written at most once an hour
const KEY = /^dnx_[A-Za-z0-9_-]{43}$/;
const SIGNED_OUT = { status: 401, error: "This Nexus sign-in no longer works. Create a new code in the Deck: Settings, Nexus CLI." };
export const ONLY_NEXUS = { status: 403, error: "A Nexus sign-in only works for the plan check and the usage ping." };

export const newKey = () => "dnx_" + btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const sha256hex = async (s) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))), (b) => b.toString(16).padStart(2, "0")).join("");

// Anything that looks like a Nexus key, in either header a key can arrive in. "" when none.
export function presentedNexusKey(request) {
  for (const h of ["x-darknode-key", "Authorization"]) {
    const v = (request.headers.get(h) || "").trim().replace(/^bearer\s+/i, "");
    if (/^dnx_/i.test(v)) return v;
  }
  return "";
}

// The Firebase account, or null.
export async function account(env, token, uid, f) {
  const r = await f("https://identitytoolkit.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/accounts:lookup", {
    method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify({ localId: [uid] }) });
  if (!r.ok) throw new Error("account lookup " + r.status);
  return ((await r.json()).users || [])[0] || null;
}

const ts = (ms) => ({ timestampValue: new Date(ms).toISOString() });
const lastUsed = (fields) => Date.parse((fields.lastUsed && fields.lastUsed.timestampValue) || "") || 0;
const live = (fields, now) => lastUsed(fields) + IDLE_MS > now;
const save = (env, token, f, id, query, fields) => f("https://firestore.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/databases/(default)/documents/cliKeys/" + id + "?" + query, {
  method: "PATCH", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify({ fields }) });

// A new key for the account. Expired ones are removed, and an eleventh replaces the one
// that has gone unused the longest.
export async function issueKey(env, token, uid, f, now, computer = "") {
  const fs = firestore(env, token, f);
  const old = (await fs.where("cliKeys", "uid", uid)).sort((a, b) => lastUsed(b.fields) - lastUsed(a.fields));
  const keep = old.filter((d) => live(d.fields, now)).slice(0, MAX_KEYS - 1);
  for (const d of old) if (!keep.includes(d)) await fs.del(d.path);
  const key = newKey();
  const r = await save(env, token, f, await sha256hex(key), "currentDocument.exists=false", { uid: { stringValue: uid }, created: ts(now), lastUsed: ts(now), ...(computer ? { computer: { stringValue: computer } } : {}) });
  if (!r.ok) throw new Error("store key " + r.status);
  return key;
}

// -> { principal: { kind: "nexus", uid, email, name, plan } } | { status, error }
export async function checkNexusKey(env, key, ip, opts = {}) {
  const f = opts.fetch || fetch, now = opts.now || Date.now();
  if (!KEY.test(key)) return SIGNED_OUT;
  if (!(await (opts.take || takeDaily)(env, "nexuskey:ip:" + ip, CALLS_PER_IP)).ok) return { status: 429, error: "Too many requests today. Try again tomorrow." };
  try {
    const token = await (opts.token || googleToken)(env), fs = firestore(env, token, f);
    const id = await sha256hex(key), path = "cliKeys/" + id;
    const doc = await fs.get(path);
    if (!doc) return SIGNED_OUT;
    const uid = fs.val((doc.fields || {}).uid);
    if (!uid || !live(doc.fields, now)) { await fs.del(path); return SIGNED_OUT; }
    const [a, user, bans] = await Promise.all([account(env, token, uid, f),
      fs.get("users/" + encodeURIComponent(uid) + "?mask.fieldPaths=tier&mask.fieldPaths=admin"), fs.get("settings/whitelist")]);
    if (!a) { await fs.del(path); return SIGNED_OUT; }
    if (a.disabled || parseBanned(bans).has(String(a.email || "").trim().toLowerCase())) return { status: 403, error: "Your access has been suspended by an administrator." };
    if (now - lastUsed(doc.fields) > TOUCH_MS) {
      // "exists": a key removed a moment ago must not come back.
      const w = await save(env, token, f, id, "updateMask.fieldPaths=lastUsed&currentDocument.exists=true", { lastUsed: ts(now) });
      if ([400, 404, 409].includes(w.status)) return SIGNED_OUT;
      if (!w.ok) throw new Error("last used " + w.status);
    }
    const u = (user && user.fields) || {}, tier = String(fs.val(u.tier) || "").toLowerCase();
    return { principal: { kind: "nexus", uid, email: a.email || "", name: a.displayName || "", keyId: null, scopes: null, claims: null,
      plan: fs.val(u.admin) === true ? "enterprise" : planRank(tier) > 0 ? tier : "free" } };
  } catch (e) {
    console.error("nexus-key: " + String((e && e.message) || e).replace(/[0-9a-f]{64}/g, "(id)").slice(0, 160));
    return { status: 503, error: "Darknode could not check your sign-in. Try again in a moment." };
  }
}

// The computers connected to this account, and signing them out (the Deck: Settings, Nexus CLI).
//   GET  /api/account/nexus-computers               -> { computers: [{ id, name, created, lastUsed }] }
//   POST /api/account/nexus-computers {id}|{all:true} -> { removed }
// `id` only picks a row: it is derived one way from the record's name, which is never sent.
const rowId = async (path) => (await sha256hex("nexus-computer:" + path)).slice(0, 16);
const NAME_MAX = 40, LISTS_PER_DAY = 300, SIGN_OUTS_PER_DAY = 100;
// Control, invisible and text-direction characters go; at most 40 characters stay.
export const cleanName = (v) => typeof v === "string" ? Array.from(v.replace(/\s+/g, " ").replace(/[\p{C}\p{Zl}\p{Zp}]/gu, "").trim()).slice(0, NAME_MAX).join("").trim() : "";

export async function handleNexusComputers(request, env, json, principal, opts = {}) {
  const f = opts.fetch || fetch, now = opts.now || Date.now(), out = request.method === "POST";
  if (!principal || principal.kind !== "user") return json({ error: "Sign in required" }, 401);
  let body = null; if (out) try { body = JSON.parse((await readCapped(request, 256)) || "null"); } catch (_) {}
  const all = !!body && body.all === true, id = body && typeof body.id === "string" ? body.id : "";
  if (out && !all && !/^[0-9a-f]{16}$/.test(id)) return json({ error: "Choose a computer to sign out." }, 400);
  if (!(await (opts.take || takeDaily)(env, (out ? "nexusout:u:" : "nexuslist:u:") + principal.uid, out ? SIGN_OUTS_PER_DAY : LISTS_PER_DAY)).ok) return json({ error: "Too many requests today. Try again tomorrow." }, 429);
  try {
    const fs = firestore(env, await (opts.token || googleToken)(env), f), rows = await fs.where("cliKeys", "uid", principal.uid);
    if (out) {
      let removed = 0;
      for (const d of rows) if (all || (await rowId(d.path)) === id) { await fs.del(d.path); removed++; }
      return json({ removed });
    }
    const date = (v) => (v && v.timestampValue) || "";
    return json({ computers: await Promise.all(rows.filter((d) => live(d.fields, now)).sort((a, b) => lastUsed(b.fields) - lastUsed(a.fields)).map(async (d) => (
      { id: await rowId(d.path), name: cleanName(fs.val(d.fields.computer)), created: date(d.fields.created), lastUsed: date(d.fields.lastUsed) }))) });
  } catch (e) {
    console.error("nexus-computers: " + String((e && e.message) || e).replace(/[0-9a-f]{64}/g, "(id)").slice(0, 160));
    return json({ error: "Something went wrong on our side. Try again in a moment." }, 502);
  }
}

export const handleCliPlan = (json, principal) => json({ plan: principal.plan, name: principal.name, email: principal.email });
