// Sends the "verify your email" and "reset your password" emails ourselves, with links on
// darknode.ai. Firebase refuses to change the link address in its own emails
// (EMAIL_TEMPLATE_UPDATE_NOT_ALLOWED), so those always point at firebaseapp.com.
//
//   POST /api/account/verify-email     (signed in)      emails the caller's own address
//   POST /api/account/reset-password   {email} (anyone) emails that address if it has an account
//
// Firebase still creates the one-time code and still checks it: accounts:sendOobCode with
// returnOobLink hands us the link instead of mailing it, and the same handler page is served
// on darknode.ai. When this Worker answers with an error the browser has Firebase send its own
// email (public/js/auth-email.js), so the limits below protect the mail quota and never lock
// anyone out. A reset that fails after we answered is handed to Firebase from here.
//
// The links are credentials: they are never logged and never returned to the caller.
import { SITE, googleToken, resend } from "./digest.js";
import { takeDaily } from "./quota.js";
import { readCapped } from "./body-cap.js";

export const FROM = "Darknode <noreply@darknode.ai>";
const REPLY_TO = "contact@darknode.ai";
export const PER_ACCOUNT = 5, PER_IP = 20, PER_DAY = 60; // a day; PER_DAY covers everyone and leaves room for the digest and alerts

const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
export const cleanEmail = (v) => { const e = typeof v === "string" ? v.trim() : ""; return e.length <= 254 && /^[^\s@<>",;]+@[^\s@<>",;]+\.[^\s@<>",;]+$/.test(e) ? e : ""; };

const COPY = {
  VERIFY_EMAIL: { mode: "verifyEmail", subject: "Verify your email for Darknode", title: "Verify your email", button: "Verify email",
    intro: (to) => "Confirm that " + to + " is your address to finish setting up your Darknode account.",
    note: "The link works once and expires. If you didn't create a Darknode account, ignore this email." },
  PASSWORD_RESET: { mode: "resetPassword", subject: "Reset your Darknode password", title: "Reset your password", button: "Choose a new password",
    intro: (to) => "Someone asked to reset the password for the Darknode account " + to + ".",
    note: "The link works once and expires soon. If you didn't ask for this, ignore this email and your password stays the same." },
};

// Firebase's link with our own host. Throws unless it is the handler link we asked for.
export function ownLink(oobLink, type) {
  const u = new URL(oobLink);
  if (u.pathname !== "/__/auth/action" || u.searchParams.get("mode") !== COPY[type].mode || !u.searchParams.get("oobCode")) throw new Error("unexpected link from Firebase");
  return SITE + u.pathname + u.search;
}

export function buildAuthEmail(type, to, link) {
  const c = COPY[type], F = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif";
  const text = [c.title, "", c.intro(to), "", c.button + ": " + link, "", c.note].join("\n");
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>${esc(c.subject)}</title></head>
<body style="margin:0;padding:0;background:#f7f7f4"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f7f7f4"><tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:600px">
<tr><td style="padding:0 4px 14px;font:800 16px/1 ${F};color:#1d1c1a">Darknode</td></tr>
<tr><td style="background:#ffffff;border:1px solid #e6e4de;border-radius:12px;padding:28px">
<h1 style="margin:0 0 12px;font:700 20px/1.3 ${F};color:#1d1c1a">${esc(c.title)}</h1>
<p style="margin:0 0 20px;font:15px/1.55 ${F};color:#56544f;word-break:break-word">${esc(c.intro(to))}</p>
<a href="${esc(link)}" style="display:inline-block;background:#2552c6;color:#ffffff;text-decoration:none;font:600 14px/1 ${F};padding:12px 20px;border-radius:8px">${esc(c.button)}</a>
<p style="margin:20px 0 0;font:13px/1.5 ${F};color:#86837c">If the button doesn't work, open this link:<br><a href="${esc(link)}" style="color:#2552c6;word-break:break-all">${esc(link)}</a></p>
<p style="margin:16px 0 0;font:13px/1.5 ${F};color:#86837c">${esc(c.note)}</p>
</td></tr></table></td></tr></table></body></html>`;
  return { subject: c.subject, html, text };
}

// Ask Firebase for a link (ours to send), or with `send` have Firebase email it itself.
// -> the link | "" when there is no such account (or it is disabled). Throws otherwise.
async function oob(env, token, type, email, send, f) {
  const r = await f("https://identitytoolkit.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/accounts:sendOobCode", {
    method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify({ requestType: type, email, continueUrl: SITE + "/", ...(send ? {} : { returnOobLink: true }) }),
  });
  const d = await r.json().catch(() => ({}));
  if (r.ok) return d.oobLink || "";
  const code = String((d.error && d.error.message) || "").split(/[\s:]/)[0];
  if (code === "EMAIL_NOT_FOUND" || code === "USER_NOT_FOUND" || code === "USER_DISABLED") return "";
  throw new Error("sendOobCode " + r.status + " " + code.slice(0, 60));
}

// -> "darknode" | "firebase" (who sent it) | "" (no account). Throws when nobody could.
// Firebase only sends its own verification email for the user's ID token, so that one is
// left to the browser.
export async function sendAuthEmail(env, token, type, email, opts = {}) {
  const f = opts.fetch || fetch;
  try {
    if (!env.RESEND_KEY) throw new Error("RESEND_KEY is not set");
    const link = await oob(env, token, type, email, false, f);
    if (!link) return "";
    const m = buildAuthEmail(type, email, ownLink(link, type));
    if (!(await (opts.take || takeDaily)(env, "authmail:all", PER_DAY)).ok) throw new Error("daily limit reached");
    await (opts.resend || resend)(env, "/emails", { from: FROM, to: [email], reply_to: REPLY_TO, subject: m.subject, html: m.html, text: m.text });
    return "darknode";
  } catch (e) {
    if (type !== "PASSWORD_RESET") throw e;
    console.warn("auth-email: Firebase sends instead: " + String((e && e.message) || e).slice(0, 160));
    await oob(env, token, type, email, true, f);
    return "firebase";
  }
}

const tooMany = (json) => json({ error: "Too many emails today. Try again tomorrow." }, 429);

export async function handleVerifyEmail(request, env, json, principal, opts = {}) {
  const take = opts.take || takeDaily, f = opts.fetch || fetch;
  if (!principal || principal.kind !== "user") return json({ error: "Sign in required" }, 401);
  let token; try { token = await (opts.token || googleToken)(env); } catch (_) { return json({ error: "Email is not configured on this server." }, 503); }
  try {
    // the account's current address, not the one in a token that may be an hour old
    const r = await f("https://identitytoolkit.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/accounts:lookup", {
      method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify({ localId: [principal.uid] }) });
    if (!r.ok) throw new Error("account lookup " + r.status);
    const a = ((await r.json()).users || [])[0];
    if (!a || !a.email) return json({ error: "This account has no email address." }, 400);
    if (a.emailVerified) return json({ ok: true, already: true });
    if (!(await take(env, "authmail:u:" + principal.uid, PER_ACCOUNT)).ok) return tooMany(json);
    if (!(await sendAuthEmail(env, token, "VERIFY_EMAIL", a.email, opts))) throw new Error("no link for the account");
    return json({ ok: true });
  } catch (e) {
    console.error("auth-email: verify: " + String((e && e.message) || e).slice(0, 160));
    return json({ error: "The email could not be sent. Try again in a moment." }, 502);
  }
}

const hashed = async (s) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))).slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");

// Answers before looking the address up, so neither the reply nor its timing says whether
// an account exists. The counters run for every address for the same reason.
export async function handleResetPassword(request, env, json, ip, ctx, opts = {}) {
  const take = opts.take || takeDaily;
  let body = null; try { body = JSON.parse((await readCapped(request, 2048)) || "null"); } catch (_) {}
  const email = cleanEmail(body && body.email);
  if (!email) return json({ error: "Enter a valid email address." }, 400);
  if (!env.RESEND_KEY) return json({ error: "Email is not configured on this server." }, 503);
  let token; try { token = await (opts.token || googleToken)(env); } catch (_) { return json({ error: "Email is not configured on this server." }, 503); }
  if (!(await take(env, "authmail:ip:" + ip, PER_IP)).ok) return tooMany(json);
  if (!(await take(env, "authmail:to:" + (await hashed(email.toLowerCase())), PER_ACCOUNT)).ok) return tooMany(json);
  ctx.waitUntil(sendAuthEmail(env, token, "PASSWORD_RESET", email, opts).catch((e) => console.error("auth-email: reset: " + String((e && e.message) || e).slice(0, 160))));
  return json({ ok: true });
}
