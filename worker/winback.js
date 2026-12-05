// One reminder email for people who signed up, used Darknode on a single day and did not come
// back. It is sent once per account, ever, by a daily cron (production only, gated by
// WINBACK_CRON), and only when all of these hold:
//   - the address is verified, the account is not disabled, banned or the owner's;
//   - they signed up between 2 and 45 days ago and were last seen 2 or more days ago;
//   - they used the Deck on one day only (deck/owner-stats.js personOf, the same rule the
//     Owner page counts with);
//   - they have no monitor running and the weekly digest is off: those people already get
//     something from Darknode by email;
//   - they did not turn reminders off.
// The email points at the one thing that keeps working without them: the daily domain watch.
// When their address is on their own domain, the button checks that domain.
//
// Storage: Firestore winback/{uid} = { sentAt, off }. Only this Worker writes it (rules: the
// owner may read it). Mail goes through Resend, like the digest.
import { SITE, FROM, googleToken, unsubToken, unsubSecret } from "./digest.js";
import { firestore, plainFields, doList } from "./account-delete.js";
import { listAuthAccounts } from "./admin-users.js";
import { lastRuns } from "./cron-log.js";
import { personOf, isOwnerRow } from "../public/js/deck/owner-stats.js";

const DAY = 86400000;
export const WINDOW = { minDays: 2, maxDays: 45, quietDays: 2 };
export const MAX_PER_RUN = 25;
export const STOP_PATH = "/api/winback/stop";

// Webmail and ISP domains: an address there says nothing about which domain the person runs.
const FREEMAIL = new Set(("gmail.com googlemail.com outlook.com hotmail.com hotmail.co.uk live.com msn.com yahoo.com yahoo.co.uk ymail.com " +
  "icloud.com me.com mac.com aol.com proton.me protonmail.com pm.me gmx.com gmx.de gmx.net web.de mail.com yandex.com yandex.ru " +
  "zoho.com zohomail.com qq.com 163.com 126.com tutanota.com tuta.io fastmail.com hey.com duck.com mail.ru rediffmail.com " +
  "comcast.net verizon.net att.net btinternet.com orange.fr free.fr t-online.de libero.it seznam.cz naver.com").split(" "));
const DOMAIN_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+$/;

const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// ---- pure ----------------------------------------------------------------------------------

// The domain worth checking for this address, or "" for webmail / anything odd.
export function ownDomain(email) {
  const d = String(email || "").toLowerCase().trim().split("@")[1] || "";
  return DOMAIN_RE.test(d) && !FREEMAIL.has(d) ? d : "";
}

// accounts: Firebase Auth rows (admin-users.js authUserRow); profiles: Map uid -> users/{uid}
// fields; sent: Map uid -> winback/{uid}; digestOn: Set of uids; banned: lower-cased emails.
// -> the accounts to remind, oldest sign-up first, at most `max`.
export function pickWinBack({ accounts = [], profiles = new Map(), sent = new Map(), digestOn = new Set(), banned = [], now = Date.now(), max = MAX_PER_RUN } = {}) {
  const ban = new Set(banned.map((e) => String(e).toLowerCase()));
  const out = [];
  for (const a of accounts) {
    if (!a || !a.uid || !a.email || !a.emailVerified || a.disabled) continue;
    if (ban.has(String(a.email).toLowerCase()) || sent.has(a.uid) || digestOn.has(a.uid)) continue;
    const prof = profiles.get(a.uid) || {};
    if (isOwnerRow(prof)) continue;
    const joined = Number(a.createdAt) || 0;
    if (!joined || now - joined < WINDOW.minDays * DAY || now - joined > WINDOW.maxDays * DAY) continue;
    const p = personOf({ ...prof, createdAt: joined, lastLoginAt: Number(a.lastLoginAt) || 0 }, now);
    if (p.returned || now - p.last < WINDOW.quietDays * DAY) continue;
    out.push({ uid: a.uid, email: a.email, joined });
  }
  return out.sort((x, y) => x.joined - y.joined).slice(0, max);
}

// -> { subject, html, text }
export function buildWinBack({ email = "", joined = 0, stopUrl = "", now = Date.now(), test = false } = {}) {
  const dom = ownDomain(email);
  const cta = dom ? SITE + "/check/" + dom : SITE + "/overview";
  const ctaLabel = dom ? "Check " + dom : "Check your domain";
  const subject = (test ? "[Test] " : "") + (dom ? "Let Darknode watch " + dom + " for you" : "Let Darknode watch your domain for you");
  const when = joined ? new Date(joined).toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" }) : "";
  const intro = "You signed up for Darknode" + (when ? " on " + when : "") + ". The part that saves you work is the watch: Darknode checks your domain every day and emails you only when something breaks or is about to expire.";
  const items = [
    ["The certificate", "before it expires"],
    ["The domain registration", "before it lapses, or if a transfer starts"],
    ["Email and DNS records (SPF, DMARC, MX, CAA)", "if one disappears or changes"],
    ["The website", "missing security headers, or an exposed .git or .env file once you verify the domain"],
  ];
  const plan = "The Free plan watches one domain. Alerts go only to " + email + ".";
  const why = "You get this one reminder because you have a Darknode account and have not set up a watch. We do not send it again.";
  const text = [intro, "", "What it watches:", ...items.map(([a, b]) => "- " + a + ": " + b), "",
    ctaLabel + ": " + cta, "Then choose Watch this domain.", "", plan, "", why, "Turn off reminders: " + stopUrl].join("\n");

  const F = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif";
  const rows = items.map(([a, b]) => `<tr><td style="padding:10px 0;border-top:1px solid #eceae4;font:600 14px/1.4 ${F};color:#1d1c1a">${esc(a)}<div style="font:400 13px/1.4 ${F};color:#86837c">${esc(b)}</div></td></tr>`).join("");
  const date = new Date(now).toISOString().slice(0, 10);
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light"><title>${esc(subject)}</title></head>
<body style="margin:0;padding:0;background:#f7f7f4">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:#f7f7f4">One check, then an email only when something breaks or is about to expire.</div>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f7f7f4"><tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:600px">
<tr><td style="padding:0 4px 14px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr><td style="font:800 16px/1 ${F};color:#1d1c1a;letter-spacing:-.01em">Darknode</td><td align="right" style="font:13px/1 ${F};color:#86837c">${esc(date)}${test ? " &middot; test send" : ""}</td></tr></table></td></tr>
<tr><td style="background:#ffffff;border:1px solid #e6e4de;border-radius:12px;padding:28px 28px 30px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0">
<tr><td style="font:700 22px/1.25 ${F};color:#1d1c1a;letter-spacing:-.01em">Two minutes, then it runs without you</td></tr>
<tr><td style="padding-top:8px;font:15px/1.55 ${F};color:#56544f">${esc(intro)}</td></tr>
<tr><td style="padding:22px 0 6px;font:700 15px/1.3 ${F};color:#1d1c1a">What it watches</td></tr>
<tr><td><table role="presentation" width="100%" cellspacing="0" cellpadding="0">${rows}</table></td></tr>
<tr><td style="padding-top:24px"><a href="${esc(cta)}" style="display:inline-block;background:#2552c6;color:#ffffff;text-decoration:none;font:600 14px/1 ${F};padding:12px 20px;border-radius:8px">${esc(ctaLabel)}</a></td></tr>
<tr><td style="padding-top:10px;font:13px/1.5 ${F};color:#86837c">Then choose Watch this domain. ${esc(plan)}</td></tr>
</table></td></tr>
<tr><td style="padding:16px 4px 0;font:12px/1.6 ${F};color:#86837c">${esc(why)}<br><a href="${esc(stopUrl)}" style="color:#86837c">Turn off reminders</a> &middot; <a href="${SITE}" style="color:#86837c">darknode.ai</a></td></tr>
</table></td></tr></table></body></html>`;
  return { subject, html, text };
}

// ---- IO --------------------------------------------------------------------------------------

const ready = (env) => !!(env.FIREBASE_SA && env.RESEND_KEY && env.FIREBASE_PROJECT_ID && unsubSecret(env)); // no secret, no unforgeable stop link
const stopToken = (env, uid) => unsubToken("winback:" + uid, unsubSecret(env));
async function stopUrl(env, uid) {
  return (env.DIGEST_API_BASE || "https://darknode-proxy.darknode-ai.workers.dev") + STOP_PATH + "?u=" + encodeURIComponent(uid) + "&t=" + (await stopToken(env, uid));
}
async function resend(env, path, payload) {
  const r = await fetch("https://api.resend.com" + path, { method: "POST", headers: { Authorization: "Bearer " + env.RESEND_KEY, "Content-Type": "application/json" }, body: JSON.stringify(payload) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error("Email provider error (" + r.status + "): " + String(d.message || d.error || "").slice(0, 160)), { status: r.status });
  return d;
}
const mail = (to, d, url) => ({ from: FROM, to: [to], subject: d.subject, html: d.html, text: d.text,
  headers: { "List-Unsubscribe": "<" + url + ">", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" } });

// Everything the pick needs, in a handful of reads.
async function gather(env, token) {
  const fs = firestore(env, token);
  const [accounts, users, sentDocs, digestDocs, wl] = await Promise.all([
    listAuthAccounts(env, token).then((a) => a.users), fs.list("users"), fs.list("winback"), fs.list("digest"), fs.get("settings/whitelist"),
  ]);
  const id = (d) => d.path.split("/").pop();
  return {
    fs, accounts,
    profiles: new Map(users.map((d) => [id(d), plainFields(d.fields)])),
    sent: new Map(sentDocs.map((d) => [id(d), plainFields(d.fields)])),
    digestOn: new Set(digestDocs.filter((d) => d.fields.on && d.fields.on.booleanValue).map(id)),
    banned: ((wl && plainFields(wl.fields).banned) || []).map(String),
  };
}

// The pick, minus anyone with a monitor in their personal workspace (one Durable Object read each).
async function eligible(env, data, now) {
  const out = [];
  for (const c of pickWinBack({ ...data, now })) {
    const mon = await doList(env.MONITOR, c.uid, { "x-mon-uid": c.uid, "x-mon-role": "owner", "x-mon-wid": c.uid }).catch(() => null);
    if (mon === null && env.MONITOR) continue; // could not tell: do not email
    if (mon && (mon.monitors || []).length) continue;
    out.push(c);
  }
  return out;
}

// Cron. Records each reminder before sending it, so a failure can never send one twice. When the
// provider refused the batch (4xx) nothing went out, so the records are removed and the next run
// tries again; after a timeout or a 5xx it may have gone out, so they stay.
export async function runWinBack(env, now = Date.now()) {
  if (env.WINBACK_CRON !== "on") return { skipped: "WINBACK_CRON is not on" };
  if (!ready(env)) return { skipped: "not configured" };
  const token = await googleToken(env);
  const data = await gather(env, token);
  const picks = await eligible(env, data, now);
  if (!picks.length) { console.log(JSON.stringify({ type: "winback", sent: 0 })); return { sent: 0 }; }
  const writes = picks.map((c) => ({ update: { name: data.fs.name("winback/" + c.uid), fields: { sentAt: { integerValue: String(now) } } } }));
  const r = await fetch("https://firestore.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/databases/(default)/documents:commit",
    { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify({ writes }) });
  if (!r.ok) throw new Error("winback record " + r.status);
  const out = [];
  for (const c of picks) { const url = await stopUrl(env, c.uid); out.push(mail(c.email, buildWinBack({ email: c.email, joined: c.joined, stopUrl: url, now }), url)); }
  try { await resend(env, "/emails/batch", out); }
  catch (e) {
    if (e.status >= 400 && e.status < 500) for (const c of picks) await data.fs.del("winback/" + c.uid);
    throw e;
  }
  console.log(JSON.stringify({ type: "winback", sent: out.length }));
  return { sent: out.length };
}

// GET /api/admin/winback (owner): whether it runs, who got one, who gets one at the next run.
// POST {op:"preview"}: send the email to the owner's own address, as a test.
export async function handleAdminWinBack(request, env, json, principal) {
  if (!ready(env)) return json({ error: "Reminder emails are not configured on this server." }, 503);
  try {
    const token = await googleToken(env);
    if (request.method === "POST") {
      let b; try { b = JSON.parse(await request.text()); } catch (_) { return json({ error: "Invalid JSON body" }, 400); }
      if (!b || b.op !== "preview") return json({ error: "Unknown op" }, 400);
      const to = principal.email || "";
      if (!to || !(principal.claims && principal.claims.email_verified)) return json({ error: "Your address is not verified." }, 400);
      const url = await stopUrl(env, principal.uid);
      await resend(env, "/emails", mail(to, buildWinBack({ email: to, joined: Date.now() - 5 * DAY, stopUrl: url, test: true }), url));
      return json({ ok: true, to });
    }
    const data = await gather(env, token);
    const [next, runs] = await Promise.all([eligible(env, data, Date.now()), lastRuns(data.fs)]);
    return json({
      on: env.WINBACK_CRON === "on",
      sent: [...data.sent].map(([uid, w]) => ({ uid, sentAt: Number(w.sentAt) || null, off: !!w.off })),
      next: next.map((c) => c.uid),
      runs,
    });
  } catch (e) { return json({ error: String((e && e.message) || e).slice(0, 200) }, 502); }
}

const page = (title, msg) => new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)} · Darknode</title><body style="margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#f7f7f4;color:#1d1c1a;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px 16px;box-sizing:border-box"><main style="width:100%;max-width:440px"><div style="font-weight:800;font-size:16px;letter-spacing:-.01em;margin:0 4px 14px">Darknode</div><div style="background:#fff;border:1px solid #e6e4de;border-radius:12px;padding:28px"><h1 style="font-size:20px;line-height:1.3;margin:0 0 8px;letter-spacing:-.01em">${esc(title)}</h1><p style="margin:0;color:#56544f">${msg}</p></div></main></body></html>`, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });

// GET/POST /api/winback/stop?u=&t= (the link in the email; POST is one-click unsubscribe)
export async function handleWinBackStop(request, env) {
  const u = new URL(request.url), uid = u.searchParams.get("u") || "", t = u.searchParams.get("t") || "";
  if (!(uid && uid.length <= 128 && t && ready(env) && t === (await stopToken(env, uid)))) return page("Link not valid", "This link is incomplete. Darknode sends this reminder only once, so there is nothing more to stop.");
  try {
    const token = await googleToken(env);
    const fs = firestore(env, token);
    const r = await fetch("https://firestore.googleapis.com/v1/" + fs.name("winback/" + uid) + "?updateMask.fieldPaths=off", { method: "PATCH", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify({ fields: { off: { booleanValue: true } } }) });
    if (!r.ok) throw new Error(String(r.status));
  } catch (_) { return page("Something went wrong", "We could not save that just now. Try the link again in a minute."); }
  return page("Reminders off", "Darknode will not send you reminder emails. Alerts from a watch you set up, and the weekly digest if you turn it on, are separate and still come.");
}
