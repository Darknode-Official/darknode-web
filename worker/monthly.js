// Monthly security summary email (Pro and above). Opt-in only.
//
// The open findings live in the user's browser, so the Deck sends a small snapshot when its
// home renders and the summary is on (public/js/deck/monthly-client.js): domain grades, open
// issue counts, the top 10 fixes and the Readiness tallies. On the 1st of each month at 14:00
// UTC the cron mails it, stating the date of the snapshot, with a link back to the Deck where
// Print summary makes the one-page copy.
//
// Storage: Firestore summary/{uid} = { on: bool, json: string }, like digest/{uid}: no client
// rules access; only this Worker reads and writes it with the FIREBASE_SA service account.
// The plan is checked on every change and again before every send.

import { SITE, readSA, googleToken, unsubToken, unsubSecret, fsBase, fromDoc, toFields, mail, resend } from "./digest.js";
import { userTier, planRank, featureDenied } from "./plan.js";

const DAY = 86400000;
const DOMAIN_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+$/;
const SEVS = ["critical", "high", "medium", "low", "info"];
const GRADES = new Set(["A", "B", "C", "D", "F", "N/A"]);
export const MAX_DOMAINS = 20, MAX_FIXES = 10, STALE_DAYS = 35;

const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const txt = (v, n) => String(v == null ? "" : v).replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, n);
const int = (v, max = 1e6) => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n >= 0 ? Math.min(n, max) : 0; };
const tally = (t) => ({ gap: int(t && t.gap, 99), checked: int(t && t.checked, 99), none: int(t && t.none, 99) });

// ---- pure ------------------------------------------------------------------------------

// Clean the snapshot a client sends. -> snapshot | null
export function cleanSnapshot(s, now = Date.now()) {
  if (!s || typeof s !== "object") return null;
  const domains = (Array.isArray(s.domains) ? s.domains : []).map((d) => {
    const domain = txt(d && d.domain, 253).toLowerCase();
    if (!DOMAIN_RE.test(domain)) return null;
    const grade = GRADES.has(d.grade) ? d.grade : "N/A", at = Number(d.at);
    return { domain, grade, score: d.score == null || !Number.isFinite(Number(d.score)) ? null : Math.max(0, Math.min(100, Math.round(Number(d.score)))), fail: int(d.fail, 999), warn: int(d.warn, 999), at: Number.isFinite(at) && at > 0 && at <= now + DAY ? Math.floor(at) : null };
  }).filter(Boolean).slice(0, MAX_DOMAINS);
  const fixes = (Array.isArray(s.fixes) ? s.fixes : []).map((f) => {
    const title = txt(f && f.title, 160);
    return title ? { title, severity: SEVS.includes(f.severity) ? f.severity : "info", fix: txt(f.fix, 400) } : null;
  }).filter(Boolean).slice(0, MAX_FIXES);
  const o = s.open || {};
  const r = s.readiness && typeof s.readiness === "object" ? { ce: tally(s.readiness.ce), cis: tally(s.readiness.cis) } : null;
  return { org: txt(s.org, 80), domains, open: { total: int(o.total), critical: int(o.critical), high: int(o.high) }, fixes, readiness: r, at: now };
}

// The plan from an Auth account (custom claims) or the users/{uid}.tier field, as userTier reads it.
export function accountTier(acct, docTier) {
  let c = {}; try { c = JSON.parse((acct && acct.customAttributes) || "{}") || {}; } catch (_) {}
  if (c.admin === true) return "enterprise";
  const claimed = c.plan || c.tier;
  if (claimed && planRank(claimed) > 0) return String(claimed).toLowerCase();
  return docTier && planRank(docTier) > 0 ? String(docTier).toLowerCase() : "free";
}

export function buildMonthly({ snap, now = Date.now(), unsubUrl = "", test = false }) {
  const s = snap || {};
  const F = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif";
  const day = (t) => new Date(t).toISOString().slice(0, 10);
  const month = new Date(now).toLocaleString("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });
  const age = s.at ? Math.floor((now - s.at) / DAY) : null, stale = age != null && age > STALE_DAYS;
  const o = s.open || { total: 0, critical: 0, high: 0 }, doms = s.domains || [], fixes = s.fixes || [];
  const serious = o.critical + o.high;
  const lead = (o.total ? o.total + " open issue" + (o.total === 1 ? "" : "s") + (serious ? ", " + serious + " serious" : "") : "No open issues") +
    (doms.length ? " across " + doms.length + " domain" + (doms.length === 1 ? "" : "s") : "") + ".";
  const who = s.org ? s.org + ": " : "";
  const subject = (test ? "[Test] " : "") + "Monthly security summary" + (s.org ? " for " + s.org : "") + ", " + month;
  const asOf = s.at ? "As of your Deck on " + day(s.at) + (stale ? " (" + age + " days ago: open the Deck to refresh it)" : "") : "";

  const t = [who + "Monthly security summary, " + month, lead, asOf, ""];
  if (doms.length) { t.push("Domains"); for (const d of doms) t.push("- " + d.domain + ": " + d.grade + (d.score == null ? "" : " (" + d.score + "/100)") + ", " + d.fail + " failing, " + d.warn + " warnings"); t.push(""); }
  if (fixes.length) { t.push("Fix these first"); fixes.forEach((f, i) => t.push(i + 1 + ". [" + f.severity + "] " + f.title + (f.fix ? " - " + f.fix : ""))); if (o.total > fixes.length) t.push("...and " + (o.total - fixes.length) + " more in the Deck."); t.push(""); }
  if (s.readiness) t.push("Readiness: Cyber Essentials " + s.readiness.ce.gap + " of 5 controls with a gap; CIS Controls IG1 " + s.readiness.cis.gap + " of 15 with a gap. A guide, not a certification.", "");
  t.push("Open the Deck and use Print summary for a one-page copy: " + SITE + "/overview", "", "You get this because you turned on the monthly summary in Darknode settings.", "Unsubscribe: " + unsubUrl);

  const head = (title, note) => `<tr><td style="padding:26px 0 8px"><span style="font:700 15px/1.3 ${F};color:#1d1c1a">${title}</span>${note ? `<div style="margin-top:3px;font:13px/1.4 ${F};color:#86837c">${note}</div>` : ""}</td></tr>`;
  const cell = `padding:10px 0;border-top:1px solid #eceae4;font:13px/1.5 ${F};color:#56544f`;
  const SC = { critical: "#b00020", high: "#c62828", medium: "#a15c00", low: "#56544f", info: "#56544f" };
  let rows = "";
  if (doms.length) rows += head("Domains", "Grade and open checks of each domain you checked") + `<tr><td><table role="presentation" width="100%" cellspacing="0" cellpadding="0">${doms.map((d) =>
    `<tr><td style="${cell};font-weight:600;color:#1d1c1a;word-break:break-all">${esc(d.domain)}</td><td align="right" style="${cell};white-space:nowrap"><b style="color:#1d1c1a">${esc(d.grade)}</b>${d.score == null ? "" : " " + d.score + "/100"} &middot; ${d.fail} failing &middot; ${d.warn} warnings</td></tr>`).join("")}</table></td></tr>`;
  rows += head("Fix these first", o.total ? o.total + " open in all" : "");
  rows += fixes.length ? `<tr><td><table role="presentation" width="100%" cellspacing="0" cellpadding="0">${fixes.map((f) =>
    `<tr><td style="${cell}"><div style="font-weight:600;color:#1d1c1a">${esc(f.title)} <span style="font-weight:600;color:${SC[f.severity]}">(${esc(f.severity)})</span></div>${f.fix ? `<div>${esc(f.fix)}</div>` : ""}</td></tr>`).join("")}</table></td></tr>` +
    (o.total > fixes.length ? `<tr><td style="padding:10px 0 0;font:13px ${F};color:#56544f">and ${o.total - fixes.length} more in the Deck.</td></tr>` : "")
    : `<tr><td style="${cell}">Nothing open.</td></tr>`;
  if (s.readiness) rows += head("Readiness", "A guide for preparing, not a certification") + `<tr><td style="${cell}">Cyber Essentials: <b style="color:#1d1c1a">${s.readiness.ce.gap}</b> of 5 controls with a gap, ${s.readiness.ce.checked} checked.<br>CIS Controls IG1: <b style="color:#1d1c1a">${s.readiness.cis.gap}</b> of 15 controls with a gap, ${s.readiness.cis.checked} checked.</td></tr>`;
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>Darknode monthly summary</title></head>
<body style="margin:0;padding:0;background:#f7f7f4">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:#f7f7f4">${esc(lead)}</div>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f7f7f4"><tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:600px">
<tr><td style="padding:0 4px 14px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr><td style="font:800 16px/1 ${F};color:#1d1c1a;letter-spacing:-.01em">Darknode</td><td align="right" style="font:13px/1 ${F};color:#86837c">${esc(month)}${test ? " &middot; test send" : ""}</td></tr></table></td></tr>
<tr><td style="background:#ffffff;border:1px solid #e6e4de;border-radius:12px;padding:28px 28px 30px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0">
<tr><td style="font:700 22px/1.25 ${F};color:#1d1c1a;letter-spacing:-.01em">${esc(who)}Monthly security summary</td></tr>
<tr><td style="padding-top:8px;font:15px/1.5 ${F};color:#56544f">${esc(lead)}${asOf ? `<div style="margin-top:4px;font-size:13px;color:${stale ? "#a15c00" : "#86837c"}">${esc(asOf)}</div>` : ""}</td></tr>
${rows}
<tr><td style="padding-top:28px"><a href="${SITE}/overview" style="display:inline-block;background:#2552c6;color:#ffffff;text-decoration:none;font:600 14px/1 ${F};padding:12px 20px;border-radius:8px">Open the Deck</a><div style="margin-top:10px;font:13px/1.5 ${F};color:#86837c">On the Deck home, Print summary makes a one-page copy to share.</div></td></tr>
</table></td></tr>
<tr><td style="padding:16px 4px 0;font:12px/1.6 ${F};color:#86837c">You get this because you turned on the monthly summary in Darknode settings.<br><a href="${SITE}/settings" style="color:#86837c">Settings</a> &middot; <a href="${esc(unsubUrl)}" style="color:#86837c">Unsubscribe</a></td></tr>
</table></td></tr></table></body></html>`;
  return { subject, html, text: t.filter((x, i, a) => !(x === "" && a[i - 1] === "")).join("\n") };
}

// ---- Firestore + mail --------------------------------------------------------------------------

async function readDoc(env, uid) {
  const r = await fetch(fsBase(env) + "/summary/" + encodeURIComponent(uid), { headers: { Authorization: "Bearer " + (await googleToken(env)) } });
  if (r.status === 404) return {};
  if (!r.ok) throw new Error("Could not read the summary setting (" + r.status + ")");
  return fromDoc(await r.json());
}
async function writeDoc(env, uid, p) {
  const r = await fetch(fsBase(env) + "/summary/" + encodeURIComponent(uid), { method: "PATCH", headers: { Authorization: "Bearer " + (await googleToken(env)), "Content-Type": "application/json" }, body: JSON.stringify({ fields: toFields(p) }) });
  if (!r.ok) throw new Error("Could not save the summary setting (" + r.status + ")");
}
async function unsubUrl(env, uid) {
  return (env.DIGEST_API_BASE || "https://darknode-proxy.darknode-ai.workers.dev") + "/api/summary-unsubscribe?u=" + encodeURIComponent(uid) + "&t=" + (await unsubToken(uid, unsubSecret(env), "summary"));
}

// ---- HTTP: /api/summary/* (signed-in) and /api/summary-unsubscribe (link in the email) --------

export async function handleSummary(request, env, rest, json, principal) {
  if (!readSA(env) || !env.RESEND_KEY) return json({ error: "The summary email is not configured on this server." }, 503);
  const uid = principal.uid, verified = !!(principal.claims && principal.claims.email_verified), email = principal.email || "";
  try {
    const deny = featureDenied("monthlySummary", await userTier(env.FIREBASE_PROJECT_ID, principal));
    if (rest === "prefs" && request.method === "GET") {
      const p = await readDoc(env, uid);
      return json({ on: !!p.on && !deny, allowed: !deny, email, verified, snapshotAt: (p.snap && p.snap.at) || null, lastSent: p.lastSent || null });
    }
    if (deny) return json({ error: deny }, 403);
    if (rest === "prefs" && request.method === "POST") {
      const raw = await request.text();
      if (raw.length > 16000) return json({ error: "Request too large." }, 413);
      let body; try { body = JSON.parse(raw); } catch (_) { return json({ error: "Invalid JSON body" }, 400); }
      if (!body || typeof body !== "object") return json({ error: "Invalid JSON body" }, 400);
      const p = await readDoc(env, uid);
      if (body.on !== undefined) {
        if (typeof body.on !== "boolean") return json({ error: "on must be true or false" }, 400);
        if (body.on && !(verified && email)) return json({ error: "Verify your email address first, then turn the summary on." }, 400);
        p.on = body.on;
        if (!p.on) delete p.snap; // off: keep nothing about the workspace
      }
      if (body.snapshot !== undefined) {
        if (!p.on) return json({ ok: true, on: false }); // nothing is stored while the summary is off
        const snap = cleanSnapshot(body.snapshot);
        if (!snap) return json({ error: "Invalid snapshot" }, 400);
        p.snap = snap;
      }
      p.updated = Date.now();
      await writeDoc(env, uid, p);
      return json({ ok: true, on: !!p.on, snapshotAt: (p.snap && p.snap.at) || null });
    }
    if (rest === "test" && request.method === "POST") {
      if (!(verified && email)) return json({ error: "Verify your email address first." }, 400);
      const p = await readDoc(env, uid);
      if (!p.snap) return json({ error: "Open the Deck home once with the summary on, then send a test." }, 400);
      if (p.lastTest && Date.now() - p.lastTest < 10 * 60000) return json({ error: "A test was sent a few minutes ago. Try again in 10 minutes." }, 429);
      const url = await unsubUrl(env, uid);
      await resend(env, "/emails", mail(env, email, uid, buildMonthly({ snap: p.snap, unsubUrl: url, test: true }), url));
      p.lastTest = Date.now();
      await writeDoc(env, uid, p);
      return json({ ok: true, to: email });
    }
    return json({ error: "Not found" }, 404);
  } catch (e) {
    return json({ error: String((e && e.message) || e).slice(0, 200) }, 502);
  }
}

const page = (title, msg) => new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)} · Darknode</title><body style="margin:0;padding:48px 20px;background:#f7f7f4;font:15px/1.6 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;color:#1d1c1a"><div style="max-width:520px;margin:0 auto;background:#fff;border:1px solid #e6e4de;border-radius:12px;padding:28px"><h1 style="font-size:20px;margin:0 0 8px">${esc(title)}</h1><p style="margin:0;color:#56544f">${msg}</p></div></body></html>`, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });

export async function handleSummaryUnsubscribe(request, env) {
  const u = new URL(request.url), uid = u.searchParams.get("u") || "", t = u.searchParams.get("t") || "";
  const ok = uid && uid.length <= 128 && t && t === (await unsubToken(uid, unsubSecret(env), "summary"));
  if (!ok) return page("Link not valid", "This unsubscribe link is incomplete or has expired. You can turn the summary off in Darknode settings.");
  try {
    const p = await readDoc(env, uid);
    if (p.on) { p.on = false; delete p.snap; p.updated = Date.now(); await writeDoc(env, uid, p); }
  } catch (_) { return page("Something went wrong", "We could not update your settings just now. Try the link again, or turn the summary off in Darknode settings."); }
  return page("Unsubscribed", `You will not get the monthly summary any more. You can turn it back on any time in <a href="${SITE}/settings" style="color:#2552c6">Darknode settings</a>.`);
}

// ---- cron: the monthly send (1st of the month, 14:00 UTC) ------------------------------------
// Subrequests stay small (free plan allows 50): token, query, account lookup, plan docs,
// one batch send per 100 subscribers, one commit.

export async function runMonthly(env) {
  if (env.MONTHLY_CRON !== "on") return { skipped: "MONTHLY_CRON is not on" };
  if (!readSA(env) || !env.RESEND_KEY) return { skipped: "not configured" };
  const tok = await googleToken(env), H = { Authorization: "Bearer " + tok, "Content-Type": "application/json" };
  const q = await fetch(fsBase(env) + ":runQuery", { method: "POST", headers: H,
    body: JSON.stringify({ structuredQuery: { from: [{ collectionId: "summary" }], where: { fieldFilter: { field: { fieldPath: "on" }, op: "EQUAL", value: { booleanValue: true } } }, limit: 500 } }) });
  if (!q.ok) throw new Error("summary query " + q.status);
  const subs = (await q.json()).filter((x) => x.document).map((x) => ({ uid: x.document.name.split("/").pop(), p: fromDoc(x.document) })).filter((s) => s.p.snap);
  if (!subs.length) { console.log(JSON.stringify({ type: "monthly", subscribers: 0, sent: 0 })); return { sent: 0 }; }
  const ids = subs.map((s) => s.uid);
  const lr = await fetch("https://identitytoolkit.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/accounts:lookup", { method: "POST", headers: H, body: JSON.stringify({ localId: ids }) });
  const accts = new Map(((await lr.json().catch(() => ({}))).users || []).map((a) => [a.localId, a]));
  const root = "projects/" + env.FIREBASE_PROJECT_ID + "/databases/(default)/documents/users/";
  const br = await fetch(fsBase(env) + ":batchGet", { method: "POST", headers: H, body: JSON.stringify({ documents: ids.map((u) => root + u), mask: { fieldPaths: ["tier"] } }) });
  const docTier = new Map(((await br.json().catch(() => [])) || []).filter((x) => x && x.found).map((x) => [x.found.name.split("/").pop(), ((x.found.fields || {}).tier || {}).stringValue || ""]));
  const now = Date.now(), out = [], sent = [];
  for (const s of subs) {
    const a = accts.get(s.uid);
    if (!a || !a.email || !a.emailVerified || a.disabled) continue;
    if (planRank(accountTier(a, docTier.get(s.uid))) < planRank("pro")) continue; // the plan is checked again at send time
    if (s.p.lastSent && now - s.p.lastSent < 20 * DAY) continue; // a re-run of the same month's job never sends twice
    const url = await unsubUrl(env, s.uid);
    out.push(mail(env, a.email, s.uid, buildMonthly({ snap: s.p.snap, now, unsubUrl: url }), url)); sent.push(s);
  }
  for (let i = 0; i < out.length; i += 100) await resend(env, "/emails/batch", out.slice(i, i + 100));
  if (sent.length) {
    const writes = sent.map((s) => ({ update: { name: root.replace("/users/", "/summary/") + s.uid, fields: toFields({ ...s.p, lastSent: now }) }, updateMask: { fieldPaths: ["json"] } }));
    await fetch(fsBase(env) + ":commit", { method: "POST", headers: H, body: JSON.stringify({ writes }) });
  }
  console.log(JSON.stringify({ type: "monthly", subscribers: subs.length, sent: sent.length }));
  return { sent: sent.length };
}
