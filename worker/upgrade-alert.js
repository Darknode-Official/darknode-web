// Emails the owner when someone requests a plan upgrade. The Deck writes the request to
// Firestore upgradeRequests/{id} (deck/launch.js) and the owner grants it on the Owner page;
// without this email a request waits until the owner happens to look there.
//
// A cron checks every 15 minutes (production only, gated by UPGRADE_CRON). New requests go out
// together in one email, and at most one email an hour, so a pile of requests cannot flood the
// inbox or use up the mail quota.
//
// The recipient is every account with the admin claim, read from Firebase Auth. The requester's
// address also comes from Firebase Auth: the one stored in the request is written by the client.
// Each request is marked (notifiedAt) before the send and unmarked if the send fails, so a
// failure is retried and a success is never sent twice.
import { SITE, FROM, googleToken, resend, checkMailKey } from "./digest.js";
import { firestore, plainFields } from "./account-delete.js";
import { listAuthAccounts, authUserRow } from "./admin-users.js";

const HOUR = 3600000;
export const MAX_ROWS = 20;
const PLAN = { pro: "Pro", team: "Team", enterprise: "Enterprise" };
const planName = (t) => (Object.hasOwn(PLAN, t) ? PLAN[t] : "Unknown plan");
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const when = (ts) => { const d = new Date(ts || NaN); return isNaN(d) ? "" : d.toISOString().slice(0, 16).replace("T", " ") + " UTC"; };

// Firebase Auth row plus whether the account holds the admin claim.
export function ownerRow(u) {
  let c = {}; try { c = JSON.parse(u.customAttributes || "{}") || {}; } catch (_) {}
  return { ...authUserRow(u), admin: c.admin === true };
}

// pending: [{ id, uid, tier, note, ts, notifiedAt }] -> the ones to email now, newest first.
export function pickNew(pending, now = Date.now()) {
  if (pending.some((r) => r.notifiedAt && now - r.notifiedAt < HOUR)) return [];
  return pending.filter((r) => !r.notifiedAt).sort((a, b) => String(b.ts || "").localeCompare(String(a.ts || "")));
}

// rows: [{ email, tier, note, ts }] -> { subject, html, text }
export function buildUpgradeAlert(rows) {
  const n = rows.length, shown = rows.slice(0, MAX_ROWS), more = n - shown.length;
  const who = (r) => r.email || "An account that no longer exists";
  const subject = n === 1 ? "Upgrade request: " + planName(rows[0].tier) + " for " + who(rows[0]) : n + " new upgrade requests";
  const link = SITE + "/owner";
  const intro = (n === 1 ? "Someone asked" : n + " requests came in") + " to upgrade. Grant or dismiss " + (n === 1 ? "it" : "them") + " on the Owner page, under Plan requests.";
  const moreLine = more ? "And " + more + " more on the Owner page." : "";
  const text = [intro, "", ...shown.flatMap((r) => ["- " + planName(r.tier) + ": " + who(r) + (when(r.ts) ? " (" + when(r.ts) + ")" : ""), ...(r.note ? ["  " + r.note.replace(/\s+/g, " ")] : [])]), ...(more ? [moreLine] : []), "", "Open the Owner page: " + link].join("\n");
  const F = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif";
  const items = shown.map((r) => `<tr><td style="padding:12px 0;border-top:1px solid #eceae4;font:600 14px/1.4 ${F};color:#1d1c1a;word-break:break-word">${esc(planName(r.tier))}: ${esc(who(r))}<div style="font:400 13px/1.4 ${F};color:#86837c">${esc(when(r.ts))}</div>${r.note ? `<div style="padding-top:6px;font:400 14px/1.5 ${F};color:#56544f;white-space:pre-wrap">${esc(r.note)}</div>` : ""}</td></tr>`).join("");
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>${esc(subject)}</title></head>
<body style="margin:0;padding:0;background:#f7f7f4"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f7f7f4"><tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:600px">
<tr><td style="padding:0 4px 14px;font:800 16px/1 ${F};color:#1d1c1a">Darknode</td></tr>
<tr><td style="background:#ffffff;border:1px solid #e6e4de;border-radius:12px;padding:28px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0">
<tr><td style="padding-bottom:18px;font:15px/1.55 ${F};color:#56544f">${esc(intro)}</td></tr>
${items}
${more ? `<tr><td style="padding:12px 0;border-top:1px solid #eceae4;font:14px/1.4 ${F};color:#56544f">${esc(moreLine)}</td></tr>` : ""}
<tr><td style="padding-top:16px"><a href="${link}" style="display:inline-block;background:#2552c6;color:#ffffff;text-decoration:none;font:600 14px/1 ${F};padding:12px 20px;border-radius:8px">Open the Owner page</a></td></tr>
</table></td></tr></table></td></tr></table></body></html>`;
  return { subject, html, text };
}

// Set (or with null, clear) notifiedAt on the given requests. exists: a request deleted in the
// meantime is not brought back.
async function mark(env, token, fs, ids, at) {
  const writes = ids.map((id) => ({
    update: { name: fs.name("upgradeRequests/" + id), fields: at ? { notifiedAt: { integerValue: String(at) } } : {} },
    updateMask: { fieldPaths: ["notifiedAt"] }, currentDocument: { exists: true },
  }));
  for (let i = 0; i < writes.length; i += 400) { // Firestore commits hold at most 500 writes
    const r = await fetch("https://firestore.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/databases/(default)/documents:commit",
      { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify({ writes: writes.slice(i, i + 400) }) });
    if (!r.ok) throw new Error("upgrade request record " + r.status);
  }
}

export async function runUpgradeAlert(env, now = Date.now()) {
  if (env.UPGRADE_CRON !== "on") return { skipped: "UPGRADE_CRON is not on" };
  if (!(env.FIREBASE_SA && env.RESEND_KEY && env.FIREBASE_PROJECT_ID)) return { skipped: "not configured" };
  const token = await googleToken(env);
  const fs = firestore(env, token);
  const pending = (await fs.where("upgradeRequests", "status", "pending")).map((d) => ({ ...plainFields(d.fields), id: d.path.split("/").pop() }));
  const fresh = pickNew(pending, now);
  // Most runs have nothing to send, so test the key: otherwise a refused one goes unnoticed.
  if (!fresh.length) { await checkMailKey(env); return { sent: 0 }; }
  const { users } = await listAuthAccounts(env, token, fetch, 800, ownerRow);
  const to = users.filter((u) => u.admin && u.email && u.emailVerified && !u.disabled).map((u) => u.email);
  if (!to.length) throw new Error("No verified admin account to send upgrade requests to");
  const byUid = new Map(users.map((u) => [u.uid, u.email]));
  const d = buildUpgradeAlert(fresh.map((r) => ({ email: byUid.get(r.uid) || "", tier: String(r.tier || ""), note: String(r.note || "").trim(), ts: r.ts })));
  const ids = fresh.map((r) => r.id);
  await mark(env, token, fs, ids, now);
  try { await resend(env, "/emails", { from: FROM, to, subject: d.subject, html: d.html, text: d.text }); }
  catch (e) { await mark(env, token, fs, ids, null).catch(() => {}); throw e; }
  return { sent: to.length };
}
