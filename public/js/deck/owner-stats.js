// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
// Owner page numbers: who signed up, who came back and who is still here. PURE (no imports),
// so the node tests run it as is; deck/owner.js draws the result.
//
// Inputs are the users/{uid} docs (plus Auth-only rows from /api/admin/users for sign-ups that
// never verified). A person "came back" when they used Darknode on two or more days: counted
// from recentDays/activeDays (core/active-days.js) and, for accounts older than that tracking,
// from a lastSeen at least a day after they joined.

const DAY = 864e5;

// Firestore Timestamp, epoch seconds or ms, or a date string -> ms (0 when unknown)
export const tsMs = (ts) => ts && ts.toMillis ? ts.toMillis() : ts && ts.toDate ? ts.toDate().getTime()
  : typeof ts === "number" ? (ts < 1e12 ? ts * 1000 : ts) : typeof ts === "string" ? (Date.parse(ts) || 0) : 0;

export const isOwnerRow = (u) => !!u && (u.admin === true || u.role === "owner");

// One account -> { joined, last, days, returned, active7, verified, opened }
export function personOf(u = {}, now = Date.now()) {
  const joined = tsMs(u.createdAt || u.created);
  const recent = Array.isArray(u.recentDays) ? u.recentDays : [];
  const lastDay = recent.length ? Date.parse(recent[recent.length - 1] + "T00:00:00Z") || 0 : 0;
  const last = Math.max(tsMs(u.lastSeen), tsMs(u.lastLoginAt), lastDay, joined);   // at least the sign-up itself
  let days = Math.max(Number(u.activeDays) || 0, recent.length);
  if (days < 2 && joined && last - joined >= DAY) days = 2;   // came back before day tracking existed
  if (!days && (last || joined)) days = 1;
  return {
    joined, last, days,
    returned: days >= 2,
    active7: !!last && now - last < 7 * DAY,
    verified: u.emailVerified !== false,
    opened: !u.authOnly,                                         // has a profile: got past sign-up into the app
  };
}

// Monday 00:00 UTC of the week holding ms
export function weekStart(ms) {
  const d = new Date(ms); d.setUTCHours(0, 0, 0, 0);
  return d.getTime() - ((d.getUTCDay() + 6) % 7) * DAY;
}

// users -> { total, new7, funnel: [{ label, n }], returned, active7, active1, cohorts: [{ start, signups, returned, active7 }] }
// The owner's own account is left out of every number.
export function retention(users = [], now = Date.now(), weeks = 8) {
  const people = users.filter((u) => u && !isOwnerRow(u)).map((u) => personOf(u, now));
  const n = (f) => people.filter(f).length;
  const total = people.length;
  const from = weekStart(now) - (weeks - 1) * 7 * DAY;
  const cohorts = [];
  for (let s = weekStart(now); s >= from; s -= 7 * DAY) {
    const c = people.filter((p) => p.joined >= s && p.joined < s + 7 * DAY);
    cohorts.push({ start: s, signups: c.length, returned: c.filter((p) => p.returned).length, active7: c.filter((p) => p.active7).length });
  }
  return {
    total,
    new7: n((p) => p.joined && now - p.joined < 7 * DAY),
    returned: n((p) => p.returned),
    active7: n((p) => p.active7),
    active1: n((p) => p.last && now - p.last < DAY),
    funnel: [
      { label: "Signed up", n: total },
      { label: "Verified email", n: n((p) => p.verified) },
      { label: "Opened the Deck", n: n((p) => p.verified && p.opened) },
      { label: "Came back another day", n: n((p) => p.returned) },
      { label: "Used it this week", n: n((p) => p.returned && p.active7) },
    ],
    cohorts,
  };
}

export const FILTERS = [
  ["all", "Everyone"],
  ["active", "Active this week"],
  ["once", "Came once"],
  ["unverified", "Unverified"],
  ["banned", "Banned"],
];

// The users table: filter + search, most recently seen first. banned: lower-cased emails.
export function peopleRows(users = [], { filter = "all", q = "", banned = [], now = Date.now() } = {}) {
  const ban = new Set(banned);
  const s = String(q || "").toLowerCase().trim();
  return users
    .map((u) => ({ u, p: personOf(u, now), owner: isOwnerRow(u), banned: ban.has(String(u.email || "").toLowerCase()) }))
    .filter((r) => !s || ((r.u.email || "") + " " + (r.u.name || "")).toLowerCase().includes(s))
    .filter((r) => filter === "all" || (filter === "active" ? r.p.active7
      : filter === "once" ? !r.owner && !r.p.returned
        : filter === "unverified" ? !r.p.verified
          : filter === "banned" ? r.banned : true))
    .sort((a, b) => b.p.last - a.p.last || String(a.u.email || "").localeCompare(String(b.u.email || "")));
}

// "3 h ago", "5 d ago", a date after a month; "never" for 0
export function ago(ms, now = Date.now()) {
  if (!ms) return "never";
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 90) return "just now";
  if (s < 3600) return Math.round(s / 60) + " min ago";
  if (s < 86400) return Math.round(s / 3600) + " h ago";
  if (s < 30 * 86400) return Math.round(s / 86400) + " d ago";
  return new Date(ms).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

// The one-time reminder email (worker/winback.js): sent = [{ uid, sentAt, off }] from
// /api/admin/winback. -> { sent, off, cameBack }: cameBack = used Darknode after it arrived.
export function winbackStats(users = [], sent = [], now = Date.now()) {
  const by = new Map(users.map((u) => [u.uid, u]));
  let n = 0, off = 0, back = 0;
  for (const w of sent) {
    if (w.off) off++;
    if (!w.sentAt) continue;
    n++;
    const u = by.get(w.uid);
    if (u && personOf(u, now).last > w.sentAt) back++;
  }
  return { sent: n, off, cameBack: back };
}
