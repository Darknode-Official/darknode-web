// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// Scan log: a record of the checks the website's fetch proxy makes for a signed-in user
// (pages read within the daily budget, sensitive paths, POST requests and reads over the
// budget, each allowed or refused). Darknode keeps it so the scans its own tools run can be
// accounted for. Requests are grouped per day, host, kind and decision with a count and the
// last path asked for (no query string), so a fuzz run is a handful of rows, not thousands.
// Kept 30 days and at most SCANLOG_MAX groups, in the RATE Durable Object's storage, one
// object per account. The account export includes it and account deletion clears it.
// Logging never blocks or changes a request: a failed write is ignored.

export const SCANLOG_DAYS = 30;
export const SCANLOG_MAX = 1000;
export const scanLogId = (uid) => "scanlog:" + uid;

const KINDS = new Set(["page", "method", "probe", "budget"]);
const cleanPath = (p) => String(p || "/").split(/[?#]/)[0].replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 200) || "/";
const dayOf = (now) => new Date(now).toISOString().slice(0, 10);

async function deleteKeys(storage, keys) {
  for (let i = 0; i < keys.length; i += 128) await storage.delete(keys.slice(i, i + 128));
}

// Storage side, run inside the Durable Object (single-threaded per account).
export async function scanLogOp(storage, op, entry = {}, now = Date.now()) {
  if (op === "add") {
    const host = String(entry.host || "").toLowerCase().replace(/[^a-z0-9.:\-\[\]]/g, "").slice(0, 253);
    const kind = KINDS.has(entry.kind) ? entry.kind : "page";
    const decision = entry.decision === "refused" ? "refused" : "allowed";
    const method = /^(GET|HEAD|POST)$/.test(entry.method) ? entry.method : "GET";
    if (!host) return { ok: false };
    const day = dayOf(now), at = new Date(now).toISOString();
    const key = "s:" + day + "|" + host + "|" + kind + "|" + decision;
    const cur = await storage.get(key);
    if (cur) {
      cur.count = (cur.count | 0) + 1; cur.last = at; cur.path = cleanPath(entry.path); cur.method = method;
      await storage.put(key, cur);
      return { ok: true };
    }
    await storage.put(key, { day, host, kind, decision, method, path: cleanPath(entry.path), count: 1, first: at, last: at });
    // A new group: drop groups older than the retention window, then the oldest past the cap.
    const cutoff = dayOf(now - SCANLOG_DAYS * 86400000);
    const keys = [...(await storage.list({ prefix: "s:" })).keys()];
    const old = keys.filter((k) => k.slice(2, 12) < cutoff);
    const kept = keys.filter((k) => k.slice(2, 12) >= cutoff);
    const drop = old.concat(kept.slice(0, Math.max(0, kept.length - SCANLOG_MAX)));
    if (drop.length) await deleteKeys(storage, drop);
    return { ok: true };
  }
  if (op === "list") {
    const rows = [...(await storage.list({ prefix: "s:" })).values()];
    rows.sort((a, b) => (a.last < b.last ? 1 : a.last > b.last ? -1 : 0));
    return { entries: rows.slice(0, 500) };
  }
  if (op === "clear") {
    await deleteKeys(storage, [...(await storage.list({ prefix: "s:" })).keys()]);
    return { ok: true };
  }
  return { error: "unknown op" };
}

// Worker side.
function stub(env, uid) {
  return env && env.RATE && uid ? env.RATE.get(env.RATE.idFromName(scanLogId(uid))) : null;
}

// Record one request. -> true when written; never throws.
export async function logScan(env, uid, entry) {
  const s = stub(env, uid);
  if (!s) return false;
  try {
    const r = await s.fetch("https://rate/scanlog?op=add", { method: "POST", body: JSON.stringify(entry || {}) });
    return r.ok;
  } catch (_) { return false; }
}

// The account's log, newest first. -> [] when unavailable.
export async function listScans(env, uid) {
  const s = stub(env, uid);
  if (!s) return [];
  try {
    const r = await s.fetch("https://rate/scanlog?op=list");
    const d = r.ok ? await r.json() : {};
    return Array.isArray(d.entries) ? d.entries : [];
  } catch (_) { return []; }
}
