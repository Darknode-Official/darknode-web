// Monthly security summary email (Pro), browser side. The server (worker/monthly.js) holds
// the opt-in and sends the mail on the 1st; this file reads and saves the setting and keeps
// the server's snapshot of the workspace (domain grades, open issue counts, top fixes and
// Readiness tallies) current. Nothing is sent while the summary is off.
import { api } from "/js/core/api.js";

const uid = () => (typeof window !== "undefined" && window.__dnUid) || "";
const flagKey = () => "dn_monthly_on_" + uid();
const syncKey = () => "dn_monthly_sync_" + uid();
const WEEK = 7 * 86400000;

export const getMonthly = () => api("/api/summary/prefs", { failed: "Could not load the summary setting" });
export const sendMonthlyTest = () => api("/api/summary/test", { method: "POST", body: {}, failed: "Could not send the test email" });
export function rememberMonthly(on) { try { localStorage.setItem(flagKey(), on ? "1" : "0"); if (!on) localStorage.removeItem(syncKey()); } catch (_) {} }
export function monthlyOn() { try { return localStorage.getItem(flagKey()) === "1"; } catch (_) { return false; } }

// The snapshot without its volatile parts, to tell whether anything changed.
const sig = (s) => JSON.stringify({ ...s, domains: (s.domains || []).map((d) => ({ ...d, at: undefined })) });
const mark = (s) => { try { localStorage.setItem(syncKey(), JSON.stringify({ sig: sig(s), at: Date.now() })); } catch (_) {} };

export async function saveMonthly(on, snapshot) {
  const r = await api("/api/summary/prefs", { method: "POST", body: on && snapshot ? { on, snapshot } : { on }, failed: "Could not save the summary setting" });
  rememberMonthly(!!(r && r.on));
  if (r && r.on && snapshot) mark(snapshot);
  return r;
}

// Called from the Deck home: when the summary is on, send the snapshot if it changed or the
// last one is a week old. Silent; a failure just tries again next time.
export async function syncMonthly(getSnapshot) {
  if (!monthlyOn()) return;
  try {
    const s = await getSnapshot(); if (!s) return;
    let last = null; try { last = JSON.parse(localStorage.getItem(syncKey()) || "null"); } catch (_) {}
    if (last && last.sig === sig(s) && Date.now() - last.at < WEEK) return;
    await api("/api/summary/prefs", { method: "POST", body: { snapshot: s } });
    mark(s);
  } catch (_) {}
}
