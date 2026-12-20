// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
// "Your security" on the Deck home: the domain checks saved in this browser
// (deck/native/ui.js readRuns), summed up in plain words for a business owner.
// Pure: no DOM or network, so the home and the tests share it. Real runs only.

const RANK = { A: 0, B: 1, C: 2, D: 3, E: 4, F: 5 };
const DAY = 86400000;
export const STALE_DAYS = 7;

const n = (v) => (Number.isFinite(v) && v >= 0 ? v : null);
// "Grade B (2 failing)" from runs saved before fail/warn were recorded
const failFromSummary = (s) => { const m = /\((\d+) failing\)/.exec(String(s || "")); return m ? Number(m[1]) : null; };

/** The newest graded domain run per domain, across spaces. runs: [{ space, runs: [...] }] */
export function domainRows(spaces, now = Date.now()) {
  const best = new Map();
  for (const { space, runs } of spaces || []) {
    for (const r of runs || []) {
      if (!r || r.tool !== "domain" || !r.target || !(r.grade in RANK)) continue;
      const key = String(r.target).toLowerCase();
      const prev = best.get(key);
      if (prev && (prev.at || 0) >= (r.at || 0)) continue;
      best.set(key, {
        domain: key, space, grade: r.grade, score: n(r.score), at: r.at || 0,
        fail: n(r.fail) ?? failFromSummary(r.summary), warn: n(r.warn),
        stale: now - (r.at || 0) > STALE_DAYS * DAY,
      });
    }
  }
  // worst grade first, then the oldest check, so what needs a look leads
  return [...best.values()].sort((a, b) => RANK[b.grade] - RANK[a.grade] || a.at - b.at);
}

const plural = (k, word) => `${k} ${word}${k === 1 ? "" : "s"}`;

function issues(r) {
  const parts = [];
  if (r.fail) parts.push(plural(r.fail, "failing check"));
  if (r.warn) parts.push(plural(r.warn, "warning"));
  return parts.join(" and ");
}

/** One sentence for the home header, or "" when nothing is saved. */
export function glanceStatus(rows) {
  if (!rows || !rows.length) return "";
  const worst = rows[0];
  if (rows.length === 1) {
    const what = issues(worst);
    if (what) return `${worst.domain} is graded ${worst.grade}: ${what} to fix.`;
    if (worst.fail === 0 && worst.warn === 0) return `${worst.domain} is graded ${worst.grade}, with nothing to fix.`;
    return `${worst.domain} is graded ${worst.grade}.`;
  }
  const failing = rows.filter((r) => r.fail).length;
  return `${rows.length} domains checked. Lowest grade: ${worst.grade} (${worst.domain})` +
    (failing ? `, ${plural(failing, "domain")} with failing checks.` : ".");
}

/** The tile line under a domain: "2 failing checks and 1 warning", or "Nothing to fix". */
export function tileLine(r) {
  const what = issues(r);
  if (what) return what.charAt(0).toUpperCase() + what.slice(1);
  return r.fail === 0 && r.warn === 0 ? "Nothing to fix" : "Open it to see the details";
}
