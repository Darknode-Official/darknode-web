// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// One-page security summary (Deck home, every plan): the domain grades and the open findings
// with their fixes, as print-ready HTML to share with a manager or a client. PURE: it only
// formats what the Deck passes in (deck/glance.js rows and the workspace's real findings).
// The full board report, with trends and SLAs, stays in Reports.

const E = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const SEV = ["critical", "high", "medium", "low", "info"];
export const MAX_FIXES = 10;

const day = (ms) => { try { return new Date(ms).toISOString().slice(0, 10); } catch (_) { return ""; } };
const issues = (r) => {
  const p = [];
  if (r.fail) p.push(`${r.fail} failing`);
  if (r.warn) p.push(`${r.warn} warning${r.warn === 1 ? "" : "s"}`);
  return p.length ? p.join(", ") : (r.fail === 0 && (r.warn === 0 || r.warn == null) ? "None" : "See the check");
};

/**
 * summaryHtml({ org, date, rows, fixes }) -> { title, html }
 *   rows:  [{ domain, grade, score, fail, warn, at }]          (glance domainRows)
 *   fixes: [{ title, severity, fix }]                          (open real findings)
 */
export function summaryHtml({ org, date, rows = [], fixes = [] } = {}) {
  const name = String(org || "").trim() || "Your organization";
  const top = fixes.slice().sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity)).slice(0, MAX_FIXES);
  const more = Math.max(0, fixes.length - top.length);
  const doms = rows.length
    ? `<table><thead><tr><th>Domain</th><th>Grade</th><th>Issues</th><th>Checked</th></tr></thead><tbody>${rows.map((r) => `<tr><td>${E(r.domain)}</td><td><b>${E(r.grade)}</b>${r.score != null ? ` (${E(r.score)}/100)` : ""}</td><td>${E(issues(r))}</td><td>${E(day(r.at))}</td></tr>`).join("")}</tbody></table>`
    : `<p class="meta">No domain has been checked in this workspace yet.</p>`;
  const fx = top.length
    ? `<table><thead><tr><th>Severity</th><th>Issue</th><th>How to fix it</th></tr></thead><tbody>${top.map((f) => `<tr><td>${E(f.severity ? f.severity.charAt(0).toUpperCase() + f.severity.slice(1) : "")}</td><td>${E(f.title)}</td><td>${E(f.fix || "Open the finding in Darknode for the steps.")}</td></tr>`).join("")}</tbody></table>${more ? `<p class="meta">${more} more open issue${more === 1 ? "" : "s"} in Darknode.</p>` : ""}`
    : `<p class="meta">No open issues.</p>`;
  const title = `${name} - Security summary`;
  const html = `<h1>${E(title)}</h1><p class="meta">${E(date || "")}</p>
<h2>Domains</h2>${doms}
<h2>What to fix first</h2>${fx}
<p class="foot">From public checks of these domains (email authentication, HTTPS, certificates, website headers and DNS) and the findings saved in this Darknode workspace. An outside view, not a penetration test or audit. darknode.ai</p>`;
  return { title, html };
}
