// Copyright (c) 2026 Darknode-Official. All rights reserved.
// Supplier check: the pure parts of the Personal space's Suppliers tab. A supplier's
// domain is graded by check/domain-check.js like your own; what matters most for a
// supplier is whether mail claiming to come from it can be forged (fake invoices and
// changed bank details), which its DMARC policy decides.

import { limit } from "../core/entitlements.js?v=20261029c";

export const MAX_SUPPLIERS = 50; // the Organization portfolio's cap

// Domains per run on this plan (Free 3, Pro 25, Team and Enterprise 50).
export function supplierCap(tier) {
  const n = limit(tier, "supplierDomains");
  return n < 0 ? MAX_SUPPLIERS : Math.min(n, MAX_SUPPLIERS);
}

// Can someone send mail that passes as this domain? From the graded DMARC check.
export const SPOOF = {
  blocked: { label: "Blocked", note: "DMARC is enforced, so receiving mail servers reject or quarantine forged mail." },
  weak: { label: "Not enforced", note: "DMARC is published but does not make receivers reject or quarantine all forged mail." },
  open: { label: "Open", note: "No working DMARC policy: mail forged from this domain can reach inboxes." },
  unknown: { label: "Unknown", note: "The DMARC record could not be read." },
};
export function spoofState(raw) {
  const c = raw && Array.isArray(raw.checks) ? raw.checks.find((x) => x.id === "dmarc") : null;
  const st = c && c.status;
  if (st === "fail") return "open"; // no record, no valid p=, or several records (receivers then apply none)
  if (st !== "pass" && st !== "warn") return "unknown"; // not read, or the lookup failed
  return c.enforced ? "blocked" : "weak"; // p=none, or quarantine / reject on only part of the mail
}

// Spreadsheet-safe CSV of the results: a cell a spreadsheet would run as a formula stays text.
const q = (v) => { let s = String(v == null ? "" : v); if (/^[=+@\t\r-]/.test(s) && !/^-\d+(\.\d+)?$/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
export function supplierCsv(rows) {
  const head = ["supplier_domain", "grade", "score", "email_spoofing", "failing", "warnings", "top_issue"].join(",");
  return [head].concat((rows || []).filter(Boolean).map((r) => r.res
    ? [r.domain, r.res.grade, r.res.score, SPOOF[spoofState(r.res.raw)].label, r.res.counts.fail, r.res.counts.warn, r.res.topActions[0] ? r.res.topActions[0].name : ""].map(q).join(",")
    : [r.domain, "", "", "", "", "", "unreachable"].map(q).join(","))).join("\n");
}

// Order for the table: unreachable first, then forgeable mail, then lowest score.
const SPOOF_RANK = { open: 0, weak: 1, unknown: 2, blocked: 3 };
export function rankSuppliers(rows) {
  return (rows || []).filter(Boolean).slice().sort((a, b) => {
    if (!a.res || !b.res) return (a.res ? 1 : 0) - (b.res ? 1 : 0);
    const s = SPOOF_RANK[spoofState(a.res.raw)] - SPOOF_RANK[spoofState(b.res.raw)];
    return s || (a.res.score ?? 101) - (b.res.score ?? 101);
  });
}
