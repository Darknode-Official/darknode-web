// Copyright (c) 2026 Darknode-Official. All rights reserved.
// Readiness: how the workspace's real findings and checks line up with the five Cyber
// Essentials technical controls and the CIS Controls v8.1 controls that hold Implementation
// Group 1 safeguards. Control mapping only: a control is flagged when an open finding maps
// to it, marked checked when a Darknode check covered it and left nothing open, and
// otherwise said to be not checked. Nothing is ever marked as met or compliant.
//
// A finding maps through the CIS safeguards its tool declares (data.controls, framework
// CIS), else through the tool that raised it (SOURCE_CIS) or, for the domain check, its
// category. Cyber Essentials controls are derived from those CIS references (CE_OF).

// The 15 CIS Controls v8.1 with IG1 safeguards and how many each holds (56 in all).
export const CIS_IG1 = [
  { n: 1, name: "Inventory and Control of Enterprise Assets", ig1: 2 },
  { n: 2, name: "Inventory and Control of Software Assets", ig1: 3 },
  { n: 3, name: "Data Protection", ig1: 6 },
  { n: 4, name: "Secure Configuration of Enterprise Assets and Software", ig1: 7 },
  { n: 5, name: "Account Management", ig1: 4 },
  { n: 6, name: "Access Control Management", ig1: 5 },
  { n: 7, name: "Continuous Vulnerability Management", ig1: 4 },
  { n: 8, name: "Audit Log Management", ig1: 3 },
  { n: 9, name: "Email and Web Browser Protections", ig1: 2 },
  { n: 10, name: "Malware Defenses", ig1: 3 },
  { n: 11, name: "Data Recovery", ig1: 4 },
  { n: 12, name: "Network Infrastructure Management", ig1: 1 },
  { n: 14, name: "Security Awareness and Skills Training", ig1: 8 },
  { n: 15, name: "Service Provider Management", ig1: 1 },
  { n: 17, name: "Incident Response Management", ig1: 3 },
];

// The five Cyber Essentials technical controls, in plain words.
export const CE = [
  { id: "firewalls", name: "Firewalls", ask: "Everything reachable from the internet sits behind a firewall, and only the services you need are exposed." },
  { id: "secure", name: "Secure configuration", ask: "Devices and services are set up securely: unneeded software and accounts removed, default passwords changed." },
  { id: "updates", name: "Security update management", ask: "Only supported software, with critical and high-risk updates installed within 14 days of release." },
  { id: "access", name: "User access control", ask: "Accounts only for people who need them, admin rights only where needed, and multi-factor authentication on cloud services." },
  { id: "malware", name: "Malware protection", ask: "Anti-malware or application allow-listing on every device that can reach the internet." },
];

// Tools whose findings declare no CIS safeguards: the control their findings concern.
export const SOURCE_CIS = {
  netexposure: ["12"], fwaudit: ["12"], vulnimport: ["7"], accessreview: ["5", "6"], signins: ["6"], privaudit: ["5", "6"],
  caaudit: ["6"], oauthgov: ["6"], nhi: ["5"], backupready: ["11"], dlp: ["3"], vendorrisk: ["15"],
};
// Domain check findings, by their category (check/domain-check.js GROUPS labels).
const DOMAIN_CIS = { "HTTPS": ["4"], "Security headers": ["4"], "Email authentication": ["9"] };
const OPEN = new Set(["new", "open", "investigating"]);

// Cyber Essentials control for a CIS reference ("12", "4.4", "7.3"), or null.
export function CE_OF(ref) {
  const [c, s] = String(ref).split(".");
  if (c === "12" || c === "13" || (c === "4" && (s === "4" || s === "5"))) return "firewalls";
  if (c === "4") return "secure";
  if (c === "7" || (c === "2" && s === "2")) return "updates";
  if (c === "5" || c === "6") return "access";
  if (c === "10") return "malware";
  return null;
}

// The CIS references of one finding row { type, source, data }.
export function cisRefs(f) {
  const d = (f && f.data) || {};
  const own = (Array.isArray(d.controls) ? d.controls : []).filter((c) => c && String(c.framework).toUpperCase() === "CIS" && /^\d+(\.\d+)?$/.test(String(c.id))).map((c) => String(c.id));
  if (own.length) return [...new Set(own)];
  const src = f.source || d.tool || "";
  if (src === "domaincheck") return DOMAIN_CIS[d.category] || [];
  if (SOURCE_CIS[src]) return SOURCE_CIS[src];
  return f.type === "VULNERABILITY" ? ["7"] : [];
}

const SEV = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const blank = () => ({ open: [], seen: 0, by: new Set() });

/**
 * findings: [{ name, severity, status, source, type, data }] (real ones, not samples).
 * checks: extra evidence that a control was looked at, [{ cis: ["4", "9"], ce: ["secure"], label }],
 *   for checks that leave no finding when all is well (the domain grade, the supplier check).
 * Returns { ce: [...], cis: [...] }, each row { ...def, state: "gap"|"checked"|"none", open, by, worst }.
 */
export function readiness({ findings = [], checks = [] } = {}) {
  const cis = new Map(CIS_IG1.map((c) => [String(c.n), blank()])), ce = new Map(CE.map((c) => [c.id, blank()]));
  const label = (f) => { const s = f.source || (f.data && f.data.tool) || ""; return s === "domaincheck" ? "Domain check" : s || "a tool"; };
  for (const f of findings) {
    const refs = cisRefs(f); if (!refs.length) continue;
    const open = OPEN.has(String(f.status || "open").toLowerCase());
    const hit = (m, k) => { const b = m.get(k); if (!b) return; if (open) { if (!b.open.includes(f)) b.open.push(f); } else b.seen++; b.by.add(label(f)); };
    for (const r of refs) { hit(cis, r.split(".")[0]); const e = CE_OF(r); if (e) hit(ce, e); }
  }
  for (const c of checks) {
    for (const k of c.cis || []) { const b = cis.get(String(k)); if (b) { b.seen++; b.by.add(c.label); } }
    for (const k of c.ce || []) { const b = ce.get(k); if (b) { b.seen++; b.by.add(c.label); } }
  }
  const row = (def, b) => {
    const open = b.open.slice().sort((x, y) => (SEV[y.severity] ?? -1) - (SEV[x.severity] ?? -1));
    return { ...def, state: open.length ? "gap" : b.seen || b.by.size ? "checked" : "none", open, by: [...b.by], worst: open[0] ? open[0].severity || "" : "" };
  };
  return { ce: CE.map((d) => row(d, ce.get(d.id))), cis: CIS_IG1.map((d) => row(d, cis.get(String(d.n)))) };
}

// "2 with a gap, 1 checked, 2 not checked by Darknode"
export function tally(rows) {
  const n = (s) => rows.filter((r) => r.state === s).length;
  return { gap: n("gap"), checked: n("checked"), none: n("none") };
}

// Where to look next for a control: [kind, id] Deck entries (kind tool | scene | space = a
// Personal space tab). The Deck shows only the ones the plan includes.
export const SUGGEST = {
  ce: {
    firewalls: [["tool", "netexposure"], ["tool", "fwaudit"]],
    secure: [["space", "domain"], ["tool", "headeranalyzer"]],
    updates: [["scene", "threat"], ["tool", "vulnimport"], ["tool", "fleetcomply"]],
    access: [["tool", "accessreview"], ["tool", "caaudit"], ["tool", "privaudit"]],
    malware: [["tool", "fleetcomply"]],
  },
  cis: {
    1: [["scene", "inventory"], ["tool", "fleetcomply"]], 2: [["tool", "fleetcomply"], ["tool", "licenseaudit"]],
    3: [["space", "data"], ["tool", "dlp"]], 4: [["space", "domain"], ["tool", "headeranalyzer"]],
    5: [["tool", "accessreview"], ["tool", "privaudit"]], 6: [["tool", "caaudit"], ["tool", "signins"]],
    7: [["scene", "threat"], ["tool", "vulnimport"]], 8: [["tool", "loghunt"]], 9: [["space", "domain"], ["tool", "emailauth"]],
    10: [["tool", "fleetcomply"]], 11: [["tool", "backupready"]], 12: [["tool", "fwaudit"], ["tool", "netexposure"]],
    14: [["tool", "learn"], ["tool", "awareness"]], 15: [["space", "suppliers"], ["tool", "vendorrisk"]],
    17: [["tool", "breachclock"], ["scene", "deadlines"]],
  },
};
