// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// Company setup (Deck home): the answers to "what is your main domain and what do you use"
// turned into one ordered checklist of real Deck tools. PURE: no DOM, no storage, no network.
// The Deck decides which steps are done (a domain check ran, a watch exists, the Monday
// summary is on, or the user ticked it) and which plan each step needs (its sidebar entry).
//
// Only tools that really read what the step names are listed: Sign-ins, Conditional Access
// and OAuth Apps parse both Microsoft and Google Workspace exports; Privileged Access reads
// Microsoft Entra and Okta, so it is offered for Microsoft 365 only; Cloud Posture lints AWS,
// Azure and Google Cloud configurations, and Cloud Audit Logs reads all three providers' logs.

export const STACK = [
  { id: "m365", label: "Microsoft 365" },
  { id: "gws", label: "Google Workspace" },
  { id: "code", label: "GitHub or GitLab" },
  { id: "aws", label: "AWS" },
  { id: "azure", label: "Azure" },
  { id: "gcp", label: "Google Cloud" },
];
const STACK_IDS = STACK.map((s) => s.id);
const NAME = Object.fromEntries(STACK.map((s) => [s.id, s.label]));

const str = (v, max) => String(v == null ? "" : v).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);

/**
 * cleanSetup(raw) -> { company, domain, stack:[ids], done:[ids], at } | null
 * `domain` must already be normalized by the caller (check/domain-check.js normalizeDomain);
 * here it is only bounded. Unknown stack ids are dropped, order follows STACK.
 * Returns null when there is nothing saved (no domain and no company).
 */
export function cleanSetup(raw) {
  if (!raw || typeof raw !== "object") return null;
  const company = str(raw.company, 48);
  const domain = str(raw.domain, 253).toLowerCase();
  if (!company && !domain) return null;
  const pick = new Set(Array.isArray(raw.stack) ? raw.stack.map(String) : []);
  const stack = STACK_IDS.filter((id) => pick.has(id));
  const done = Array.isArray(raw.done) ? [...new Set(raw.done.map(String).filter((d) => /^[a-z0-9-]{1,32}$/.test(d)))].slice(0, 40) : [];
  const at = Number.isFinite(raw.at) ? raw.at : 0;
  return { company, domain, stack, done, at };
}

// "Microsoft 365 and Google Workspace", "AWS, Azure and Google Cloud"
function names(ids) {
  const n = ids.map((id) => NAME[id]);
  return n.length < 2 ? (n[0] || "") : n.slice(0, -1).join(", ") + " and " + n[n.length - 1];
}

/**
 * setupSteps(setup) -> [{ id, label, why, open, key, auto?, go? }]
 *   open: { home: domain } | { tool: sec } | { scene: id } | { space, tab } | { digest: true }
 *   key:  the sidebar key whose plan gates the step ("tool:signins", "scene:cloud"); the
 *         Deck lists steps above the account's plan last, named with the plan that has them.
 *   auto: "domain" | "watch" | "digest" when the Deck can tell by itself that it is done;
 *         other steps are ticked by the user.
 *   go:   the button label when it is not "Open".
 */
export function setupSteps(setup) {
  const s = cleanSetup(setup) || { domain: "", stack: [] };
  const has = (id) => s.stack.includes(id);
  const d = s.domain;
  const steps = [];
  const add = (st) => steps.push(st);

  if (d) {
    add({ id: "domain", label: `Check ${d}`, why: "Email security, HTTPS, certificate expiry and website headers, graded A to F.", open: { home: d }, key: "scene:overview", auto: "domain", go: "Check now" });
    add({ id: "spoof", label: `Stop email spoofing on ${d}`, why: "Check SPF, DKIM and DMARC, and get the records that stop others sending mail as you.", open: { tool: "emailauth" }, key: "tool:emailauth" });
    add({ id: "watch", label: `Have Darknode watch ${d}`, why: "Checked every day. You get an email when something breaks or is about to expire.", open: { scene: "monitors" }, key: "scene:monitors", auto: "watch", go: "Set up" });
  } else {
    add({ id: "domain", label: "Check your domain", why: "Email security, HTTPS, certificate expiry and website headers, graded A to F.", open: { home: "" }, key: "scene:overview", auto: "domain", go: "Check now" });
  }
  add({ id: "leaks", label: "Check work addresses for leaks", why: "Find out whether staff addresses appear in known data breaches.", open: { tool: "breachlookup" }, key: "tool:breachlookup" });

  const idp = ["m365", "gws"].filter(has);
  if (idp.length) {
    const who = names(idp);
    add({ id: "signins", label: `Review ${who} sign-ins`, why: "Spot impossible travel, password spraying and sign-ins from unusual places in an exported sign-in log.", open: { tool: "signins" }, key: "tool:signins" });
    add({ id: "mfa", label: "Find accounts without strong MFA", why: has("m365") ? "Audit Conditional Access and MFA registration for gaps, legacy sign-in and broad exclusions." : "Audit 2-Step Verification enrolment for accounts left without it.", open: { tool: "caaudit" }, key: "tool:caaudit" });
    add({ id: "apps", label: "Review apps with access to your data", why: `Third-party apps your staff connected to ${who}, ranked by the access they were granted.`, open: { tool: "oauthgov" }, key: "tool:oauthgov" });
    if (has("m365")) add({ id: "admins", label: "Review admin accounts", why: "Standing admin roles, admins without phishing-resistant MFA and unused privileged accounts.", open: { tool: "privaudit" }, key: "tool:privaudit" });
  }
  if (has("code")) {
    add({ id: "secrets", label: "Scan your code for leaked keys", why: "Find API keys, tokens and passwords committed to your repositories.", open: { space: "personal", tab: "secrets" }, key: "scene:personal" });
    add({ id: "codescan", label: "Scan your code for vulnerabilities", why: "Injection risks and unsafe patterns, down to the file and line.", open: { tool: "codescan" }, key: "tool:codescan" });
    add({ id: "deps", label: "Check your dependencies", why: "Known-vulnerable and malicious packages in your lockfiles.", open: { tool: "supplychain" }, key: "tool:supplychain" });
  }
  const clouds = ["aws", "azure", "gcp"].filter(has);
  if (clouds.length) {
    add({ id: "cloud", label: `Check your ${names(clouds)} setup`, why: "Public storage, over-broad permissions and open firewall rules in your exported configuration.", open: { scene: "cloud" }, key: "scene:cloud" });
    add({ id: "trail", label: `Review ${names(clouds)} audit logs`, why: "Root or owner account use, audit logging turned off and risky changes in an exported audit log.", open: { tool: "cloudtrail" }, key: "tool:cloudtrail" });
  }
  add({ id: "digest", label: "Get the Monday summary", why: "One email a week: newly exploited vulnerabilities and anything about to expire.", open: { digest: true }, key: "scene:overview", auto: "digest", go: "Turn on" });
  return steps;
}

/** progress(steps, isDone) -> { done, total } */
export function progress(steps, isDone) {
  const done = steps.filter((st) => isDone(st)).length;
  return { done, total: steps.length };
}
