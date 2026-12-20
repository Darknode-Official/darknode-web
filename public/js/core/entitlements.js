// Copyright (c) 2026 Darknode-Official. All rights reserved.
// Entitlements: a pure, side-effect-free model of what each plan tier unlocks.
//
// The tier is set server-side only — a Firebase custom claim or an owner-written
// `tier` field on the user doc (Security Rules block self-escalation of `tier`).
// This module never decides a tier; it only ranks and answers `can(...)` so the UI
// can show honest locks. Gated FEATURES are forward-looking capabilities (cloud
// sync, shared workspaces, server-enforced Treasury, integrations) — nothing that
// already works for free today is gated here.

export const TIERS = ["free", "pro", "team", "enterprise"];

export const PLAN_LABEL = { free: "Free", pro: "Pro", team: "Team", enterprise: "Enterprise" };

// feature key -> the lowest tier that unlocks it.
export const FEATURES = {
  cloudSync: "pro",          // findings/reports synced across devices
  unlimitedReports: "pro",   // unlimited saved findings & reports
  priorityAI: "pro",         // premium AI models (worker/plan.js enforces them)
  monitors: "pro",           // monitors beyond the Free one-domain watch: more domains, KEV/EPSS, chat and webhook alerts
  teamWorkspaces: "team",    // shared workspaces & roles
  vaultServerEnforced: "team", // server-enforced VAULT approvals & audit
  integrations: "team",      // SIEM / ticketing / chat connectors
  sso: "team",               // Google SSO & activity log
  selfHosted: "enterprise",  // private / self-hosted deployment
  samlScim: "enterprise",    // SAML SSO, SCIM
  compliancePack: "enterprise",
};

// numeric limits per tier (−1 = unlimited).
export const LIMITS = {
  seats:      { free: 1, pro: 1, team: 25, enterprise: -1 },
  workspaces: { free: 1, pro: 1, team: 5,  enterprise: -1 },
  // domains a Free account may watch for its certificate, registration, email/DNS records and website, with
  // alerts by email (worker/free-watch.js enforces it); Pro and above have no domain cap
  watchDomains: { free: 1, pro: -1, team: -1, enterprise: -1 },
  // supplier domains graded per run in the Personal space's Suppliers tab (deck/supplier-check.js);
  // a browser-side cap, as each grade reads only public signals, like the free /check page
  supplierDomains: { free: 3, pro: 25, team: 50, enterprise: 50 },
};

// Normalise any input into a known tier string.
export function normTier(tier) {
  const t = String(tier || "").toLowerCase().trim();
  return TIERS.includes(t) ? t : "free";
}

// Resolve the effective tier from ID-token claims (or a plain field value). The
// owner is always treated as the top tier. Accepts a claims object, a tier string,
// or { tier, entitlements, admin }.
export function tierFrom(source, isOwner) {
  if (isOwner) return "enterprise";
  if (!source) return "free";
  if (typeof source === "string") return normTier(source);
  if (source.admin === true) return "enterprise";
  const ent = source.entitlements;
  // An entitlements OBJECT without a tier must fall through to source.tier, not be
  // stringified into "[object Object]" (which normalised to free and dropped a real tier).
  const raw = (ent && (typeof ent === "string" ? ent : ent.tier)) || source.tier || source.plan;
  return normTier(raw);
}

export const rank = (tier) => {
  const i = TIERS.indexOf(normTier(tier));
  return i < 0 ? 0 : i;
};

// Does `tier` unlock `feature`? Unknown features are treated as available (we never
// invent a lock that isn't declared above).
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

export function can(tier, feature) {
  const need = own(FEATURES, feature) ? FEATURES[feature] : null;
  if (!need) return true;
  return rank(tier) >= rank(need);
}

// The minimum tier required for a feature (for "Upgrade to X" copy), or null.
export function requiredTier(feature) {
  return (own(FEATURES, feature) && FEATURES[feature]) || null;
}

// Numeric limit for a tier, −1 meaning unlimited. Unknown keys return −1.
export function limit(tier, key) {
  const row = LIMITS[key];
  if (!row) return -1;
  const v = row[normTier(tier)];
  return v === undefined ? -1 : v;
}

// Deck plan gating: every sidebar group needs a minimum plan; PLAN_ITEM overrides single
// entries. Shared by the Deck sidebar and the AI tool catalog (js/api/catalog.js), so a
// tool an AI can run through the MCP server needs the same plan it needs in the Deck.
export const PLAN_GROUP = { exposure: "pro", code: "pro", identity: "team", detect: "team", finsec: "team", risk: "enterprise", compliance: "enterprise" };
export const PLAN_ITEM = { enterprise: "team", findings: "pro", inventory: "pro", reports: "pro", activity: "pro", phishtriage: "pro", dlp: "pro", leakprobe: "pro", team: "team",
  // Free on every plan: the public vulnerability feed and the local-only graph and case files.
  threat: "free", secgraph: "free", investigation: "free",
  // Free: the one-domain watch (Pro adds more monitors; the server enforces both). Deadlines are
  // free to see (a watched certificate's expiry); the CRA and BOD clocks need Pro on the server.
  monitors: "free", deadlines: "free" };
export const tierFor = (id, group) => (own(PLAN_ITEM, id) && PLAN_ITEM[id]) || (own(PLAN_GROUP, group) && PLAN_GROUP[group]) || "free";

export const planLabel = (tier) => PLAN_LABEL[normTier(tier)] || "Free";
