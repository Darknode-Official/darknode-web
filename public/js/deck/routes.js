// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
// The Deck's page table: every scene and the darknode.ai path it lives at. deck-ui.js routes
// with it, and the signed-out site uses it to tell a real page link (which shows the landing,
// then opens that page after sign-in) from a mistyped one (which shows "Page not found").
// Pure data and logic, no imports, so the landing can load it without the Deck.

// scene id -> its element in the Deck
export const SCENES = { overview: "#dkOverview", surface: "#dkSurface", threat: "#dkThreat", cloud: "#dkCloud", compliance: "#dkCompliance", invest: "#dkInvest", findings: "#dkFindings", inventory: "#dkInventory", correlations: "#dkCorrelations", monitors: "#dkMonitors", deadlines: "#dkDeadlines", apikeys: "#dkApiKeys", device: "#dkDevice", audit: "#dkAudit", section: "#dkSection", con: "#dkCon", tools: "#dkTools", toolkit: "#dkToolkit", activity: "#dkActivity", readiness: "#dkReadiness", assistant: "#dkAssistant", plans: "#dkPlans", settings: "#dkSettings", reports: "#dkReports", team: "#dkTeam", owner: "#dkOwner", personal: "#dkPersonal", enterprise: "#dkEnterprise" };
// Every Deck page has a darknode.ai link: a page is /<scene> (the overview is /, a section is
// /area/<id>, a Personal/Organization tab is /personal/<tab>). compliance and tools are also
// tool ids, so those pages take another name.
export const SCENE_PATH = { overview: "", compliance: "compliance-center", tools: "all-tools", con: "connections", invest: "investigations" };

// The public pages of the signed-out site that are neither a Deck page nor a tool -> what a
// signed-in visitor gets at that link instead.
const SIGNED_IN = { "/faq": "/docs#doc-faq", "/nexus": "/coder", "/pricing": "/plans", "/security-knowledge": "/learn", "/features": "/", "/government": "/" };
export const signedInPath = (pathname) => {
  const p = String(pathname || "").replace(/\/+$/, "");
  return Object.prototype.hasOwnProperty.call(SIGNED_IN, p) ? SIGNED_IN[p] : null;
};

// Does the signed-in app open this path? `secs` is every section/tool id the app routes
// (the console catalog, retired ids and the Deck's own tools). Mirrors the routers: an old
// /console/<page> link opens <page>; hyphenated paths are camelCase secs except tool-<id>.
export function isAppPath(pathname, secs) {
  let raw = String(pathname || "").replace(/^\/+|\/+$/g, "");
  if (raw === "console" || raw.startsWith("console/")) raw = raw.slice(7).replace(/^\/+/, "");
  if (!raw || raw === "index.html") return true;
  if (/^(area|personal|enterprise)\/[\w-]+$/.test(raw)) return true;
  if (/^check\/[^/\s]+$/.test(raw)) return true; // a shareable domain check: /check/<domain>
  for (const k in SCENES) if (k !== "section" && (k === raw || SCENE_PATH[k] === raw)) return true;
  if (raw.includes("/")) return false;
  const sec = raw.startsWith("tool-") ? raw : raw.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
  return !!secs && secs.has(sec);
}
