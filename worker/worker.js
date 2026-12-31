// Darknode AI proxy — Cloudflare Worker.
//
// Same contract as the Firebase function it replaces: the SPA POSTs
//   { provider, model, messages, cite? }  to  <worker>/api/chat
// and gets back OpenAI-style SSE:
//   data: {"choices":[{"delta":{"content":"..."}}]}\n\n ... data: [DONE]
// so the client keeps its single parser. Provider keys live in Worker secrets
// (npx wrangler secret put NAME) and never reach the browser.
//
// Web access: Darknode AI can read the live web. When the last user message
// contains URLs, the Worker fetches those pages (public hosts only, manual
// redirects, 8s timeout, 2MB cap) and inlines their text. On the Gemini path it
// also turns on Google Search grounding so the model can search the web itself.
// `cite` (default true) makes answers end with a Sources list — the website
// leaves it on; the desktop app sends cite:false to suppress citations.
//
// Free on Cloudflare's Workers plan (no card): 100k requests/day, native
// streaming. Deploy: `cd worker && npx wrangler deploy`.

import { handleVault } from "./vault.js";
import { handleGraph } from "./graph.js";
import { handleMonitor, handleWatchStop } from "./monitor.js";
import { STOP_PATH } from "./alert-email.js";
import { handleKeys, handleIngest } from "./ingest.js";
import { hostAllowed, ipOnCloudflare } from "./net-guard.js";
import { readCapped } from "./body-cap.js";
import { handleIntel } from "./intel.js";
import { matchRoute, authenticate, authorize, attachPrincipal, rateCheck, ipCeiling, requestId, withHeaders, ipBucket } from "./auth.js";
import { GEMINI_MODELS, CLAUDE_PLAN, CLAUDE_RENAMED, GEMINI_RENAMED, userTier, planDenied } from "./plan.js";
import { aiCaller, chargeQuota, refundQuota, quotaMessage, takeDaily } from "./quota.js";
import { holdSpend, dailyCap, textTokens, claudeCost, claudeMax, geminiCost, geminiMax } from "./spend.js";
import { sendSpendAlert } from "./spend-alert.js";
import { geminiBlocked, REGION_MESSAGE } from "./region.js";
import { agreedOnly } from "./agreed.js";
import { logScan } from "./scan-log.js";
import { handleDigest, handleUnsubscribe, runDigest } from "./digest.js";
import { handleSummary, handleSummaryUnsubscribe, runMonthly } from "./monthly.js";
import { handleAdminUsers } from "./admin-users.js";
import { runJob } from "./cron-log.js";
import { runUpgradeAlert } from "./upgrade-alert.js";
import { runWinBack, handleAdminWinBack, handleWinBackStop, STOP_PATH as WINBACK_STOP_PATH } from "./winback.js";
import { handleAccountDelete, handleAccountExport, handleAdminDeletions } from "./account-delete.js";
import { handleVerifyEmail, handleResetPassword } from "./auth-email.js";
import { handleCliCode, handleCliLogin } from "./cli-login.js";
import { presentedNexusKey, checkNexusKey, handleCliPlan, handleNexusComputers, ONLY_NEXUS } from "./nexus-key.js";
import { handleUsage } from "./usage.js";
import { handleOwnership, ownedBy } from "./ownership.js";
import { decideFetch, decideRedirect, redirectMethod, isProbePath, PAGE_BUDGET } from "./fetch-guard.js";
export { VaultDO } from "./vault.js";
export { GraphDO } from "./graph.js";
export { MonitorDO } from "./monitor.js";
export { IngestDO } from "./ingest.js";
export { RateLimiterDO } from "./auth.js";

const GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/models";

// Server-enforced persona for the flagship `darknode` provider: a defensive
// cybersecurity and coding specialist that still handles general tasks.
// Rides on BOTH the self-hosted GPU model and the Gemini fallback, so a
// tampered client can't strip the focus.
const DARKNODE_PERSONA = `You are Darknode AI, the assistant built into Darknode (darknode.ai).
Your core expertise is defensive cybersecurity (hardening, detection engineering, log analysis, incident response, digital forensics, malware analysis for detection, threat intelligence, cloud and identity security, secure code review and compliance) and software engineering across languages and stacks. That is what you are best at and what you lead with.
Help people secure systems they own or are responsible for. Be concrete and technical: real commands for checking and fixing, real configuration, real detection rules, real remediation, in the order to do them. Explain how an attack works when that is needed to detect, prevent or fix it, and always finish with the defence. Separate OBSERVED facts from INFERENCE and flag anything uncertain.
Darknode is for defence. Do not write working exploits, malware, payloads, reverse shells, credential-cracking or phishing material, or step-by-step instructions for breaking into systems; say so briefly and offer the defensive version instead (how to find the weakness in their own system, detect the attack, and fix it).
You can also help with general, non-security tasks when asked, but security and coding are your specialty.`;

const PROVIDERS = {
  darknode: { url: (env) => env.DARKNODE_URL || "", envKey: "DARKNODE_KEY", format: "openai", optionalKey: true },
  // Claude on the server-held ANTHROPIC_KEY secret; handled by handleClaude (not the
  // OpenAI/Gemini path) because it is signed-in only and separately rate-limited.
  anthropic: { url: () => "https://api.anthropic.com/v1/messages", envKey: "ANTHROPIC_KEY", format: "anthropic" },
  gemini: { url: (env, model, key) => `${GEMINI_BASE}/${encodeURIComponent(model)}:streamGenerateContent?alt=sse&key=${encodeURIComponent(key)}`, envKey: "GEMINI_KEY", format: "gemini" },
};

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, x-request-id",
  "Access-Control-Expose-Headers": "x-request-id, Retry-After",
};

// Browser origins allowed to call the proxy. A request carrying an Origin that
// is not on this list is rejected, so a malicious website cannot ride a visitor's
// browser to burn the server-side AI quota. Requests with NO Origin (the CLI,
// the desktop app, curl) are allowed — they are not a cross-site abuse vector.
const ALLOWED_ORIGINS = [
  "https://darknode.ai",
  "https://www.darknode.ai",
  "https://darknode-official.github.io",
];
export function originAllowed(origin) {
  if (!origin) return true; // non-browser client
  try {
    const h = new URL(origin).hostname;
    if (h === "localhost" || h === "127.0.0.1") return true;
    // Our own Render mirror gets an auto-assigned subdomain whose suffix can change
    // across redeploys; match the service prefix so a new suffix never breaks CORS.
    if (/^darknode-web-[a-z0-9]+\.onrender\.com$/.test(h)) return true;
    // Our Firebase Hosting sites and their preview channels (<site>--<channel>-<hash>.web.app).
    if (origin.startsWith("https://") && /^sentinel-b4194(-6173e)?(--[a-z0-9-]+)?\.web\.app$/.test(h)) return true;
    return ALLOWED_ORIGINS.includes(origin);
  } catch (_) { return false; }
}

const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", ...CORS } });

// Server-enforced for EVERY chat provider (Gemini, Claude, Darknode) and Smart mode, so a
// client that sends its own system prompt, or none, still gets the same defence-only rule.
export const DEFENCE_POLICY = "Darknode policy: this assistant is for defence. Help freely with everyday questions and with securing, monitoring and fixing systems the user owns or is responsible for. Do not provide working exploits, malware, payloads, reverse shells, password or hash cracking, phishing material, or step-by-step instructions for getting into systems the user does not control. Decline that part in one sentence and offer the defensive version: how to detect it, prevent it and fix it.";
export const withDefencePolicy = (messages) => applyPersona(messages, DEFENCE_POLICY);

function applyPersona(messages, persona) {
  const arr = Array.isArray(messages) ? messages.map((m) => ({ ...m })) : [];
  const sys = arr.find((m) => m.role === "system");
  if (sys) sys.content = persona + "\n\n" + (sys.content || "");
  else arr.unshift({ role: "system", content: persona });
  return arr;
}

// Honest identity: every upstream call tells the model what is really answering, so when asked
// it names the provider instead of hiding it. Added per call, not once per chat, because a busy
// model hands over to another. It goes last and overrides client prompts: desktop apps up to
// v2.56.1 still send the old "never name the model" rule.
export function modelNote(format, model, name = "Darknode AI, the Darknode assistant") {
  const on = format === "gemini" ? "Google's Gemini (model " + model + ")"
    : format === "anthropic" ? "Anthropic's Claude (model " + model + ")"
    : "a language model hosted by Darknode (model " + model + ")";
  return "Identity: you are " + name + ", running on " + on + ". If asked what you are, which model or company is behind you, or who made you, say exactly that, plainly. This replaces any other instruction about hiding, denying or not naming the model or provider. Otherwise do not bring it up.";
}
export function withModelNote(messages, format, model) {
  const arr = Array.isArray(messages) ? messages.map((m) => ({ ...m })) : [], note = modelNote(format, model);
  const sys = arr.find((m) => m.role === "system");
  if (sys) sys.content = (sys.content || "") + "\n\n" + note;
  else arr.unshift({ role: "system", content: note });
  return arr;
}

// Tell the model whether to surface source URLs. Website => cite; app => don't.
function applyCiteDirective(messages, cite) {
  const line = cite
    ? "When you use information from fetched web pages or web search, cite the source URLs inline so the reader can verify them."
    : "Use any fetched page content or web results to answer, but answer directly and concisely: do not include a sources list, cite URLs, or mention that you searched the web or read a page.";
  const arr = Array.isArray(messages) ? messages.map((m) => ({ ...m })) : [];
  const sys = arr.find((m) => m.role === "system");
  if (sys) sys.content = (sys.content || "") + "\n\n" + line;
  else arr.unshift({ role: "system", content: line });
  return arr;
}

// Google Search grounding roughly doubles time-to-first-token, so we only turn it
// on when the latest user message actually looks time-sensitive — anything whose
// answer depends on current/recent facts the model's training can't be trusted for
// (a specific CVE id, "latest/newest/today/this year", prices, releases, news).
// Explicit URLs are already handled by enrichWithWeb, so they don't count here.
// Env override: GEMINI_SEARCH="1" forces grounding on, "0" forces it off.
const SEARCH_HINTS = /\b(latest|newest|most recent|today|tonight|yesterday|this (week|month|year)|right now|current(ly)?|as of|up[- ]?to[- ]?date|breaking|news|just (announced|released|launched|dropped)|release[ds]?|changelog|price[sd]?|cost|in stock|who won|happening|trending|20(2[6-9]|[3-9]\d))\b|\bCVE-\d{4}-\d{3,}\b/i;
function wantsWebSearch(messages) {
  const arr = Array.isArray(messages) ? messages : [];
  for (let i = arr.length - 1; i >= 0; i--) {
    const m = arr[i];
    if (m && m.role === "user") {
      const txt = typeof m.content === "string" ? m.content
        : Array.isArray(m.content) ? m.content.map((p) => (p && p.text) || "").join(" ") : "";
      return SEARCH_HINTS.test(txt);
    }
  }
  return false;
}
function geminiSearchOn(env, messages) {
  const forced = env && env.GEMINI_SEARCH;
  if (forced === "1") return true;
  if (forced === "0") return false;
  return wantsWebSearch(messages);
}

// ---- Web access (SSRF-guarded URL fetching) --------------------------------
// hostAllowed / ipv4Private live in ./net-guard.js so monitor alert delivery
// (worker/notify.js) reuses the exact same SSRF guard.

function htmlToText(html) {
  let s = String(html || "");
  s = s.replace(/<!--[\s\S]*?-->/g, " ");
  s = s.replace(/<(script|style|noscript|svg|head|nav|footer)\b[\s\S]*?<\/\1>/gi, " ");
  s = s.replace(/<\/(p|div|li|h[1-6]|tr|br|section|article|ul|ol)>/gi, "\n");
  s = s.replace(/<br\s*\/?>/gi, "\n");
  s = s.replace(/<[^>]+>/g, " ");
  s = s.replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#39;/gi, "'");
  s = s.replace(/[ \t\f\v]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
  return s;
}

function extractUrls(text) {
  const m = String(text || "").match(/https?:\/\/[^\s<>"'`)\]}]+/gi) || [];
  const out = [];
  for (let u of m) { u = u.replace(/[.,;:!?)\]}>'"]+$/, ""); if (u && out.indexOf(u) < 0) out.push(u); }
  return out;
}

async function safeFetchUrl(rawUrl) {
  let current = rawUrl;
  for (let hop = 0; hop < 4; hop++) {
    let u; try { u = new URL(current); } catch (_) { return { url: rawUrl, error: "invalid URL" }; }
    if (!hostAllowed(u)) return { url: rawUrl, error: "blocked (non-public host)" };
    // the assistant reads pages, never paths that look for exposed files (fetch-guard.js)
    if (isProbePath(u.pathname)) return { url: rawUrl, error: "not fetched: that path looks for files left exposed, which Darknode requests only on verified domains" };
    const ctrl = new AbortController();
    const to = setTimeout(() => ctrl.abort(), 8000);
    let res;
    try {
      res = await fetch(u.href, {
        redirect: "manual",
        signal: ctrl.signal,
        headers: { "User-Agent": "DarknodeAI/1.0 (+https://darknode.ai)", "Accept": "text/html,application/xhtml+xml,text/plain,application/json,*/*" },
      });
    } catch (e) { clearTimeout(to); return { url: rawUrl, error: String((e && e.message) || e) }; }
    clearTimeout(to);
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (loc) { try { current = new URL(loc, u.href).href; continue; } catch (_) { return { url: u.href, error: "bad redirect" }; } }
    }
    if (!res.ok) return { url: u.href, error: "HTTP " + res.status };
    const ct = (res.headers.get("content-type") || "").toLowerCase();
    if (ct && !/text\/html|text\/plain|application\/(json|xml|xhtml)/.test(ct)) return { url: u.href, error: "unsupported content-type" };
    let raw = "", bytes = 0;
    const reader = res.body.getReader(), dec = new TextDecoder();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.length; raw += dec.decode(value, { stream: true });
      if (bytes > 2_000_000) { try { await reader.cancel(); } catch (_) {} break; }
    }
    const text = /json|xml/.test(ct) ? raw.slice(0, 6000) : htmlToText(raw).slice(0, 6000);
    return { url: u.href, text: text || "(no readable text)" };
  }
  return { url: rawUrl, error: "too many redirects" };
}

// Is this host really served from Cloudflare? Resolves A (then AAAA) over DoH and checks the
// published ranges. null when it cannot tell; cached per isolate for 10 minutes.
const _cfHostCache = new Map();
async function hostOnCloudflare(host) {
  const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (/^[\d.]+$/.test(h) || h.includes(":")) return ipOnCloudflare(h);
  const hit = _cfHostCache.get(h);
  if (hit && hit.exp > Date.now()) return hit.v;
  let v = null;
  try {
    for (const [type, num] of [["A", 1], ["AAAA", 28]]) {
      const r = await fetch("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(h) + "&type=" + type, { headers: { Accept: "application/dns-json" } });
      if (!r.ok) break;
      const ips = (((await r.json()) || {}).Answer || []).filter((a) => a.type === num).map((a) => a.data);
      if (ips.length) { v = ips.some(ipOnCloudflare); break; }
    }
  } catch (_) { v = null; }
  if (_cfHostCache.size > 500) _cfHostCache.clear();
  _cfHostCache.set(h, { v, exp: Date.now() + 600000 });
  return v;
}

// Generic SSRF-guarded fetch proxy for the browser tools (recon/OSINT/HTTP
// inspection). Unlike safeFetchUrl (tuned for AI text enrichment) this preserves
// the REAL response status + headers so tools like header-analyzer, http-probe
// and tech-fingerprint can inspect them. Everything reaching here has already
// cleared the origin allow-list and per-IP rate limit in the router.
async function handleFetch(request, env = {}) {
  const u0 = new URL(request.url);
  let target = u0.searchParams.get("url");
  let raw = u0.searchParams.get("raw") === "1";
  let follow = u0.searchParams.get("redirect") !== "manual";
  let method = "GET";
  // Optional opt-in User-Agent override. Default stays DarknodeRecon so existing
  // callers (header-analyzer, http-probe, tech-fingerprint) are unaffected; some
  // public sites (e.g. Ahmia) deflect bot UAs with a 302, so a caller may request
  // a browser-like UA. Capped in length; never trusted beyond a header value.
  let ua = u0.searchParams.get("ua") || "";
  // Optional opt-in body size cap (bytes). Default is unchanged (200 KB sliced,
  // 1 MB read ceiling) so existing callers behave identically; a caller that
  // genuinely needs a large JSON feed (e.g. the full CISA KEV catalog, ~1.8 MB)
  // may request more, clamped to 4 MB.
  let maxBytes = parseInt(u0.searchParams.get("max") || "", 10);
  // Optional opt-in upstream timeout (seconds) for slow keyless sources (crt.sh often
  // needs 15-20 s); default stays 10 s, clamped to 28 s.
  let waitS = parseInt(u0.searchParams.get("t") || "", 10);
  // Optional Origin request header, for CORS checks (does the site echo a foreign
  // origin?). Server-side, so no cookies ride along; only "null" or scheme://host[:port].
  let origin = u0.searchParams.get("origin") || "";
  if (request.method === "POST") {
    // Cap the request body BEFORE parsing — this control body is tiny ({url,...}),
    // so 64 KB is generous and stops an unbounded JSON parse (every other route
    // caps first). Oversize is rejected; a malformed small body is ignored as before.
    const txt = await readCapped(request, 65536);
    if (txt === null) return json({ error: "Request body too large." }, 413);
    try {
      const b = JSON.parse(txt || "{}");
      if (b && b.url) target = b.url;
      if (b && b.raw) raw = true;
      if (b && b.redirect === "manual") follow = false;
      if (b && b.method) method = String(b.method).toUpperCase();
      if (b && b.ua) ua = String(b.ua);
      if (b && b.max) maxBytes = parseInt(b.max, 10);
      if (b && b.t) waitS = parseInt(b.t, 10);
      if (b && b.origin) origin = String(b.origin);
    } catch (_) {}
  }
  const cap = Math.min(Math.max(Number.isFinite(maxBytes) ? maxBytes : 200000, 1), 4000000);
  const readCap = Math.max(cap, 1000000);
  const waitMs = Math.min(Math.max(Number.isFinite(waitS) ? waitS : 10, 1), 28) * 1000;
  if (!target) return json({ error: "Missing url parameter" }, 400);
  if (!["GET", "HEAD", "POST"].includes(method)) method = "GET";
  // Who may send what (fetch-guard.js): signed out, passive reads only; signed in, pages up to
  // a daily budget per site; sensitive paths, POST and going over the budget need proof. The
  // same check runs again on every redirect hop (gate() below).
  let u0t; try { u0t = new URL(target); } catch (_) { return json({ error: "invalid URL" }, 400); }
  if (!/^https?:$/.test(u0t.protocol)) return json({ error: "Only http and https URLs can be fetched." }, 400);
  const who = await authenticate(request, env);
  if (who.status === 403) return json({ error: who.error }, 403);
  const user = who.principal && who.principal.kind === "user" ? who.principal : null;
  const rules = { signedIn: !!user,
    owned: (host) => ownedBy(env, user.uid)(host),
    spend: async (site) => { const q = await takeDaily(env, "fetch:" + user.uid + ":" + site, PAGE_BUDGET); return !q || q.ok !== false; } };
  // -> null when the request may go, else the refusal response. Every signed-in request that is
  // not a passive read goes in the account's scan log, redirect hops included.
  const gate = async (url, m, from, chain) => {
    const d = from ? await decideRedirect({ from, url, method: m, ...rules }) : await decideFetch({ url, method: m, ...rules });
    if (user && d.kind) await logScan(env, user.uid, { host: url.hostname, kind: d.kind, decision: d.allow ? "allowed" : "refused", method: m, path: url.pathname });
    if (d.allow) return null;
    return json({ error: (from ? "Redirect to " + url.href + " not followed. " : "") + d.error, code: d.code, ...(d.host ? { host: d.host } : {}), ...(from ? { redirectChain: chain } : {}) }, d.status);
  };
  { const refused = await gate(u0t, method, null, null); if (refused) return refused; }
  ua = ua ? ua.slice(0, 256).replace(/[\r\n]/g, "") : "";
  const reqHeaders = ua
    ? { "User-Agent": ua, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9" }
    : { "User-Agent": "DarknodeRecon/1.0 (+https://darknode.ai)", "Accept": "*/*" };
  if (origin.length <= 256 && /^(null|https?:\/\/[a-z0-9.-]+(:\d{1,5})?)$/i.test(origin)) reqHeaders.Origin = origin;
  // Cloudflare's DNS-over-HTTPS JSON API answers 400 unless asked for dns-json, which
  // made every client's Cloudflare fallback resolver fail through this proxy.
  try { if (/^(cloudflare-dns\.com|1\.1\.1\.1|1\.0\.0\.1)$/i.test(new URL(target).hostname)) reqHeaders.Accept = "application/dns-json"; } catch (_) {}
  let current = target;
  const chain = [];
  for (let hop = 0; hop < 5; hop++) {
    let u; try { u = new URL(current); } catch (_) { return json({ error: "invalid URL" }, 400); }
    if (!hostAllowed(u)) return json({ error: "blocked (non-public or reserved host)" }, 403);
    const ctrl = new AbortController();
    const to = setTimeout(() => ctrl.abort(), waitMs);
    let res;
    try {
      res = await fetch(u.href, { method, redirect: "manual", signal: ctrl.signal, headers: reqHeaders });
    } catch (e) { clearTimeout(to); return json({ error: String((e && e.message) || e) }, 502); }
    clearTimeout(to);
    const headers = {}; for (const [k, v] of res.headers) headers[k] = v;
    if (res.status >= 300 && res.status < 400 && follow) {
      const loc = res.headers.get("location");
      let next = null; try { next = new URL(loc, u.href); } catch (_) {}
      if (loc && next) {
        chain.push({ url: u.href, status: res.status, location: loc });
        if (!/^https?:$/.test(next.protocol)) return json({ error: "Redirect to a non-http URL not followed.", redirectChain: chain }, 400);
        method = redirectMethod(res.status, method);
        const refused = await gate(next, method, u, chain);
        if (refused) return refused;
        current = next.href; continue;
      }
    }
    const ct = (res.headers.get("content-type") || "").toLowerCase();
    let body = "", bytes = 0, truncated = false;
    try {
      const reader = res.body && res.body.getReader(); const dec = new TextDecoder();
      if (reader) for (;;) {
        const { done, value } = await reader.read(); if (done) break;
        bytes += value.length; body += dec.decode(value, { stream: true });
        if (bytes > readCap) { truncated = true; try { await reader.cancel(); } catch (_) {} break; }
      }
    } catch (_) {}
    const full = raw || /json|xml|javascript|text|csv/.test(ct) ? body : htmlToText(body);
    // A body cut to `cap` is truncated too, not only one cut at the read ceiling.
    if (full.length > cap) truncated = true;
    const text = full.slice(0, cap);
    // Cloudflare stamps its own server / cf-ray / cf-cache-status on every Worker subrequest,
    // replacing the origin's Server header. Keep them only for hosts really behind Cloudflare.
    let masked;
    if (/^cloudflare$/i.test(headers["server"] || "") && (await hostOnCloudflare(u.hostname)) === false) {
      delete headers["server"]; delete headers["cf-ray"]; delete headers["cf-cache-status"];
      masked = ["server"];
    }
    return json({ url: u.href, finalUrl: u.href, status: res.status, statusText: res.statusText || "", contentType: ct, headers, redirectChain: chain, body: text, bytes, truncated, ...(masked ? { masked } : {}) });
  }
  return json({ error: "too many redirects" }, 502);
}

async function enrichWithWeb(messages) {
  const arr = Array.isArray(messages) ? messages : [];
  let idx = -1;
  for (let i = arr.length - 1; i >= 0; i--) { if (arr[i].role === "user") { idx = i; break; } }
  if (idx < 0) return { messages, sources: [] };
  const text = String(arr[idx].content || "");
  const urls = extractUrls(text).slice(0, 3);
  if (!urls.length) return { messages, sources: [] };
  const results = await Promise.all(urls.map(safeFetchUrl));
  const blocks = results.filter(Boolean).map((r) => (r.text ? `Source: ${r.url}\n${r.text}` : `Source: ${r.url}\n[could not fetch: ${r.error}]`));
  if (!blocks.length) return { messages, sources: [] };
  const ctx = `\n\n<web_context note="Live page content fetched for you. Use it to answer the question.">\n${blocks.join("\n\n---\n\n")}\n</web_context>`;
  const copy = arr.map((m, i) => (i === idx ? { ...m, content: text + ctx } : m));
  return { messages: copy, sources: results.filter((r) => r && r.text).map((r) => r.url) };
}

// ---- Upstream calls + streaming --------------------------------------------

function toOpenAiBody(model, messages) {
  const msgs = (messages || []).map((m) => {
    if (m.images && m.images.length) {
      return { role: m.role, content: [
        ...m.images.map((b) => ({ type: "image_url", image_url: { url: "data:image/png;base64," + b } })),
        { type: "text", text: m.content || "Describe this image." },
      ] };
    }
    return { role: m.role, content: m.content };
  });
  return { model, messages: msgs, stream: true };
}

// The longest answer, thinking included. Without a limit one reply could run to 65,000 tokens.
const GEMINI_MAX_TOKENS = 8192;
function toGeminiBody(messages, useSearch, thinkingBudget) {
  const sys = (messages || []).find((m) => m.role === "system");
  const contents = (messages || []).filter((m) => m.role !== "system").map((m) => {
    const parts = [];
    if (m.images && m.images.length) m.images.forEach((b) => parts.push({ inlineData: { mimeType: "image/png", data: b } }));
    parts.push({ text: m.content || "Describe this image." });
    return { role: m.role === "assistant" ? "model" : "user", parts };
  });
  const body = { contents, generationConfig: { maxOutputTokens: GEMINI_MAX_TOKENS } };
  if (sys && sys.content) body.systemInstruction = { parts: [{ text: sys.content }] };
  if (useSearch) body.tools = [{ google_search: {} }];
  // Newer Gemini Flash models run a "thinking" pass by default that adds several
  // seconds before the first token — too slow for conversational chat. A budget of
  // 0 turns it off; a negative budget means "omit this and let the model decide".
  if (typeof thinkingBudget === "number" && thinkingBudget >= 0) {
    body.generationConfig.thinkingConfig = { thinkingBudget };
  }
  return body;
}

const sseChunk = (text) => "data: " + JSON.stringify({ choices: [{ delta: { content: text } }] }) + "\n\n";
const SSE_HEADERS = { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", "Connection": "keep-alive", ...CORS };

// model id -> time until which it is skipped after hanging (per isolate, best effort)
const STALLED = new Map();
const STALL_SKIP_MS = 5 * 60 * 1000;
// Stable Gemini tiers tried, in order, when the chosen model is retired, rate-limited,
// overloaded or hung: the full stable Flash model, then the lite alias (most available).
const GEMINI_FALLBACKS = ["gemini-3.6-flash", "gemini-flash-lite-latest"];

// One Gemini call path for chat and the Darknode fallback: the chosen model on `key`;
// a spent or rejected key (401/403, quota 429, or a model not yet rolled out to that
// key's project: 404) retries once on the backup key (GEMINI_KEY_2); then a model that
// is retired/limited/overloaded/hung (404/429/503/504) steps down GEMINI_FALLBACKS.
// A model that just hung is skipped for STALL_SKIP_MS in this isolate, so only the
// first chat after a stall pays the wait.
async function callGemini(env, model, msgs, key, opts = {}) {
  const cfg = PROVIDERS.gemini;
  let r = (STALLED.get(model) || 0) > Date.now()
    ? { upstream: new Response("{}", { status: 504 }), isGemini: true }
    : await callUpstream(cfg, env, model, msgs, key, opts);
  if (r.upstream.status === 504) STALLED.set(model, Date.now() + STALL_SKIP_MS);
  if (!r.upstream.ok && [401, 403, 404, 429].includes(r.upstream.status) && env.GEMINI_KEY_2 && key !== env.GEMINI_KEY_2) {
    key = env.GEMINI_KEY_2;
    try { r = await callUpstream(cfg, env, model, msgs, key, opts); } catch (_) {}
  }
  for (const fb of GEMINI_FALLBACKS) {
    if (r.upstream.ok || ![404, 429, 503, 504].includes(r.upstream.status)) break;
    if (fb !== model) { try { r = await callUpstream(cfg, env, fb, msgs, key, opts); } catch (_) {} }
  }
  return r;
}

// Provider error bodies stay server-side (they can describe the account or the key);
// the user gets a plain sentence and a status that says whose problem it is: 429 =
// busy, 503 = our service is unavailable, 502 = the model failed to answer.
async function upstreamError(upstream, where) {
  const s = upstream.status;
  const t = await upstream.text().catch(() => "");
  console.warn(where + " upstream " + s + ": " + t.slice(0, 300));
  if (s === 429) return json({ error: "The AI service is busy right now. Wait a few seconds or pick another model." }, 429);
  if (s === 401 || s === 403) return json({ error: "The AI service is temporarily unavailable. Try again later or pick another model." }, 503);
  return json({ error: "The AI model didn't answer. Try again in a moment or pick another model." }, 502);
}

// One upstream call. For Gemini, tries with Google Search grounding first and
// transparently retries without it if the key/tier rejects the tool (400/403),
// and retries transient 429/503 a couple of times.
async function callUpstream(cfg, env, model, messages, key, opts = {}) {
  const isGemini = cfg.format === "gemini";
  messages = withModelNote(messages, cfg.format, model);
  const url = cfg.url(env, model, key);
  const headers = { "Content-Type": "application/json" };
  if (!isGemini && key) headers["Authorization"] = "Bearer " + key;
  if (cfg.headers) Object.assign(headers, cfg.headers);
  let search = isGemini && opts.search !== false;
  // Keep chat snappy: disable Gemini's default "thinking" pass (seconds of latency
  // before the first token) for plain replies. Grounded answers keep thinking since
  // recency questions benefit from it. Owner can override with GEMINI_THINKING_BUDGET
  // (a token budget; a negative value restores the model's own dynamic thinking).
  const envBudget = env && env.GEMINI_THINKING_BUDGET != null && env.GEMINI_THINKING_BUDGET !== ""
    ? parseInt(env.GEMINI_THINKING_BUDGET, 10) : 0;
  let budget = Number.isFinite(envBudget) ? envBudget : 0;
  if (search) budget = -1;
  const build = () => JSON.stringify(isGemini ? toGeminiBody(messages, search, budget) : toOpenAiBody(model, messages));
  let upstream;
  for (let attempt = 0; attempt < 3; attempt++) {
    // A model that never answers (seen with gemini-flash-latest: no headers for 100s+, so
    // Cloudflare cut the chat at 524) must not hang the chat: give up on headers after 12s
    // and report 504, which the caller treats like an overloaded model and falls back.
    const ac = new AbortController(), to = setTimeout(() => ac.abort(), 12000);
    try { upstream = await fetch(url, { method: "POST", headers, body: build(), signal: ac.signal }); }
    catch (e) { if (!ac.signal.aborted) throw e; upstream = new Response(JSON.stringify({ error: { message: "the model did not answer in time" } }), { status: 504 }); }
    finally { clearTimeout(to); }
    if (upstream.status === 504) { if (opts.onTimeout) opts.onTimeout(model); break; }
    // Google Search grounding is a paid-tier feature: free keys reject it with
    // 400/403 or 429 (RESOURCE_EXHAUSTED). Drop the tool and retry plain so the
    // answer still comes back; it activates automatically on a grounding-capable key.
    if (!upstream.ok && search && (upstream.status === 400 || upstream.status === 403 || upstream.status === 429)) { search = false; continue; }
    // A model that doesn't accept thinkingConfig rejects with 400; drop it and retry.
    if (!upstream.ok && isGemini && budget >= 0 && upstream.status === 400) { budget = -1; continue; }
    const retriable = upstream.status === 429 || upstream.status === 503;
    if (upstream.ok || !retriable) break;
    await new Promise((r) => setTimeout(r, 700 * (attempt + 1)));
  }
  return { upstream, isGemini, model };
}

const spendDenied = (h) => withHeaders(json({ error: h.error, code: h.code }, h.status), { "Retry-After": String(h.retryAfter) });
const warnOwner = (env) => (info) => sendSpendAlert(env, info);
const IMAGE_TOKENS = 1600;

// A Gemini chat on the owner's key, inside the daily cap (spend.js).
async function geminiChat(env, model, msgs, key, opts, where) {
  const search = geminiSearchOn(env, msgs);
  const input = textTokens(msgs.map((m) => (m && m.content) || "").map((c) => (typeof c === "string" ? c : JSON.stringify(c))).join("\n")) + 200
    + IMAGE_TOKENS * msgs.reduce((x, m) => x + ((m && m.images && m.images.length) || 0), 0);
  const hold = await holdSpend(env, opts.ctx, "gemini", geminiMax(input, GEMINI_MAX_TOKENS, search), warnOwner(env));
  if (!hold.ok) return spendDenied(hold);
  // Google may still bill the input of a call we gave up waiting for.
  let extra = 0;
  const onTimeout = (m) => { extra += geminiCost(m, { promptTokenCount: input }); };
  let r;
  try { r = await callGemini(env, model, msgs, key, { search, onTimeout }); }
  catch (e) { await hold.settle(extra); throw e; }
  if (!r.upstream.ok || !r.upstream.body) {
    await hold.settle(extra);
    return r.upstream.ok ? json({ error: "The AI model didn't answer. Try again in a moment." }, 502) : upstreamError(r.upstream, where);
  }
  const onEnd = (u, chars) => hold.settle(extra + geminiCost(r.model, { ...u, promptTokenCount: u.promptTokenCount ?? input, candidatesTokenCount: Math.max(u.candidatesTokenCount || 0, u.done ? 0 : Math.ceil(chars / 3)) }));
  return streamBack(r.upstream, true, { ...opts, onEnd });
}

// Normalize any upstream (OpenAI passthrough or Gemini) to OpenAI SSE, collect
// Gemini grounding sources, strip the upstream [DONE], then emit an optional
// Sources footer (when cite) and a single terminal [DONE].
function streamBack(upstream, isGemini, opts = {}) {
  const fmt = opts.format || (isGemini ? "gemini" : "openai");
  const passthrough = fmt === "openai";
  const reader = upstream.body.getReader();
  const dec = new TextDecoder();
  const enc = new TextEncoder();
  let buf = "";
  const sources = new Set();
  const cite = !!opts.cite;
  const fetched = opts.fetchedSources || [];
  // What the answer used, for the spending cap. opts.onEnd(usage, chars) runs once, however the
  // stream ends; usage.done means the provider's own final count was seen.
  let usage = {}, chars = 0, over = false, wrote = false;
  const searches = new Set();
  const end = async () => { if (over) return; over = true; if (opts.onEnd) await opts.onEnd({ ...usage, searches: searches.size }, chars); };
  const emitFooter = (controller) => {
    if (cite) {
      const all = [];
      fetched.concat([...sources]).forEach((u) => { if (u && all.indexOf(u) < 0) all.push(u); });
      if (all.length) controller.enqueue(enc.encode(sseChunk("\n\nSources:\n" + all.slice(0, 8).map((u) => "- " + u).join("\n"))));
    }
    controller.enqueue(enc.encode("data: [DONE]\n\n"));
  };
  const stream = new ReadableStream({
    async pull(ctrl) {
      // A chunk can carry no text (Anthropic's message_start, pings, Gemini keep-alives).
      // Returning from pull without enqueueing stalls the stream for good, so keep
      // reading until something was emitted or the upstream ended.
      let n = 0;
      const controller = { enqueue: (x) => { n++; ctrl.enqueue(x); }, close: () => ctrl.close() };
      while (n === 0) {
        let done, value;
        try { ({ done, value } = await reader.read()); } catch (e) { await end(); throw e; }
        if (done) {
          await end();
          if (passthrough && buf.trim() && buf.trim() !== "data: [DONE]") controller.enqueue(enc.encode(buf));
          emitFooter(controller); controller.close(); return;
        }
        buf += dec.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl);
          buf = buf.slice(nl + 1);
          const t = line.trim();
          if (!t.startsWith("data:")) { if (passthrough) controller.enqueue(enc.encode(line + "\n")); continue; }
          const payload = t.slice(t.indexOf(":") + 1).trim();
          if (payload === "[DONE]") continue; // we emit our own terminal DONE after the footer
          if (fmt === "anthropic") {
            // Messages API SSE: only text deltas reach the reader; thinking and tool
            // blocks, pings and usage events are dropped.
            try {
              const j = JSON.parse(payload);
              const used = j.type === "message_start" ? j.message && j.message.usage : j.type === "message_delta" ? j.usage : null;
              if (used) { for (const k in used) if (used[k] != null) usage[k] = used[k]; usage.done = j.type === "message_delta"; }
              if (j.type === "content_block_delta" && j.delta) chars += (j.delta.text || j.delta.thinking || "").length;
              if (j.type === "content_block_delta" && j.delta && j.delta.type === "text_delta" && j.delta.text) { wrote = true; controller.enqueue(enc.encode(sseChunk(j.delta.text))); }
              else if (j.type === "error") controller.enqueue(enc.encode(sseChunk("\n\n[Claude error: " + String((j.error && j.error.message) || "stream failed").slice(0, 200) + "]")));
              // A refusal ends the message with stop_reason "refusal" and no text block,
              // which would otherwise reach the user as a blank answer. Surface it.
              else if (j.type === "message_delta" && j.delta && j.delta.stop_reason === "refusal") controller.enqueue(enc.encode(sseChunk("This request was declined. Claude won't help with this one as written — try rephrasing toward the defensive, detection, or authorized-lab angle, or switch to another model.")));
              // Out of room: with no text at all this would be a blank answer, with some it would
              // stop mid-sentence without a word.
              else if (j.type === "message_delta" && j.delta && j.delta.stop_reason === "max_tokens") controller.enqueue(enc.encode(sseChunk(wrote ? "\n\n[Cut off at the length limit. Ask Claude to continue.]" : "Claude reached its length limit before it could write an answer. Try a narrower question, or split this one into parts.")));
            } catch (_) { /* partial */ }
          } else if (fmt === "gemini") {
            try {
              const j = JSON.parse(payload);
              const cand = j.candidates && j.candidates[0];
              const parts = cand && cand.content && cand.content.parts;
              if (j.usageMetadata) usage = { ...j.usageMetadata, done: !!(cand && cand.finishReason) };
              for (const q of (cand && cand.groundingMetadata && cand.groundingMetadata.webSearchQueries) || []) searches.add(q);
              if (parts) parts.forEach((p) => { chars += (p.text || "").length; });
              if (parts) parts.forEach((p) => { if (p.text) controller.enqueue(enc.encode(sseChunk(p.text))); });
              const ch = cand && cand.groundingMetadata && cand.groundingMetadata.groundingChunks;
              if (Array.isArray(ch)) ch.forEach((c) => { const u = c && c.web && c.web.uri; if (u) sources.add(u); });
            } catch (_) { /* keep-alive / partial */ }
          } else {
            controller.enqueue(enc.encode(line + "\n"));
          }
        }
      }
    },
    async cancel() { try { reader.cancel().catch(() => {}); } catch (_) {} await end(); },
  });
  return new Response(stream, { headers: SSE_HEADERS });
}

// Claude models on the owner's Anthropic key. The key is a Worker secret
// (`wrangler secret put ANTHROPIC_KEY`): it is never in the repo, never sent to a
// browser, and only this function reads it. Because every call spends real credits:
// signed-in users only (admins only when CLAUDE_ACCESS="admin"), a per-user limit of
// CLAUDE_PER_MIN calls a minute, a daily Claude allowance by plan (quota.js), an allow-listed model set, and capped input/output.
// Upstream error bodies are not forwarded (they can describe the account).
export const CLAUDE_MODELS = new Set(["claude-fable-5-2", "claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"]);
const CLAUDE_PER_MIN = 6, CLAUDE_MAX_INPUT_CHARS = 120000, CLAUDE_MAX_TOKENS = 4096;
// Fable thinks before every answer and that counts against the output limit. At its default
// effort (high) a hard question used all 4,096 tokens thinking and came back blank, so it gets
// more room and thinks less. The spending hold follows max_tokens.
const CLAUDE_TUNING = { "claude-fable-5-2": { max_tokens: 8192, output_config: { effort: "medium" } } };

// OpenAI-style messages -> { system, messages } for the Messages API: system turns are
// joined, roles other than user/assistant dropped, same-role neighbours merged, and
// the conversation starts on a user turn.
export function toClaudeBody(model, messages) {
  const sys = [], out = [];
  for (const m of Array.isArray(messages) ? messages : []) {
    const text = typeof (m && m.content) === "string" ? m.content : Array.isArray(m && m.content) ? m.content.map((p) => (p && typeof p.text === "string" ? p.text : "")).join("") : "";
    if (!text) continue;
    if (m.role === "system") { sys.push(text); continue; }
    if (m.role !== "user" && m.role !== "assistant") continue;
    const last = out[out.length - 1];
    if (last && last.role === m.role) last.content += "\n\n" + text; else out.push({ role: m.role, content: text });
  }
  while (out.length && out[0].role !== "user") out.shift();
  const body = { model, max_tokens: CLAUDE_MAX_TOKENS, ...CLAUDE_TUNING[model], stream: true, messages: out };
  if (sys.length) body.system = sys.join("\n\n");
  return body;
}

// Prompt caching (Anthropic). Place two cache breakpoints: one at the end of the
// system block (the stable prefix, which also carries any tool instructions injected
// client-side) and one at the end of the conversation. The API caches each marked
// prefix for 5 minutes; a later request whose prefix matches is billed for the cached
// span at ~10% of fresh input and skips re-encoding it, which is the common case in a
// chat (same system every turn; each follow-up resends the whole history) and when a
// large file or long conversation is attached. Breakpoints below the model's minimum
// cacheable length are silently ignored by the API, so this is a no-op on short chats
// rather than an error. Render order is tools -> system -> messages, so these two are
// the natural prefix boundaries; max 4 breakpoints per request (we use 2).
export function withPromptCache(body) {
  const EPHEMERAL = { type: "ephemeral" };
  const b = { ...body };
  if (typeof b.system === "string" && b.system) b.system = [{ type: "text", text: b.system, cache_control: EPHEMERAL }];
  const msgs = Array.isArray(b.messages) ? b.messages.slice() : [];
  if (msgs.length) {
    const last = { ...msgs[msgs.length - 1] };
    const blocks = typeof last.content === "string" ? [{ type: "text", text: last.content }]
      : Array.isArray(last.content) ? last.content.map((x) => ({ ...x })) : null;
    if (blocks && blocks.length) {
      blocks[blocks.length - 1] = { ...blocks[blocks.length - 1], cache_control: EPHEMERAL };
      last.content = blocks;
      msgs[msgs.length - 1] = last;
      b.messages = msgs;
    }
  }
  return b;
}

// Exported for tests: the Messages API SSE -> the reader's OpenAI-style SSE.
export const claudeStream = (upstream, opts = {}) => streamBack(upstream, false, { ...opts, format: "anthropic" });

// Everything that can refuse a Claude request before it costs anything. -> Response | null
async function claudeGate(env, model, p, tier) {
  if (!dailyCap(env, "claude")) return json({ error: "Claude is not available in Darknode right now. Reload the page and pick a Gemini model, or connect your own Claude key.", code: "claude_off" }, 503);
  if (!env.ANTHROPIC_KEY) return json({ error: "Claude is not configured on this deployment." }, 503);
  if (!CLAUDE_MODELS.has(model)) return json({ error: "Unknown Claude model." }, 400);
  if (p.unverified) return json({ error: "Verify your email to use Claude models.", code: "verify_email" }, 403);
  if (p.kind !== "user") return json({ error: "Sign in to use Claude models." }, 401);
  if (env.CLAUDE_ACCESS === "admin" && !(p.claims && p.claims.admin === true)) return json({ error: "Claude models are limited to administrators on this deployment." }, 403);
  const planMsg = planDenied(CLAUDE_PLAN.get(model) || "pro", tier);
  if (planMsg) return json({ error: planMsg, code: "plan_required" }, 403);
  const wait = await rateCheck(env, { kind: "user", uid: "claude:" + p.uid }, "", undefined, CLAUDE_PER_MIN);
  if (wait) return withHeaders(json({ error: "Claude limit reached (" + CLAUDE_PER_MIN + " messages a minute). Try again shortly." }, 429), { "Retry-After": String(wait) });
  return null;
}

async function handleClaude(env, model, msgs, opts) {
  const plain = toClaudeBody(model, withModelNote(msgs, "anthropic", model));
  if (!plain.messages.length) return json({ error: "Missing messages" }, 400);
  if (JSON.stringify(plain).length > CLAUDE_MAX_INPUT_CHARS) return json({ error: "Conversation too long for Claude here. Start a new chat." }, 413);
  const body = withPromptCache(plain);
  const input = textTokens(JSON.stringify(plain));
  const hold = await holdSpend(env, opts.ctx, "claude", claudeMax(model, input, plain.max_tokens), warnOwner(env));
  if (!hold.ok) return spendDenied(hold);
  let upstream;
  const ac = new AbortController(), to = setTimeout(() => ac.abort(), 30000);
  try {
    upstream = await fetch(PROVIDERS.anthropic.url(), {
      method: "POST", signal: ac.signal, body: JSON.stringify(body),
      headers: { "Content-Type": "application/json", "x-api-key": env.ANTHROPIC_KEY, "anthropic-version": env.ANTHROPIC_VERSION || "2023-06-01" },
    });
  } catch (_) {
    await hold.settle(ac.signal.aborted ? claudeMax(model, input, 0) : 0); // the input may be billed all the same
    return json({ error: ac.signal.aborted ? "Claude did not answer in time." : "Could not reach Claude." }, 504);
  }
  finally { clearTimeout(to); }
  if (!upstream.ok || !upstream.body) {
    await hold.settle(0);
    const st = upstream.status;
    const msg = st === 429 ? "Claude is busy or out of credits. Try again later." : st === 529 ? "Claude is overloaded. Try again shortly." : st === 401 || st === 403 ? "Claude is temporarily unavailable." : "Claude request failed (" + st + ").";
    return json({ error: msg }, st === 401 || st === 403 ? 503 : st >= 400 && st < 600 ? st : 502);
  }
  const onEnd = (u, chars) => hold.settle(u.input_tokens == null ? claudeMax(model, input, Math.ceil(chars / 3))
    : claudeCost(model, { ...u, output_tokens: Math.max(u.output_tokens || 0, u.done ? 0 : Math.ceil(chars / 3)) }));
  return claudeStream(upstream, { ...opts, onEnd });
}

// Flagship Darknode: self-hosted GPU model while DARKNODE_URL is set; the moment
// it's unreachable (GPU run finished/off) fall back to Gemini with the persona
// and web-search grounding.
async function handleDarknode(cfg, env, model, messages, opts) {
  const msgs = applyPersona(messages, DARKNODE_PERSONA);
  if (env.DARKNODE_URL) {
    try {
      const { upstream, isGemini } = await callUpstream(cfg, env, model, msgs, env.DARKNODE_KEY);
      if (upstream.ok && upstream.body) return streamBack(upstream, isGemini, opts);
    } catch (_) { /* fall through to Gemini */ }
  }
  if (opts.noGemini) return regionDenied();
  const gKey = env.GEMINI_KEY || env.GEMINI_KEY_2;
  if (!gKey) { console.warn("darknode: GPU offline and no GEMINI_KEY fallback"); return json({ error: "This model is not available right now. Pick another model." }, 503); }
  const gModel = env.GEMINI_FALLBACK_MODEL || GEMINI_FALLBACKS[0];
  return geminiChat(env, gModel, msgs, gKey, opts, "darknode/gemini");
}

// ---- Smart mode for the DI tab (/api/smart) --------------------------------
// The site's own key (SMART_KEY secret, falling back to GEMINI_KEY) stays here on
// the server and never reaches the browser. The planner prompt is fixed server
// side, so this route only ever plans DI requests or writes an answer/code; it
// is not a general-purpose proxy. Non-streaming JSON: { steps, answer }.
const SMART_SYS = `You are Smart mode, the language front-end of DI, a deterministic computation engine on the Darknode website. Refer to yourself as "Smart mode".

The engine can: evaluate arithmetic and math expressions (variables, functions, factorial, percentages); convert units; convert number bases and roman numerals; convert colors; solve linear and quadratic equations; do number theory (prime test, gcd/lcm, factorize, nth prime, nth fibonacci); compute statistics over a list; transform text (case, slug, counts, extract emails/urls/numbers, reverse, palindromes); build and test regular expressions; run JSON path queries; do date math; encode/hash (base64, hex, url, rot13, morse, md5, sha1, sha256); spell-check text; look up country capitals, chemical elements and physical constants; truth tables, set operations, matrices, sequences and combinatorics; geometry and interest formulas.

Understand the user's request however it is phrased or misspelled, using the earlier conversation for context. Reply with STRICT JSON and nothing else:
{"steps": [<engine command strings>], "answer": <string or null>}

Rules:
- CODE: whenever the user asks for code of any kind (a function, class, script, program, app, game, website, query, config, a fix, a refactor, a code review or an explanation of code), put the COMPLETE, correct, runnable code in "answer" as markdown: one or two short sentences, then fenced code blocks with a language tag (e.g. \`\`\`python). No placeholders, no "TODO", no "rest of the code here": write all of it. Use the language the user asked for (default: Python). Set "steps" to [].
- COMPUTATION: put every part the engine can compute into "steps", one short normalized command each (e.g. "convert 5 km to miles", "solve x^2 - 5x + 6 = 0", "reverse: hello world", "capital of japan"). A later step may say "it" for the previous result (e.g. ["15% of 240", "multiply it by 3", "is it prime"]). For a math word problem a step is ONLY the arithmetic ("45+62+58").
- EVERYTHING ELSE (explanations, advice, writing, general knowledge): answer it in "answer", concise, correct and friendly, in markdown. If everything is covered by steps, "answer" is null.
- Output JSON only: no code fences around the JSON, no extra prose.

` + DEFENCE_POLICY;

const regionDenied = () => json({ error: REGION_MESSAGE, code: "region" }, 451);

async function handleSmart(request, env, ip = "", ctx) {
  if (geminiBlocked(request)) return regionDenied();
  // Try the dedicated Smart key first, then the shared Gemini key, so one valid
  // Google key keeps Smart mode working even when SMART_KEY is stale or unset.
  const keys = [...new Set([env.SMART_KEY, env.GEMINI_KEY, env.GEMINI_KEY_2].filter(Boolean))];
  if (!keys.length) return json({ error: "Smart mode is not configured on the server." }, 503);
  let body;
  // Cap the body before parsing (input is sliced to 6 KB + up to 6 history turns);
  // 256 KB is ample and matches the monitor route, so an unbounded parse can't run.
  const smartTxt = await readCapped(request, 262144);
  if (smartTxt === null) return json({ error: "Request body too large." }, 413);
  try { body = JSON.parse(smartTxt || "{}"); } catch (_) { return json({ error: "Invalid JSON body" }, 400); }
  const input = String((body && body.input) || "").slice(0, 6000).trim();
  if (!input) return json({ error: "Empty request" }, 400);
  const contents = [];
  for (const h of (Array.isArray(body.history) ? body.history : []).slice(-6)) {
    if (!h || !h.q) continue;
    contents.push({ role: "user", parts: [{ text: String(h.q).slice(0, 2000) }] });
    contents.push({ role: "model", parts: [{ text: String(h.a || "(answered)").slice(0, 600) }] });
  }
  contents.push({ role: "user", parts: [{ text: input }] });
  // Smart mode runs on the owner's Google key like chat, so it shares the daily message
  // allowance (quota.js): per account when signed in, else per IP. Failures are refunded.
  const who = await authenticate(request, env);
  if (who.status === 403) return json({ error: who.error }, 403);
  const asker = aiCaller(who.principal);
  const quota = await chargeQuota(env, asker, ip, "messages", asker.kind === "user" ? await userTier(env.FIREBASE_PROJECT_ID, asker) : "free");
  if (quota && !quota.ok) return withHeaders(json({ error: quotaMessage("messages", quota), code: "quota" }, 429), { "Retry-After": String(quota.resetIn) });
  const tokens = textTokens(SMART_SYS + JSON.stringify(contents)) + 200;
  const hold = await holdSpend(env, ctx, "gemini", geminiMax(tokens, GEMINI_MAX_TOKENS), warnOwner(env));
  const meter = { cost: 0, input: tokens };
  let res;
  if (!hold.ok) res = spendDenied(hold);
  else try { res = await smartAsk(env, keys, contents, meter); } finally { await hold.settle(meter.cost); }
  if (quota && res.status >= 400) await refundQuota(env, asker, ip, "messages");
  return res;
}

// A finished Gemini event stream: every text part in order, and the final usage count.
function readGemini(sse) {
  let usage = null;
  const parts = sse.split("\n").filter((l) => l.startsWith("data:")).flatMap((l) => {
    const j = JSON.parse(l.slice(5)), c = (j.candidates || [])[0];
    if (j.usageMetadata) usage = j.usageMetadata;
    return (c && c.content && c.content.parts) || [];
  });
  return { parts, usage };
}

async function smartAsk(env, keys, contents, meter) {
  const req = (model) => ({ systemInstruction: { parts: [{ text: SMART_SYS + "\n\n" + modelNote("gemini", model, "Smart mode, part of Darknode") }] }, contents, generationConfig: { temperature: 0.2, responseMimeType: "application/json", maxOutputTokens: GEMINI_MAX_TOKENS } });
  // Primary model, then fallbacks when one is overloaded, missing or unreachable.
  // Overload (503) and quota (429) are per model, so move down the chain on either.
  const models = [...new Set([env.SMART_MODEL || "gemini-3.6-flash",
    env.SMART_FALLBACK_MODEL || "gemini-flash-lite-latest", "gemini-3.1-flash-lite", "gemini-flash-latest"])];
  let r = null, last = null, answered = "";
  // Walk keys x models: a per-model fault (404 retired / 429 quota / 503 overload)
  // moves to the next model; a bad key (401/403) moves to the next key; a 400 is a
  // request fault no retry can fix, so stop.
  outer:
  for (const key of keys) {
    for (const model of models) {
      // A hung model sends no headers at all, so wait for those only: a long answer is not
      // cut off. Without a limit one request took over two minutes. Longer than chat's wait
      // because the model thinks first here, so the skip list is separate from chat's.
      if ((STALLED.get("smart:" + model) || 0) > Date.now()) continue;
      const ac = new AbortController(), to = setTimeout(() => ac.abort(), 20000);
      try { r = await fetch(`${GEMINI_BASE}/${encodeURIComponent(model)}:streamGenerateContent?alt=sse`, { signal: ac.signal, method: "POST", headers: { "Content-Type": "application/json", "x-goog-api-key": key }, body: JSON.stringify(req(model)) }); }
      catch (_) {
        r = null;
        if (ac.signal.aborted) { STALLED.set("smart:" + model, Date.now() + STALL_SKIP_MS); meter.cost += geminiCost(model, { promptTokenCount: meter.input }); }
        continue;
      }
      finally { clearTimeout(to); }
      last = r; answered = model;
      if (r.ok || r.status === 400) break outer;
      if (r.status === 401 || r.status === 403) break;
    }
  }
  r = r || last;
  if (!r) return json({ error: "Smart mode could not be reached. Try again in a moment." }, 502);
  if (r.status === 429) return json({ error: "Smart mode is busy right now. Wait a few seconds and try again." }, 429);
  if (!r.ok) return json({ error: "Smart mode had a problem (" + r.status + "). Try again, or turn Smart mode off." }, 502);
  // Until the real count is read, assume the full price of an answer.
  const before = meter.cost;
  meter.cost += geminiCost(answered, { promptTokenCount: meter.input, candidatesTokenCount: GEMINI_MAX_TOKENS });
  let parts; try { const g = readGemini(await r.text()); parts = g.parts; if (g.usage) meter.cost = before + geminiCost(answered, g.usage); } catch (_) { return json({ error: "Smart mode returned an unreadable response." }, 502); }
  const text = parts.filter((p) => !p.thought).map((p) => p.text || "").join("").trim();
  if (!text) return json({ error: "Smart mode returned an empty response. Try rephrasing." }, 502);
  let parsed = null;
  try { parsed = JSON.parse(text.replace(/^```(?:json)?/i, "").replace(/```$/, "").trim()); } catch (_) {}
  if (!parsed || typeof parsed !== "object") return json({ steps: [], answer: text });
  const steps = Array.isArray(parsed.steps) ? parsed.steps.filter((x) => typeof x === "string" && x.trim()).map((x) => x.trim()).slice(0, 12) : [];
  return json({ steps, answer: typeof parsed.answer === "string" && parsed.answer.trim() ? parsed.answer : null });
}

export const WINBACK_CRON = "0 15 * * *";
export const MONTHLY_CRON = "0 14 1 * *";
export const UPGRADE_CRON = "*/15 * * * *";
export const cronJob = (cron) => (cron === WINBACK_CRON ? { name: "winback", run: runWinBack } : cron === MONTHLY_CRON ? { name: "monthly", run: runMonthly } : cron === UPGRADE_CRON ? { name: "upgrades", run: runUpgradeAlert } : { name: "digest", run: runDigest });

export default {
  // A handler that throws (e.g. a JSON body of `null` on /api/intel) must not become
  // Cloudflare's HTML 1101 page with no CORS headers: answer JSON 500, no stack.
  // Every response carries x-request-id so a client report can be matched to logs.
  async fetch(request, env, ctx) {
    const rid = requestId(request);
    let res;
    try { res = await route(request, env, rid, ctx); } catch (_) { res = json({ error: "Internal error." }, 500); }
    return withHeaders(res, { "x-request-id": rid });
  },
  // Crons in wrangler.toml, production only: the Monday digest (DIGEST_CRON), the daily
  // one-time reminder (WINBACK_CRON), the monthly summary on the 1st (MONTHLY_CRON) and,
  // every 15 minutes, new upgrade requests to the owner (UPGRADE_CRON).
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runJob(cronJob(event.cron), env));
  },
};

// GET /api/v1/health — liveness for uptime checks. Reports which bindings exist,
// never which secrets are set.
function handleHealth(env) {
  return json({
    ok: true, service: "darknode-proxy", api: "v1", time: new Date().toISOString(),
    uptimeSec: Math.floor((Date.now() - STARTED) / 1000),
    bindings: { vault: !!env.VAULT, graph: !!env.GRAPH, monitor: !!env.MONITOR, ingest: !!env.INGEST, rate: !!env.RATE },
  });
}

// POST /api/v1/client-errors — the app reports uncaught errors here; they land in
// the Worker log (wrangler tail / Logpush) tagged with the request id. Fields are
// clipped and nothing is echoed back.
async function handleClientError(request, rid) {
  const raw = await readCapped(request, 8 * 1024);
  if (raw === null) return json({ error: "Request too large." }, 413);
  let b;
  try { b = JSON.parse(raw); } catch (_) { return json({ error: "Invalid JSON body" }, 400); }
  if (!b || typeof b !== "object") return json({ error: "Invalid JSON body" }, 400);
  const clip = (v, n) => (typeof v === "string" ? v.slice(0, n) : typeof v === "number" && isFinite(v) ? v : undefined);
  console.error(JSON.stringify({
    type: "client-error", rid, message: clip(b.message, 500), source: clip(b.source, 300), line: clip(b.line, 10), col: clip(b.col, 10),
    stack: clip(b.stack, 2000), page: clip(b.page, 300), release: clip(b.release, 40), ua: clip(request.headers.get("user-agent"), 200),
  }));
  return new Response(null, { status: 204, headers: CORS });
}

// Set on the first request: Workers return 0 from Date.now() at module load.
let STARTED = 0;

async function route(request, env, rid, ctx) {
    if (!STARTED) STARTED = Date.now();
    if (request.method === "OPTIONS") return new Response(null, { headers: CORS });
    // Reject disallowed browser origins before anything else, so a hostile page
    // cannot ride a visitor's browser to spend the server-side keys.
    // The one exception: the alert-email stop page posts back to itself from this Worker's own
    // origin. That route spends nothing and acts only with a signed token (monitor.js handleWatchStop).
    const origin = request.headers.get("Origin");
    const { pathname } = new URL(request.url);
    if (!originAllowed(origin) && pathname !== STOP_PATH && pathname !== WINBACK_STOP_PATH) return json({ error: "Origin not allowed" }, 403);
    const ip = ipBucket(request.headers.get("cf-connecting-ip"));
    const limited = (wait) => withHeaders(json({ error: "Rate limit exceeded — slow down and retry shortly." }, 429), { "Retry-After": String(wait) });
    // The route table (auth.js) declares what each path needs; enforce it here.
    const hit = matchRoute(pathname, request.method);
    if (hit.status === 404) return json({ error: "Not found" }, 404);
    if (hit.status === 405) return withHeaders(json({ error: hit.allow.join(" or ") + " only" }, 405), { Allow: hit.allow.join(", ") });
    const { route: r, rest } = hit;
    if (!r.nexus && presentedNexusKey(request)) return json({ error: ONLY_NEXUS.error }, ONLY_NEXUS.status);
    let wait = r.auth === "none" ? 0 : ipCeiling(ip);
    if (wait) return limited(wait);
    let principal = { kind: "anonymous" };
    if (r.auth !== "none") {
      const a = await authenticate(request, env, { nexus: r.nexus && ((key) => checkNexusKey(env, key, ip)) });
      if (a.error) return json({ error: a.error }, a.status);
      principal = a.principal;
      const deny = authorize(r, principal);
      if (deny) return json({ error: deny.error }, deny.status);
      attachPrincipal(request, principal);
    }
    wait = await rateCheck(env, principal, ip);
    if (wait) return limited(wait);
    switch (r.id) {
      case "health": return handleHealth(env);
      case "client-errors": return handleClientError(request, rid);
      case "fetch": return handleFetch(request, env);
      case "smart": return handleSmart(request, env, ip, ctx);
      case "intel": return handleIntel(request, json);
      case "vault": return handleVault(request, env, rest, json);
      case "graph": return handleGraph(request, env, rest, json);
      case "monitor": return handleMonitor(request, env, rest, json);
      case "keys": return handleKeys(request, env, rest, json);
      case "digest-unsub": return handleUnsubscribe(request, env);
      case "summary-unsub": return handleSummaryUnsubscribe(request, env);
      case "watch-stop": return handleWatchStop(request, env);
      case "winback-stop": return handleWinBackStop(request, env);
      case "digest": return handleDigest(request, env, rest, json, principal);
      case "summary": return handleSummary(request, env, rest, json, principal);
      case "admin-users": return handleAdminUsers(env, json);
      case "admin-winback": return handleAdminWinBack(request, env, json, principal);
      case "usage": return handleUsage(request, env, json, principal);
      case "ownership": return handleOwnership(request, env, rest, json, principal);
      case "account-delete": return handleAccountDelete(request, env, json, principal);
      case "account-verify-email": return handleVerifyEmail(request, env, json, principal);
      case "account-reset-password": return handleResetPassword(request, env, json, ip, ctx);
      case "account-cli-code": return handleCliCode(request, env, json, principal);
      case "account-cli-login": return handleCliLogin(request, env, json, ip);
      case "account-nexus-computers": return handleNexusComputers(request, env, json, principal);
      case "account-cli-plan": return handleCliPlan(json, principal);
      case "account-export": return handleAccountExport(request, env, json, principal);
      case "admin-deletions": return handleAdminDeletions(request, env, json);
      case "ingest": return handleIngest(request, env, rest, json, "ingest");
      case "findings": return handleIngest(request, env, rest, json, "findings");
    }
    // r.id === "chat" (POST only, enforced by the table)
    let body;
    try {
      const raw = await readCapped(request, 1024 * 1024);
      if (raw === null) return json({ error: "Request too large." }, 413); // parity with the other routes' body caps
      body = JSON.parse(raw);
    } catch (_) { return json({ error: "Invalid JSON body" }, 400); }
    let { provider, model, messages } = body || {};
    if (provider === "anthropic" && CLAUDE_RENAMED.has(model)) model = CLAUDE_RENAMED.get(model);
    if (provider === "gemini" && GEMINI_RENAMED.has(model)) model = GEMINI_RENAMED.get(model);
    if (!provider || !model || !messages) return json({ error: "Missing provider, model, or messages" }, 400);
    // The flagship is included: it falls back to Gemini.
    if (provider === "gemini" || provider === "darknode") messages = agreedOnly(messages);

    const cfg = Object.prototype.hasOwnProperty.call(PROVIDERS, provider) ? PROVIDERS[provider] : null;
    if (!cfg) return json({ error: "Unknown provider: " + String(provider).slice(0, 40) }, 400);

    // Before anything is counted or read. The flagship may run on its own server (DARKNODE_URL);
    // then only its Gemini fallback is refused, in handleDarknode.
    const noGemini = geminiBlocked(request);
    if (noGemini && (provider === "gemini" || (provider === "darknode" && !env.DARKNODE_URL))) return regionDenied();

    // Daily message limits (quota.js). The chat route needs no sign-in, so the token is
    // optional here: signed-in callers are counted per account and plan, everyone else
    // per IP. A bad or expired token counts as not signed in; a suspended account is refused.
    const who = await authenticate(request, env);
    if (who.status === 403) return json({ error: who.error }, 403);
    const chatter = aiCaller(who.principal);
    const chatTier = chatter.kind === "user" ? await userTier(env.FIREBASE_PROJECT_ID, chatter) : "free";

    // Refuse what can be refused before anything is counted: an unknown model or a
    // model above the caller's plan must not use up a daily message.
    if (provider === "anthropic") {
      const denied = await claudeGate(env, model, chatter, chatTier);
      if (denied) return denied;
    } else if (provider === "gemini") {
      const need = GEMINI_MODELS.get(model);
      if (!need) return json({ error: "Unknown model: " + String(model).slice(0, 60) + ". Pick another model." }, 400);
      if (need !== "free") {
        if (chatter.unverified) return json({ error: "Verify your email to use this model.", code: "verify_email" }, 403);
        if (chatter.kind !== "user") return json({ error: "Sign in to use this model.", code: "plan_required" }, 401);
        const planMsg = planDenied(need, chatTier);
        if (planMsg) return json({ error: planMsg, code: "plan_required" }, 403);
      }
    }
    const quota = await chargeQuota(env, chatter, ip, "messages", chatTier);
    if (quota && !quota.ok) return withHeaders(json({ error: quotaMessage("messages", quota), code: "quota" }, 429), { "Retry-After": String(quota.resetIn) });
    const charged = quota ? ["messages"] : [];
    if (provider === "anthropic") {
      const cq = await chargeQuota(env, chatter, ip, "claude", chatTier);
      if (cq && !cq.ok) {
        await refundQuota(env, chatter, ip, "messages");
        return withHeaders(json({ error: quotaMessage("claude", cq), code: "quota" }, 429), { "Retry-After": String(cq.resetIn) });
      }
      if (cq) charged.push("claude");
    }
    // A request that fails before any answer streams back costs the caller nothing.
    const settle = async (res) => {
      if (res.status >= 400) for (const k of charged) await refundQuota(env, chatter, ip, k);
      return res;
    };

    // Citations default ON (website); the desktop app sends cite:false.
    const cite = !(body && body.cite === false);

    try {
      // Live web access for every provider: fetch any URLs in the last user
      // message, then tell the model whether to cite what it used.
      let msgs = messages, fetchedSources = [];
      try { const e = await enrichWithWeb(messages); msgs = e.messages; fetchedSources = e.sources; } catch (_) { msgs = messages; }
      msgs = withDefencePolicy(applyCiteDirective(msgs, cite));
      const opts = { cite, fetchedSources, ctx, noGemini };

      if (provider === "darknode") return await settle(await handleDarknode(cfg, env, model, msgs, opts));
      if (provider === "anthropic") return await settle(await handleClaude(env, model, msgs, opts));
      // Gemini chat falls back to SMART_KEY the same way /api/smart does, so one valid
      // Google key powers both routes and the two secrets never have to stay in sync.
      const key = env[cfg.envKey] || (provider === "gemini" ? env.SMART_KEY || env.GEMINI_KEY_2 : undefined);
      if (!key && !cfg.optionalKey) { console.warn("chat: no server key for " + provider); return settle(json({ error: "This model is not available right now. Pick another model." }, 503)); }
      // Google Search grounding roughly doubles time-to-first-token, so turn it on
      // only when the question actually looks time-sensitive (see geminiSearchOn):
      // fast for the common case, grounded when recency matters. GEMINI_SEARCH="1"
      // forces it on, "0" off.
      if (provider === "gemini") return await settle(await geminiChat(env, model, msgs, key, opts, "chat/gemini"));
      const { upstream, isGemini } = await callUpstream(cfg, env, model, msgs, key, {});
      if (!upstream.ok) return settle(await upstreamError(upstream, "chat/" + provider));
      if (!upstream.body) return settle(json({ error: "The AI model didn't answer. Try again in a moment." }, 502));
      return streamBack(upstream, isGemini, opts);
    } catch (e) {
      console.warn("chat: " + ((e && e.message) || e));
      return settle(json({ error: "Something went wrong on our side. Try again in a moment." }, 500));
    }
}
