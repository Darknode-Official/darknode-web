// Proof of ownership for the Deck tools that send many requests to a target (API Fuzzer, the
// wordlist half of Subdomain Enum). A box the user ticks is not proof, so there is none: the
// user publishes a token where only the owner can, and the Worker looks for it.
//
//   DNS   TXT record  _darknode-verify.<domain>  (or on <domain> itself)  =  darknode-verify=<token>
//         covers the domain and every subdomain.
//   File  https://<host>/.well-known/darknode-verify.txt  containing  darknode-verify=<token>
//         covers that exact host only.
//
// The same rules as darknode-cli and darknode-app (lib/ownership.js there). The website has one
// difference: "this machine" is the user's own computer, reached from their browser, so only
// loopback names and addresses need no proof. Other private addresses cannot be proven, so
// they are refused, and so is every other IP address: a domain pointing at an address does not
// prove you own the address. A proof is looked at again after 30 days, so a domain that changes
// hands drops out.
//
// Storage: Firestore ownership/{uid} = { verified: { domain: { method, at } } }, written only by
// this Worker with the service account (no rules match it, so clients can neither read nor write
// it). Only proven domains are stored, at most MAX_DOMAINS. The token a user publishes is an HMAC
// of their uid and the domain (OWNERSHIP_SECRET, else the digest secret), so it is never stored.
// Account deletion removes the document and the export includes it (account-delete.js KEYED_BY_UID).
//
//   GET  /api/ownership/list                 -> { domains: [{ domain, method, at, current }] }
//   POST /api/ownership/token  { domain }    -> { ok, domain, token, value, dns, file }
//   POST /api/ownership/verify { domain }    -> { ok, domain, method } | { ok:false, reason, howTo }
//   POST /api/ownership/check  { target }    -> { allow, scope, domain, reason, howTo }
//   POST /api/ownership/remove { domain }    -> { ok }
import { googleToken, unsubSecret } from "./digest.js";
import { hostAllowed } from "./net-guard.js";
import { readCapped } from "./body-cap.js";
import { listScans } from "./scan-log.js";

export const PREFIX = "darknode-verify=";
export const WELL_KNOWN = "/.well-known/darknode-verify.txt";
export const VALID_DAYS = 30;
export const MAX_DOMAINS = 50;
const DAY = 86400000;

// ---- pure ------------------------------------------------------------------------------------

// Reduce a raw argument (url, host:port, user@host, [v6]:port) to a bare lower-case host.
export function hostOf(raw) {
  let s = String(raw || "").trim();
  if (!s) return "";
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  s = s.replace(/[/\\?#].*$/, ""); // URL() treats "\" as "/": http://evil.com\@127.0.0.1 is evil.com
  s = s.replace(/^[^@]*@/, "");
  if (s[0] === "[") { const m = s.match(/^\[([^\]]+)\]/); return (m ? m[1] : s).toLowerCase(); }
  if ((s.match(/:/g) || []).length === 1) s = s.replace(/:\d*$/, "");
  return s.toLowerCase().replace(/\.$/, "");
}
// Dotted IPv4 only. Leading zeros are rejected: browsers and resolvers read 017 as octal, so
// "017.0.0.1" is not 17.0.0.1 and must not match a verified address.
const v4 = (h) => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h); return m && m.slice(1).every((x) => +x <= 255 && !/^0\d/.test(x)) ? m.slice(1).map(Number) : null; };
const dottedDigits = (h) => /^[\d.]+$/.test(h) || /^0x/i.test(h);
function v4Inside(h) {
  const m = /^(?:::ffff:|64:ff9b::|::)(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/i.exec(h);
  if (!m) return null;
  if (m[1]) return m[1];
  const a = parseInt(m[2], 16), b = parseInt(m[3], 16);
  return [a >> 8, a & 255, b >> 8, b & 255].join(".");
}
const isIp = (h) => !!v4(h) || h.includes(":");
export const isDomain = (h) => /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(h);

// The user's own computer, as their browser reaches it: loopback only.
export function isLoopback(raw) {
  let h = hostOf(raw);
  if (!h) return false;
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  h = v4Inside(h) || h;
  if (h === "::1") return true;
  const p = v4(h);
  return !!p && p[0] === 127;
}

// TXT answers from DNS-over-HTTPS JSON: each record is one or more quoted strings to join.
export function txtStrings(answer) {
  return (answer || []).filter((a) => a && a.type === 16).map((a) => {
    const parts = String(a.data || "").match(/"((?:[^"\\]|\\.)*)"/g);
    return parts ? parts.map((p) => p.slice(1, -1).replace(/\\(.)/g, "$1")).join("") : String(a.data || "");
  });
}

const empty = () => ({ verified: {} });

// The checker. I/O is injected: store { load, save } (async), tokenOf(domain) -> string (derived,
// never stored), resolveTxt(name) -> [string], fetchText(url) -> { status, body }.
// Only proven domains are stored, so looking up a token costs nothing and fills nothing.
export function createOwnership({ store, tokenOf, resolveTxt, fetchText, now = () => Date.now() }) {
  const fresh = (rec) => rec && now() - rec.at < VALID_DAYS * DAY;

  async function tokenFor(domainRaw) {
    const domain = hostOf(domainRaw);
    if (!isDomain(domain)) return { ok: false, error: "Enter a domain name, such as example.com." };
    const token = await tokenOf(domain);
    const value = PREFIX + token;
    return { ok: true, domain, token, value,
      dns: { type: "TXT", name: "_darknode-verify." + domain, value },
      file: { url: "https://" + domain + WELL_KNOWN, content: value } };
  }

  async function verify(domainRaw) {
    const t = await tokenFor(domainRaw);
    if (!t.ok) return { ok: false, reason: t.error };
    const tried = [];
    for (const name of [t.dns.name, t.domain]) {
      let recs = [];
      try { recs = await resolveTxt(name); } catch (_) {}
      if (recs.some((r) => String(r).trim() === t.value)) return save(t, "dns");
      tried.push("no matching TXT record on " + name);
    }
    let r = null;
    try { r = await fetchText(t.file.url); } catch (_) {}
    if (r && r.status === 200 && String(r.body || "").split(/\r?\n/).some((l) => l.trim() === t.value)) return save(t, "file");
    tried.push(t.file.url + (r && r.status ? " answered " + r.status + (r.status === 200 ? " without the token" : "") : " could not be read"));
    return { ok: false, domain: t.domain, reason: "No proof found: " + tried.join("; ") + ".", howTo: t };
  }
  async function save(t, method) {
    const d = await store.load();
    if (!d.verified[t.domain] && Object.keys(d.verified).length >= MAX_DOMAINS)
      return { ok: false, domain: t.domain, reason: "You can keep up to " + MAX_DOMAINS + " verified domains. Remove one you no longer use under Settings, Data, then check again." };
    d.verified[t.domain] = { method, at: now() };
    await store.save(d);
    return { ok: true, domain: t.domain, method };
  }

  // Every proof that covers the host, closest first: DNS proof on the host or any parent, file
  // proof on the host exactly. All are considered, so an expired proof on the host does not hide
  // a current one on its parent domain.
  function covering(host, d) {
    const labels = host.split("."), out = [];
    for (let i = 0; i < labels.length - 1; i++) {
      const dom = labels.slice(i).join("."), rec = d.verified[dom];
      if (rec && (rec.method === "dns" || i === 0)) out.push({ domain: dom, rec });
    }
    return out;
  }

  async function check(target) {
    const raw = String(target || "").trim();
    if (/\/\d{1,3}\s*$/.test(raw) && !/^[a-z]+:\/\//i.test(raw)) return { allow: false, reason: "Ranges cannot be proven owned. Check one verified host at a time." };
    const host = hostOf(raw);
    if (!host) return { allow: false, reason: "No target given." };
    if (isLoopback(host)) return { allow: true, scope: "this-machine" };
    // An IP address is never unlocked by a domain: a domain pointing at an address does not
    // prove you own the address (shared hosting, CDNs, a record anyone can point anywhere).
    if (isIp(host) || dottedDigits(host)) return { allow: false, reason: host + " is an IP address. Ownership is proven for domain names only, so use the verified domain name instead." };
    if (!isDomain(host)) return { allow: false, reason: "\"" + host + "\" is not a public domain name, so its ownership cannot be proven." };
    const d = await store.load();
    const cov = covering(host, d);
    const cur = cov.find((c) => fresh(c.rec));
    if (cur) return { allow: true, scope: "verified", domain: cur.domain };
    for (const c of cov) { const again = await verify(c.domain); if (again.ok) return { allow: true, scope: "verified", domain: c.domain }; }
    const howTo = await tokenFor(host);
    return { allow: false, reason: "You have not proven that you own " + host + ".", howTo: howTo.ok ? howTo : undefined };
  }

  async function list() {
    const d = await store.load();
    return Object.keys(d.verified).sort().map((dom) => ({ domain: dom, method: d.verified[dom].method, at: d.verified[dom].at, current: !!fresh(d.verified[dom]) }));
  }
  async function remove(domainRaw) {
    const dom = hostOf(domainRaw), d = await store.load();
    const had = !!d.verified[dom];
    delete d.verified[dom];
    if (had) await store.save(d);
    return { ok: had };
  }
  return { tokenFor, verify, check, list, remove };
}

// ownedBy(env, uid) -> async (host) => boolean: has this user proven they own the host? Used by
// the website monitor before its /.git and /.env probes. Not configured, no uid: always false.
export function ownedBy(env, uid, doFetch = fetch) {
  const secret = env && (env.OWNERSHIP_SECRET || unsubSecret(env));
  if (!env || !env.FIREBASE_SA || !secret || !uid || typeof uid !== "string") return async () => false;
  const own = createOwnership({ store: firestoreStore(env, uid, doFetch), tokenOf: hmacTokenOf(uid, secret), resolveTxt: resolveTxtDoh(doFetch), fetchText: fetchProofFile(doFetch) });
  return async (host) => { try { const r = await own.check(host); return !!(r.allow && r.scope === "verified"); } catch (_) { return false; } };
}

// The token for a domain: an HMAC of the user id and the domain under a server secret, so it is
// the same every time, differs per user, and is never stored.
export function hmacTokenOf(uid, secret) {
  const enc = new TextEncoder();
  let key = null;
  return async (domain) => {
    if (!key) key = await crypto.subtle.importKey("raw", await crypto.subtle.digest("SHA-256", enc.encode("ownership-token:" + secret)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(uid + "\n" + domain)));
    return Array.from(mac.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
  };
}

// ---- Firestore + network I/O -----------------------------------------------------------------

export const toFields = (d) => ({
  verified: { mapValue: { fields: Object.fromEntries(Object.entries(d.verified).map(([k, v]) => [k, { mapValue: { fields: { method: { stringValue: v.method }, at: { integerValue: String(v.at) } } } }])) } },
});
// Older documents also carried a tokens map; it is ignored and dropped on the next save.
export function fromFields(f) {
  const d = empty();
  for (const [k, v] of Object.entries((f && f.verified && f.verified.mapValue && f.verified.mapValue.fields) || {})) {
    const x = (v.mapValue && v.mapValue.fields) || {};
    if (x.method && x.at) d.verified[k] = { method: x.method.stringValue, at: Number(x.at.integerValue) };
  }
  return d;
}
export function firestoreStore(env, uid, doFetch = fetch) {
  const url = "https://firestore.googleapis.com/v1/projects/" + env.FIREBASE_PROJECT_ID + "/databases/(default)/documents/ownership/" + encodeURIComponent(uid);
  return {
    async load() {
      const r = await doFetch(url, { headers: { Authorization: "Bearer " + (await googleToken(env)) } });
      if (r.status === 404) return empty();
      if (!r.ok) throw new Error("Could not read your verified domains (HTTP " + r.status + ").");
      return fromFields((await r.json()).fields);
    },
    async save(d) {
      const r = await doFetch(url, { method: "PATCH", headers: { Authorization: "Bearer " + (await googleToken(env)), "Content-Type": "application/json" }, body: JSON.stringify({ fields: toFields(d) }) });
      if (!r.ok) throw new Error("Could not save your verified domains (HTTP " + r.status + ").");
    },
  };
}
async function doh(name, type, doFetch) {
  const r = await doFetch("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(name) + "&type=" + type, { headers: { Accept: "application/dns-json" } });
  if (!r.ok) return [];
  return (await r.json().catch(() => ({}))).Answer || [];
}
export const resolveTxtDoh = (doFetch = fetch) => async (name) => txtStrings(await doh(name, "TXT", doFetch));
// HTTPS GET of the proof file: public hosts only, no redirects, 8 s timeout, 4 KB read.
export const fetchProofFile = (doFetch = fetch) => async (url) => {
  const u = new URL(url);
  if (!hostAllowed(u)) return { status: 0, body: "" };
  const ac = new AbortController(), to = setTimeout(() => ac.abort(), 8000);
  try {
    const r = await doFetch(u.href, { redirect: "manual", signal: ac.signal, headers: { "User-Agent": "darknode-verify (+https://darknode.ai)" } });
    let body = "";
    if (r.status === 200 && r.body) {
      const reader = r.body.getReader(), dec = new TextDecoder();
      while (body.length < 4096) { const { done, value } = await reader.read(); if (done) break; body += dec.decode(value, { stream: true }); }
      try { reader.cancel(); } catch (_) {}
    }
    return { status: r.status, body: body.slice(0, 4096) };
  } catch (_) { return { status: 0, body: "" }; }
  finally { clearTimeout(to); }
};

export async function handleOwnership(request, env, rest, json, principal) {
  const uid = principal && principal.uid;
  if (!uid) return json({ error: "Sign in first." }, 401);
  if (request.method === "GET" && rest === "scanlog") return json({ entries: await listScans(env, uid) });
  const secret = env.OWNERSHIP_SECRET || unsubSecret(env);
  if (!env.FIREBASE_SA || !secret) return json({ error: "Domain verification is not configured." }, 503);
  const own = createOwnership({ store: firestoreStore(env, uid), tokenOf: hmacTokenOf(uid, secret), resolveTxt: resolveTxtDoh(), fetchText: fetchProofFile() });
  try {
    if (request.method === "GET" && rest === "list") return json({ domains: await own.list() });
    if (request.method !== "POST") return json({ error: "Not found" }, 404);
    let body = {};
    try { const raw = await readCapped(request, 4096); if (raw === null) return json({ error: "Request too large." }, 413); body = JSON.parse(raw || "{}") || {}; }
    catch (_) { return json({ error: "Invalid JSON body" }, 400); }
    if (rest === "token") { const t = await own.tokenFor(body.domain); return json(t, t.ok ? 200 : 400); }
    if (rest === "verify") return json(await own.verify(body.domain));
    if (rest === "check") return json(await own.check(body.target));
    if (rest === "remove") return json(await own.remove(body.domain));
    return json({ error: "Not found" }, 404);
  } catch (e) { return json({ error: String((e && e.message) || e).slice(0, 200) }, 502); }
}
