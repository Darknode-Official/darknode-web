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
// they are refused. A public IP counts while a verified domain points at it. A proof is looked
// at again after 30 days, so a domain that changes hands drops out.
//
// Storage: Firestore ownership/{uid} = { tokens: { domain: token }, verified: { domain: { method,
// at } } }, written only by this Worker with the service account (no rules match it, so clients
// can neither read nor write it). Account deletion removes it and the export includes it
// (account-delete.js KEYED_BY_UID).
//
//   GET  /api/ownership/list                 -> { domains: [{ domain, method, at, current }] }
//   POST /api/ownership/token  { domain }    -> { ok, domain, token, value, dns, file }
//   POST /api/ownership/verify { domain }    -> { ok, domain, method } | { ok:false, reason, howTo }
//   POST /api/ownership/check  { target }    -> { allow, scope, domain, reason, howTo }
//   POST /api/ownership/remove { domain }    -> { ok }
import { googleToken } from "./digest.js";
import { hostAllowed } from "./net-guard.js";
import { readCapped } from "./body-cap.js";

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

const empty = () => ({ tokens: {}, verified: {} });

// The checker. I/O is injected: store { load, save } (async), resolveTxt(name) -> [string],
// resolveAddrs(name) -> [ip], fetchText(url) -> { status, body }.
export function createOwnership({ store, resolveTxt, resolveAddrs, fetchText, now = () => Date.now(), random }) {
  const fresh = (rec) => rec && now() - rec.at < VALID_DAYS * DAY;

  async function tokenFor(domainRaw, d0) {
    const domain = hostOf(domainRaw);
    if (!isDomain(domain)) return { ok: false, error: "Enter a domain name, such as example.com." };
    const d = d0 || (await store.load());
    if (!d.tokens[domain]) {
      if (Object.keys(d.tokens).length >= MAX_DOMAINS) return { ok: false, error: "You can verify up to " + MAX_DOMAINS + " domains. Remove one you no longer use first." };
      d.tokens[domain] = random();
      await store.save(d);
    }
    const value = PREFIX + d.tokens[domain];
    return { ok: true, domain, token: d.tokens[domain], value,
      dns: { type: "TXT", name: "_darknode-verify." + domain, value },
      file: { url: "https://" + domain + WELL_KNOWN, content: value } };
  }

  async function verify(domainRaw) {
    const d = await store.load();
    const t = await tokenFor(domainRaw, d);
    if (!t.ok) return { ok: false, reason: t.error };
    const tried = [];
    for (const name of [t.dns.name, t.domain]) {
      let recs = [];
      try { recs = await resolveTxt(name); } catch (_) {}
      if (recs.some((r) => String(r).trim() === t.value)) return save(d, t.domain, "dns");
      tried.push("no matching TXT record on " + name);
    }
    let r = null;
    try { r = await fetchText(t.file.url); } catch (_) {}
    if (r && r.status === 200 && String(r.body || "").split(/\r?\n/).some((l) => l.trim() === t.value)) return save(d, t.domain, "file");
    tried.push(t.file.url + (r && r.status ? " answered " + r.status + (r.status === 200 ? " without the token" : "") : " could not be read"));
    return { ok: false, domain: t.domain, reason: "No proof found: " + tried.join("; ") + ".", howTo: t };
  }
  async function save(d, domain, method) {
    d.verified[domain] = { method, at: now() };
    await store.save(d);
    return { ok: true, domain, method };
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
    const d = await store.load();
    if (!isIp(host) && dottedDigits(host)) return { allow: false, reason: "\"" + host + "\" is not a standard address. Write it as four plain numbers, such as 203.0.113.7." };
    if (isIp(host)) {
      const ip = v4Inside(host) || host;
      const p = v4(ip);
      if ((p && (p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127))) || /^(fc|fd|fe80)/i.test(ip))
        return { allow: false, reason: host + " is a private address, so its ownership cannot be proven from here. Use the Darknode app or CLI on that network instead." };
      for (const dom of Object.keys(d.verified)) {
        if (!fresh(d.verified[dom])) continue;
        let addrs = [];
        try { addrs = await resolveAddrs(dom); } catch (_) {}
        if (addrs.map((a) => String(a).toLowerCase()).includes(ip)) return { allow: true, scope: "verified", domain: dom };
      }
      return { allow: false, reason: host + " is not one of your verified domains' addresses. Verify the domain that uses it, then use the domain." };
    }
    if (!isDomain(host)) return { allow: false, reason: "\"" + host + "\" is not a public domain name, so its ownership cannot be proven." };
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
    const had = !!(d.verified[dom] || d.tokens[dom]);
    delete d.verified[dom]; delete d.tokens[dom];
    await store.save(d);
    return { ok: had };
  }
  return { tokenFor: (x) => tokenFor(x), verify, check, list, remove };
}

// ---- Firestore + network I/O -----------------------------------------------------------------

export const toFields = (d) => ({
  tokens: { mapValue: { fields: Object.fromEntries(Object.entries(d.tokens).map(([k, v]) => [k, { stringValue: v }])) } },
  verified: { mapValue: { fields: Object.fromEntries(Object.entries(d.verified).map(([k, v]) => [k, { mapValue: { fields: { method: { stringValue: v.method }, at: { integerValue: String(v.at) } } } }])) } },
});
export function fromFields(f) {
  const d = empty();
  for (const [k, v] of Object.entries((f && f.tokens && f.tokens.mapValue && f.tokens.mapValue.fields) || {})) if (v.stringValue) d.tokens[k] = v.stringValue;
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
export const resolveAddrsDoh = (doFetch = fetch) => async (name) =>
  [...(await doh(name, "A", doFetch)), ...(await doh(name, "AAAA", doFetch))].filter((a) => a.type === 1 || a.type === 28).map((a) => String(a.data).toLowerCase());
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
const randomToken = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");

export async function handleOwnership(request, env, rest, json, principal) {
  const uid = principal && principal.uid;
  if (!uid) return json({ error: "Sign in first." }, 401);
  if (!env.FIREBASE_SA) return json({ error: "Domain verification is not configured." }, 503);
  const own = createOwnership({ store: firestoreStore(env, uid), resolveTxt: resolveTxtDoh(), resolveAddrs: resolveAddrsDoh(), fetchText: fetchProofFile(), random: randomToken });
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
