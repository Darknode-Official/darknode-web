// /api/fetch rules (worker/fetch-guard.js): signed out reads only passive pages; signed in reads
// pages up to a daily budget per site; sensitive paths, POST and going over the budget need
// proof of ownership. No network.
import { test, group, assert } from "../harness.mjs";
import { readFileSync } from "node:fs";
import { decideFetch, decideRedirect, redirectMethod, isProbePath, isPassive, siteOf, PAGE_BUDGET } from "../../worker/fetch-guard.js";
import worker from "../../worker/worker.js";

const U = (s) => new URL(s);
const never = async () => { throw new Error("must not be asked"); };
const decide = (url, o = {}) => decideFetch({ url: U(url), method: o.method || "GET", signedIn: !!o.signedIn, owned: o.owned || never, spend: o.spend || (async () => true) });

group("fetch-guard: classification", () => {
  test("home page, security.txt, robots.txt, MTA-STS, certificate logs and DoH are passive", () => {
    for (const u of ["https://example.com/", "https://example.com", "https://example.com/.well-known/security.txt", "https://example.com/security.txt", "https://example.com/robots.txt",
      "https://mta-sts.example.com/.well-known/mta-sts.txt", "https://crt.sh/?q=example.com&output=json", "https://api.certspotter.com/v1/issuances?domain=example.com", "https://cloudflare-dns.com/dns-query?name=example.com&type=A", "https://dns.google/resolve?name=example.com"])
      assert.equal(isPassive(U(u)), true, u);
  });
  test("other paths, query strings on a site and POST are not passive", () => {
    for (const u of ["https://example.com/login", "https://example.com/?id=1", "https://example.com/.env", "https://user:pw@example.com/"]) assert.equal(isPassive(U(u)), false, u);
    assert.equal(isPassive(U("https://example.com/"), "POST"), false);
  });
  test("probe paths are recognised, ordinary pages are not", () => {
    for (const p of ["/.git/HEAD", "/.git/config", "/.gitignore", "/.env", "/.env.local", "/app/.env", "/backup.zip", "/db.sql", "/site.tar.gz", "/wp-config.php", "/phpinfo.php", "/server-status", "/actuator/env", "/.aws/credentials", "/.DS_Store", "/%2Egit/HEAD", "/web.config", "/.ssh/id_rsa", "/credentials.json", "/secrets.yml"])
      assert.equal(isProbePath(p), true, p);
    for (const p of ["/", "/blog/changelog", "/about", "/.well-known/security.txt", "/docs/credentials-guide", "/products/backup-software", "/api/v1/users", "/static/app.js"])
      assert.equal(isProbePath(p), false, p);
  });
  test("the budget counts against the site, not each subdomain", () => {
    assert.equal(siteOf("a.b.example.com"), "example.com");
    assert.equal(siteOf("shop.example.co.uk"), "example.co.uk");
    assert.equal(siteOf("example.com"), "example.com");
  });
});

group("fetch-guard: decisions", () => {
  test("signed out: passive reads pass, anything else asks for sign-in", async () => {
    assert.equal((await decide("https://example.com/")).allow, true);
    const r = await decide("https://example.com/login");
    assert.equal(r.allow, false); assert.equal(r.status, 401); assert.equal(r.code, "signin");
    assert.equal((await decide("https://example.com/.env")).status, 401);
  });
  test("signed in: ordinary pages pass without an ownership lookup", async () => {
    assert.equal((await decide("https://example.com/login", { signedIn: true })).allow, true);
  });
  test("signed in: a probe path needs proof", async () => {
    const r = await decide("https://example.com/.git/HEAD", { signedIn: true, owned: async () => false });
    assert.equal(r.allow, false); assert.equal(r.status, 403); assert.equal(r.code, "ownership"); assert.equal(r.host, "example.com");
    assert.equal((await decide("https://example.com/.git/HEAD", { signedIn: true, owned: async (h) => h === "example.com" })).allow, true);
  });
  test("signed in: POST needs proof, even to the home page", async () => {
    assert.equal((await decide("https://example.com/", { signedIn: true, method: "POST", owned: async () => false })).code, "ownership");
    assert.equal((await decide("https://example.com/", { signedIn: true, method: "POST", owned: async () => true })).allow, true);
  });
  test("signed in: over the daily budget needs proof; an owned site carries on", async () => {
    const spent = [];
    const spend = async (site) => { spent.push(site); return false; };
    const r = await decide("https://api.example.com/x", { signedIn: true, spend, owned: async () => false });
    assert.equal(r.code, "ownership"); assert.ok(r.error.includes(String(PAGE_BUDGET)));
    assert.deepEqual(spent, ["example.com"]);
    assert.equal((await decide("https://api.example.com/x", { signedIn: true, spend, owned: async () => true })).allow, true);
  });
  test("a failing ownership lookup refuses; a failing budget counter does not block reading", async () => {
    assert.equal((await decide("https://example.com/.env", { signedIn: true, owned: async () => { throw new Error("down"); } })).allow, false);
    assert.equal((await decide("https://example.com/a", { signedIn: true, spend: async () => { throw new Error("down"); } })).allow, true);
  });
});

group("fetch-guard: redirects", () => {
  const hop = (from, to, o = {}) => decideRedirect({ from: U(from), url: U(to), method: o.method || "GET", signedIn: !!o.signedIn, owned: o.owned || never, spend: o.spend || (async () => true) });
  test("the method after a redirect: 303 becomes GET, 301/302 turn POST into GET, 307/308 keep it", () => {
    assert.equal(redirectMethod(303, "POST"), "GET"); assert.equal(redirectMethod(303, "HEAD"), "HEAD"); assert.equal(redirectMethod(303, "GET"), "GET");
    assert.equal(redirectMethod(301, "POST"), "GET"); assert.equal(redirectMethod(302, "POST"), "GET"); assert.equal(redirectMethod(302, "HEAD"), "HEAD");
    assert.equal(redirectMethod(307, "POST"), "POST"); assert.equal(redirectMethod(308, "POST"), "POST");
  });
  test("signed out: a site may move its home page to its own ordinary pages", async () => {
    assert.equal((await hop("https://example.com/", "https://example.com/en/")).allow, true);
    assert.equal((await hop("https://example.com/", "https://www.example.com/home")).allow, true);
    assert.equal((await hop("https://example.com/", "https://other.example/")).allow, true, "another site's home page is passive");
  });
  test("signed out: a redirect to a sensitive path or to another site's pages is refused", async () => {
    assert.equal((await hop("https://example.com/", "https://example.com/.git/config")).status, 401);
    assert.equal((await hop("https://evil.example/", "https://victim.example/account")).status, 401);
    assert.equal((await hop("https://evil.example/", "https://victim.example/.env")).status, 401);
  });
  test("signed in: ownership is checked again for the hop's host", async () => {
    const asked = [];
    const owned = async (h) => { asked.push(h); return h === "mine.example"; };
    const r = await hop("https://mine.example/.git/HEAD", "https://victim.example/.git/HEAD", { signedIn: true, owned });
    assert.equal(r.allow, false); assert.equal(r.code, "ownership"); assert.equal(r.host, "victim.example");
    assert.deepEqual(asked, ["victim.example"]);
    assert.equal((await hop("https://mine.example/api", "https://victim.example/api", { signedIn: true, method: "POST", owned })).code, "ownership", "a 307 POST to another site needs its proof");
    assert.equal((await hop("https://victim.example/a", "https://mine.example/.env", { signedIn: true, owned })).allow, true);
  });
  test("signed in: each hop counts against its site's daily budget", async () => {
    const spent = [];
    await hop("https://a.example/x", "https://b.example/y", { signedIn: true, spend: async (site) => { spent.push(site); return true; } });
    assert.deepEqual(spent, ["b.example"]);
  });
});

group("fetch-guard: /api/fetch route", () => {
  let ipN = 0;
  async function call(path, init = {}) {
    const realFetch = globalThis.fetch, upstream = [];
    globalThis.fetch = async (u) => { upstream.push(String(u)); return new Response("ok", { status: 200, headers: { "content-type": "text/plain" } }); };
    try {
      const headers = new Headers(init.headers || {});
      headers.set("cf-connecting-ip", "198.51.100." + (ipN++ % 250));
      const r = await worker.fetch(new Request("https://w.test" + path, { ...init, headers }), {});
      return { status: r.status, body: JSON.parse(await r.text()), upstream };
    } finally { globalThis.fetch = realFetch; }
  }
  test("signed out, a passive read goes upstream", async () => {
    const r = await call("/api/fetch?url=" + encodeURIComponent("https://example.com/.well-known/security.txt"));
    assert.equal(r.status, 200); assert.deepEqual(r.upstream, ["https://example.com/.well-known/security.txt"]);
  });
  test("signed out, a probe path is refused before any request is sent", async () => {
    const r = await call("/api/fetch?url=" + encodeURIComponent("https://example.com/.env"));
    assert.equal(r.status, 401); assert.equal(r.body.code, "signin"); assert.equal(r.upstream.length, 0);
  });
  test("signed out, a POST body asking for another method is refused", async () => {
    const r = await call("/api/fetch", { method: "POST", body: JSON.stringify({ url: "https://example.com/", method: "POST" }) });
    assert.equal(r.status, 401); assert.equal(r.upstream.length, 0);
  });
  test("non-http schemes are refused", async () => {
    const r = await call("/api/fetch?url=" + encodeURIComponent("ftp://example.com/"));
    assert.equal(r.status, 400); assert.equal(r.upstream.length, 0);
  });
});

group("fetch-guard: /api/fetch follows redirects only through the rules", () => {
  let ipN = 0;
  async function call(target, routes) {
    const realFetch = globalThis.fetch, upstream = [];
    globalThis.fetch = async (u, init) => {
      upstream.push((init && init.method || "GET") + " " + String(u));
      const r = routes[String(u)];
      if (r && r.location) return new Response("", { status: r.status || 302, headers: { location: r.location } });
      return new Response("ok", { status: 200, headers: { "content-type": "text/plain" } });
    };
    try {
      const req = new Request("https://w.test/api/fetch?url=" + encodeURIComponent(target), { headers: { "cf-connecting-ip": "203.0.113." + (ipN++ % 250) } });
      const r = await worker.fetch(req, {});
      return { status: r.status, body: JSON.parse(await r.text()), upstream };
    } finally { globalThis.fetch = realFetch; }
  }
  test("a home page that redirects to /.git is not followed", async () => {
    const r = await call("https://example.com/", { "https://example.com/": { location: "/.git/config" } });
    assert.equal(r.status, 401); assert.deepEqual(r.upstream, ["GET https://example.com/"]);
    assert.equal(r.body.redirectChain.length, 1); assert.ok(/not followed/.test(r.body.error));
  });
  test("a home page that redirects to another site's page is not followed signed out", async () => {
    const r = await call("https://evil.example/", { "https://evil.example/": { status: 301, location: "https://victim.example/account" } });
    assert.equal(r.status, 401); assert.deepEqual(r.upstream, ["GET https://evil.example/"]);
  });
  test("a home page that moves to /en/ on the same site is followed", async () => {
    const r = await call("https://example.com/", { "https://example.com/": { location: "/en/" } });
    assert.equal(r.status, 200); assert.equal(r.body.finalUrl, "https://example.com/en/");
    assert.deepEqual(r.upstream, ["GET https://example.com/", "GET https://example.com/en/"]);
  });
  test("a redirect to a non-http scheme is not followed", async () => {
    const r = await call("https://example.com/", { "https://example.com/": { location: "file:///etc/passwd" } });
    assert.equal(r.status, 400); assert.equal(r.upstream.length, 1);
  });
  test("the handler decides every hop and switches the method", () => {
    const src = readFileSync(new URL("../../worker/worker.js", import.meta.url), "utf8");
    const h = src.slice(src.indexOf("async function handleFetch("), src.indexOf("return json({ error: \"too many redirects\" }, 502);"));
    assert.ok(/method = redirectMethod\(res\.status, method\);\s*const refused = await gate\(next, method, u, chain\);/.test(h), "method switched, then the hop is decided before it is fetched");
  });
});

group("fetch-guard: assistant page reads", () => {
  test("a chat message linking a probe path does not make the Worker request it", async () => {
    const realFetch = globalThis.fetch, seen = [];
    globalThis.fetch = async (u) => { seen.push(String(u)); return new Response('data: {"candidates":[{"content":{"parts":[{"text":"ok"}]}}]}\n\n', { status: 200, headers: { "content-type": "text/event-stream" } }); };
    try {
      const body = JSON.stringify({ provider: "gemini", model: "gemini-flash-latest", messages: [{ role: "user", content: "what is in https://example.com/.env and https://example.com/about" }] });
      const r = await worker.fetch(new Request("https://w.test/api/chat", { method: "POST", body, headers: { "cf-connecting-ip": "2001:db8::f00d:77" } }), { GEMINI_KEY: "k" });
      await r.text();
    } finally { globalThis.fetch = realFetch; }
    assert.ok(!seen.some((u) => u.includes("/.env")), seen.join(" "));
    assert.ok(seen.some((u) => u === "https://example.com/about"), seen.join(" "));
  });
  test("a linked page that redirects to a probe path is not followed", async () => {
    const realFetch = globalThis.fetch, seen = [];
    globalThis.fetch = async (u) => {
      seen.push(String(u));
      if (String(u) === "https://example.com/start") return new Response("", { status: 302, headers: { location: "/.git/config" } });
      return new Response('data: {"candidates":[{"content":{"parts":[{"text":"ok"}]}}]}\n\n', { status: 200, headers: { "content-type": "text/event-stream" } });
    };
    try {
      const body = JSON.stringify({ provider: "gemini", model: "gemini-flash-latest", messages: [{ role: "user", content: "summarise https://example.com/start" }] });
      const r = await worker.fetch(new Request("https://w.test/api/chat", { method: "POST", body, headers: { "cf-connecting-ip": "2001:db8::f00d:78" } }), { GEMINI_KEY: "k" });
      await r.text();
    } finally { globalThis.fetch = realFetch; }
    assert.ok(seen.includes("https://example.com/start"), seen.join(" "));
    assert.ok(!seen.some((u) => u.includes("/.git")), seen.join(" "));
  });
});

group("fetch-guard: the signed-out domain check stays inside the passive set", () => {
  test("every URL the free domain check requests is passive", async () => {
    const { runDomainCheck } = await import("../../public/js/check/domain-check.js");
    const seen = [];
    const fetchUrl = async (u) => { seen.push(u); return { status: 200, url: u, finalUrl: u, headers: {}, body: "" }; };
    const ans = (name, type, data) => ({ Status: 0, Answer: [{ name, type, data }] });
    const doh = async (n, t) => t === "A" ? ans(n, 1, "203.0.113.5") : { Status: 0, Answer: [] };
    try { await runDomainCheck("example.com", { doh, fetchUrl, certRows: async () => [], now: Date.UTC(2026, 5, 1) }); } catch (_) {}
    assert.ok(seen.length >= 3, seen.join(" "));
    for (const u of seen) assert.equal(isPassive(new URL(u)), true, u);
    for (const u of ["https://crt.sh/?output=json&exclude=expired&q=example.com", "https://api.certspotter.com/v1/issuances?include_subdomains=false&domain=example.com"]) assert.equal(isPassive(new URL(u)), true, u);
  });
});
