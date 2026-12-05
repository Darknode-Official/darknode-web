// Scan log (worker/scan-log.js): every signed-in /api/fetch request that is not a passive read
// is recorded per account, grouped per day, host, kind and decision. No network.
import { test, group, assert } from "../harness.mjs";
import { readFileSync } from "node:fs";
import { scanLogOp, logScan, listScans, scanLogId, SCANLOG_DAYS, SCANLOG_MAX } from "../../worker/scan-log.js";
import { decideFetch } from "../../worker/fetch-guard.js";
import { RateLimiterDO } from "../../worker/auth.js";

// Durable Object storage stand-in: get/put/delete(key | keys)/list({ prefix }) in key order.
function fakeStorage() {
  const m = new Map();
  return {
    m,
    get: async (k) => (m.has(k) ? structuredClone(m.get(k)) : undefined),
    put: async (k, v) => { m.set(k, structuredClone(v)); },
    delete: async (k) => { for (const x of [].concat(k)) m.delete(x); },
    list: async ({ prefix = "" } = {}) => new Map([...m.entries()].filter(([k]) => k.startsWith(prefix)).sort(([a], [b]) => (a < b ? -1 : 1))),
  };
}

// A RATE namespace whose objects are real RateLimiterDO instances, one per name.
function fakeRate() {
  const objs = new Map();
  return {
    objs,
    idFromName: (n) => n,
    get: (id) => {
      if (!objs.has(id)) objs.set(id, new RateLimiterDO({ storage: fakeStorage() }));
      const o = objs.get(id);
      return { fetch: (u, init) => o.fetch(new Request(u, init)) };
    },
  };
}

const T0 = Date.parse("2026-12-05T10:00:00Z");
const DAY = 86400000;

group("scan-log: storage", () => {
  test("requests to the same host, kind and decision on one day are one row with a count", async () => {
    const s = fakeStorage();
    for (let i = 0; i < 40; i++) await scanLogOp(s, "add", { host: "Example.com", kind: "probe", decision: "refused", method: "GET", path: "/.env" }, T0 + i * 1000);
    await scanLogOp(s, "add", { host: "example.com", kind: "probe", decision: "allowed", path: "/.git/HEAD" }, T0 + 50000);
    const { entries } = await scanLogOp(s, "list");
    assert.equal(entries.length, 2);
    const refused = entries.find((e) => e.decision === "refused");
    assert.equal(refused.count, 40); assert.equal(refused.host, "example.com"); assert.equal(refused.day, "2026-12-05");
    assert.equal(entries[0].decision, "allowed", "newest first");
  });
  test("only the path is kept: no query string, fragment or control characters", async () => {
    const s = fakeStorage();
    await scanLogOp(s, "add", { host: "example.com", kind: "page", path: "/login?token=secret#x" }, T0);
    const [e] = (await scanLogOp(s, "list")).entries;
    assert.equal(e.path, "/login");
    await scanLogOp(s, "add", { host: "example.com", kind: "page", path: "/a\nb" }, T0 + 1);
    assert.equal((await scanLogOp(s, "list")).entries[0].path, "/ab");
  });
  test("unknown kinds and decisions fall back to safe values; an empty host is not stored", async () => {
    const s = fakeStorage();
    await scanLogOp(s, "add", { host: "example.com", kind: "anything", decision: "maybe", method: "DELETE" }, T0);
    const [e] = (await scanLogOp(s, "list")).entries;
    assert.equal(e.kind, "page"); assert.equal(e.decision, "allowed"); assert.equal(e.method, "GET");
    assert.equal((await scanLogOp(s, "add", { host: "", kind: "page" }, T0)).ok, false);
  });
  test("rows older than the retention window are dropped when a new row is written", async () => {
    const s = fakeStorage();
    await scanLogOp(s, "add", { host: "old.example.com", kind: "page" }, T0 - (SCANLOG_DAYS + 1) * DAY);
    await scanLogOp(s, "add", { host: "recent.example.com", kind: "page" }, T0 - 2 * DAY);
    await scanLogOp(s, "add", { host: "example.com", kind: "page" }, T0);
    const hosts = (await scanLogOp(s, "list")).entries.map((e) => e.host).sort();
    assert.deepEqual(hosts, ["example.com", "recent.example.com"]);
  });
  test("past the cap the oldest rows go", async () => {
    const s = fakeStorage();
    for (let i = 0; i < SCANLOG_MAX + 5; i++) await s.put("s:2026-12-01|h" + String(i).padStart(5, "0") + ".example.com|page|allowed", { host: "h" + i, last: "2026-12-01T00:00:00Z" });
    await scanLogOp(s, "add", { host: "example.com", kind: "page" }, T0);
    const keys = [...(await s.list({ prefix: "s:" })).keys()];
    assert.equal(keys.length, SCANLOG_MAX);
    assert.ok(keys.some((k) => k.includes("|example.com|")), "the new row stays");
    assert.ok(!keys.some((k) => k.includes("h00000.")), "the oldest row went");
  });
  test("clear removes every row", async () => {
    const s = fakeStorage();
    await scanLogOp(s, "add", { host: "example.com", kind: "page" }, T0);
    await scanLogOp(s, "clear");
    assert.equal((await scanLogOp(s, "list")).entries.length, 0);
  });
});

group("scan-log: through the RATE Durable Object", () => {
  test("logScan writes to the account's own object and listScans reads it back", async () => {
    const RATE = fakeRate(), env = { RATE };
    assert.equal(await logScan(env, "u1", { host: "example.com", kind: "method", decision: "refused", method: "POST", path: "/api" }), true);
    assert.ok(RATE.objs.has(scanLogId("u1")));
    const rows = await listScans(env, "u1");
    assert.equal(rows.length, 1); assert.equal(rows[0].kind, "method"); assert.equal(rows[0].method, "POST");
    assert.deepEqual(await listScans(env, "u2"), [], "another account sees nothing");
  });
  test("the object still answers quota and rate checks", async () => {
    const o = new RateLimiterDO({ storage: fakeStorage() });
    const q = await (await o.fetch(new Request("https://rate/quota?limit=2&day=2026-12-05"))).json();
    assert.equal(q.ok, true); assert.equal(q.used, 1);
    const r = await (await o.fetch(new Request("https://rate/check?limit=5"))).json();
    assert.equal(r.ok, true);
  });
  test("no RATE binding or a failing object never throws and never blocks", async () => {
    assert.equal(await logScan({}, "u1", { host: "example.com" }), false);
    assert.deepEqual(await listScans({}, "u1"), []);
    const broken = { RATE: { idFromName: (n) => n, get: () => ({ fetch: async () => { throw new Error("down"); } }) } };
    assert.equal(await logScan(broken, "u1", { host: "example.com" }), false);
    assert.deepEqual(await listScans(broken, "u1"), []);
  });
});

group("scan-log: what gets a kind", () => {
  const U = (s) => new URL(s);
  const d = (url, o = {}) => decideFetch({ url: U(url), method: o.method || "GET", signedIn: o.signedIn !== false, owned: o.owned || (async () => false), spend: o.spend || (async () => true) });
  test("passive reads and signed-out refusals carry no kind, so they are not logged", async () => {
    assert.equal((await d("https://example.com/")).kind, undefined);
    assert.equal((await d("https://example.com/login", { signedIn: false })).kind, undefined);
  });
  test("signed-in pages, probe paths, POST and reads over the budget are tagged, allowed or refused", async () => {
    assert.equal((await d("https://example.com/login")).kind, "page");
    assert.equal((await d("https://example.com/.env")).kind, "probe");
    assert.equal((await d("https://example.com/.env", { owned: async () => true })).kind, "probe");
    assert.equal((await d("https://example.com/x", { method: "POST" })).kind, "method");
    assert.equal((await d("https://example.com/x", { spend: async () => false })).kind, "budget");
  });
  test("the fetch route logs every decision with a kind, before refusing, redirect hops included", () => {
    const src = readFileSync(new URL("../../worker/worker.js", import.meta.url), "utf8");
    const i = src.indexOf("const gate = async (url, m, from, chain) => {");
    const decide = src.indexOf("await decideFetch(", i), hop = src.indexOf("await decideRedirect(", i);
    const log = src.indexOf("if (user && d.kind) await logScan(", i);
    const refuse = src.indexOf("if (d.allow) return null;", i);
    assert.ok(i > 0 && decide > i && hop > i && log > decide && log > hop && refuse > log, "logScan runs after the decision and before the refusal returns");
    assert.ok(src.includes("const refused = await gate(u0t, method, null, null);") && src.includes("const refused = await gate(next, method, u, chain);"), "the first request and every hop go through the gate");
  });
});
