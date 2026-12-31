// Unit tests for worker/cli-login.js and worker/nexus-key.js: one-time codes that sign Nexus
// in, and the key it then holds.
import { test, group, assert } from "../harness.mjs";
import { newCode, cleanCode, handleCliCode, handleCliLogin, CODE_TTL_S } from "../../worker/cli-login.js";
import { newKey, sha256hex, presentedNexusKey, checkNexusKey, handleCliPlan, handleNexusComputers, cleanName, MAX_KEYS } from "../../worker/nexus-key.js";
import { deleteAccountData, firestore, handleAccountExport } from "../../worker/account-delete.js";
import { handleUsage } from "../../worker/usage.js";
import { ROUTES, matchRoute, authorize, authenticate, requireUser } from "../../worker/auth.js";
import worker from "../../worker/worker.js";

const json = (o, status = 200) => new Response(JSON.stringify(o), { status });
const NOW = 1.8e12, DAY = 864e5, USER = { kind: "user", uid: "u1", claims: {} };
const ENV = { FIREBASE_PROJECT_ID: "p", FIREBASE_SA: "{}" };
const post = (body) => new Request("https://w/api/account/cli-login", { method: "POST", body: typeof body === "string" ? body : JSON.stringify(body) });

// Firestore and Firebase Auth stand-ins. docs: "collection/id" -> fields.
function world({ user = { localId: "u1", email: "test@darknode.ai", emailVerified: true, displayName: "Test" }, full = false, storeStatus = 0 } = {}) {
  const w = { docs: new Map(), user, counters: [], now: NOW, writes: [], onRead: null };
  const doc = (path) => ({ name: "projects/p/databases/(default)/documents/" + path, fields: w.docs.get(path) });
  w.opts = {
    token: async () => "tok",
    take: async (_e, key, limit) => { w.counters.push([key, limit]); return { ok: !full }; },
    fetch: async (url, o = {}) => {
      assert.equal(o.headers.Authorization, "Bearer tok");
      if (url.endsWith("accounts:lookup")) return json({ users: w.user ? [w.user] : [] });
      if (url.endsWith("accounts:delete")) { w.user = null; return json({}); }
      if (storeStatus) return json({}, storeStatus);
      if (url.endsWith(":listCollectionIds")) return json({});
      if (url.endsWith(":runQuery")) {
        const q = JSON.parse(o.body).structuredQuery, { field, value } = q.where.fieldFilter;
        return json([...w.docs].filter(([p, f]) => p.split("/").at(-2) === q.from[0].collectionId && (f[field.fieldPath] || {}).stringValue === value.stringValue).map(([p]) => ({ document: doc(p) })));
      }
      const u = new URL(url), path = decodeURIComponent(u.pathname.split("/documents/")[1]), need = u.searchParams.get("currentDocument.exists");
      if (o.method === "PATCH" || o.method === "DELETE") {
        if (need !== null && String(w.docs.has(path)) !== need) return json({}, 404);
        if (o.method === "DELETE") { w.docs.delete(path); return json({}); }
        w.writes.push(path);
        w.docs.set(path, { ...(u.searchParams.has("updateMask.fieldPaths") ? w.docs.get(path) : {}), ...JSON.parse(o.body).fields }); return json({});
      }
      const r = w.docs.has(path) ? json(doc(path)) : json({}, 404);
      if (w.onRead) w.onRead(path);
      return r;
    },
  };
  const o = (x) => ({ ...w.opts, now: w.now, ...x });
  w.in = (c) => [...w.docs.keys()].filter((p) => p.startsWith(c + "/"));
  w.code = async (p = USER) => { const r = await handleCliCode(post({}), ENV, json, p, o()); return { status: r.status, ...(await r.json()) }; };
  w.login = async (code, x, computer) => { const r = await handleCliLogin(post({ code, computer }), ENV, json, "1.2.3.4", o(x)); return { status: r.status, ...(await r.json()) }; };
  w.signIn = async (computer) => (await w.login((await w.code()).code, {}, computer)).key;
  w.computers = async (body, p = USER) => { const r = await handleNexusComputers(new Request("https://w/api/account/nexus-computers", body === undefined ? {} : { method: "POST", body: JSON.stringify(body) }), ENV, json, p, o()); return { status: r.status, ...(await r.json()) }; };
  w.check = (key) => checkNexusKey(ENV, key, "1.2.3.4", o());
  w.plan = async (key) => { const a = await w.check(key); return a.error ? a.status : (await handleCliPlan(json, a.principal)).json(); };
  return w;
}
const quiet = async (fn) => { const { error } = console, out = []; console.error = (m) => out.push(String(m)); try { return [await fn(), out.join("\n")]; } finally { console.error = error; } };

group("cli-login/codes", () => {
  test("codes are 16 unambiguous characters and don't repeat", () => {
    const all = new Set(Array.from({ length: 500 }, newCode));
    assert.equal(all.size, 500);
    for (const c of all) assert.equal(cleanCode(c), c);
  });
  test("typed codes: case, spaces and dashes are forgiven, anything else is refused", () => {
    assert.equal(cleanCode(" abcd-efgh jkmn-2345 "), "ABCDEFGHJKMN2345");
    for (const c of ["", "ABCD", "ABCDEFGHJKMN2340", "ABCDEFGHJKMN23456", "ABCDEFGHJKMN234/", null, 5, {}, ["ABCDEFGHJKMN2345"]]) assert.equal(cleanCode(c), "", String(c));
  });
  test("creating a code needs a sign-in, using one does not", () => {
    const a = matchRoute("/api/account/cli-code", "POST").route, b = matchRoute("/api/account/cli-login", "POST").route;
    assert.equal(authorize(a, { kind: "anonymous" }).status, 401);
    assert.equal(authorize(b, { kind: "anonymous" }), null);
    assert.equal(matchRoute("/api/account/cli-code", "GET").status, 405);
  });
});

group("cli-login/sign-in", () => {
  test("a code signs in as the account that made it, with a key of its own kind", async () => {
    const w = world(), c = await w.code();
    assert.equal(c.status, 200); assert.equal(c.expiresIn, CODE_TTL_S);
    const r = await w.login(c.code.toLowerCase());
    assert.deepEqual(Object.keys(r).sort(), ["email", "key", "name", "status"]);
    assert.deepEqual([r.status, r.email, r.name], [200, "test@darknode.ai", "Test"]);
    assert.ok(/^dnx_[A-Za-z0-9_-]{43}$/.test(r.key));
  });
  test("only the hash is stored", async () => {
    const w = world(), c = await w.code();
    assert.deepEqual([...w.docs.keys()], ["pairings/" + await sha256hex(c.code)]);
    const { key } = await w.login(c.code), t = { timestampValue: new Date(NOW).toISOString() };
    assert.deepEqual([...w.docs], [["cliKeys/" + await sha256hex(key), { uid: { stringValue: "u1" }, created: t, lastUsed: t }]]);
  });
  test("a code works once, even when two requests race", async () => {
    const w = world(), c = await w.code();
    const both = await Promise.all([w.login(c.code), w.login(c.code)]);
    assert.deepEqual(both.map((r) => r.status).sort(), [200, 404]);
    assert.equal((await w.login(c.code)).status, 404);
  });
  test("a code stops working after five minutes, and a new code cancels the old one", async () => {
    const w = world(), a = await w.code();
    assert.equal((await w.login(a.code, { now: NOW + 300000 })).status, 404);
    const b = await w.code(), c = await w.code();
    assert.equal(w.docs.size, 1);
    assert.equal((await w.login(b.code)).status, 404);
    assert.equal((await w.login(c.code, { now: NOW + 299000 })).status, 200);
  });
  test("wrong and malformed codes are refused", async () => {
    const w = world(); await w.code();
    assert.equal((await w.login("ABCDEFGHJKMN2345")).status, 404);
    assert.equal((await w.login("nope")).status, 400);
    assert.equal((await handleCliLogin(post("{"), ENV, json, "ip", w.opts)).status, 400);
    assert.equal((await handleCliLogin(post("x".repeat(5000)), ENV, json, "ip", w.opts)).status, 400);
  });
  test("a deleted or disabled account can't sign in with a code it left behind", async () => {
    for (const user of [null, { localId: "u1", disabled: true }]) {
      const w = world(), c = await w.code(); w.user = user;
      const r = await w.login(c.code);
      assert.equal(r.status, 404); assert.ok(!r.key); assert.deepEqual(w.in("cliKeys"), []);
    }
  });
});

group("cli-login/limits", () => {
  test("no code without a verified email or a sign-in, or with a Nexus key", async () => {
    assert.equal((await world({ user: { localId: "u1", emailVerified: false } }).code()).status, 403);
    assert.equal((await world({ user: null }).code()).status, 401);
    assert.equal((await world().code({ kind: "anonymous" })).status, 401);
    assert.equal((await world().code({ ...USER, kind: "nexus" })).status, 401);
  });
  test("daily limits on both sides", async () => {
    const w = world({ full: true });
    assert.equal((await w.code()).status, 429);
    assert.equal((await w.login("ABCDEFGHJKMN2345")).status, 429);
    assert.equal(w.docs.size, 0);
    assert.deepEqual(w.counters.map((c) => c[0]), ["clicode:u:u1", "clilogin:ip:1.2.3.4"]);
  });
  test("without the service account both answer 503", async () => {
    const w = world(), off = { ...ENV, FIREBASE_SA: "" };
    assert.equal((await handleCliLogin(post({ code: "ABCDEFGHJKMN2345" }), off, json, "ip", w.opts)).status, 503);
    assert.equal((await handleCliCode(post({}), off, json, USER, { ...w.opts, token: async () => { throw new Error("x"); } })).status, 503);
  });
  test("a storage failure is a 502 that logs neither the code nor a token", async () => {
    const w = world({ storeStatus: 500 });
    const [a, la] = await quiet(() => w.code());
    const [b, lb] = await quiet(() => w.login("ABCDEFGHJKMN2345"));
    assert.deepEqual([a.status, b.status], [502, 502]);
    assert.ok(la && lb && !/ABCDEFGHJKMN2345|Bearer|tok\b/.test(la + lb));
  });
});

group("nexus-key/routes", () => {
  const KEY = newKey(), at = (r) => "https://w" + (r.path || r.prefix + "x");
  const call = async (r, method, headers) => worker.fetch(new Request(at(r), { method, headers, body: method === "POST" ? "{}" : undefined }), ENV, { waitUntil() {} });
  test("only the plan check and the usage ping take the key", () => {
    assert.deepEqual(ROUTES.filter((r) => r.nexus).map((r) => r.id).sort(), ["account-cli-plan", "usage"]);
  });
  test("every other route refuses it, through the real router, in either header", async () => {
    const realFetch = globalThis.fetch, seen = new Set();
    globalThis.fetch = async (u) => { throw new Error("reached the network: " + u); };
    try {
      for (const r of ROUTES) {
        if (r.nexus) continue;
        for (const method of r.methods || ["GET", "POST"]) for (const headers of [{ Authorization: "Bearer " + KEY }, { authorization: "bearer  " + KEY }, { "x-darknode-key": KEY }, { "x-darknode-key": "Bearer " + KEY.toUpperCase() }]) {
          const res = await call(r, method, headers);
          assert.equal(res.status, 403, r.id + " " + method);
          assert.ok(/only works for the plan check/.test((await res.json()).error), r.id);
        }
        seen.add(r.id);
      }
    } finally { globalThis.fetch = realFetch; }
    for (const id of ["chat", "smart", "fetch", "intel", "vault", "graph", "monitor", "keys", "digest", "summary", "ownership", "ingest", "findings", "account-delete", "account-export", "account-cli-code", "account-nexus-computers", "admin-users", "admin-deletions", "admin-winback"]) assert.ok(seen.has(id), id);
  });
  test("behind the router, the handlers' own checks refuse it too", async () => {
    const p = { kind: "nexus", uid: "u1", email: "test@darknode.ai", claims: { admin: true } };
    for (const r of ROUTES) assert.equal(authorize(r, p) === null, !!r.nexus, r.id);
    const req = new Request("https://w/", { headers: { Authorization: "Bearer " + KEY } });
    assert.equal((await authenticate(req, ENV)).status, 403);
    assert.equal((await requireUser(req, ENV, json)).err.status, 403);
  });
  test("nothing else opens the plan check", async () => {
    const r = matchRoute("/api/account/cli-plan", "GET").route;
    for (const kind of ["anonymous", "user", "key"]) assert.equal(authorize(r, { kind, claims: { admin: true } }).status, 401, kind);
  });
  test("a workspace key and a Firebase token are not taken for a Nexus key", () => {
    for (const v of ["Bearer dk_0123456789_abcdefghijklmnopqrstuv", "Bearer eyJhbGciOi.eyJkbnhfIjox.x", "", "Bearer x dnx_"]) assert.equal(presentedNexusKey(new Request("https://w/", { headers: { Authorization: v } })), "");
  });
});

group("nexus-key/plan and ping", () => {
  test("the plan check returns the plan, name and email, read from the account each time", async () => {
    const w = world(), key = await w.signIn();
    assert.deepEqual(await w.plan(key), { plan: "free", name: "Test", email: "test@darknode.ai" });
    const set = (f) => w.docs.set("users/u1", f);
    set({ tier: { stringValue: "pro" } }); assert.equal((await w.plan(key)).plan, "pro");
    set({ tier: { stringValue: "Team" } }); assert.equal((await w.plan(key)).plan, "team");
    set({ tier: { stringValue: "free" } }); assert.equal((await w.plan(key)).plan, "free");
    set({ tier: { stringValue: "made-up" } }); assert.equal((await w.plan(key)).plan, "free");
    set({ tier: { stringValue: "free" }, admin: { booleanValue: true } }); assert.equal((await w.plan(key)).plan, "enterprise");
    w.user = { ...w.user, email: "new@darknode.ai", displayName: "New" };
    assert.deepEqual(Object.values(await w.plan(key)).slice(1), ["New", "new@darknode.ai"]);
  });
  test("the usage ping is saved for the key's account, and only for Nexus", async () => {
    const w = world(), { principal } = await w.check(await w.signIn());
    const ping = (product) => handleUsage(new Request("https://w/", { method: "POST", body: JSON.stringify({ product, version: "1.0.0", os: "linux" }) }), ENV, json, principal, { ...w.opts, now: NOW });
    assert.equal((await ping("nexus")).status, 200);
    assert.equal(w.docs.get("usage/u1").email.stringValue, "test@darknode.ai");
    assert.equal((await ping("app")).status, 403);
  });
});

group("nexus-key/lifetime", () => {
  test("wrong, malformed and removed keys are refused", async () => {
    const w = world(), key = await w.signIn();
    for (const k of [newKey(), key.slice(0, -1), key + "A", key.toUpperCase(), "dnx_"]) assert.equal(await w.plan(k), 401);
    w.docs.delete(w.in("cliKeys")[0]);
    assert.equal(await w.plan(key), 401);
  });
  test("a deleted account's key is refused and removed; a disabled or suspended one is refused", async () => {
    const w = world(), key = await w.signIn(), was = w.user;
    w.user = { ...was, disabled: true }; assert.equal(await w.plan(key), 403);
    w.user = was;
    w.docs.set("settings/whitelist", { banned: { arrayValue: { values: [{ stringValue: " Test@Darknode.ai" }] } } });
    assert.equal(await w.plan(key), 403);
    w.docs.delete("settings/whitelist"); assert.equal((await w.plan(key)).plan, "free");
    w.user = null; assert.equal(await w.plan(key), 401);
    assert.deepEqual(w.in("cliKeys"), []);
  });
  test("90 days without use ends it, and use keeps it alive", async () => {
    const w = world(), key = await w.signIn();
    w.now = NOW + 89 * DAY; assert.equal((await w.plan(key)).plan, "free");
    w.now += 89 * DAY; assert.equal((await w.plan(key)).plan, "free");
    w.now += 90 * DAY; assert.equal(await w.plan(key), 401);
    assert.deepEqual(w.in("cliKeys"), []);
  });
  test("last used is written at most once an hour, and the created date stays", async () => {
    const w = world(), key = await w.signIn(), [path] = w.in("cliKeys"), n = () => w.writes.filter((p) => p === path).length;
    w.now = NOW + 3599e3; await w.plan(key); assert.equal(n(), 1);
    w.now = NOW + 3601e3; await w.plan(key); await w.plan(key); assert.equal(n(), 2);
    const d = w.docs.get(path);
    assert.deepEqual([d.created.timestampValue, d.lastUsed.timestampValue], [new Date(NOW).toISOString(), new Date(w.now).toISOString()]);
  });
  test("a key removed while it is being checked does not come back", async () => {
    const w = world(), key = await w.signIn(), [path] = w.in("cliKeys");
    w.now = NOW + DAY; w.onRead = (p) => { if (p === path) w.docs.delete(path); };
    assert.equal(await w.plan(key), 401);
    assert.deepEqual(w.in("cliKeys"), []);
  });
  test("an account holds ten keys: the one unused the longest makes room, and expired ones go", async () => {
    const w = world(), keys = [];
    for (let i = 0; i < MAX_KEYS; i++) { w.now = NOW + i * DAY; keys.push(await w.signIn()); }
    w.now = NOW + 11 * DAY; await w.plan(keys[0]); // the oldest, but just used
    const extra = await w.signIn();
    assert.equal(w.in("cliKeys").length, MAX_KEYS);
    assert.equal(await w.plan(keys[1]), 401);
    for (const k of [keys[0], keys[2], extra]) assert.equal((await w.plan(k)).plan, "free");
    w.now += 95 * DAY; await w.signIn();
    assert.equal(w.in("cliKeys").length, 1);
  });
  test("a failed read refuses, and logs neither the key nor its hash", async () => {
    const key = newKey(), [r, log] = await quiet(() => world({ storeStatus: 500 }).check(key));
    assert.equal(r.status, 503);
    assert.ok(log && !log.includes(key) && !log.includes(await sha256hex(key)));
  });
  test("lookups are limited per address", async () => {
    const w = world({ full: true });
    assert.equal(await w.plan(newKey()), 429);
    assert.equal(w.counters[0][0], "nexuskey:ip:1.2.3.4");
  });
});

group("nexus-key/computers", () => {
  test("a name is one clean line of at most 40 characters", () => {
    for (const [v, want] of [["  Work laptop ", "Work laptop"], ["a\u0000b\u001b[31mc\u007f\u0085d", "ab[31mcd"], ["a\n\tb", "a b"], ["a\u202eb\u200bc\u2028d", "abc d"], ["x".repeat(60), "x".repeat(40)], ["\u{1f4bb}".repeat(50), "\u{1f4bb}".repeat(40)], ["a\ud800b", "ab"], ["\u0000 ", ""], ["Zo\u00eb's \u6771", "Zo\u00eb's \u6771"]]) assert.equal(cleanName(v), want);
    for (const v of [undefined, null, 5, {}, ["a"]]) assert.equal(cleanName(v), "");
  });
  test("the name is kept with the key only, and a blank one is not stored", async () => {
    const w = world(); await w.signIn("Work\u0007 laptop"); await w.signIn("  ");
    assert.deepEqual([...w.docs.values()].map((f) => f.computer), [{ stringValue: "Work laptop" }, undefined]);
    assert.equal([...w.docs].filter(([, f]) => JSON.stringify(f).includes("laptop")).length, 1);
  });
  test("the plan check does not return it, and using the key keeps it", async () => {
    const w = world(), key = await w.signIn("Work laptop"); w.now += DAY;
    assert.deepEqual(Object.keys(await w.plan(key)).sort(), ["email", "name", "plan"]);
    assert.equal((await w.computers()).computers[0].name, "Work laptop");
  });
  test("the list has names and dates, newest use first, and never the key or its hash", async () => {
    const w = world(), a = await w.signIn("Old"); w.now += DAY; const b = await w.signIn("");
    const r = await w.computers(), at = (n) => new Date(NOW + n * DAY).toISOString(), text = JSON.stringify(r);
    assert.deepEqual(r.computers.map(({ id, ...c }) => c), [{ name: "", created: at(1), lastUsed: at(1) }, { name: "Old", created: at(0), lastUsed: at(0) }]);
    for (const c of r.computers) { assert.ok(/^[0-9a-f]{16}$/.test(c.id)); for (const k of [a, b]) assert.ok(!(await sha256hex(k)).includes(c.id)); }
    for (const k of [a, b]) assert.ok(!text.includes(k) && !text.includes(await sha256hex(k)));
    w.now += 95 * DAY; assert.deepEqual((await w.computers()).computers, []);
  });
  test("signing one out stops that key only", async () => {
    const w = world(), a = await w.signIn("A"), b = await w.signIn("B");
    const id = (await w.computers()).computers.find((c) => c.name === "A").id;
    assert.deepEqual(await w.computers({ id }), { status: 200, removed: 1 });
    assert.equal(await w.plan(a), 401); assert.equal((await w.plan(b)).plan, "free");
    assert.ok(!JSON.stringify([...w.docs]).includes('"A"'));
    assert.deepEqual(await w.computers({ id }), { status: 200, removed: 0 });
  });
  test("signing all out leaves other accounts alone, and nobody can sign out someone else's", async () => {
    const w = world(); await w.signIn("A"); await w.signIn("B");
    const id = (await w.computers()).computers[0].id, other = { kind: "user", uid: "u2", claims: {} };
    assert.deepEqual((await w.computers(undefined, other)).computers, []);
    assert.equal((await w.computers({ id }, other)).removed, 0); assert.equal((await w.computers({ all: true }, other)).removed, 0);
    w.docs.set("cliKeys/other", { uid: { stringValue: "u2" } });
    assert.equal((await w.computers({ all: true })).removed, 2);
    assert.deepEqual(w.in("cliKeys"), ["cliKeys/other"]);
  });
  test("needs a browser sign-in and a clear request, and is limited per day", async () => {
    const w = world(); await w.signIn("A");
    for (const p of [null, { kind: "anonymous" }, { kind: "nexus", uid: "u1" }, { kind: "key", uid: "u1" }]) assert.equal((await w.computers({ all: true }, p)).status, 401);
    for (const b of [null, {}, { all: "true" }, { all: 1 }, { id: "x" }, { id: 5 }, { id: "../users/u1" }, [], { all: true, pad: "x".repeat(300) }]) assert.equal((await w.computers(b)).status, 400, JSON.stringify(b));
    assert.equal(w.in("cliKeys").length, 1);
    const full = world({ full: true });
    assert.equal((await full.computers()).status, 429); assert.equal((await full.computers({ all: true })).status, 429);
  });
  test("the real router serves the list and the sign-out to a signed-in browser", async () => {
    const w = world(), key = await w.signIn("Work laptop"), realFetch = globalThis.fetch, realNow = Date.now;
    const clock = realNow() + 2 * 365 * DAY; // past the signing-key cache that other test files share (see spend.test.mjs)
    const k = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
    const b64 = (v) => Buffer.from(v).toString("base64url"), s = Math.floor(clock / 1000), kid = "nexus-computers-test";
    const head = b64(JSON.stringify({ alg: "RS256", kid })) + "." + b64(JSON.stringify({ iss: "https://securetoken.google.com/p", aud: "p", sub: "u1", iat: s - 5, auth_time: s - 5, exp: s + 600 }));
    const token = head + "." + b64(new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", k.privateKey, Buffer.from(head))));
    const pem = "-----BEGIN PRIVATE KEY-----" + Buffer.from(await crypto.subtle.exportKey("pkcs8", k.privateKey)).toString("base64") + "-----END PRIVATE KEY-----";
    const env = { ...ENV, FIREBASE_SA: JSON.stringify({ client_email: "x", private_key: pem }) };
    for (const d of w.docs.values()) if (d.lastUsed) d.lastUsed = d.created = { timestampValue: new Date(clock).toISOString() };
    globalThis.fetch = async (u, o) => (String(u).includes("/jwk/") ? json({ keys: [{ ...await crypto.subtle.exportKey("jwk", k.publicKey), kid }] }) : String(u).includes("oauth2.") ? json({ access_token: "tok", expires_in: 1 }) : String(u).startsWith("https://firestore.") ? w.opts.fetch(u, { ...o, headers: { Authorization: "Bearer tok" } }) : json({}, 404));
    const go = async (body) => { const r = await worker.fetch(new Request("https://w/api/account/nexus-computers", { method: body ? "POST" : "GET", headers: { Authorization: "Bearer " + token }, body: body && JSON.stringify(body) }), env, { waitUntil() {} }); return [r.status, await r.json()]; };
    Date.now = () => clock;
    try {
      const [st, r] = await go();
      assert.equal(st, 200, JSON.stringify(r)); assert.equal(r.computers[0].name, "Work laptop");
      assert.deepEqual(await go({ id: r.computers[0].id }), [200, { removed: 1 }]);
    } finally { globalThis.fetch = realFetch; Date.now = realNow; }
    assert.equal(await w.plan(key), 401);
  });
  test("a failure says so without the hash or the name", async () => {
    const w = world(); await w.signIn("Work laptop");
    const o = { ...w.opts, fetch: async () => { throw new Error("no " + w.in("cliKeys")[0]); } };
    const [r, log] = await quiet(() => handleNexusComputers(new Request("https://w/"), ENV, json, USER, o));
    assert.equal(r.status, 502); assert.ok(!/[0-9a-f]{64}|laptop/.test(log + await r.text()), log);
  });
  test("signing in with a name writes nothing to the log", async () => {
    const w = world(), c = await w.code(), { log, warn, info } = console, out = [];
    console.log = console.warn = console.info = (m) => out.push(String(m));
    let r, err; try { [r, err] = await quiet(() => w.login(c.code, { fetch: async (u, x) => (/cliKeys\/[0-9a-f]+\?/.test(u) ? json({}, 500) : w.opts.fetch(u, x)) }, "Work laptop")); } finally { Object.assign(console, { log, warn, info }); }
    assert.equal(r.status, 502); assert.ok(!/laptop/.test(out.join() + err) && err.includes("store key 500"), err);
  });
});

group("nexus-key/account data", () => {
  test("deleting the account removes its keys and leaves other accounts' alone", async () => {
    const w = world(); await w.signIn(); await w.signIn();
    w.docs.set("cliKeys/other", { uid: { stringValue: "u2" } });
    assert.deepEqual(await deleteAccountData(ENV, firestore(ENV, "tok", w.opts.fetch), "tok", "u1", "test@darknode.ai", w.opts.fetch), { ok: true });
    assert.deepEqual(w.in("cliKeys"), ["cliKeys/other"]);
  });
  test("the export lists the keys by date and computer name, without the key or its hash", async () => {
    const w = world(), key = await w.signIn("Work laptop"), t = new Date(NOW).toISOString();
    const r = await handleAccountExport(new Request("https://w/"), ENV, json, USER, w.opts), text = await r.text();
    assert.equal(r.status, 200, text);
    assert.deepEqual(JSON.parse(text).records.cliKeys, [{ uid: "u1", created: t, lastUsed: t, computer: "Work laptop" }]);
    assert.ok(!text.includes(key) && !text.includes(await sha256hex(key)));
  });
});
