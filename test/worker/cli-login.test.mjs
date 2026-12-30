// Unit tests for worker/cli-login.js: one-time codes that sign Nexus in.
import { test, group, assert } from "../harness.mjs";
import { newCode, cleanCode, codeId, handleCliCode, handleCliLogin, CODE_TTL_S } from "../../worker/cli-login.js";
import { handleAccountDelete } from "../../worker/account-delete.js";
import { ROUTES, matchRoute, authorize } from "../../worker/auth.js";

const json = (o, status = 200) => new Response(JSON.stringify(o), { status });
const NOW = 1.8e12, USER = { kind: "user", uid: "u1", claims: {} };
const b64u = (b) => Buffer.from(b).toString("base64url");
const pair = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
const label = "PRIVATE" + " KEY"; // a key made for this run
const pem = "-----BEGIN " + label + "-----\n" + Buffer.from(await crypto.subtle.exportKey("pkcs8", pair.privateKey)).toString("base64") + "\n-----END " + label + "-----\n";
const ENV = { FIREBASE_PROJECT_ID: "p", FIREBASE_SA: JSON.stringify({ client_email: "sa@p.iam", private_key: pem }) };
const post = (body) => new Request("https://w/api/account/cli-login", { method: "POST", body: typeof body === "string" ? body : JSON.stringify(body) });

// Firestore and Firebase Auth stand-ins.
function world({ user = { localId: "u1", email: "test@darknode.ai", emailVerified: true, displayName: "Test" }, full = false, storeStatus = 0 } = {}) {
  const w = { docs: new Map(), user, counters: [] };
  w.opts = {
    now: NOW, token: async () => "tok",
    take: async (_e, key, limit) => { w.counters.push([key, limit]); return { ok: !full }; },
    fetch: async (url, o = {}) => {
      assert.equal(o.headers.Authorization, "Bearer tok");
      if (url.endsWith("accounts:lookup")) return json({ users: w.user ? [w.user] : [] });
      if (url.endsWith(":runQuery")) {
        const uid = JSON.parse(o.body).structuredQuery.where.fieldFilter.value.stringValue;
        return json([...w.docs].filter(([, f]) => f.uid.stringValue === uid).map(([id, fields]) => ({ document: { name: "projects/p/databases/(default)/documents/pairings/" + id, fields } })));
      }
      const u = new URL(url), id = u.pathname.split("/pairings/")[1];
      if (storeStatus) return json({}, storeStatus);
      if (o.method === "PATCH") { w.docs.set(id, JSON.parse(o.body).fields); return json({}); }
      if (o.method === "DELETE") return w.docs.delete(id) || !u.searchParams.has("currentDocument.exists") ? json({}) : json({}, 404);
      return w.docs.has(id) ? json({ fields: w.docs.get(id) }) : json({}, 404);
    },
  };
  w.code = async (p = USER) => { const r = await handleCliCode(post({}), ENV, json, p, w.opts); return { status: r.status, ...(await r.json()) }; };
  w.login = async (code, o = {}) => { const r = await handleCliLogin(post({ code }), ENV, json, "1.2.3.4", { ...w.opts, ...o }); return { status: r.status, ...(await r.json()) }; };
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
  test("a code signs in as the account that made it, with a short token marked cli and not admin", async () => {
    const w = world(), c = await w.code();
    assert.equal(c.status, 200); assert.equal(c.expiresIn, CODE_TTL_S);
    const r = await w.login(c.code.toLowerCase());
    assert.deepEqual([r.status, r.uid, r.email, r.name], [200, "u1", "test@darknode.ai", "Test"]);
    const [h, b, s] = r.token.split("."), claims = JSON.parse(Buffer.from(b, "base64url"));
    assert.ok(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", pair.publicKey, Buffer.from(s, "base64url"), Buffer.from(h + "." + b)));
    assert.deepEqual(claims, { iss: "sa@p.iam", sub: "sa@p.iam", aud: "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit", iat: NOW / 1000, exp: NOW / 1000 + 300, uid: "u1", claims: { cli: true, admin: false } });
    assert.equal(h, b64u('{"alg":"RS256","typ":"JWT"}'));
  });
  test("only the hash is stored", async () => {
    const w = world(), c = await w.code();
    assert.deepEqual([...w.docs.keys()], [await codeId(c.code)]);
    assert.ok(!JSON.stringify([...w.docs]).includes(c.code));
    assert.ok(/^[0-9a-f]{64}$/.test([...w.docs.keys()][0]));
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
      assert.equal(r.status, 404); assert.ok(!r.token);
    }
  });
});

group("cli-login/limits", () => {
  test("no code without a verified email, a sign-in, or from a Nexus sign-in", async () => {
    assert.equal((await world({ user: { localId: "u1", emailVerified: false } }).code()).status, 403);
    assert.equal((await world({ user: null }).code()).status, 401);
    assert.equal((await world().code({ kind: "anonymous" })).status, 401);
    assert.equal((await world().code({ ...USER, claims: { cli: true } })).status, 403);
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
  test("a storage failure is a 502 that logs neither the code nor the token", async () => {
    const w = world({ storeStatus: 500 });
    const [a, la] = await quiet(() => w.code());
    const [b, lb] = await quiet(() => w.login("ABCDEFGHJKMN2345"));
    assert.deepEqual([a.status, b.status], [502, 502]);
    assert.ok(la && lb && !/ABCDEFGHJKMN2345|Bearer|tok\b/.test(la + lb));
  });
  test("a Nexus sign-in is refused on every administrator route, even with an admin claim", () => {
    const admin = ROUTES.filter((r) => r.role === "admin");
    assert.ok(admin.length >= 3 && admin.every((r) => r.path.startsWith("/api/admin/")));
    for (const r of admin) {
      assert.equal(authorize(r, { kind: "user", claims: { admin: true } }), null, r.id);
      for (const claims of [{ admin: true, cli: true }, { admin: false, cli: true }, { cli: true }]) assert.equal(authorize(r, { kind: "user", claims }).status, 403, r.id);
    }
  });
  test("a Nexus sign-in can't delete the account", async () => {
    const r = await handleAccountDelete(new Request("https://w/", { method: "POST", body: '{"confirm":"DELETE"}' }), ENV, json, { kind: "user", uid: "u1", claims: { cli: true, auth_time: Date.now() / 1000 } }, { token: async () => { throw new Error("reached the deletion"); } });
    assert.equal(r.status, 403);
  });
});
