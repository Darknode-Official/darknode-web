// Unit tests for worker/auth-email.js — our own verification and password reset emails.
import { test, group, assert } from "../harness.mjs";
import { cleanEmail, ownLink, buildAuthEmail, sendAuthEmail, handleVerifyEmail, handleResetPassword, PER_ACCOUNT, PER_IP, PER_DAY } from "../../worker/auth-email.js";
import { matchRoute } from "../../worker/auth.js";

const fb = (mode, extra = "") => "https://p.firebaseapp.com/__/auth/action?mode=" + mode + "&oobCode=SECRETCODE&apiKey=k" + extra;
const json = (o, status = 200) => new Response(JSON.stringify(o), { status });
const ENV = { RESEND_KEY: "k", FIREBASE_PROJECT_ID: "p" };
const post = (body) => new Request("https://w/api/account/reset-password", { method: "POST", body: typeof body === "string" ? body : JSON.stringify(body) });

// Stubs for Firebase Auth, Resend and the counters. fail: which steps break.
function world({ user = { email: "test@darknode.ai", emailVerified: false }, oobError = "", mailFails = false, full = () => false } = {}) {
  const w = { oob: [], mail: [], counters: [], jobs: [], ctx: null };
  w.ctx = { waitUntil: (p) => w.jobs.push(p) };
  w.opts = {
    token: async () => "tok",
    take: async (_e, key, limit) => { w.counters.push([key, limit]); return { ok: !full(key) }; },
    resend: async (_e, path, m) => { if (mailFails) throw new Error("Email provider error (500)"); w.mail.push(m); },
    fetch: async (url, o) => {
      const b = JSON.parse(o.body);
      if (url.endsWith("accounts:lookup")) return json({ users: user ? [user] : [] });
      assert.ok(url.endsWith("/projects/p/accounts:sendOobCode"));
      w.oob.push(b);
      if (oobError && b.returnOobLink) return json({ error: { message: oobError } }, 400);
      return json(b.returnOobLink ? { oobLink: fb(b.requestType === "VERIFY_EMAIL" ? "verifyEmail" : "resetPassword") } : { email: b.email });
    },
  };
  return w;
}
const quiet = async (fn) => { const { warn, error } = console, out = []; console.warn = console.error = (m) => out.push(String(m)); try { return [await fn(), out]; } finally { Object.assign(console, { warn, error }); } };

group("auth-email/pure", () => {
  test("addresses are checked, and one that could add recipients or markup is refused", () => {
    assert.equal(cleanEmail(" test@darknode.ai "), "test@darknode.ai");
    for (const e of ["", "x", "a@b", "a@b.c,d@e.f", "a b@c.d", "a@b.c\nBcc: d@e.f", "<a@b.c>", null, {}, ["a@b.c"], "a".repeat(250) + "@b.co"]) assert.equal(cleanEmail(e), "", String(e));
  });
  test("the link moves to darknode.ai with its parameters unchanged", () => {
    const l = ownLink(fb("resetPassword", "&continueUrl=https%3A%2F%2Fdarknode.ai%2F&lang=en"), "PASSWORD_RESET");
    assert.equal(l, "https://darknode.ai/__/auth/action?mode=resetPassword&oobCode=SECRETCODE&apiKey=k&continueUrl=https%3A%2F%2Fdarknode.ai%2F&lang=en");
  });
  test("a link of another kind, path or without a code is refused", () => {
    assert.throws(() => ownLink(fb("resetPassword"), "VERIFY_EMAIL"));
    assert.throws(() => ownLink("https://p.firebaseapp.com/other?mode=verifyEmail&oobCode=x", "VERIFY_EMAIL"));
    assert.throws(() => ownLink("https://p.firebaseapp.com/__/auth/action?mode=verifyEmail", "VERIFY_EMAIL"));
  });
  test("both emails carry the link and escape the address", () => {
    for (const t of ["VERIFY_EMAIL", "PASSWORD_RESET"]) {
      const m = buildAuthEmail(t, "a&b'@darknode.ai", "https://darknode.ai/x?a=1&b=2");
      assert.ok(m.text.includes("https://darknode.ai/x?a=1&b=2"));
      assert.ok(m.html.includes('href="https://darknode.ai/x?a=1&amp;b=2"') && m.html.includes("a&amp;b&#39;@"));
      assert.ok(m.subject.includes("Darknode"));
    }
  });
});

group("auth-email/send", () => {
  test("we send it, from our address, with our link", async () => {
    const w = world();
    assert.equal(await sendAuthEmail(ENV, "tok", "VERIFY_EMAIL", "test@darknode.ai", w.opts), "darknode");
    assert.deepEqual(w.mail[0].to, ["test@darknode.ai"]);
    assert.equal(w.mail[0].from, "Darknode <noreply@darknode.ai>");
    assert.ok(w.mail[0].html.includes("https://darknode.ai/__/auth/action") && !JSON.stringify(w.mail[0]).includes("firebaseapp"));
    assert.equal(w.oob.length, 1);
    assert.deepEqual(w.counters, [["authmail:all", PER_DAY]]);
  });
  test("Firebase sends when Resend fails, is not set up, or the daily limit is used up", async () => {
    for (const [o, env] of [[{ mailFails: true }, ENV], [{}, { ...ENV, RESEND_KEY: "" }], [{ full: (k) => k === "authmail:all" }, ENV]]) {
      const w = world(o);
      const [r, log] = await quiet(() => sendAuthEmail(env, "tok", "PASSWORD_RESET", "test@darknode.ai", w.opts));
      assert.equal(r, "firebase");
      assert.equal(w.mail.length, 0);
      assert.ok(!w.oob.at(-1).returnOobLink);
      assert.ok(!log.join().includes("SECRETCODE") && !log.join().includes("test@"));
    }
  });
  test("a verification that fails is left to the browser: no server-side Firebase send", async () => {
    const w = world({ mailFails: true });
    const [r, log] = await quiet(() => handleVerifyEmail(post({}), ENV, json, { kind: "user", uid: "u1" }, w.opts));
    assert.equal(r.status, 502);
    assert.equal(w.oob.length, 1);
    assert.ok(!log.join().includes("SECRETCODE") && !(await r.text()).includes("SECRETCODE"));
  });
  test("no account: nothing is sent by anyone", async () => {
    for (const oobError of ["EMAIL_NOT_FOUND", "USER_DISABLED : off"]) {
      const w = world({ oobError });
      assert.equal(await sendAuthEmail(ENV, "tok", "PASSWORD_RESET", "test@darknode.ai", w.opts), "");
      assert.equal(w.mail.length, 0); assert.equal(w.oob.length, 1); assert.equal(w.counters.length, 0);
    }
  });
});

group("auth-email/verify route", () => {
  const user = { kind: "user", uid: "u1", email: "old@darknode.ai" };
  test("goes to the account's current address, never one from the request", async () => {
    const w = world();
    const r = await handleVerifyEmail(post({ email: "other@darknode.ai" }), ENV, json, user, w.opts);
    assert.equal(r.status, 200);
    assert.deepEqual(w.mail[0].to, ["test@darknode.ai"]);
    assert.deepEqual(w.counters[0], ["authmail:u:u1", PER_ACCOUNT]);
    assert.deepEqual(await r.json(), { ok: true });
  });
  test("already verified, signed out, or over the limit: no email", async () => {
    let w = world({ user: { email: "test@darknode.ai", emailVerified: true } });
    assert.equal((await (await handleVerifyEmail(post({}), ENV, json, user, w.opts)).json()).already, true);
    assert.equal(w.mail.length, 0);
    assert.equal((await handleVerifyEmail(post({}), ENV, json, { kind: "anonymous" }, w.opts)).status, 401);
    w = world({ full: () => true });
    assert.equal((await handleVerifyEmail(post({}), ENV, json, user, w.opts)).status, 429);
    assert.equal(w.mail.length + w.oob.length, 0);
  });
});

group("auth-email/reset route", () => {
  test("the answer is the same with and without an account", async () => {
    const seen = [];
    for (const o of [{}, { oobError: "EMAIL_NOT_FOUND" }]) {
      const w = world(o);
      const r = await handleResetPassword(post({ email: "test@darknode.ai" }), ENV, json, "1.2.3.4", w.ctx, w.opts);
      assert.equal(w.jobs.length, 1);
      const before = w.counters.length; await Promise.all(w.jobs);
      seen.push([r.status, await r.text(), before]);
      assert.equal(w.mail.length, o.oobError ? 0 : 1);
    }
    assert.deepEqual(seen[0], seen[1]);
    assert.equal(seen[0][1], '{"ok":true}');
  });
  test("limits are per IP address and per address, ignoring case; the address is not stored", async () => {
    const w = world();
    for (const email of ["test@darknode.ai", "TEST@darknode.ai"]) await handleResetPassword(post({ email }), ENV, json, "1.2.3.4", w.ctx, w.opts);
    await Promise.all(w.jobs);
    const c = w.counters.filter(([k]) => k !== "authmail:all");
    assert.deepEqual(c[0], ["authmail:ip:1.2.3.4", PER_IP]);
    assert.equal(c[1][0], c[3][0]); assert.equal(c[1][1], PER_ACCOUNT);
    assert.ok(!c[1][0].includes("test@"));
    for (const p of ["authmail:ip:", "authmail:to:"]) {
      const f = world({ full: (k) => k.startsWith(p) });
      assert.equal((await handleResetPassword(post({ email: "test@darknode.ai" }), ENV, json, "1.2.3.4", f.ctx, f.opts)).status, 429);
      assert.equal(f.jobs.length, 0);
    }
  });
  test("bad input is 400, a server that cannot send is 503 so the browser uses Firebase", async () => {
    const w = world();
    for (const b of ["", "null", "[]", "{", { email: "x" }, { email: ["test@darknode.ai"] }]) assert.equal((await handleResetPassword(post(b), ENV, json, "ip", w.ctx, w.opts)).status, 400);
    assert.equal((await handleResetPassword(post({ email: "test@darknode.ai" }), { ...ENV, RESEND_KEY: "" }, json, "ip", w.ctx, w.opts)).status, 503);
    assert.equal((await handleResetPassword(post({ email: "test@darknode.ai" }), ENV, json, "ip", w.ctx, { ...w.opts, token: async () => { throw new Error("x"); } })).status, 503);
    assert.equal(w.jobs.length, 0);
  });
  test("routes: verify needs a sign-in, reset does not, both are POST only", () => {
    assert.equal(matchRoute("/api/account/verify-email", "POST").route.auth, "user");
    assert.equal(matchRoute("/api/account/reset-password", "POST").route.auth, "none");
    for (const p of ["verify-email", "reset-password"]) assert.equal(matchRoute("/api/account/" + p, "GET").status, 405);
  });
});
