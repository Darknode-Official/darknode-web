// Unit tests for worker/winback.js — the one-time reminder email for people who came once.
import { test, group, assert } from "../harness.mjs";
import { pickWinBack, buildWinBack, ownDomain, MAX_PER_RUN, runWinBack, handleWinBackStop } from "../../worker/winback.js";
import { matchRoute, authorize } from "../../worker/auth.js";
import { cronJob, WINBACK_CRON } from "../../worker/worker.js";
import { runRecord, runJob } from "../../worker/cron-log.js";
import { KEYED_BY_UID } from "../../worker/account-delete.js";

const NOW = Date.parse("2026-11-29T15:00:00Z");
const DAY = 86400000;
const acct = (uid, o = {}) => ({ uid, email: uid + "@example.com", emailVerified: true, disabled: false, createdAt: NOW - 10 * DAY, lastLoginAt: NOW - 10 * DAY, ...o });
const pick = (accounts, o = {}) => pickWinBack({ accounts, now: NOW, ...o }).map((c) => c.uid);

group("winback/pickWinBack", () => {
  test("someone who came once, 10 days ago, gets it", () => {
    assert.deepEqual(pick([acct("a")]), ["a"]);
  });
  test("unverified, disabled or address-less accounts do not", () => {
    assert.deepEqual(pick([acct("a", { emailVerified: false }), acct("b", { disabled: true }), acct("c", { email: "" })]), []);
  });
  test("only between 2 and 45 days after sign-up", () => {
    assert.deepEqual(pick([acct("new", { createdAt: NOW - DAY, lastLoginAt: NOW - DAY }), acct("old", { createdAt: NOW - 50 * DAY, lastLoginAt: NOW - 50 * DAY })]), []);
  });
  test("anyone who came back on another day does not", () => {
    const profiles = new Map([["b", { recentDays: ["2026-11-19", "2026-11-21"], activeDays: 2 }]]);
    assert.deepEqual(pick([acct("a", { lastLoginAt: NOW - 5 * DAY }), acct("b")], { profiles }), []);
  });
  test("seen in the last 2 days does not, even if it is still their first day", () => {
    assert.deepEqual(pick([acct("a", { createdAt: NOW - 3 * DAY, lastLoginAt: NOW - 3 * DAY + 3600e3 })], { profiles: new Map([["a", { lastSeen: NOW - DAY }]]) }), []);
  });
  test("already sent, digest on, banned or the owner: skipped", () => {
    const r = pick([acct("s"), acct("d"), acct("b"), acct("o")], {
      sent: new Map([["s", { sentAt: NOW - DAY }]]), digestOn: new Set(["d"]), banned: ["B@EXAMPLE.COM"], profiles: new Map([["o", { admin: true }]]),
    });
    assert.deepEqual(r, []);
  });
  test("oldest sign-up first, capped per run", () => {
    const many = Array.from({ length: MAX_PER_RUN + 5 }, (_, i) => acct("u" + i, { createdAt: NOW - (5 + i) * DAY, lastLoginAt: NOW - (5 + i) * DAY }));
    const r = pick(many);
    assert.equal(r.length, MAX_PER_RUN);
    assert.equal(r[0], "u" + (MAX_PER_RUN + 4));
  });
});

group("winback/buildWinBack", () => {
  test("an address on its own domain checks that domain", () => {
    const m = buildWinBack({ email: "test@darknode.ai", joined: NOW - 10 * DAY, stopUrl: "https://x/stop?u=1&t=2", now: NOW });
    assert.ok(m.subject.includes("darknode.ai"));
    assert.ok(m.html.includes('href="https://darknode.ai/check/darknode.ai"'));
    assert.ok(m.text.includes("https://darknode.ai/check/darknode.ai"));
    assert.ok(m.html.includes("https://x/stop?u=1&amp;t=2"));
    assert.ok(m.text.includes("Turn off reminders: https://x/stop?u=1&t=2"));
  });
  test("webmail goes to the Overview and names no domain", () => {
    const m = buildWinBack({ email: "someone@gmail.com", stopUrl: "s", now: NOW });
    assert.ok(m.html.includes('href="https://darknode.ai/overview"'));
    assert.ok(!m.subject.includes("gmail"));
  });
  test("the address is escaped in the HTML", () => {
    const m = buildWinBack({ email: '"<b>"@example.com', stopUrl: "s", now: NOW });
    assert.ok(!m.html.includes("<b>"));
  });
  test("a test send is marked", () => {
    assert.ok(buildWinBack({ email: "test@darknode.ai", stopUrl: "s", test: true }).subject.startsWith("[Test]"));
  });
  test("ownDomain ignores webmail and junk", () => {
    assert.equal(ownDomain("a@Example.COM"), "example.com");
    assert.equal(ownDomain("a@outlook.com"), "");
    assert.equal(ownDomain("a@localhost"), "");
    assert.equal(ownDomain("nope"), "");
  });
});

group("winback/wiring", () => {
  test("the stop link needs no sign-in; the owner route is owner only", () => {
    assert.equal(matchRoute("/api/winback/stop", "GET").route.id, "winback-stop");
    assert.equal(matchRoute("/api/winback/stop", "POST").route.auth, "none");
    const { route } = matchRoute("/api/admin/winback", "GET");
    assert.equal(route.id, "admin-winback");
    assert.equal(authorize(route, { kind: "user", claims: {} }).status, 403);
    assert.equal(authorize(route, { kind: "user", claims: { admin: true } }), null);
  });
  test("the daily cron runs the reminder and the Monday cron the digest", () => {
    assert.equal(cronJob(WINBACK_CRON).name, "winback");
    assert.equal(cronJob("0 14 * * MON").name, "digest");
    assert.equal(cronJob(undefined).name, "digest");
  });
  test("the cron does nothing unless WINBACK_CRON is on", async () => {
    assert.ok((await runWinBack({ WINBACK_CRON: "off" })).skipped);
    assert.ok((await runWinBack({ WINBACK_CRON: "on" })).skipped); // not configured
  });
  test("a bad stop token changes nothing", async () => {
    const r = await handleWinBackStop(new Request("https://w/api/winback/stop?u=a&t=bad"), { FIREBASE_SA: "{}", RESEND_KEY: "k", FIREBASE_PROJECT_ID: "p", DIGEST_SECRET: "s" });
    assert.ok((await r.text()).includes("Link not valid"));
  });
  test("deleting an account removes its digest and reminder records", () => {
    assert.ok(KEYED_BY_UID.includes("digest") && KEYED_BY_UID.includes("winback"));
  });
});

// The whole daily run against stubbed Google, Firestore, Durable Object and Resend endpoints.
group("winback/runWinBack end to end", () => {
  const sa = async () => {
    const k = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign"]);
    const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", k.privateKey));
    return JSON.stringify({ client_email: "sa@p.iam", private_key: "-----BEGIN PRIVATE KEY-----\n" + btoa(String.fromCharCode(...der)) + "\n-----END PRIVATE KEY-----\n" });
  };
  const ok = (body) => ({ ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body) });
  const now = Date.now();
  const mkEnv = async (calls) => ({
    WINBACK_CRON: "on", FIREBASE_SA: await sa(), RESEND_KEY: "rk", FIREBASE_PROJECT_ID: "p", DIGEST_API_BASE: "https://w",
    MONITOR: { idFromName: (n) => n, get: (id) => ({ fetch: async () => { calls.push("do:" + id); return ok({ monitors: id === "watcher" ? [{ id: "m1" }] : [] }); } }) },
  });
  const stub = (calls) => async (url, o = {}) => {
    const u = String(url); calls.push((o.method || "GET") + " " + u.replace(/\?.*/, ""));
    if (u.startsWith("https://oauth2.googleapis.com/token")) return ok({ access_token: "tok", expires_in: 3600 });
    if (u.includes("accounts:batchGet")) return ok({ users: [
      { localId: "once", email: "test@darknode.ai", emailVerified: true, createdAt: String(now - 10 * DAY), lastLoginAt: String(now - 10 * DAY) },
      { localId: "watcher", email: "test+w@darknode.ai", emailVerified: true, createdAt: String(now - 10 * DAY), lastLoginAt: String(now - 10 * DAY) },
      { localId: "back", email: "test+b@darknode.ai", emailVerified: true, createdAt: String(now - 10 * DAY), lastLoginAt: String(now - 3 * DAY) },
      { localId: "sent", email: "test+s@darknode.ai", emailVerified: true, createdAt: String(now - 10 * DAY), lastLoginAt: String(now - 10 * DAY) },
    ] });
    if (u.includes("/documents/users?")) return ok({ documents: [{ name: "projects/p/databases/(default)/documents/users/once", fields: { activeDays: { integerValue: "1" } } }] });
    if (u.includes("/documents/winback?")) return ok({ documents: [{ name: "projects/p/databases/(default)/documents/winback/sent", fields: { sentAt: { integerValue: String(now - DAY) } } }] });
    if (u.includes("/documents/digest?")) return ok({});
    if (u.includes("/documents/settings/whitelist")) return { ok: false, status: 404, json: async () => ({}) };
    if (u.endsWith("documents:commit")) { calls.commit = JSON.parse(o.body); return ok({}); }
    if (u.includes("/documents/winback/")) { calls.patch = { url: u, body: JSON.parse(o.body) }; return ok({}); }
    if (u === "https://api.resend.com/emails/batch") { calls.mail = JSON.parse(o.body); return ok({ data: [] }); }
    throw new Error("unexpected fetch " + u);
  };
  test("emails only the person who came once and has no watch, after recording it", async () => {
    const calls = []; const real = globalThis.fetch; globalThis.fetch = stub(calls);
    try {
      const env = await mkEnv(calls);
      const r = await runWinBack(env, now);
      assert.deepEqual(r, { sent: 1 });
      assert.deepEqual(calls.commit.writes.map((w) => w.update.name), ["projects/p/databases/(default)/documents/winback/once"]);
      assert.ok(calls.indexOf("POST https://firestore.googleapis.com/v1/projects/p/databases/(default)/documents:commit") < calls.indexOf("POST https://api.resend.com/emails/batch"));
      assert.equal(calls.mail.length, 1);
      assert.deepEqual(calls.mail[0].to, ["test@darknode.ai"]);
      assert.ok(calls.mail[0].headers["List-Unsubscribe"].startsWith("<https://w/api/winback/stop?u=once&t="));
      assert.ok(calls.includes("do:watcher") && !calls.includes("do:back"));
      // the link in that email turns reminders off
      const link = calls.mail[0].headers["List-Unsubscribe"].slice(1, -1);
      const page = await handleWinBackStop(new Request(link, { method: "POST" }), env);
      assert.ok((await page.text()).includes("Reminders off"));
      assert.ok(calls.patch.url.endsWith("/documents/winback/once?updateMask.fieldPaths=off"));
      assert.deepEqual(calls.patch.body, { fields: { off: { booleanValue: true } } });
      // the digest's token for the same account does not work here
      const { unsubToken, unsubSecret } = await import("../../worker/digest.js");
      const dig = await unsubToken("once", unsubSecret(env));
      calls.patch = null;
      const bad = await handleWinBackStop(new Request("https://w/api/winback/stop?u=once&t=" + dig), env);
      assert.ok((await bad.text()).includes("Link not valid"));
      assert.equal(calls.patch, null);
    } finally { globalThis.fetch = real; }
  });
  // Resend answers `status`; returns the calls made
  const failing = async (status) => {
    const calls = []; const real = globalThis.fetch, base = stub(calls);
    globalThis.fetch = async (url, o = {}) => {
      const u = String(url);
      if (u === "https://api.resend.com/emails/batch") return { ok: false, status, json: async () => ({ message: "refused" }) };
      if (u.includes("/documents/cronRuns/")) { calls.run = JSON.parse(o.body).fields; return ok({}); }
      return base(url, o);
    };
    const err = console.error; console.error = () => {};
    const realDel = [];
    try {
      const env = await mkEnv(calls);
      const inner = globalThis.fetch;
      globalThis.fetch = async (url, o = {}) => { if (o.method === "DELETE") { realDel.push(String(url).split("/documents/")[1]); return ok({}); } return inner(url, o); };
      await runJob({ name: "winback", run: runWinBack }, env);
    } finally { globalThis.fetch = real; console.error = err; }
    return { run: calls.run, deleted: realDel };
  };
  test("a refused batch is retried next time and recorded as a failed run", async () => {
    const r = await failing(422);
    assert.deepEqual(r.deleted, ["winback/once"]);
    assert.equal(r.run.ok.booleanValue, false);
    assert.ok(r.run.note.stringValue.includes("422"));
  });
  test("after a server error it may have gone out, so it is never sent again", async () => {
    const r = await failing(500);
    assert.deepEqual(r.deleted, []);
    assert.equal(r.run.ok.booleanValue, false);
  });
  test("a job switched off on this server records nothing", () => {
    assert.equal(runRecord({ skipped: "off" }), null);
    assert.deepEqual(runRecord({ sent: 2 }, 5), { at: 5, ok: true, sent: 2, note: "" });
  });
});
