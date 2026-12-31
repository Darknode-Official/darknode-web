// Unit tests for worker/upgrade-alert.js — the email the owner gets for upgrade requests.
import { test, group, assert } from "../harness.mjs";
import { readFileSync } from "node:fs";
import { pickNew, buildUpgradeAlert, runUpgradeAlert, ownerRow, MAX_ROWS } from "../../worker/upgrade-alert.js";
import { cronJob, UPGRADE_CRON, WINBACK_CRON, MONTHLY_CRON } from "../../worker/worker.js";

const NOW = Date.parse("2026-12-22T15:00:00Z"), MIN = 60000;

group("upgrade-alert/pure", () => {
  test("new requests are picked newest first, already emailed ones are not", () => {
    const r = pickNew([{ id: "a", ts: "2026-12-22T10:00:00Z" }, { id: "b", ts: "2026-12-22T14:00:00Z" }, { id: "c", ts: "2026-12-20T10:00:00Z", notifiedAt: NOW - 2 * 60 * MIN }], NOW);
    assert.deepEqual(r.map((x) => x.id), ["b", "a"]);
  });
  test("at most one email an hour", () => {
    const rows = (ago) => [{ id: "a", ts: "x" }, { id: "b", ts: "x", notifiedAt: NOW - ago * MIN }];
    assert.equal(pickNew(rows(59), NOW).length, 0);
    assert.equal(pickNew(rows(60), NOW).length, 1);
  });
  test("one request: plan, address, note, time and the link", () => {
    const m = buildUpgradeAlert([{ email: "test@darknode.ai", tier: "pro", note: "We are 5 people", ts: "2026-12-22T14:03:22Z" }]);
    assert.equal(m.subject, "Upgrade request: Pro for test@darknode.ai");
    for (const s of ["We are 5 people", "2026-12-22 14:03 UTC", "https://darknode.ai/owner"]) { assert.ok(m.text.includes(s)); assert.ok(m.html.includes(s)); }
  });
  test("untrusted text is escaped and unknown plans are not echoed", () => {
    const m = buildUpgradeAlert([{ email: "test@darknode.ai", tier: "constructor", note: '<img src=x onerror="a">', ts: null }]);
    assert.ok(!m.html.includes("<img"));
    assert.ok(m.subject.includes("Unknown plan"));
  });
  test("a long list is capped and says so", () => {
    const m = buildUpgradeAlert(Array.from({ length: MAX_ROWS + 3 }, () => ({ email: "test@darknode.ai", tier: "team", note: "", ts: null })));
    assert.equal(m.subject, MAX_ROWS + 3 + " new upgrade requests");
    assert.ok(m.text.includes("And 3 more"));
  });
  test("only the admin claim makes a recipient", () => {
    assert.equal(ownerRow({ localId: "a", customAttributes: '{"admin":true}' }).admin, true);
    for (const c of ['{"admin":"true"}', "{}", "null", "not json", undefined]) assert.equal(ownerRow({ localId: "a", customAttributes: c }).admin, false);
  });
});

group("upgrade-alert/wiring", () => {
  test("every production cron maps to its own job", () => {
    const toml = readFileSync(new URL("../../worker/wrangler.toml", import.meta.url), "utf8");
    const crons = JSON.parse(/^crons = (\[.*\])$/m.exec(toml)[1]);
    assert.ok([UPGRADE_CRON, WINBACK_CRON, MONTHLY_CRON].every((c) => crons.includes(c)));
    assert.deepEqual(crons.map((c) => cronJob(c).name).sort(), ["digest", "monthly", "upgrades", "winback"]);
    assert.ok(/\[env\.staging\.vars\][^[]*UPGRADE_CRON = "off"/.test(toml));
  });
  test("off unless UPGRADE_CRON is on and configured", async () => {
    assert.ok((await runUpgradeAlert({ UPGRADE_CRON: "off" })).skipped);
    assert.ok((await runUpgradeAlert({ UPGRADE_CRON: "on" })).skipped);
  });
});

// The whole run against stubbed Google, Firestore and Resend endpoints.
group("upgrade-alert/runUpgradeAlert end to end", () => {
  const sa = async () => {
    const k = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign"]);
    const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", k.privateKey));
    return JSON.stringify({ client_email: "sa@p.iam", private_key: "-----BEGIN PRIVATE KEY-----\n" + btoa(String.fromCharCode(...der)) + "\n-----END PRIVATE KEY-----\n" });
  };
  const ok = (body) => ({ ok: true, status: 200, json: async () => body });
  const req = (id, f = {}) => ({ document: { name: "projects/p/databases/(default)/documents/upgradeRequests/" + id, fields: { uid: { stringValue: "u1" }, email: { stringValue: "forged@example.com" }, tier: { stringValue: "pro" }, note: { stringValue: "hello" }, status: { stringValue: "pending" }, ts: { timestampValue: "2026-12-22T14:00:00Z" }, ...f } } });
  const run = async (rows, { mailStatus = 200, keyStatus = 200 } = {}) => {
    const seen = { commits: [], mail: null, listed: 0 };
    const real = globalThis.fetch;
    globalThis.fetch = async (url, o = {}) => {
      const u = String(url);
      if (u.startsWith("https://oauth2.googleapis.com/token")) return ok({ access_token: "tok", expires_in: 3600 });
      if (u.endsWith(":runQuery")) return ok(rows);
      if (u.includes("accounts:batchGet")) { seen.listed++; return ok({ users: [
        { localId: "own", email: "test+owner@darknode.ai", emailVerified: true, customAttributes: '{"admin":true}' },
        { localId: "off", email: "test+off@darknode.ai", emailVerified: true, disabled: true, customAttributes: '{"admin":true}' },
        { localId: "u1", email: "test@darknode.ai", emailVerified: true },
      ] }); }
      if (u.endsWith("documents:commit")) { seen.commits.push(JSON.parse(o.body).writes); return ok({}); }
      if (u === "https://api.resend.com/emails") { seen.mail = JSON.parse(o.body); return { ok: mailStatus < 400, status: mailStatus, json: async () => ({}) }; }
      if (u === "https://api.resend.com/domains") return { ok: keyStatus < 400, status: keyStatus, json: async () => ({ name: "validation_error", message: "API key is invalid" }) };
      throw new Error("unexpected fetch " + u);
    };
    try { seen.result = await runUpgradeAlert({ UPGRADE_CRON: "on", FIREBASE_SA: await sa(), RESEND_KEY: "k", FIREBASE_PROJECT_ID: "p" }, NOW); }
    catch (e) { seen.error = e; } finally { globalThis.fetch = real; }
    return seen;
  };
  test("emails only the admin, with the requester's real address, and marks the request", async () => {
    const s = await run([req("r1")]);
    assert.deepEqual(s.result, { sent: 1 });
    assert.deepEqual(s.mail.to, ["test+owner@darknode.ai"]);
    assert.ok(s.mail.text.includes("test@darknode.ai") && !JSON.stringify(s.mail).includes("forged"));
    assert.equal(s.commits.length, 1);
    const w = s.commits[0][0];
    assert.ok(w.update.name.endsWith("/upgradeRequests/r1"));
    assert.deepEqual(w.updateMask.fieldPaths, ["notifiedAt"]);
    assert.equal(w.currentDocument.exists, true);
  });
  test("nothing new: no mail and no account listing", async () => {
    const s = await run([req("r1", { notifiedAt: { integerValue: String(NOW - 5 * 3600000) } })]);
    assert.deepEqual(s.result, { sent: 0 });
    assert.ok(!s.mail && !s.listed && !s.commits.length);
  });
  test("nothing new but Resend refuses the key: the run fails", async () => {
    assert.ok(/refused the key/.test((await run([], { keyStatus: 400 })).error.message));
  });
  test("a refused send is reported and the request is unmarked for the next run", async () => {
    const s = await run([req("r1")], { mailStatus: 500 });
    assert.ok(/500/.test(s.error.message));
    assert.equal(s.commits.length, 2);
    assert.deepEqual(s.commits[1][0].update.fields, {});
  });
});
