// The "Send test" button for the weekly digest and monthly summary: the server's 10-minute
// wait (worker/digest.js, worker/monthly.js) and the button that follows it
// (public/js/deck/test-button.js). Also the vendor/product name both the digest and home use.
import { test, group, assert } from "../harness.mjs";
import { generateKeyPairSync } from "node:crypto";
import { testWait, testWaitMsg, handleDigest, buildDigest, fromDoc, toFields } from "../../worker/digest.js";
import { handleSummary, cleanSnapshot } from "../../worker/monthly.js";
import { kevName } from "../../public/js/core/kev-name.js";
import { testButton } from "../../public/js/deck/test-button.js";

const MIN = 60000;

group("email test wait: names", () => {
  test("a product that already starts with its vendor is not prefixed again", () => {
    assert.equal(kevName("Acronis", "Acronis Backup"), "Acronis Backup");
    assert.equal(kevName("Vite", "Vite"), "Vite");
    assert.equal(kevName("ADOdb", "adodb"), "adodb");
    assert.equal(kevName("Mitel", "MiCollab"), "Mitel MiCollab");
    assert.equal(kevName("Go", "Google Chrome"), "Go Google Chrome");
    assert.equal(kevName("Acronis", ""), "Acronis");
    assert.equal(kevName("", "Backup"), "Backup");
    assert.equal(kevName(undefined, null), "");
  });
  test("the digest says it once in text and HTML", () => {
    const now = Date.parse("2026-12-21T00:00:00Z");
    const d = buildDigest({ kev: [{ cve: "CVE-2026-0001", vendor: "Acronis", product: "Acronis Backup", dateAdded: "2026-12-20" }], now, unsubUrl: "https://x/u" });
    assert.ok(d.text.includes("CVE-2026-0001 Acronis Backup"));
    assert.ok(d.html.includes(">Acronis Backup"));
    assert.ok(!/Acronis Acronis/.test(d.text + d.html));
  });
});

group("email test wait: server", () => {
  test("time left counts down and never leaves 0 to 10 minutes", () => {
    assert.equal(testWait({}, 5), 0);
    assert.equal(testWait({ lastTest: 1000 }, 1000), 10 * MIN);
    assert.equal(testWait({ lastTest: 1000 }, 1000 + 4 * MIN), 6 * MIN);
    assert.equal(testWait({ lastTest: 1000 }, 1000 + 10 * MIN), 0);
    assert.equal(testWait({ lastTest: 9e12 }, 1000), 10 * MIN);
    assert.ok(testWaitMsg({ lastTest: 1000 }, 1000 + 9 * MIN).endsWith("Try again in 1 minute."));
    assert.ok(testWaitMsg({ lastTest: 1000 }, 1000 + 2.5 * MIN).endsWith("Try again in 8 minutes."));
  });

  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
  const env = { FIREBASE_PROJECT_ID: "demo", RESEND_KEY: "x", FIREBASE_SA: JSON.stringify({ client_email: "a@example.com", private_key: privateKey }) };
  const principal = { uid: "u1", email: "test@darknode.ai", claims: { email_verified: true, plan: "pro" } };
  const json = (body, status = 200) => ({ body, status });
  const snap = cleanSnapshot({ at: Date.now(), domains: [{ domain: "example.com", grade: "B", at: Date.now() }] });
  for (const [name, handle, stored] of [["digest", handleDigest, {}], ["summary", handleSummary, { on: true, snap }]]) {
    test(name + ": sending reports the wait, reloading still does, a second send is refused", async () => {
      let doc = { fields: toFields(stored) }, mails = 0;
      const real = globalThis.fetch;
      globalThis.fetch = async (url, o = {}) => {
        url = String(url);
        if (url.includes("oauth2.googleapis.com")) return Response.json({ access_token: "t", expires_in: 3600 });
        if (url.includes("api.resend.com")) { mails++; return Response.json({ id: "1" }); }
        if (url.includes("firestore")) { if (o.method === "PATCH") doc = JSON.parse(o.body); return Response.json(doc); }
        return Response.json({ data: [] });
      };
      try {
        const get = () => handle({ method: "GET" }, env, "prefs", json, principal), send = () => handle({ method: "POST" }, env, "test", json, principal);
        assert.equal((await get()).body.testWait, 0);
        const r = await send();
        assert.equal(r.status, 200, JSON.stringify(r.body));
        assert.ok(r.body.testWait > 9 * MIN && r.body.testWait <= 10 * MIN);
        assert.ok((await get()).body.testWait > 9 * MIN);
        const again = await send();
        assert.equal(again.status, 429);
        assert.ok(again.body.error.includes("10 minutes"));
        assert.equal(mails, 1);
        assert.equal(fromDoc(doc).on, !!stored.on);
      } finally { globalThis.fetch = real; }
    });
  }
});

group("email test wait: button", () => {
  const rig = (send, load = async () => ({})) => {
    const tb = { disabled: true, textContent: "Send test" }, st = { textContent: "Base" };
    let t = 1e6; const timers = [];
    const b = testButton(tb, st, { send, load, now: () => t, later: (fn, ms) => timers.push([t + ms, fn]) });
    const tick = (ms) => { t += ms; for (const x of timers.splice(0)) (x[0] <= t ? x[1]() : timers.push(x)); };
    return { tb, st, b, tick };
  };
  test("after a test it stays off for the wait, keeps the message, then comes back", async () => {
    const { tb, st, b, tick } = rig(async () => ({ to: "test@darknode.ai", testWait: 10 * MIN }));
    b.set(true, 0); assert.equal(tb.disabled, false);
    const p = tb.onclick(); assert.equal(tb.textContent, "Sending"); assert.ok(tb.disabled); await p;
    assert.ok(tb.disabled); assert.equal(tb.textContent, "Sent");
    assert.ok(st.textContent.startsWith("Test sent to test@darknode.ai."));
    b.set(false); b.set(true); assert.ok(tb.disabled, "switching the email off and on does not skip the wait");
    tick(9 * MIN); assert.ok(tb.disabled);
    tick(MIN); assert.equal(tb.disabled, false); assert.equal(tb.textContent, "Send test");
    assert.ok(st.textContent.startsWith("Test sent to"));
  });
  test("reopening Settings during the wait says when the next one can go", () => {
    const { tb, st, b, tick } = rig();
    b.set(true, 3 * MIN);
    assert.ok(tb.disabled); assert.ok(st.textContent.includes("You can send another at"));
    tick(3 * MIN); assert.equal(tb.disabled, false); assert.equal(st.textContent, "Base");
  });
  test("a failed send can be retried at once; a 429 asks the server how long is left", async () => {
    const fail = rig(async () => { throw new Error("Email provider error"); });
    fail.b.set(true, 0); await fail.tb.onclick();
    assert.equal(fail.tb.disabled, false); assert.equal(fail.st.textContent, "Email provider error");
    const busy = rig(async () => { throw Object.assign(new Error("Try again in 2 minutes."), { status: 429 }); }, async () => ({ testWait: 2 * MIN }));
    busy.b.set(true, 0); await busy.tb.onclick();
    assert.ok(busy.tb.disabled); assert.equal(busy.st.textContent, "Try again in 2 minutes.");
    busy.tick(2 * MIN); assert.equal(busy.tb.disabled, false);
  });
  test("an older server without testWait: held for 10 minutes after a send, free on load", async () => {
    const { tb, b, tick } = rig(async () => ({ to: "test@darknode.ai" }));
    b.set(true, 0); await tb.onclick(); assert.ok(tb.disabled); tick(10 * MIN); assert.equal(tb.disabled, false);
  });
  test("not ready (unverified, or the summary is off) stays off with no wait note", () => {
    const { tb, st, b } = rig(); b.set(false, 5 * MIN);
    assert.ok(tb.disabled); assert.equal(tb.textContent, "Send test"); assert.equal(st.textContent, "Base");
  });
});
