// The desktop app's usage heartbeat (public/js/usage-ping.js). The owner page shows the
// result per person (deck/owner.js).
import { test, group, assert } from "../harness.mjs";
import { pingAppUsage, usageOff, setUsageOff, OFF_KEY } from "../../public/js/usage-ping.js";

const mem = () => { const m = new Map(); return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) }; };
const appWin = (native = {}) => ({ darknode: { desktop: { shell: "web", version: "2.55.4", platform: "linux" }, native } });
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

group("usage ping (desktop app)", () => {
  test("a browser never sends anything", async () => {
    let calls = 0;
    assert.equal(await pingAppUsage({ win: {}, store: mem(), api: async () => { calls++; } }), "not-app");
    assert.equal(calls, 0);
  });
  test("the app sends version, OS and VM counts, then waits 6 hours", async () => {
    const store = mem(), sent = [];
    const api = async (path, o) => { sent.push([path, o]); return { ok: true }; };
    const win = appWin({ vmUsage: async () => ({ count: 2, running: 1, lastStart: 1790000000000, disk: "/secret" }) });
    assert.equal(await pingAppUsage({ win, store, api, now: 1e13 }), "sent");
    assert.equal(sent[0][0], "/api/v1/usage");
    assert.deepEqual(sent[0][1].body, { product: "app", version: "2.55.4", os: "linux", vm: { count: 2, running: 1, lastStart: 1790000000000 } });
    assert.equal(await pingAppUsage({ win, store, api, now: 1e13 + 3600e3 }), "skipped");
    assert.equal(await pingAppUsage({ win, store, api, now: 1e13 + 7 * 3600e3 }), "sent");
  });
  test("an app without the VM bridge still reports itself", async () => {
    const sent = [];
    await pingAppUsage({ win: appWin(), store: mem(), api: async (p, o) => sent.push(o.body), now: 1e13 });
    assert.equal(sent[0].vm, undefined);
  });
  test("turning it off stops it; a failed send is retried next time", async () => {
    const store = mem();
    setUsageOff(true, store);
    assert.equal(store.getItem(OFF_KEY), "1");
    assert.ok(usageOff(store));
    assert.equal(await pingAppUsage({ win: appWin(), store, api: async () => {}, now: 1e13 }), "off");
    setUsageOff(false, store);
    assert.equal(await pingAppUsage({ win: appWin(), store, api: async () => { throw new Error("down"); }, now: 1e13 }), "failed");
    assert.equal(await pingAppUsage({ win: appWin(), store, api: async () => ({}), now: 1e13 + 1 }), "sent");
  });
});
