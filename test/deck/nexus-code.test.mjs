// Settings > Nexus CLI (public/js/deck/nexus-code.js): create, show, copy and expire a sign-in code.
import { test, group, assert } from "../harness.mjs";
import { register } from "node:module";
const PUB = new URL("../../public", import.meta.url).href;
register("data:text/javascript," + encodeURIComponent(`export async function resolve(s, c, n) { return n(s.startsWith("/js/") ? ${JSON.stringify(PUB)} + s : s, c); }`));
const { group4, nexusCardHtml, wireNexusCard } = await import("../../public/js/deck/nexus-code.js");

function card(call) {
  const ids = {}, el = { querySelector: (s) => (ids[s] = ids[s] || { textContent: "", hidden: s === "#dkNxRow", isConnected: true }) };
  const w = { t: 1e12, ticks: [], stopped: 0, toasts: [], copied: [], $: (s) => el.querySelector("#dkNx" + s) };
  wireNexusCard(el, { toast: (m) => w.toasts.push(m), call, now: () => w.t, tick: (f) => { w.ticks.push(f); return w.ticks.length - 1; }, untick: () => { w.stopped++; }, copy: async (t) => { w.copied.push(t); } });
  return w;
}
const reply = async () => ({ code: "ABCDEFGHJKMN2345", expiresIn: 300 });

group("deck/nexus-code", () => {
  test("a signed-in person can create a code; Test Mode explains why not", () => {
    assert.ok(nexusCardHtml("", true).includes("dkNxNew"));
    const off = nexusCardHtml("", false);
    assert.ok(!off.includes("dkNxNew") && off.includes("need an account"));
    assert.equal(group4("ABCDEFGHJKMN2345"), "ABCD-EFGH-JKMN-2345");
  });
  test("shows the line to paste, copies it, and counts down", async () => {
    const calls = [], w = card(async (p, o) => { calls.push([p, o.method]); return reply(); });
    await w.$("New").onclick();
    assert.deepEqual(calls, [["/api/account/cli-code", "POST"]]);
    assert.equal(w.$("Line").textContent, "/login ABCD-EFGH-JKMN-2345");
    assert.ok(!w.$("Row").hidden && w.$("St").textContent.includes("5:00"));
    w.t += 61000; w.ticks[0]();
    assert.ok(w.$("St").textContent.includes("3:59"));
    await w.$("Copy").onclick();
    assert.deepEqual(w.copied, ["/login ABCD-EFGH-JKMN-2345"]);
  });
  test("an expired code is removed from the page", async () => {
    const w = card(reply);
    await w.$("New").onclick(); w.t += 300000; w.ticks[0]();
    assert.equal(w.$("Line").textContent, "");
    assert.ok(w.$("Copy").hidden && w.stopped === 1 && /expired/.test(w.$("St").textContent));
  });
  test("a new code replaces the old one and its countdown", async () => {
    const w = card(reply);
    await w.$("New").onclick(); await w.$("New").onclick();
    assert.equal(w.stopped, 1); assert.equal(w.ticks.length, 2);
  });
  test("the server's reason is shown when no code can be made", async () => {
    const w = card(async () => { throw new Error("Verify your email address first."); });
    await w.$("New").onclick();
    assert.equal(w.$("St").textContent, "Verify your email address first.");
    assert.ok(!w.$("Row").hidden && w.$("Copy").hidden && !w.$("New").disabled);
  });
});
