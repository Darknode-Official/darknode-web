// Settings > Nexus CLI (public/js/deck/nexus-code.js): create, show, copy and expire a sign-in code.
import { test, group, assert } from "../harness.mjs";
import { register } from "node:module";
const PUB = new URL("../../public", import.meta.url).href;
register("data:text/javascript," + encodeURIComponent(`export async function resolve(s, c, n) { return n(s.startsWith("/js/") ? ${JSON.stringify(PUB)} + s : s, c); }`));
const { group4, nexusCardHtml, wireNexusCard, computersHtml } = await import("../../public/js/deck/nexus-code.js");

function card(codes, { list = async () => ({ computers: [] }), yes = true } = {}) {
  const call = (p, o = {}) => (p === "/api/account/nexus-computers" ? list(o) : codes(p, o));
  const ids = {}, el = { querySelector: (s) => (ids[s] = ids[s] || { textContent: "", hidden: s === "#dkNxRow", isConnected: true }) };
  const w = { t: 1e12, ticks: [], stopped: 0, toasts: [], copied: [], $: (s) => el.querySelector("#dkNx" + s) };
  wireNexusCard(el, { onFocus: (f) => { w.focus = f; }, confirm: async () => { w.asked = (w.asked || 0) + 1; return yes; }, toast: (m) => w.toasts.push(m), call, now: () => w.t, tick: (f) => { w.ticks.push(f); return w.ticks.length - 1; }, untick: () => { w.stopped++; }, copy: async (t) => { w.copied.push(t); } });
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
  test("lists each computer by name and dates, or as Nexus, and escapes the name", () => {
    const h = computersHtml([{ id: "a1", name: '<img src=x onerror="x">', created: "2026-12-29T12:00:00Z", lastUsed: "2026-12-30T12:00:00Z" }, { id: "b2", name: "", created: "2026-12-28T12:00:00Z", lastUsed: "" }]);
    assert.ok(!h.includes("<img") && h.includes("&lt;img src=x onerror=&quot;x&quot;&gt;"));
    assert.ok(/>Nexus<\/div>/.test(h) && /Connected [^.]*2026[^.]*\. Last used [^.]*2026/.test(h) && h.includes("Last used unknown"));
    assert.deepEqual(h.match(/data-out="\w+"/g), ['data-out="a1"', 'data-out="b2"', 'data-out="all"']);
    assert.equal(computersHtml([]), "");
    assert.ok(nexusCardHtml("", true).includes("dkNxList") && !nexusCardHtml("", false).includes("dkNxList"));
  });
  const press = (w, id) => { const b = { dataset: { out: id }, disabled: false }; return w.$("List").onclick({ target: { closest: () => b } }).then(() => b); };
  const flush = () => new Promise((r) => setTimeout(r));
  test("signs out one computer, and all of them only after a yes", async () => {
    const sent = [], list = async (o) => { if (o.method) sent.push(o.body); return { computers: [], removed: 1 }; };
    const w = card(reply, { list });
    await press(w, "a1"); assert.deepEqual(sent, [{ id: "a1" }]); assert.equal(w.asked, undefined);
    await press(w, "all"); assert.deepEqual(sent[1], { all: true }); assert.equal(w.asked, 1);
    const no = card(reply, { list, yes: false });
    await press(no, "all"); assert.equal(sent.length, 2);
  });
  test("a failed list or sign-out says why and can be tried again", async () => {
    const w = card(reply, { list: async () => { throw new Error("Too many <requests> today."); } }); await flush();
    assert.ok(w.$("List").innerHTML.includes("Too many &lt;requests&gt; today."));
    assert.equal((await press(w, "a1")).disabled, false); assert.deepEqual(w.toasts, ["Too many <requests> today."]);
  });
  test("coming back to the page reloads the list, until the page is gone", async () => {
    let n = 0; const w = card(reply, { list: async () => { n++; return { computers: [] }; } }); await flush();
    assert.notEqual(w.focus(), false); assert.equal(n, 2);
    w.$("List").isConnected = false; assert.equal(w.focus(), false); assert.equal(n, 2);
  });
});
