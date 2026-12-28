// Smart mode had no time limit on Google: a hung model held one request for 128 seconds.
// It now moves on when a model sends no headers, skips it for a while, and still waits for
// a long answer once it has started. No network: fetch and the timer are mocked.
import { test, assert, group } from "../harness.mjs";
import worker from "../../worker/worker.js";

const sse = (...texts) => texts.map((t) => "data: " + JSON.stringify({ candidates: [{ content: { parts: [{ text: t }] } }] }) + "\n\n").join("");
async function smart(upstream) {
  const rf = globalThis.fetch, rt = globalThis.setTimeout, seen = [], waits = [];
  globalThis.setTimeout = (fn, ms, ...a) => { waits.push(ms); return rt(fn, Math.min(ms, 5), ...a); };
  globalThis.fetch = (url, init) => { seen.push((/models\/([^:]+):/.exec(String(url)) || [])[1]); return upstream(String(url), init); };
  try {
    const r = await worker.fetch(new Request("https://w.test/api/smart", { method: "POST", body: JSON.stringify({ input: "hi" }), headers: { "cf-connecting-ip": "203.0.113.9" } }), { GEMINI_KEY: "k1" });
    return { status: r.status, j: await r.json(), seen, waits };
  } finally { globalThis.fetch = rf; globalThis.setTimeout = rt; }
}
const hang = (init) => new Promise((_, no) => init.signal.addEventListener("abort", () => no(new Error("aborted"))));

group("worker: Smart mode does not wait for a hung model", () => {
  test("an answer split over several events is joined; thoughts are left out", async () => {
    const r = await smart(async () => new Response(sse('{"steps":[],"ans', 'wer":"ok"}') + 'data: {"candidates":[{"content":{"parts":[{"text":"hidden","thought":true}]}}]}\n\ndata: {"usageMetadata":{}}\n\n'));
    assert.equal(r.status, 200); assert.equal(r.j.answer, "ok");
  });
  test("a body that is not an event stream is an error, not a crash", async () => {
    assert.equal((await smart(async () => new Response("data: <html>"))).status, 502);
  });
  test("a hung model is dropped after 20 s, the next one answers, and it is skipped next time", async () => {
    const up = (url, init) => (url.includes("gemini-3.6-flash") ? hang(init) : Promise.resolve(new Response(sse('{"answer":"from lite"}'))));
    const a = await smart(up);
    assert.equal(a.j.answer, "from lite"); assert.ok(a.waits.includes(20000));
    assert.deepEqual(a.seen, ["gemini-3.6-flash", "gemini-flash-lite-latest"]);
    assert.deepEqual((await smart(up)).seen, ["gemini-flash-lite-latest"]);
  });
});
