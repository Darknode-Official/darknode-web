// The country block (worker/region.js): no path may use Darknode's Gemini key for someone in the
// EEA, the UK or Switzerland. The real Worker runs; only fetch is faked.
import { test, assert, group } from "../harness.mjs";
import { readFileSync } from "node:fs";
import worker from "../../worker/worker.js";
import { geminiBlocked, REGION_MESSAGE } from "../../worker/region.js";

let ipN = 0;
const GPU = "https://gpu.test/v1/chat/completions";
async function ask(path, body, country, env = {}) {
  const real = globalThis.fetch, warn = console.warn, seen = [];
  globalThis.fetch = async (u) => {
    u = String(u); seen.push(u);
    if (u === GPU) { if (env.gpuDown) throw new Error("down"); return new Response('data: {"choices":[{"delta":{"content":"gpu"}}]}\n\ndata: [DONE]\n\n'); }
    return new Response('data: {"candidates":[{"content":{"parts":[{"text":"{\\"steps\\":[],\\"answer\\":\\"ok\\"}"}]},"finishReason":"STOP"}]}\n\n');
  };
  console.warn = () => {};
  try {
    const req = new Request("https://w.test" + path, { method: "POST", body: JSON.stringify(body), headers: { "cf-connecting-ip": "198.51.100." + (ipN++ % 250) } });
    if (country) Object.defineProperty(req, "cf", { value: { country } });
    const r = await worker.fetch(req, { GEMINI_KEY: "k", ...env });
    return { status: r.status, text: await r.text(), google: seen.filter((u) => u.includes("generativelanguage")).length };
  } finally { globalThis.fetch = real; console.warn = warn; }
}
const chat = (provider, model) => ["/api/chat", { provider, model, messages: [{ role: "user", content: "hi" }] }];
const ROUTES = { "a Gemini model": chat("gemini", "gemini-3.6-flash"), "the chat bubble": chat("gemini", "gemini-flash-lite-latest"), "the desktop app": chat("darknode", "darknode"), "Smart mode": ["/api/smart", { input: "hi" }] };

group("Gemini country block", () => {
  test("covers the 27 EU countries, Iceland, Liechtenstein, Norway, the UK and Switzerland, and no one else", () => {
    const at = (country) => geminiBlocked({ cf: { country } });
    const eea = "AT BE BG HR CY CZ DK EE FI FR DE GR HU IE IT LV LT LU MT NL PL PT RO SK SI ES SE IS LI NO".split(" ");
    assert.equal(eea.length, 30);
    for (const c of [...eea, "GB", "CH", "de"]) assert.ok(at(c), c);
    for (const c of ["US", "IN", "CA", "AU", "RS", "TR", "UA", "XX", "T1", ""]) assert.ok(!at(c), c);
    assert.ok(!geminiBlocked({}));
  });
  for (const [name, [path, body]] of Object.entries(ROUTES)) test(name + " is refused in Germany, the UK and Switzerland with the reason, and works in the US", async () => {
    for (const c of ["DE", "GB", "CH"]) {
      const r = await ask(path, body, c);
      assert.equal(r.status, 451, c); assert.equal(r.google, 0, "nothing may reach Google");
      assert.deepEqual(JSON.parse(r.text), { error: REGION_MESSAGE, code: "region" });
    }
    const us = await ask(path, body, "US");
    assert.equal(us.status, 200, us.text); assert.ok(us.google >= 1);
  });
  test("the flagship on its own server still answers there; its Gemini fallback does not", async () => {
    const up = await ask(...ROUTES["the desktop app"], "FR", { DARKNODE_URL: GPU });
    assert.equal(up.status, 200); assert.ok(up.text.includes("gpu")); assert.equal(up.google, 0);
    const down = await ask(...ROUTES["the desktop app"], "FR", { DARKNODE_URL: GPU, gpuDown: true });
    assert.equal(down.status, 451); assert.equal(down.google, 0);
  });
  test("Claude and the routes that use no AI are not blocked", async () => {
    const c = await ask(...chat("anthropic", "claude-haiku-5-5"), "DE", { ANTHROPIC_KEY: "k", CLAUDE_DAILY_USD: "3" });
    assert.equal(c.status, 401, "asks for sign-in as everywhere else");
    const real = new Request("https://w.test/api/v1/health"); Object.defineProperty(real, "cf", { value: { country: "DE" } });
    assert.equal((await worker.fetch(real, {})).status, 200);
  });
  test("the message fits where the assistant shows it, and new uses of the key are noticed", () => {
    assert.ok(REGION_MESSAGE.length <= 200, String(REGION_MESSAGE.length));
    const w = readFileSync(new URL("../../worker/worker.js", import.meta.url), "utf8");
    assert.equal(w.match(/\bgeminiChat\(/g).length, 3, "a new caller of geminiChat needs the country check");
    assert.equal(w.match(/env\.GEMINI_KEY\b/g).length, 2, "a new use of GEMINI_KEY needs the country check");
  });
});
