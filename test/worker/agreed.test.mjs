// Results and Security Graph data reach Google only with the user's agreement, whatever the
// client is (worker/agreed.js). The real Worker runs; only fetch is faked.
import { test, assert, group } from "../harness.mjs";
import { readFileSync } from "node:fs";
import worker from "../../worker/worker.js";
import { agreedOnly } from "../../worker/agreed.js";

let ipN = 0;
// Every request the Worker makes for one chat call, as text.
async function sent(body, env = {}) {
  const real = globalThis.fetch, warn = console.warn, out = [];
  globalThis.fetch = async (u, o) => {
    out.push(String(u) + " " + String((o && o.body) || ""));
    return new Response('data: {"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"STOP"}]}\n\n');
  };
  console.warn = () => {};
  try {
    const req = new Request("https://w.test/api/chat", { method: "POST", body: JSON.stringify(body), headers: { "cf-connecting-ip": "203.0.113." + (ipN++ % 250) } });
    const r = await worker.fetch(req, { GEMINI_KEY: "k", ...env });
    assert.equal(r.status, 200, await r.clone().text());
    await r.text();
    assert.ok(out.some((x) => x.includes("generativelanguage")), "Gemini was asked");
    return out.join("\n");
  } finally { globalThis.fetch = real; console.warn = warn; }
}
const u = (content, more) => ({ role: "user", content, ...more });
const GRAPH = "\n\n## Current Security Context\nThe platform security graph contains 3 entities.\nCRITICAL items: 1\nRecent entities:\n- [host] GRAPH-SECRET (critical)";
const lookup = (o) => u('Result of shodan_host(203.0.113.9) from Shodan:\n{"ip":"LOOKUP-SECRET"}', { toolResult: { name: "shodan_host", title: "Host", providerName: "Shodan", args: { ip: "203.0.113.9" }, ok: true, denied: false, error: "", ...o } });

group("Gemini gets only what the user agreed to share", () => {
  // Desktop app 2.56.1, home chat: main.js dai:stream, no marker anywhere.
  const app = (result) => ({ provider: "darknode", model: "darknode", cite: false, messages: [
    { role: "system", content: "You are Darknode AI." }, u("what is in notes.txt?"),
    { role: "assistant", content: '{"tool":"read_file","args":{"path":"/home/me/notes.txt"}}' }, result] });
  const FILE = 'Tool result for read_file:\n{"ok":true,"content":"FILE-SECRET see https://file-secret.example.com/x"}';

  test("app 2.56.1: a read_file result is held back, links in it are not opened, and the model is told why", async () => {
    const t = await sent(app(u(FILE)));
    assert.ok(!/file-secret/i.test(t)); assert.ok(t.includes("what is in notes.txt?"));
    assert.ok(/The read_file result was not shared with this model/.test(t) && /2\.56\.2/.test(t));
  });
  test("app 2.56.2: a result the user agreed to share still arrives, without the marker", async () => {
    const t = await sent(app(u(FILE, { toolResult: { gemini: true } })));
    assert.ok(t.includes("FILE-SECRET")); assert.ok(!t.includes("toolResult"));
  });
  test("Deck in app 2.56.1: graph summary and unmarked lookup result are held back; rules and question stay", async () => {
    const t = await sent({ provider: "gemini", model: "gemini-3.6-flash", messages: [{ role: "system", content: "BASE-PROMPT" + GRAPH }, u("look up this host"), lookup()] });
    assert.ok(!/GRAPH-SECRET|LOOKUP-SECRET|Current Security Context/.test(t));
    for (const keep of ["BASE-PROMPT", "look up this host", "Darknode policy"]) assert.ok(t.includes(keep), keep);
  });
  test("website now: an agreed lookup and an added graph summary still arrive", async () => {
    const t = await sent({ provider: "gemini", model: "gemini-3.6-flash", messages: [{ role: "system", content: "BASE" }, u("why?\n\n--- Attached file: Security Graph summary ---\n```\nThe platform security graph contains 3 entities.\n```"), lookup({ gemini: true })] });
    assert.ok(t.includes("contains 3 entities") && t.includes("LOOKUP-SECRET"));
  });
  test("only a marker of exactly true counts; refusals, errors and typed text pass", () => {
    for (const gemini of [false, "true", 1, null]) assert.ok(!JSON.stringify(agreedOnly([lookup({ gemini })])).includes("LOOKUP-SECRET"), String(gemini));
    const declined = lookup({ ok: false }), typed = u("What does Tool result for read_file: mean?");
    assert.deepEqual(agreedOnly([declined, typed]), [declined, typed]);
  });
  test("the website sends the marker this rule needs, whole messages included", () => {
    const s = readFileSync(new URL("../../public/js/webai.js", import.meta.url), "utf8");
    assert.ok(/toolResult: \{[^}]*gemini: provider === "gemini", ok: !!res\.ok/.test(s));
    assert.ok(/JSON\.stringify\(\{ provider, model, messages \}\)/.test(s));
  });
});
