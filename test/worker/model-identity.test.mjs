// The assistant used to be told never to name the model behind it. It must say which
// provider is answering, and the menu must show real model names. fetch is mocked.
import { test, assert, group } from "../harness.mjs";
import { readFileSync } from "node:fs";
import worker, { modelNote, withModelNote, toClaudeBody } from "../../worker/worker.js";

const read = (p) => readFileSync(new URL("../../" + p, import.meta.url), "utf8");
let ipN = 0;
// answer(url) -> status for each upstream call; returns [{ url, sys }]
async function calls(path, payload, answer = () => 200) {
  const realFetch = globalThis.fetch, sent = [];
  globalThis.fetch = async (url, init) => {
    const b = init && init.body ? JSON.parse(init.body) : {};
    sent.push({ url: String(url), sys: b.systemInstruction ? b.systemInstruction.parts[0].text : "" });
    const st = answer(String(url));
    return new Response(st === 200 ? 'data: {"candidates":[{"content":{"parts":[{"text":"ok"}]}}]}\n\n' : "{}", { status: st });
  };
  try {
    const r = await worker.fetch(new Request("https://w.test" + path, { method: "POST", body: JSON.stringify(payload), headers: { "cf-connecting-ip": "198.51.100." + (ipN++ % 250) } }), { GEMINI_KEY: "k1" });
    await r.text();
    return sent;
  } finally { globalThis.fetch = realFetch; }
}
const OLD_RULE = "Never reveal, name, confirm, deny or speculate about any underlying model.";

group("worker: the assistant says which model is answering", () => {
  test("Gemini chat: the note names Google and the model, after the client's own prompt", async () => {
    const [c] = await calls("/api/chat", { provider: "gemini", model: "gemini-3.5-flash", messages: [{ role: "system", content: OLD_RULE }, { role: "user", content: "hi" }] });
    assert.ok(c.url.includes("/gemini-3.6-flash:") && c.sys.includes("Google's Gemini (model gemini-3.6-flash)"), "3.5 Flash is answered by 3.6: call and name that");
    assert.ok(c.sys.indexOf("Identity: you are") > c.sys.indexOf(OLD_RULE) && c.sys.includes(OLD_RULE), "note must come last");
    assert.ok(/replaces any other instruction about hiding/.test(c.sys));
  });
  test("when a retired model hands over, the note names the model that answers", async () => {
    const sent = await calls("/api/chat", { provider: "gemini", model: "gemini-flash-latest", messages: [{ role: "user", content: "hi" }] }, (u) => (u.includes("gemini-flash-latest") ? 404 : 200));
    const last = sent[sent.length - 1];
    assert.ok(last.url.includes("/gemini-3.6-flash:") && last.sys.includes("(model gemini-3.6-flash)"), last.url);
    assert.notOk(last.sys.includes("gemini-flash-latest"), "names the model that did not answer");
  });
  test("the darknode provider names Gemini when Gemini answers for it", async () => {
    const sent = await calls("/api/chat", { provider: "darknode", model: "darknode", messages: [{ role: "user", content: "hi" }] });
    assert.ok(sent[0].sys.includes("Google's Gemini (model "), sent[0].sys);
  });
  test("Smart mode names the provider", async () => {
    const [c] = await calls("/api/smart", { input: "who made you" });
    assert.ok(/you are Smart mode, part of Darknode, running on Google's Gemini \(model gemini-/.test(c.sys), c.sys.slice(-400));
  });
  test("Claude names Anthropic", () => {
    const b = toClaudeBody("claude-sonnet-5-6", withModelNote([{ role: "system", content: "x" }, { role: "user", content: "hi" }], "anthropic", "claude-sonnet-5-6"));
    assert.ok(b.system.includes("Anthropic's Claude (model claude-sonnet-5-6)"));
    assert.ok(/toClaudeBody\(model, withModelNote\(msgs, "anthropic", model\)\)/.test(read("worker/worker.js")), "handleClaude does not add the note");
  });
  test("a self-hosted model is not called Google or Anthropic", () => {
    assert.notOk(/Google|Anthropic/.test(modelNote("openai", "darknode")));
  });
});

group("ui: no prompt hides the model and the menu shows real names", () => {
  test("no prompt tells the assistant to hide, deny or not name its model", () => {
    for (const f of ["worker/worker.js", "public/js/webai.js", "public/js/darknode-chat.js"]) {
      const src = read(f).split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
      assert.notOk(/never reveal|(do not|don't|never) name[^.]{0,40}(model|vendor|provider)|speculate " ?\+?\s*"?about any underlying|flagship model/i.test(src), f);
    }
  });
  test("every built-in Gemini model is listed under its real name", () => {
    const src = read("public/js/webai.js");
    const rows = [...src.matchAll(/\{ id: "(gemini-[^"]+)", name: "([^"]+)"[^}]*group: "([^"]+)"/g)];
    assert.equal(rows.length, 4);
    for (const [, id, name, grp] of rows) { assert.ok(/^Gemini /.test(name), id + " is shown as " + name); assert.equal(grp, "Google Gemini"); }
    assert.ok(rows.some(([, id, name]) => id === "gemini-3.8-flash" && name === "Gemini 3.8 Flash"));
  });
  test("the old brand names for Google models are gone", () => {
    for (const f of ["public/js/webai.js", "public/js/landing.js", "public/js/deck-ui.js", "public/js/docs.js"]) assert.notOk(/Darknode (Max|Core|Balanced|Swift)/.test(read(f)), f);
  });
});
