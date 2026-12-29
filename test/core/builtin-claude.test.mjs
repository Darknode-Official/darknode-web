// Claude on Darknode's own key is one setting (public/js/core/builtin-claude.js). Off means the
// Worker refuses it and no price, menu, FAQ, docs or Terms text offers it; the code stays.
import { test, assert, group } from "../harness.mjs";
import { readFileSync } from "node:fs";
import worker from "../../worker/worker.js";
import { CLAUDE_ON, CLAUDE_DAILY_USD } from "../../public/js/core/builtin-claude.js";
import { TOS_HTML } from "../../public/js/legal.js";

const read = (f) => readFileSync(new URL("../../public/js/" + f, import.meta.url), "utf8");
const ask = async (env) => {
  const r = await worker.fetch(new Request("https://w.test/api/chat", { method: "POST", headers: { "cf-connecting-ip": "198.51.100.7" }, body: JSON.stringify({ provider: "anthropic", model: "claude-opus-5-6", messages: [{ role: "user", content: "hi" }] }) }), env);
  return { status: r.status, body: await r.json() };
};

group("built-in Claude is one setting", () => {
  test("off, the Worker says so and names what to do; on, the usual checks run", async () => {
    const env = { ANTHROPIC_KEY: "k", FIREBASE_PROJECT_ID: "p" };
    const off = await ask({ ...env, CLAUDE_DAILY_USD: "0" });
    assert.equal(off.status, 503); assert.equal(off.body.code, "claude_off");
    assert.ok(/pick a Gemini model/.test(off.body.error) && !/shared limit/.test(off.body.error) && off.body.error.length <= 200);
    assert.equal((await ask({ ...env, CLAUDE_DAILY_USD: "3" })).status, 401);
    assert.equal((await ask(env)).status, CLAUDE_ON ? 401 : 503, "with nothing set in wrangler.toml, the shared setting decides");
    assert.equal(CLAUDE_ON, CLAUDE_DAILY_USD > 0);
  });
  test("every offer of it is behind the setting", () => {
    assert.equal(/Claude|Anthropic/.test(TOS_HTML), CLAUDE_ON);
    const OFFER = /Claude (Fable|Opus|Sonnet|Haiku) \d|on Claude\b|Anthropic when|Anthropic Claude|Claude models? (and|goes)|to a Claude model/;
    for (const f of ["landing.js", "docs.js", "legal.js", "deck-ui.js"]) {
      const s = read(f), rest = s.replace(/CLAUDE_ON \? "[^"]*" : "[^"]*"/g, "").replace(/^\s*claude:\s+\[\{.*$/m, ""); // the list for a user's own key
      assert.ok(rest.length < s.length, f + " uses the setting");
      const m = OFFER.exec(rest); assert.ok(!m, f + " offers built-in Claude: " + (m && rest.slice(m.index - 60, m.index + 60)));
    }
    assert.ok(/const MODELS = CLAUDE_ON \? \[\.\.\.DARKNODE_MODELS, \.\.\.CLAUDE_MODELS\] : DARKNODE_MODELS;/.test(read("webai.js")));
  });
  test("a user's own Claude key works on models Anthropic still serves", () => {
    const web = read("webai.js"), own = /claude:\s+\[(\{.*?\})\],/.exec(read("deck-ui.js"))[1];
    assert.ok(/claude:\s+\{ name: "Claude",\s+def: "claude-sonnet-5-6" \}/.test(web));
    assert.ok(!/sonnet-4-5|opus-4-1/.test(own), "retired models are not offered");
    assert.ok(/if \(provider === "claude"\) return streamClaude\(/.test(web) && /https:\/\/api\.anthropic\.com\/v1\/messages/.test(web));
  });
});
