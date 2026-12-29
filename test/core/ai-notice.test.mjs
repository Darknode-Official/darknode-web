// While the Gemini key is on Google's free tier, every place that sends text to Gemini must say
// that Google may use it (public/js/core/ai-notice.js says when to remove all of this).
import { test, assert, group } from "../harness.mjs";
import { readFileSync, readdirSync } from "node:fs";
import { GEMINI_NOTICE, forGemini } from "../../public/js/core/ai-notice.js";
import { TOS_HTML } from "../../public/js/legal.js";

const ROOT = new URL("../../public/js/", import.meta.url);
const files = readdirSync(ROOT, { recursive: true }).filter((f) => f.endsWith(".js"));
const read = (f) => readFileSync(new URL(f, ROOT), "utf8");

group("Gemini privacy notice", () => {
  test("every file that sends to Gemini, or runs Smart mode, shows it", () => {
    const senders = files.filter((f) => { const s = read(f); return /provider['"]?: *['"](gemini|darknode)['"]/.test(s) || /import \{ smartInterpret \}/.test(s); });
    assert.ok(senders.length >= 5, senders.join(", "));
    for (const f of senders) assert.ok(read(f).includes("GEMINI_NOTICE"), f + " sends to Gemini without the notice");
  });
  test("it says use, review and what not to send; the Terms, Privacy tab and FAQ agree", () => {
    assert.ok(/improve its products.*reviewers may read.*passwords/.test(GEMINI_NOTICE));
    for (const t of [TOS_HTML, read("docs.js"), read("landing.js")]) assert.ok(/Google may use what you send/.test(t) && /reviewers may read/.test(t));
    for (const t of [TOS_HTML, read("docs.js"), read("landing.js"), read("auth.js")]) assert.ok(/before (we added )?this notice/.test(t) && /not available in the (EEA, the UK|European Economic Area, the United Kingdom) or Switzerland/.test(t));
  });
  test("Security Graph data reaches Gemini only when the user adds it, with the notice beside the button", () => {
    const s = read("webai.js");
    assert.ok(s.includes("const ctx = provider && provider !== 'gemini' ? graphSummary() : '';"));
    assert.equal(s.match(/graphSummary\(\)/g).length, 3, "defined, used for other models, and used by the button");
    assert.ok(/id="aiGraph">Include Security Graph summary<\/button><span>\$\{GEMINI_NOTICE\}/.test(s));
    assert.deepEqual(files.filter((f) => read(f).includes("_securityGraphContext")).sort(), ["auth.js", "webai.js"]);
  });
  test("integration results reach Gemini only after a click that says so, never by Always allow", () => {
    const r = (o) => ({ role: "user", content: "secret", toolResult: { providerName: "Shodan", ok: true, ...o } });
    assert.ok(!JSON.stringify(forGemini(r({}))).includes("secret")); assert.equal(forGemini(r({ gemini: true })).content, "secret");
    assert.equal(forGemini(r({ ok: false })).content, "secret", "a refusal or an error is not a result");
    const plain = { role: "user", content: "hi" }; assert.equal(forGemini(plain), plain);
    const s = read("webai.js");
    assert.ok(/provider === "gemini" \? rest\.map\(forGemini\) : rest/.test(s));
    assert.ok(/if \(!gemini && allowed\(\)\.has/.test(s) && /askPermission\(call, ctrl\.signal, provider === "gemini"\)/.test(s));
    for (const t of [TOS_HTML, read("docs.js")]) assert.ok(/only when you add it to a message/.test(t) && /asks every time, because the result goes to Google/.test(t) && !/sends a short summary of your Security Graph with each message/.test(t));
  });
});
