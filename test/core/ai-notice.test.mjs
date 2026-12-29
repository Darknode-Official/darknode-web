// While the Gemini key is on Google's free tier, every place that sends text to Gemini must say
// that Google may use it (public/js/core/ai-notice.js says when to remove all of this).
import { test, assert, group } from "../harness.mjs";
import { readFileSync, readdirSync } from "node:fs";
import { GEMINI_NOTICE } from "../../public/js/core/ai-notice.js";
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
});
