// Reminder emails stay off until they can carry a valid postal address.
import { test, assert, group } from "../harness.mjs";
import { readFileSync } from "node:fs";
import { runWinBack } from "../../worker/winback.js";

group("worker: reminder emails are off", () => {
  test("wrangler.toml ships WINBACK_CRON off, and the job then sends nothing", async () => {
    const v = (readFileSync(new URL("../../worker/wrangler.toml", import.meta.url), "utf8").match(/^WINBACK_CRON = "([^"]*)"/m) || [])[1];
    assert.equal(v, "off");
    const real = globalThis.fetch; let n = 0; globalThis.fetch = async () => { n++; return new Response("{}"); };
    try { assert.ok((await runWinBack({ WINBACK_CRON: v, RESEND_KEY: "x" })).skipped); } finally { globalThis.fetch = real; }
    assert.equal(n, 0);
  });
});
