// Scheduled jobs report how they went to an outside monitor (worker/cron-log.js), and a refused
// Resend key is noticed even when there is nothing to send (worker/digest.js checkMailKey).
import { test, group, assert } from "../harness.mjs";
import { readFileSync } from "node:fs";
import { runRecord, runJob, heartbeat } from "../../worker/cron-log.js";
import { checkMailKey } from "../../worker/digest.js";

const read = (p) => readFileSync(new URL("../../" + p, import.meta.url), "utf8");
const URL_ = "https://hc-ping.com/key/";
// Runs fn with fetch answering `status` (or throwing) -> the calls made
const calls = async (fn, answer = () => new Response("OK")) => {
  const seen = [], real = globalThis.fetch, err = console.error; console.error = () => {};
  globalThis.fetch = async (url, o = {}) => { seen.push({ url: String(url), body: o.body, method: o.method || "GET" }); return answer(String(url)); };
  try { await fn(); } finally { globalThis.fetch = real; console.error = err; }
  return seen;
};
const pings = (seen) => seen.filter((c) => c.url.startsWith("https://hc-ping.com/"));

group("job alerts", () => {
  test("a missing key is a failure; a job that is switched off is silent", () => {
    assert.equal(runRecord({ skipped: "not configured" }, 5).ok, false);
    assert.equal(runRecord({ skipped: "DIGEST_CRON is not on" }), null);
  });
  test("success pings the job's own check, failure pings /fail with the reason", async () => {
    const seen = await calls(async () => {
      await heartbeat({ HEARTBEAT_URL: URL_ }, "digest", runRecord({ sent: 3 }));
      await heartbeat({ HEARTBEAT_URL: URL_ }, "digest", runRecord(new Error("Email provider error (400)")));
    });
    assert.deepEqual(seen.map((c) => c.url), ["https://hc-ping.com/key/digest", "https://hc-ping.com/key/digest/fail"]);
    assert.equal(seen[1].body, "Email provider error (400)");
  });
  test("email addresses are not sent to the monitor", async () => {
    const [c] = await calls(() => heartbeat({ HEARTBEAT_URL: URL_ }, "digest", runRecord(new Error("refused for test@darknode.ai now"))));
    assert.equal(c.body, "refused for [address] now");
  });
  test("no address set, or a job that is off: nothing is sent", async () => {
    assert.equal((await calls(() => heartbeat({}, "digest", runRecord({ sent: 0 })))).length, 0);
    assert.equal((await calls(() => runJob({ name: "winback", run: async () => ({ skipped: "WINBACK_CRON is not on" }) }, { HEARTBEAT_URL: URL_ }))).length, 0);
  });
  test("a job that throws, or whose record can't be saved, is reported; a dead monitor breaks nothing", async () => {
    // saving the record fails, the ping still goes out
    const noStore = (u) => new Response("OK", { status: u.startsWith("https://hc-ping.com/") ? 200 : 500 });
    const threw = pings(await calls(() => runJob({ name: "digest", run: async () => { throw new Error("boom"); } }, { HEARTBEAT_URL: URL_ }), noStore));
    assert.equal(threw[0].url, URL_ + "digest/fail"); assert.equal(threw[0].body, "boom");
    const unsaved = pings(await calls(() => runJob({ name: "digest", run: async () => ({ sent: 1 }) }, { HEARTBEAT_URL: URL_ }), noStore));
    assert.equal(unsaved[0].url, URL_ + "digest/fail"); assert.ok(unsaved[0].body.includes("could not be recorded"));
    await calls(() => runJob({ name: "digest", run: async () => ({ sent: 1 }) }, { HEARTBEAT_URL: URL_ }), () => { throw new Error("down"); });
  });
  test("a refused Resend key throws; a send-only key and an outage don't", async () => {
    const run = (status, name) => calls(() => checkMailKey({ RESEND_KEY: "k" }), () => Response.json({ name, message: "m" }, { status }));
    for (const [s, n] of [[400, "validation_error"], [403, "invalid_api_key"], [401, "missing_api_key"]]) assert.ok(/refused the key/.test(await run(s, n).then(() => "", (e) => e.message)), n);
    for (const [s, n] of [[200], [401, "restricted_api_key"], [429, "rate_limit_exceeded"], [500]]) await run(s, n);
  });
  test("crons name the weekday, because Cloudflare counts 1 as Sunday", () => {
    const crons = JSON.parse(/^crons = (\[.*\])$/m.exec(read("worker/wrangler.toml"))[1]);
    assert.ok(crons.includes("0 14 * * MON"));
    for (const c of crons) assert.ok(!/\d/.test(c.split(" ")[4]), c);
  });
  test("the feed refresh reports a failure as a failure", () => {
    const y = read(".github/workflows/refresh-feeds.yml");
    assert.ok(y.includes("if: always()") && y.includes("job.status != 'success' && '/fail' || ''"));
  });
});
