// The date and age warning every view shows for a saved threat feed.
import { test, group, assert } from "../harness.mjs";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { feedAge, feedWarn, feedWarnText } from "../../public/js/core/feed-age.js";
const read = (p) => readFileSync(new URL("../../" + p, import.meta.url), "utf8");
const NOW = Date.parse("2026-12-30T12:00:00Z"), ago = (d) => new Date(NOW - d * 864e5).toISOString();

group("core/feed-age", () => {
  test("the real date, and a warning only after 7 days", () => {
    assert.deepEqual(feedAge(ago(3), NOW), { day: "2026-12-27", days: 3, old: false });
    assert.equal(feedWarnText(ago(7), NOW), "");
    assert.equal(feedWarnText(ago(8), NOW), "8 days old, so newer entries may be missing");
    assert.equal(feedAge("2026-09-18T14:30:00.000000+00:00", NOW).days, 102);
  });
  test("a missing or unreadable date is a warning, and nothing from the feed reaches the page", () => {
    for (const x of ["", undefined, "<img src=x>"]) { assert.ok(feedAge(x, NOW).old); assert.ok(feedWarn(x, NOW).includes("Date unknown")); assert.notOk(feedWarn(x, NOW).includes("<img")); }
  });
  test("every view that reads a feed file shows its age", () => {
    // threat-api.js is not loaded by any page; kev-feed.js passes the date on to its callers
    const skip = /engine\.js$|^threat-api\.js$|^core\/kev-feed\.js$/, files = readdirSync(new URL("../../public/js", import.meta.url), { recursive: true }).map(String).filter((f) => f.endsWith(".js") && !skip.test(f) && !f.startsWith("vendor/"));
    const users = files.filter((f) => /["']\/data\/feeds\/|loadKevCatalog\(/.test(read("public/js/" + f)));
    assert.ok(users.length >= 16, "found " + users.length);
    for (const f of users) assert.ok(/feedWarn(?:Text)?\(|setFeedText\(/.test(read("public/js/" + f)), f + " reads a feed without its age warning");
  });
  test("nothing promises a daily or live copy, and there is no schedule", () => {
    assert.notOk(existsSync(new URL("../../.github/workflows/refresh-feeds.yml", import.meta.url)));
    for (const f of ["public/js/landing.js", "public/js/citadel-library.js", "public/js/site-meta.js", "public/js/deck-ui.js", "public/index.html", "public/llms.txt", "README.md"]) assert.notOk(/refreshed daily|live vulnerability feed|live exploitation data/i.test(read(f)), f);
  });
});
