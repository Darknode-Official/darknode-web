import { test, group, assert } from "../harness.mjs";
import { cleanSnapshot, accountTier, buildMonthly, MAX_FIXES } from "../../worker/monthly.js";
import { cronJob, MONTHLY_CRON, WINBACK_CRON } from "../../worker/worker.js";
import { unsubToken } from "../../worker/digest.js";
import { KEYED_BY_UID } from "../../worker/account-delete.js";

const NOW = Date.UTC(2027, 0, 1, 14);
const DAY = 86400000;

group("worker/monthly summary", () => {
  test("snapshot is cleaned: bad domains, grades and severities dropped or defaulted, lists capped", () => {
    const s = cleanSnapshot({
      org: "Acme\u0000 Dental <b>", domains: [{ domain: "Acme.Example", grade: "B", score: 86.4, fail: 0, warn: 3, at: NOW - DAY }, { domain: "not a domain", grade: "A" }, { domain: "x.test", grade: "Z", score: "oops", at: NOW + 9 * DAY }],
      open: { total: 14, critical: 1, high: -2 }, fixes: Array.from({ length: 14 }, (_, i) => ({ title: "Issue " + i, severity: i ? "medium" : "nonsense", fix: "x".repeat(900) })).concat([{ title: "" }]),
      readiness: { ce: { gap: 2, checked: 1, none: 2 }, cis: { gap: 3 } }, extra: "dropped",
    }, NOW);
    assert.equal(s.org, "Acme  Dental <b>");
    assert.deepEqual(s.domains, [{ domain: "acme.example", grade: "B", score: 86, fail: 0, warn: 3, at: NOW - DAY }, { domain: "x.test", grade: "N/A", score: null, fail: 0, warn: 0, at: null }]);
    assert.deepEqual(s.open, { total: 14, critical: 1, high: 0 });
    assert.equal(s.fixes.length, MAX_FIXES); assert.equal(s.fixes[0].severity, "info"); assert.equal(s.fixes[1].fix.length, 400);
    assert.deepEqual(s.readiness, { ce: { gap: 2, checked: 1, none: 2 }, cis: { gap: 3, checked: 0, none: 0 } });
    assert.equal(s.at, NOW); assert.ok(!("extra" in s));
    assert.equal(cleanSnapshot(null), null); assert.equal(cleanSnapshot("x"), null);
  });
  test("plan from custom claims, else the users doc tier, else free", () => {
    assert.equal(accountTier({ customAttributes: '{"admin":true}' }), "enterprise");
    assert.equal(accountTier({ customAttributes: '{"plan":"Team"}' }, "free"), "team");
    assert.equal(accountTier({}, "pro"), "pro");
    assert.equal(accountTier({ customAttributes: "{bad" }, "nonsense"), "free");
    assert.equal(accountTier(null), "free");
  });
  test("email: escaped, counts, fixes with the rest counted, readiness, stale note, unsubscribe", () => {
    const snap = cleanSnapshot({ org: "A&B <Ltd>", domains: [{ domain: "ab.test", grade: "C", score: 70, fail: 2, warn: 1 }], open: { total: 12, critical: 1, high: 2 },
      fixes: [{ title: "<script>DMARC</script>", severity: "high", fix: "Publish p=reject" }], readiness: { ce: { gap: 1, checked: 1, none: 3 }, cis: { gap: 2, checked: 1, none: 12 } } }, NOW - 40 * DAY);
    const m = buildMonthly({ snap, now: NOW, unsubUrl: "https://u.test/x?a=1&b=2" });
    assert.equal(m.subject, "Monthly security summary for A&B <Ltd>, January 2027");
    assert.ok(m.html.includes("A&amp;B &lt;Ltd&gt;: Monthly security summary") && !m.html.includes("<Ltd>"));
    assert.ok(m.html.includes("&lt;script&gt;DMARC&lt;/script&gt;") && !m.html.includes("<script>"));
    assert.ok(m.html.includes("12 open issues, 3 serious across 1 domain."));
    assert.ok(m.html.includes("and 11 more in the Deck."));
    assert.ok(m.html.includes("40 days ago: open the Deck to refresh it"));
    assert.ok(m.html.includes("https://u.test/x?a=1&amp;b=2"));
    assert.ok(m.text.includes("- ab.test: C (70/100), 2 failing, 1 warnings") && m.text.includes("Cyber Essentials 1 of 5 controls with a gap"));
    const t = buildMonthly({ snap: cleanSnapshot({}, NOW), now: NOW, test: true });
    assert.ok(t.subject.startsWith("[Test] ") && t.html.includes("Nothing open.") && t.html.includes("No open issues."));
  });
  test("deleting the account deletes the stored summary, and the data export includes it", () => {
    assert.ok(KEYED_BY_UID.includes("summary"));
  });
  test("the 1st-of-month cron runs the monthly job; the others keep theirs", () => {
    assert.equal(MONTHLY_CRON, "0 14 1 * *");
    assert.equal(cronJob(MONTHLY_CRON).name, "monthly"); assert.equal(cronJob(WINBACK_CRON).name, "winback"); assert.equal(cronJob("0 14 * * MON").name, "digest");
  });
  test("summary unsubscribe tokens differ from digest ones; digest tokens are unchanged by default", async () => {
    const d = await unsubToken("uid1", "s"), d2 = await unsubToken("uid1", "s", "digest"), m = await unsubToken("uid1", "s", "summary");
    assert.equal(d, d2); assert.ok(d !== m);
  });
});
