import { test, group, assert } from "../harness.mjs";
import { summaryHtml, MAX_FIXES } from "../../public/js/deck/summary-print.js";

group("deck/summary-print", () => {
  test("domains, fixes by severity, escaped, capped with a count of the rest", () => {
    const fixes = Array.from({ length: MAX_FIXES + 2 }, (_, i) => ({ title: "Issue " + i, severity: i === 11 ? "high" : "low", fix: "Do <b>x</b>" }));
    const { title, html } = summaryHtml({ org: "Acme & Co", date: "December 20, 2026", rows: [{ domain: "acme.example", grade: "B", score: 86, fail: 0, warn: 3, at: Date.UTC(2026, 11, 20) }], fixes });
    assert.equal(title, "Acme & Co - Security summary");
    assert.ok(html.includes("Acme &amp; Co - Security summary"));
    assert.ok(html.includes("<td>acme.example</td><td><b>B</b> (86/100)</td><td>3 warnings</td><td>2026-12-20</td>"));
    assert.ok(html.indexOf("Issue 11") < html.indexOf("Issue 0"), "high first");
    assert.ok(html.includes("Do &lt;b&gt;x&lt;/b&gt;") && !html.includes("<b>x</b>"));
    assert.ok(html.includes("2 more open issues in Darknode."));
  });
  test("empty workspace says so plainly", () => {
    const { title, html } = summaryHtml({});
    assert.equal(title, "Your organization - Security summary");
    assert.ok(html.includes("No domain has been checked") && html.includes("No open issues."));
  });
});
