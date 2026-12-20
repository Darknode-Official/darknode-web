import { test, group, assert } from "../harness.mjs";
import { supplierCap, spoofState, supplierCsv, rankSuppliers, MAX_SUPPLIERS } from "../../public/js/deck/supplier-check.js";

const raw = (dmarc) => ({ checks: dmarc ? [{ id: "spf", status: "pass" }, { id: "dmarc", ...dmarc }] : [] });
const row = (domain, score, dmarc, extra = {}) => ({ domain, res: { grade: score >= 80 ? "B" : "D", score, counts: { fail: 1, warn: 2 }, topActions: [{ name: "DMARC policy" }], raw: raw(dmarc), ...extra } });

group("deck/supplier-check", () => {
  test("plan caps: Free 3, Pro 25, Team and Enterprise the portfolio's 50, unknown tiers as Free", () => {
    assert.equal(supplierCap("free"), 3); assert.equal(supplierCap("pro"), 25);
    assert.equal(supplierCap("team"), MAX_SUPPLIERS); assert.equal(supplierCap("enterprise"), MAX_SUPPLIERS);
    assert.equal(supplierCap("nonsense"), 3); assert.equal(supplierCap(undefined), 3);
  });
  test("forged mail state comes from DMARC enforcement, not the check's warn", () => {
    assert.equal(spoofState(raw({ status: "pass", enforced: true })), "blocked");
    assert.equal(spoofState(raw({ status: "warn", enforced: true })), "blocked", "p=reject with no rua= still blocks");
    assert.equal(spoofState(raw({ status: "warn", enforced: false })), "weak");
    assert.equal(spoofState(raw({ status: "fail", enforced: false })), "open");
    assert.equal(spoofState(raw({ status: "error" })), "unknown");
    assert.equal(spoofState(raw(null)), "unknown"); assert.equal(spoofState(null), "unknown");
  });
  test("ranked forgeable first, then by score; unreachable on top", () => {
    const rows = [row("ok.test", 95, { status: "pass", enforced: true }), row("weak.test", 90, { status: "warn", enforced: false }),
      row("open-hi.test", 88, { status: "fail" }), row("open-lo.test", 40, { status: "fail" }), { domain: "down.test", res: null }];
    assert.deepEqual(rankSuppliers(rows).map((r) => r.domain), ["down.test", "open-lo.test", "open-hi.test", "weak.test", "ok.test"]);
  });
  test("CSV: header, spoofing label, unreachable row, formula cells kept as text", () => {
    const csv = supplierCsv([row("acme.test", 86, { status: "fail" }, { topActions: [{ name: "=HYPERLINK(1)" }] }), { domain: "down.test", res: null }, null]).split("\n");
    assert.equal(csv[0], "supplier_domain,grade,score,email_spoofing,failing,warnings,top_issue");
    assert.equal(csv[1], '"acme.test","B","86","Open","1","2","\'=HYPERLINK(1)"');
    assert.equal(csv[2], '"down.test","","","","","","unreachable"');
    assert.equal(csv.length, 3);
  });
});
