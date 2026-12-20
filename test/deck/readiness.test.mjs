import { test, group, assert } from "../harness.mjs";
import { readiness, tally, cisRefs, CE_OF, CIS_IG1, CE } from "../../public/js/deck/readiness.js";

const F = (o) => ({ name: "x", severity: "medium", status: "open", type: "FINDING", source: "", data: {}, ...o });
const by = (rows, k, v) => rows.find((r) => r[k] === v);

group("deck/readiness", () => {
  test("IG1: 15 controls holding 56 safeguards; 5 Cyber Essentials controls", () => {
    assert.equal(CIS_IG1.length, 15);
    assert.equal(CIS_IG1.reduce((n, c) => n + c.ig1, 0), 56);
    assert.ok(!CIS_IG1.some((c) => [13, 16, 18].includes(c.n)), "13, 16 and 18 hold no IG1 safeguard");
    assert.deepEqual(CE.map((c) => c.id), ["firewalls", "secure", "updates", "access", "malware"]);
  });
  test("CIS references map to Cyber Essentials controls", () => {
    assert.equal(CE_OF("4.4"), "firewalls"); assert.equal(CE_OF("4.5"), "firewalls"); assert.equal(CE_OF("12"), "firewalls");
    assert.equal(CE_OF("4.7"), "secure"); assert.equal(CE_OF("4"), "secure");
    assert.equal(CE_OF("7.3"), "updates"); assert.equal(CE_OF("2.2"), "updates"); assert.equal(CE_OF("2.1"), null);
    assert.equal(CE_OF("5.4"), "access"); assert.equal(CE_OF("6.4"), "access"); assert.equal(CE_OF("10.1"), "malware");
    assert.equal(CE_OF("9"), null); assert.equal(CE_OF("15"), null);
  });
  test("a finding's own CIS ids win; then its tool; then the domain check category; then vulnerabilities", () => {
    assert.deepEqual(cisRefs(F({ source: "accessreview", data: { controls: [{ framework: "CIS", id: "10.1" }, { framework: "ISO", id: "A.8.7" }, { framework: "cis", id: "10.1" }] } })), ["10.1"]);
    assert.deepEqual(cisRefs(F({ source: "accessreview" })), ["5", "6"]);
    assert.deepEqual(cisRefs(F({ source: "domaincheck", data: { category: "Email authentication" } })), ["9"]);
    assert.deepEqual(cisRefs(F({ source: "domaincheck", data: { category: "DNS hardening" } })), []);
    assert.deepEqual(cisRefs(F({ type: "VULNERABILITY", source: "kev" })), ["7"]);
    assert.deepEqual(cisRefs(F({ source: "phishtriage" })), []);
  });
  test("open findings flag a gap, most severe first; resolved ones and checks mark checked; the rest not checked", () => {
    const r = readiness({
      findings: [
        F({ name: "DMARC issue", severity: "high", source: "domaincheck", data: { category: "Email authentication" } }),
        F({ name: "Old EDR", severity: "low", data: { controls: [{ framework: "CIS", id: "10.1" }] } }),
        F({ name: "No EDR", severity: "critical", data: { controls: [{ framework: "CIS", id: "10.1" }] } }),
        F({ name: "Fixed admin", status: "resolved", source: "privaudit" }),
      ],
      checks: [{ cis: ["4", "9"], ce: ["secure"], label: "Domain check" }, { cis: ["15"], label: "Supplier check" }],
    });
    const m = by(r.ce, "id", "malware");
    assert.equal(m.state, "gap"); assert.deepEqual(m.open.map((f) => f.name), ["No EDR", "Old EDR"]); assert.equal(m.worst, "critical");
    assert.equal(by(r.ce, "id", "access").state, "checked");
    assert.equal(by(r.ce, "id", "secure").state, "checked"); assert.deepEqual(by(r.ce, "id", "secure").by, ["Domain check"]);
    assert.equal(by(r.ce, "id", "firewalls").state, "none");
    assert.equal(by(r.cis, "n", 9).state, "gap", "the check ran but left an open issue");
    assert.equal(by(r.cis, "n", 4).state, "checked"); assert.equal(by(r.cis, "n", 15).state, "checked");
    assert.equal(by(r.cis, "n", 1).state, "none");
    assert.deepEqual(tally(r.ce), { gap: 1, checked: 2, none: 2 });
  });
  test("nothing run: every control not checked, none ever met", () => {
    const r = readiness();
    assert.ok([...r.ce, ...r.cis].every((x) => x.state === "none"));
  });
});
