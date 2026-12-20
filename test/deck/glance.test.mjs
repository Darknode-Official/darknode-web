import { test, group, assert } from "../harness.mjs";
import { domainRows, glanceStatus, tileLine, STALE_DAYS } from "../../public/js/deck/glance.js";
import { topActions } from "../../public/js/core/findings.js";

group("deck/glance", () => {
  const NOW = Date.UTC(2026, 11, 20);
  const DAY = 86400000;
  const run = (o) => ({ tool: "domain", summary: "", level: "good", ...o });

  test("newest graded run per domain, across spaces, worst grade first", () => {
    const rows = domainRows([
      { space: "personal", runs: [run({ target: "a.example", grade: "B", score: 80, fail: 0, warn: 3, at: NOW - DAY }), run({ target: "A.example", grade: "D", score: 45, at: NOW - 9 * DAY })] },
      { space: "enterprise", runs: [run({ target: "shop.example", grade: "C", score: 62, fail: 2, warn: 1, at: NOW - 2 * DAY }), { tool: "certs", target: "3 domains", at: NOW }] },
    ], NOW);
    assert.deepEqual(rows.map((r) => [r.domain, r.grade, r.space]), [["shop.example", "C", "enterprise"], ["a.example", "B", "personal"]]);
    assert.equal(rows[1].stale, false);
  });

  test("skips non-domain, ungraded and N/A runs", () => {
    const rows = domainRows([{ space: "personal", runs: [run({ target: "x.example", grade: "N/A", at: NOW }), run({ target: "", grade: "A", at: NOW }), { tool: "phish", target: "y.example", grade: "A", at: NOW }, null] }], NOW);
    assert.deepEqual(rows, []);
  });

  test("older runs without counts read failing checks from the summary", () => {
    const [r] = domainRows([{ space: "personal", runs: [run({ target: "old.example", grade: "C", summary: "Grade C (2 failing)", at: NOW - (STALE_DAYS + 1) * DAY })] }], NOW);
    assert.equal(r.fail, 2); assert.equal(r.warn, null); assert.equal(r.stale, true);
    assert.equal(tileLine(r), "2 failing checks");
  });

  test("plain status sentences", () => {
    assert.equal(glanceStatus([]), "");
    assert.equal(glanceStatus([{ domain: "a.example", grade: "B", fail: 0, warn: 3 }]), "a.example is graded B: 3 warnings to fix.");
    assert.equal(glanceStatus([{ domain: "a.example", grade: "A", fail: 0, warn: 0 }]), "a.example is graded A, with nothing to fix.");
    assert.equal(glanceStatus([{ domain: "a.example", grade: "C", fail: 1, warn: 1 }]), "a.example is graded C: 1 failing check and 1 warning to fix.");
    assert.equal(glanceStatus([{ domain: "a.example", grade: "B", fail: null, warn: null }]), "a.example is graded B.");
    assert.equal(glanceStatus([{ domain: "shop.example", grade: "D", fail: 2, warn: 0 }, { domain: "a.example", grade: "B", fail: 0, warn: 1 }]),
      "2 domains checked. Lowest grade: D (shop.example), 1 domain with failing checks.");
  });

  test("tile lines", () => {
    assert.equal(tileLine({ fail: 0, warn: 0 }), "Nothing to fix");
    assert.equal(tileLine({ fail: 0, warn: 1 }), "1 warning");
    assert.equal(tileLine({ fail: null, warn: null }), "Open it to see the details");
  });
});

group("core/findings home list", () => {
  const f = (id, severity) => ({ id, name: id, severity, status: "open", source: "Domain check", sim: false });
  test("medium and low findings join only when asked, after more urgent items", () => {
    const rows = [f("l", "low"), f("m", "medium"), f("h", "high")];
    assert.deepEqual(topActions({ findings: rows, integrations: [] }).map((a) => a.id), ["h"]);
    assert.deepEqual(topActions({ findings: rows, integrations: [], minor: true }).map((a) => a.id), ["h", "m", "l"]);
  });
  test("the intel setup suggestion no longer claims to change the exposure score", () => {
    const a = topActions({ findings: [f("h", "high")], integrations: [{ id: "vt", kind: "sec" }] }).find((x) => x.kind === "connect");
    assert.ok(a && !/exposure score/i.test(a.detail));
  });
});
