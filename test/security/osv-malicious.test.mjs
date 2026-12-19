// Known-malicious packages from OSV.dev (public/js/core/osv-malicious.js) and how the Code
// Scanner (depFinding) and the Supply Chain engine (summarizeVuln, threatWeight) report them.
// The MAL fixture is a trimmed copy of the real OSV record MAL-2026-2306 (plain-crypto-js,
// the March 2026 axios compromise), fetched from api.osv.dev on 2026-12-19.

import { test, assert, group } from "../harness.mjs";
import { osvMalicious, maliciousFix } from "../../public/js/core/osv-malicious.js";
import { depFinding } from "../../public/js/codescan/rules.js";
import { summarizeVuln, threatWeight, scoreRisk } from "../../public/js/supply-chain-engine.js";

const MAL = {
  id: "MAL-2026-2306",
  summary: "Malicious code in plain-crypto-js (npm)",
  aliases: ["GHSA-2x9r-6wxq-hrr7"],
  database_specific: {
    iocs: { urls: ["http://sfrclak.com:8000/6202033"], domains: ["sfrclak.com"], ips: ["142.11.206.73"] },
    "malicious-packages-origins": [
      { source: "amazon-inspector", versions: ["4.2.1"] },
      { source: "ghsa-malware", id: "GHSA-2x9r-6wxq-hrr7", ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] },
      { source: "google-open-source-security", versions: ["4.2.0", "4.2.1"] },
    ],
  },
  affected: [{ package: { name: "plain-crypto-js", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }],
};
// An ordinary vulnerability: a real bug with a fixed release.
const VULN = {
  id: "GHSA-29mw-wpgm-hmr9", summary: "Regular Expression Denial of Service in lodash", aliases: ["CVE-2020-28500"],
  database_specific: { severity: "MODERATE" },
  affected: [{ package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "4.0.0" }, { fixed: "4.17.21" }] }] }],
};
const dep = (name, version) => ({ name, version, ecosystem: "npm", path: "package-lock.json", line: 10 });

group("osv-malicious: detection", () => {
  test("a MAL record is malicious, with its sources, GHSA alias and indicators", () => {
    const m = osvMalicious(MAL);
    assert.equal(m.id, "MAL-2026-2306");
    assert.equal(m.ghsa, "GHSA-2x9r-6wxq-hrr7");
    assert.deepEqual(m.sources, ["amazon-inspector", "ghsa-malware", "google-open-source-security"]);
    assert.deepEqual(m.iocs, { domains: ["sfrclak.com"], ips: ["142.11.206.73"], urls: ["http://sfrclak.com:8000/6202033"] });
  });
  test("an ordinary vulnerability is not malicious", () => {
    assert.equal(osvMalicious(VULN), null);
  });
  test("a MAL id still counts when the record could not be fetched", () => {
    const m = osvMalicious(null, "MAL-2026-1");
    assert.ok(m, "MAL id alone");
    assert.deepEqual(m.iocs, { domains: [], ips: [], urls: [] });
  });
  test("a GitHub malware advisory ('Malicious code in ...') counts without a MAL id", () => {
    assert.ok(osvMalicious({ id: "GHSA-aaaa-bbbb-cccc", summary: "Malicious code in evil-pkg (npm)" }));
  });
  test("indicators are de-duplicated, non-strings dropped, and capped at 10 per kind", () => {
    const many = Array.from({ length: 15 }, (_, i) => "d" + i + ".example");
    const m = osvMalicious({ id: "MAL-1", database_specific: { iocs: { domains: [...many, "d0.example", 7, null] } } });
    assert.equal(m.iocs.domains.length, 10);
    assert.equal(new Set(m.iocs.domains).size, 10);
  });
  test("the fix names the indicators to search for, or falls back to network logs", () => {
    assert.ok(/search network and DNS logs for sfrclak\.com, 142\.11\.206\.73\./.test(maliciousFix("plain-crypto-js", osvMalicious(MAL))));
    assert.ok(/check its network logs\.$/.test(maliciousFix("x", osvMalicious(null, "MAL-1"))));
  });
});

group("osv-malicious: Code Scanner findings (depFinding)", () => {
  test("a malicious package is critical, says remove (not upgrade) and carries the indicators", () => {
    const f = depFinding(dep("plain-crypto-js", "4.2.1"), "MAL-2026-2306", MAL, "");
    assert.equal(f.sev, "critical");
    assert.equal(f.malicious, true);
    assert.equal(f.title, "Malicious package: plain-crypto-js");
    assert.equal(f.fixed, "");
    assert.ok(/^Remove plain-crypto-js/.test(f.fix));
    assert.ok(!/Upgrade/.test(f.fix));
    assert.ok(/MAL-2026-2306 \/ GHSA-2x9r-6wxq-hrr7/.test(f.why));
    assert.deepEqual(f.iocs.domains, ["sfrclak.com"]);
    assert.equal(f.ruleId, "dep.MAL-2026-2306"); // same key as before, so a saved baseline still matches
  });
  test("before this change the same record became a medium 'upgrade' finding; an ordinary vulnerability still does", () => {
    const f = depFinding(dep("lodash", "4.17.11"), VULN.id, VULN, "");
    assert.equal(f.sev, "medium");
    assert.ok(!f.malicious);
    assert.equal(f.fixed, "4.17.21");
    assert.ok(/^Upgrade lodash to 4\.17\.21/.test(f.fix));
  });
});

group("osv-malicious: Supply Chain engine", () => {
  test("summarizeVuln marks a malicious package critical with no fixed version", () => {
    const s = summarizeVuln(MAL);
    assert.equal(s.severity, "critical");
    assert.equal(s.malicious, true);
    assert.equal(s.fixed, "");
    assert.equal(s.cve, "MAL-2026-2306");
    assert.deepEqual(s.mal.iocs.ips, ["142.11.206.73"]);
  });
  test("summarizeVuln leaves an ordinary vulnerability alone", () => {
    const s = summarizeVuln(VULN);
    assert.equal(s.severity, "medium");
    assert.ok(!s.malicious);
    assert.equal(s.cve, "CVE-2020-28500");
  });
  test("a malicious package weighs as much as a known-exploited one in the risk score", () => {
    assert.equal(threatWeight({ malicious: true }), 10);
    assert.equal(threatWeight({ kev: true }), 10);
    assert.ok(scoreRisk([{ severity: "critical", malicious: true }]) < scoreRisk([{ severity: "critical" }]));
  });
});
