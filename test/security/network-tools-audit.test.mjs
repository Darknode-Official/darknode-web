// Regression tests for the Deck network-tool audit (2026-10-30): network
// mapper CIDR/VLSM/nmap/iptables parsing,
// vulnerability DB severity labels, threat-hunt lab helpers.

import { test, assert, group } from "../harness.mjs";
import * as nm from "../../public/js/network-mapper.js";
import { VULNS } from "../../public/js/vulnerability-db.js";
import { isRfc1918, decodeB64 } from "../../public/js/threat-hunt-lab.js";

group("network-mapper", () => {
  test("/0 is honoured, not coerced to /24", () => {
    const r = nm.calcSubnet("0.0.0.0/0");
    assert.equal(r.cidr, "0.0.0.0/0");
    assert.equal(r.totalHosts, 4294967294);
  });
  test("/31 and /32 host counts (RFC 3021)", () => {
    assert.equal(nm.calcSubnet("10.0.0.1/31").totalHosts, 2);
    assert.equal(nm.calcSubnet("10.0.0.1/32").firstHost, "10.0.0.1");
  });
  test("invalid address or prefix throws instead of computing garbage", () => {
    assert.throws(() => nm.calcSubnet("300.1.1.1/24"));
    assert.throws(() => nm.calcSubnet("abc"));
    assert.throws(() => nm.calcSubnet("10.0.0.0/33"));
  });
  test("VLSM masks the base network and fits top-of-range blocks", () => {
    const a = nm.vlsmCalc("10.0.0.77/24", [{ name: "a", hosts: 100 }, { name: "b", hosts: 100 }]);
    assert.deepEqual(a.map((r) => r.cidr), ["10.0.0.0/25", "10.0.0.128/25"]);
    assert.equal(nm.vlsmCalc("255.255.255.0/24", [{ name: "a", hosts: 10 }])[0].cidr, "255.255.255.0/28");
  });
  test("nmap -oN with a digit-bearing hostname gets the real IP", () => {
    const h = nm.parseNmapOutput("Nmap scan report for host-1.example.com (10.0.0.1)\n22/tcp open ssh\n");
    assert.equal(h[0].ip, "10.0.0.1");
  });
  test("iptables rules capture -s/-p/--dport and long lines stay linear", () => {
    const r = nm.parseACL("-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT\n-A INPUT -j DROP");
    assert.equal(r[0].src, "10.0.0.0/8");
    assert.equal(r[0].port, 22);
    assert.equal(r[1].action, "deny");
    const t = Date.now();
    nm.parseACL("-A INPUT " + "-s 1 ".repeat(5000));
    assert.ok(Date.now() - t < 500);
  });
});

group("vulnerability-db", () => {
  test("severity matches the CVSS v3 rating of the listed score", () => {
    const band = (c) => (c >= 9 ? "critical" : c >= 7 ? "high" : c >= 4 ? "medium" : "low");
    for (const v of VULNS) assert.equal(v.severity, band(v.cvss), v.cve);
    assert.equal(VULNS.find((v) => v.cve === "CVE-2014-0160").severity, "high");
  });
  test("CVE ids are well formed (4+ digit sequence)", () => {
    for (const v of VULNS) assert.ok(/^CVE-\d{4}-\d{4,}$/.test(v.cve), v.cve);
  });
});

group("threat-hunt-lab", () => {
  test("RFC 1918 classification of 172.x", () => {
    assert.equal(isRfc1918("172.25.1.1"), true);
    assert.equal(isRfc1918("172.2.1.1"), false);
    assert.equal(isRfc1918("172.32.0.1"), false);
  });
  test("base64 decoder handles UTF-16LE (PowerShell -enc) and UTF-8", () => {
    assert.equal(decodeB64(Buffer.from("whoami", "utf16le").toString("base64")), "whoami");
    assert.equal(decodeB64(Buffer.from("café", "utf8").toString("base64")), "café");
  });
});
