// Unit tests for worker/ownership.js — proof of domain ownership for the tools that send many
// requests. No network: DNS, the proof file, the clock and the store are injected.
import { test, group, assert } from "../harness.mjs";
import { createOwnership, hostOf, isLoopback, txtStrings, fromFields, toFields, fetchProofFile, MAX_DOMAINS } from "../../worker/ownership.js";
import { matchRoute } from "../../worker/auth.js";
import { KEYED_BY_UID } from "../../worker/account-delete.js";

const DAY = 86400000;
let clock = 1_800_000_000_000;
function mem() { let d = { tokens: {}, verified: {} }; return { load: async () => JSON.parse(JSON.stringify(d)), save: async (x) => { d = JSON.parse(JSON.stringify(x)); } }; }
function make(dns = {}, files = {}, addrs = {}, store = mem()) {
  return createOwnership({ store, now: () => clock, random: () => "a1b2c3",
    resolveTxt: async (n) => dns[n] || [], resolveAddrs: async (n) => addrs[n] || [],
    fetchText: async (u) => files[u] || { status: 404, body: "" } });
}

group("ownership/targets", () => {
  test("hostOf strips scheme, port, path, userinfo and brackets", () => {
    assert.equal(hostOf("https://user@Shop.Example.com:8443/a?b#c"), "shop.example.com");
    assert.equal(hostOf("[::1]:22"), "::1");
    assert.equal(hostOf("http://evil.com\\@127.0.0.1"), "evil.com");
  });
  test("only loopback counts as the user's own computer", async () => {
    for (const t of ["localhost", "http://localhost:3000/api", "127.0.0.1", "127.9.9.9", "[::1]:8080", "::ffff:127.0.0.1", "app.localhost"]) {
      assert.equal(isLoopback(t), true, t);
      assert.equal((await make().check(t)).allow, true, t);
    }
  });
  test("private addresses, public IPs, ranges and odd names are refused", async () => {
    for (const t of ["192.168.1.1", "10.0.0.5", "172.20.1.1", "fd00::1", "8.8.8.8", "203.0.113.0/24", "intranet", "my_host.example.com"])
      assert.equal((await make().check(t)).allow, false, t);
  });
});

group("ownership/proof", () => {
  test("an unverified domain is refused with the steps to prove it", async () => {
    const r = await make().check("https://shop.example.com/login");
    assert.equal(r.allow, false);
    assert.equal(r.howTo.dns.name, "_darknode-verify.shop.example.com");
    assert.equal(r.howTo.dns.value, "darknode-verify=a1b2c3");
    assert.equal(r.howTo.file.url, "https://shop.example.com/.well-known/darknode-verify.txt");
  });
  test("DNS proof covers the domain and its subdomains, nothing else", async () => {
    const own = make({ "_darknode-verify.example.com": ["darknode-verify=a1b2c3"] });
    assert.equal((await own.verify("example.com")).method, "dns");
    for (const t of ["example.com", "api.example.com", "https://a.b.example.com:443/x"]) assert.equal((await own.check(t)).allow, true, t);
    for (const t of ["example.org", "notexample.com"]) assert.equal((await own.check(t)).allow, false, t);
  });
  test("a TXT record on the domain itself counts; a wrong or padded token does not", async () => {
    assert.equal((await make({ "example.com": ["v=spf1 -all", "darknode-verify=a1b2c3"] }).verify("example.com")).ok, true);
    assert.equal((await make({ "_darknode-verify.example.com": ["darknode-verify=zzz"] }).verify("example.com")).ok, false);
    assert.equal((await make({ "_darknode-verify.example.com": ["xdarknode-verify=a1b2c3"] }).verify("example.com")).ok, false);
  });
  test("file proof covers that exact host only, and must be a 200 with the exact line", async () => {
    const url = "https://shop.example.com/.well-known/darknode-verify.txt";
    const own = make({}, { [url]: { status: 200, body: "darknode-verify=a1b2c3\n" } });
    assert.equal((await own.verify("shop.example.com")).method, "file");
    assert.equal((await own.check("shop.example.com")).allow, true);
    assert.equal((await own.check("api.shop.example.com")).allow, false);
    assert.equal((await make({}, { [url]: { status: 200, body: "<p>darknode-verify=a1b2c3</p>" } }).verify("shop.example.com")).ok, false);
    assert.equal((await make({}, { [url]: { status: 302, body: "darknode-verify=a1b2c3" } }).verify("shop.example.com")).ok, false);
  });
  test("a public IP is allowed while a verified domain points at it", async () => {
    const own = make({ "_darknode-verify.example.com": ["darknode-verify=a1b2c3"] }, {}, { "example.com": ["203.0.113.7"] });
    await own.verify("example.com");
    assert.equal((await own.check("http://203.0.113.7/")).allow, true);
    assert.equal((await own.check("203.0.113.8")).allow, false);
  });
  test("a proof older than 30 days is looked at again", async () => {
    const dns = { "_darknode-verify.example.com": ["darknode-verify=a1b2c3"] };
    const own = make(dns);
    await own.verify("example.com");
    clock += 31 * DAY;
    assert.equal((await own.check("example.com")).allow, true);
    delete dns["_darknode-verify.example.com"];
    clock += 31 * DAY;
    assert.equal((await own.check("example.com")).allow, false);
    assert.equal((await own.list())[0].current, false);
  });
  test("leading-zero and hex addresses are refused, even when the plain form is verified", async () => {
    const own = make({ "_darknode-verify.example.com": ["darknode-verify=a1b2c3"] }, {}, { "example.com": ["17.0.0.1"] });
    await own.verify("example.com");
    assert.equal((await own.check("17.0.0.1")).allow, true);
    for (const t of ["017.0.0.1", "0127.0.0.1", "0x7f.0.0.1", "127.1"]) assert.equal((await own.check(t)).allow, false, t);
  });
  test("an expired file proof on a host does not hide a current DNS proof on its parent", async () => {
    const url = "https://shop.example.com/.well-known/darknode-verify.txt";
    const files = { [url]: { status: 200, body: "darknode-verify=a1b2c3" } };
    const dns = {};
    const own = make(dns, files);
    await own.verify("shop.example.com"); // file proof on the host
    clock += 31 * DAY; delete files[url];  // it expires and the file is gone
    dns["_darknode-verify.example.com"] = ["darknode-verify=a1b2c3"];
    await own.verify("example.com");       // fresh DNS proof on the parent
    assert.equal((await own.check("shop.example.com")).allow, true);
  });
  test("tokens are stable, removable and capped", async () => {
    const own = make();
    assert.equal((await own.tokenFor("Example.com")).token, (await own.tokenFor("example.com")).token);
    assert.equal((await own.remove("example.com")).ok, true);
    assert.equal((await own.list()).length, 0);
    for (let i = 0; i < MAX_DOMAINS; i++) await own.tokenFor("d" + i + ".example.com");
    assert.equal((await own.tokenFor("one-more.example.com")).ok, false);
  });
});

group("ownership/io", () => {
  test("DoH TXT answers are unquoted and split strings joined", () => {
    assert.deepEqual(txtStrings([{ type: 16, data: "\"darknode-verify=\" \"a1b2c3\"" }, { type: 5, data: "x." }, { type: 16, data: "\"v=spf1 -all\"" }]), ["darknode-verify=a1b2c3", "v=spf1 -all"]);
  });
  test("the Firestore fields round-trip tokens and proofs", () => {
    const d = { tokens: { "example.com": "t1", "shop.example.org": "t2" }, verified: { "example.com": { method: "dns", at: 5 } } };
    assert.deepEqual(fromFields(toFields(d)), d);
    assert.deepEqual(fromFields(undefined), { tokens: {}, verified: {} });
  });
  test("the proof file is never fetched from a private host", async () => {
    let called = false;
    const r = await fetchProofFile(async () => { called = true; return { status: 200 }; })("https://127.0.0.1/.well-known/darknode-verify.txt");
    assert.equal(r.status, 0);
    assert.equal(called, false);
  });
  test("routes need a sign-in, and account deletion covers the store", () => {
    const hit = matchRoute("/api/ownership/check", "POST");
    assert.equal(hit.route.id, "ownership");
    assert.equal(hit.route.auth, "user");
    assert.equal(hit.rest, "check");
    assert.ok(KEYED_BY_UID.includes("ownership"));
  });
});
