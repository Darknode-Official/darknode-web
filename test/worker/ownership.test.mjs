// Unit tests for worker/ownership.js — proof of domain ownership for the tools that send many
// requests. No network: DNS, the proof file, the clock and the store are injected.
import { test, group, assert } from "../harness.mjs";
import { createOwnership, hostOf, isLoopback, txtStrings, fromFields, toFields, fetchProofFile, hmacTokenOf, MAX_DOMAINS, LIVE_MS, LIVE_MAX, liveCache } from "../../worker/ownership.js";
import { matchRoute } from "../../worker/auth.js";
import { KEYED_BY_UID } from "../../worker/account-delete.js";

const DAY = 86400000;
let clock = 1_800_000_000_000;
function mem() { let d = { verified: {} }; return { load: async () => JSON.parse(JSON.stringify(d)), save: async (x) => { d = JSON.parse(JSON.stringify(x)); } }; }
function make(dns = {}, files = {}, store = mem()) {
  return createOwnership({ store, now: () => clock, tokenOf: async () => "a1b2c3",
    resolveTxt: async (n) => dns[n] || [],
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
  test("an IP address is refused even when a verified domain points at it", async () => {
    const own = make({ "_darknode-verify.example.com": ["darknode-verify=a1b2c3"] });
    await own.verify("example.com");
    for (const t of ["203.0.113.7", "http://203.0.113.7/", "[2001:db8::7]:443", "::ffff:203.0.113.7"]) assert.equal((await own.check(t)).allow, false, t);
    assert.equal((await own.check("example.com")).allow, true);
  });
  test("a stored record alone is not proof: the token is looked up live before a scan", async () => {
    const store = mem();
    await store.save({ verified: { "example.com": { method: "dns", at: clock } } }); // no token published
    const own = make({}, {}, store);
    for (const t of ["example.com", "api.example.com"]) assert.equal((await own.check(t)).allow, false, t);
  });
  test("a proof that is taken down stops scans once the live answer expires", async () => {
    const dns = { "_darknode-verify.example.com": ["darknode-verify=a1b2c3"] };
    const own = make(dns);
    await own.verify("example.com");
    assert.equal((await own.check("example.com")).allow, true);
    delete dns["_darknode-verify.example.com"];
    assert.equal((await own.check("example.com")).allow, true); // the live answer is reused
    clock += LIVE_MS + 1;
    assert.equal((await own.check("example.com")).allow, false);
    clock += 31 * DAY;
    assert.equal((await own.list())[0].current, false);
  });
  test("one live answer is reused for LIVE_MS, then looked up again", async () => {
    let lookups = 0;
    const dns = { "_darknode-verify.example.com": ["darknode-verify=a1b2c3"] };
    const own = createOwnership({ store: mem(), now: () => clock, tokenOf: async () => "a1b2c3",
      resolveTxt: async (n) => { lookups++; return dns[n] || []; }, fetchText: async () => ({ status: 404, body: "" }) });
    await own.verify("example.com");
    lookups = 0;
    for (let i = 0; i < 5; i++) assert.equal((await own.check("https://api.example.com/x")).allow, true);
    assert.equal(lookups, 1);
    clock += LIVE_MS + 1;
    assert.equal((await own.check("example.com")).allow, true);
    assert.equal(lookups, 2);
  });
  test("a passing live check rewrites an unchanged record at most once a day", async () => {
    let saves = 0;
    const store = mem(), save = store.save; store.save = async (x) => { saves++; return save(x); };
    const own = make({ "_darknode-verify.example.com": ["darknode-verify=a1b2c3"] }, {}, store);
    await own.verify("example.com");
    for (let i = 0; i < 3; i++) { clock += LIVE_MS + 1; assert.equal((await own.check("example.com")).allow, true); }
    assert.equal(saves, 1);
    clock += DAY;
    await own.check("example.com");
    assert.equal(saves, 2);
  });
  test("live answers are kept per user, and the cache is bounded", () => {
    const a = liveCache("uid-a"), b = liveCache("uid-b");
    a.set("example.com", { at: clock, method: "dns" });
    assert.equal(b.get("example.com"), undefined);
    assert.equal(a.get("example.com").method, "dns");
    for (let i = 0; i < LIVE_MAX + 10; i++) b.set("d" + i + ".example.com", { at: clock, method: "dns" });
    assert.equal(a.get("example.com"), undefined); // the oldest answer went first
    assert.equal(b.get("d0.example.com"), undefined);
    assert.equal(b.get("d" + (LIVE_MAX + 9) + ".example.com").method, "dns");
  });
  test("leading-zero, hex and short-form addresses are refused", async () => {
    for (const t of ["017.0.0.1", "0127.0.0.1", "0x7f.0.0.1", "127.1", "2130706433"]) assert.equal((await make().check(t)).allow, false, t);
  });
  test("a file proof that is gone from a host does not hide a current DNS proof on its parent", async () => {
    const url = "https://shop.example.com/.well-known/darknode-verify.txt";
    const files = { [url]: { status: 200, body: "darknode-verify=a1b2c3" } };
    const dns = {};
    const own = make(dns, files);
    await own.verify("shop.example.com"); // file proof on the host
    delete files[url];                      // the file is taken down
    dns["_darknode-verify.example.com"] = ["darknode-verify=a1b2c3"];
    await own.verify("example.com");       // DNS proof on the parent
    assert.equal((await own.check("shop.example.com")).allow, true);
  });
  test("tokens are derived, not stored: refusals and lookups write nothing", async () => {
    let saves = 0;
    const store = mem(), save = store.save; store.save = async (x) => { saves++; return save(x); };
    const own = make({}, {}, store);
    for (let i = 0; i < MAX_DOMAINS + 5; i++) { await own.tokenFor("d" + i + ".example.com"); await own.check("d" + i + ".example.com"); }
    assert.equal(saves, 0);
    assert.equal((await own.remove("example.com")).ok, false);
  });
  test("HMAC tokens are stable per user and domain and differ across users and domains", async () => {
    const a = hmacTokenOf("uid-a", "s3cret"), b = hmacTokenOf("uid-b", "s3cret");
    assert.equal(await a("example.com"), await a("example.com"));
    assert.notEqual(await a("example.com"), await b("example.com"));
    assert.notEqual(await a("example.com"), await a("example.org"));
    assert.ok(/^[0-9a-f]{32}$/.test(await a("example.com")));
    assert.notEqual(await a("example.com"), await hmacTokenOf("uid-a", "other")("example.com"));
  });
  test("only proven domains count toward the limit, and removal works", async () => {
    const dns = {};
    const own = make(dns);
    for (let i = 0; i < MAX_DOMAINS; i++) { dns["_darknode-verify.d" + i + ".example.com"] = ["darknode-verify=a1b2c3"]; assert.equal((await own.verify("d" + i + ".example.com")).ok, true); }
    dns["_darknode-verify.extra.example.org"] = ["darknode-verify=a1b2c3"];
    assert.equal((await own.verify("extra.example.org")).ok, false);
    assert.equal((await own.remove("d0.example.com")).ok, true);
    assert.equal((await own.verify("extra.example.org")).ok, true);
  });
});

group("ownership/io", () => {
  test("DoH TXT answers are unquoted and split strings joined", () => {
    assert.deepEqual(txtStrings([{ type: 16, data: "\"darknode-verify=\" \"a1b2c3\"" }, { type: 5, data: "x." }, { type: 16, data: "\"v=spf1 -all\"" }]), ["darknode-verify=a1b2c3", "v=spf1 -all"]);
  });
  test("the Firestore fields round-trip proofs and drop an old tokens map", () => {
    const d = { verified: { "example.com": { method: "dns", at: 5 } } };
    assert.deepEqual(fromFields(toFields(d)), d);
    assert.deepEqual(fromFields({ tokens: { mapValue: { fields: { "x.com": { stringValue: "t" } } } }, ...toFields(d) }), d);
    assert.deepEqual(fromFields(undefined), { verified: {} });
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
