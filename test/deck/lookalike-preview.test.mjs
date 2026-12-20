import { test, group, assert } from "../harness.mjs";
import { previewCandidates, runPreview, tally, previewLine, PREVIEW_N } from "../../public/js/deck/lookalike-preview.js";

group("deck/lookalike-preview", () => {
  const ns = (name) => ({ Status: 0, Answer: [{ name, type: 2, data: "ns1.host.example." }] });
  const nx = { Status: 3 };
  const a = (name) => ({ Status: 0, Answer: [{ name, type: 1, data: "192.0.2.10" }] });
  const mx = (name) => ({ Status: 0, Answer: [{ name, type: 15, data: "10 mx.host.example." }] });
  const empty = { Status: 0 };

  test("candidates are the closest variants, never the domain itself, capped", () => {
    const c = previewCandidates("acme.com");
    assert.equal(c.length, PREVIEW_N);
    assert.ok(!c.some((x) => x.domain === "acme.com"));
    assert.equal(new Set(c.map((x) => x.domain)).size, c.length);
  });

  test("registered, mail, web and unanswered names are counted from real answers", async () => {
    const cands = previewCandidates("acme.com", 6).map((c) => c.domain);
    const [withMail, withWeb, parked, broken] = cands;
    const query = async (name, type) => {
      if (name === broken) throw new Error("timeout");
      if (name === withMail) return type === "NS" ? ns(name) : type === "MX" ? mx(name) : empty;
      if (name === withWeb) return type === "NS" ? ns(name) : type === "A" ? a(name) : empty;
      if (name === parked) return type === "NS" ? ns(name) : empty;
      return nx;
    };
    const seen = [];
    const r = await runPreview("acme.com", { query, n: 6, onProgress: (d, t) => seen.push(d + "/" + t) });
    assert.equal(r.total, 6);
    assert.equal(r.checked, 5);
    assert.equal(r.errors, 1);
    assert.equal(r.registered, 3);
    assert.equal(r.mail, 1);
    assert.equal(r.web, 1);
    assert.equal(r.found[0].domain, withMail);
    assert.equal(seen[seen.length - 1], "6/6");
  });

  test("an unregistered name asks only for NS", async () => {
    const asked = [];
    await runPreview("acme.com", { n: 3, query: async (name, type) => { asked.push(type); return nx; } });
    assert.deepEqual([...new Set(asked)], ["NS"]);
  });

  test("plain sentences", () => {
    assert.equal(previewLine(Object.assign({ domain: "acme.com" }, tally([]))), "Public DNS did not answer for the variants of acme.com. Try again later.");
    assert.equal(previewLine({ domain: "acme.com", checked: 60, registered: 0, mail: 0, web: 0 }), "None of the 60 closest look-alike names of acme.com are registered.");
    assert.equal(previewLine({ domain: "acme.com", checked: 60, registered: 3, mail: 1, web: 2 }), "3 of the 60 closest look-alike names of acme.com are registered: 1 can receive email, 2 have a website. Some may be yours.");
    assert.equal(previewLine({ domain: "acme.com", checked: 58, registered: 1, mail: 0, web: 0 }), "1 of the 58 closest look-alike names of acme.com is registered. Some may be yours.");
  });
});
