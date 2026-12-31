// The encrypted backup (scripts/backup.mjs). Google and the emulator are faked here; the real
// round trip is `npm run backup` then `npm run backup:test` (docs/BACKUP.md).
import { test, assert, group } from "../harness.mjs";
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync, mkdtempSync, rmSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { seal, open, repoAround, readFirestore, readAccounts, countByCollection, expired, emulatorTarget, restoreAndCompare } from "../../scripts/lib/backup-core.mjs";

const PW = "correct horse battery staple", ROOT = fileURLToPath(new URL("../..", import.meta.url));
const throws = (f, re) => { let m = ""; try { f(); } catch (e) { m = e.message; } assert.ok(re.test(m), "got: " + m); };
const fails = async (p, re) => { let m = ""; try { await p; } catch (e) { m = e.message; } assert.ok(re.test(m), "got: " + m); };
const P = "projects/p1/databases/(default)/documents";

// A tiny Firestore: { "users/a": fields }. A parent with no record of its own is "missing".
function google(records) {
  const calls = [];
  const api = async (url, body) => {
    calls.push({ url, body });
    const path = decodeURIComponent(url.split("/documents")[1].split("?")[0]).replace(/^\//, "").replace(/:listCollectionIds$/, "");
    const at = path.replace(/^:listCollectionIds$/, ""), depth = at ? at.split("/").length : 0, pre = at ? at + "/" : "";
    const next = [...new Set(Object.keys(records).filter((k) => k.startsWith(pre) && k.split("/").length > depth).map((k) => k.split("/")[depth]))];
    if (url.includes(":listCollectionIds")) return { collectionIds: next };
    const from = Number(/pageToken=(\d+)/.exec(url)?.[1] || 0), page = next.slice(from, from + 2);
    return { documents: page.map((id) => ({ name: P + "/" + pre + id, ...(records[pre + id] ? { fields: records[pre + id], createTime: "t" } : {}) })), ...(next.length > from + 2 ? { nextPageToken: String(from + 2) } : {}) };
  };
  return { api, calls };
}
const s = (x) => ({ stringValue: x });

group("backup: the encrypted file", () => {
  test("opens with the password and gives back the same data; nothing readable is inside", () => {
    const data = { firestore: [{ name: "x", fields: { email: s("test@darknode.ai") } }] }, f = seal(data, PW, { createdAt: "2026-12-28" });
    assert.deepEqual(open(f, PW), data);
    assert.ok(!f.includes("test@darknode.ai") && !f.includes("firestore") && !f.includes(PW));
    assert.ok(!seal(data, PW).equals(seal(data, PW)), "a fresh salt and nonce every time");
  });
  test("a wrong password, any changed byte, a cut file or another file is refused; short passwords too", () => {
    const f = seal({ a: 1 }, PW, { createdAt: "2026-12-28" });
    throws(() => open(f, PW + "x"), /Wrong password/);
    for (const i of [30, f.length - 20, f.length - 1]) { const b = Buffer.from(f); b[i] ^= 1; throws(() => open(b, PW), /damaged|JSON|not a Darknode/); }
    throws(() => open(f.subarray(0, -5), PW), /damaged/);
    throws(() => open(Buffer.from("hello\n"), PW), /not a Darknode backup/);
    throws(() => seal({}, "short"), /at least 16/);
  });
});

group("backup: reading", () => {
  test("every collection, page and nested record, also under a deleted parent, at one moment", async () => {
    const g = google({ "users/a": { n: s("1") }, "users/b": {}, "users/c": {}, "users/a/notes/x y": { n: s("2") }, "teams/gone/members/m": { n: s("3") } });
    const r = await readFirestore(g.api, "p1", { maxReads: 100, readTime: "2026-12-28T00:00:00Z" });
    assert.deepEqual(r.docs.map((d) => d.name.split("/documents/")[1]).sort(), ["teams/gone/members/m", "users/a", "users/a/notes/x y", "users/b", "users/c"]);
    assert.deepEqual(countByCollection(r.docs), { users: 3, "users/notes": 1, "teams/members": 1 });
    for (const c of g.calls) assert.ok(c.body ? c.body.readTime : /readTime=2026/.test(c.url), c.url);
  });
  test("stops at the read limit instead of using up the free allowance", async () => {
    const many = Object.fromEntries(Array.from({ length: 30 }, (_, i) => ["users/u" + i, {}]));
    const g = google(many);
    await fails(readFirestore(g.api, "p1", { maxReads: 12, readTime: "t" }), /Stopped at 12 reads.*No backup was saved/);
    assert.ok(g.calls.length < 20);
  });
  test("accounts are read page by page until an empty page", async () => {
    const pages = [{ users: [{ localId: "1" }], nextPageToken: "n" }, { users: [{ localId: "2" }], nextPageToken: "m" }, { nextPageToken: "o" }];
    assert.equal((await readAccounts(async () => pages.shift(), "p1")).length, 2);
  });
});

group("backup: restore", () => {
  const env = { FIRESTORE_EMULATOR_HOST: "127.0.0.1:18080", FIREBASE_AUTH_EMULATOR_HOST: "127.0.0.1:19099", GCLOUD_PROJECT: "demo-darknode" };
  test("only into an emulator on this computer, with a demo project", () => {
    assert.equal(emulatorTarget(env).project, "demo-darknode");
    for (const bad of [{}, { ...env, GCLOUD_PROJECT: "sentinel-b4194" }, { ...env, FIRESTORE_EMULATOR_HOST: "firestore.googleapis.com:443" }, { ...env, FIREBASE_AUTH_EMULATOR_HOST: "" }, { ...env, FIRESTORE_EMULATOR_HOST: "localhost.evil.test:80" }]) throws(() => emulatorTarget(bad), /only in the local emulator/);
  });
  const data = { project: "p1", firestore: [{ name: P + "/users/a", fields: { b: s("1"), a: { referenceValue: P + "/users/b" }, note: s("projects/p1/ as text") } }], accounts: [{ localId: "a", email: "test@darknode.ai", createdAt: "5", validSince: "1" }] };
  const emulator = (spoil = (x) => x) => {
    const db = new Map(), users = new Map();
    return async (url, body) => {
      assert.ok(url.startsWith("http://127.0.0.1:"), url);
      if (url.endsWith(":commit")) { for (const w of body.writes) db.set(w.update.name, w.update.fields); return {}; }
      if (url.endsWith("documents:batchGet")) return body.documents.map((n) => (db.has(n) ? { found: { name: n, fields: spoil(db.get(n)) } } : { missing: n }));
      if (url.endsWith(":batchCreate")) { for (const u of body.users) users.set(u.localId, u); return {}; }
      return { users: [...users.values()] };
    };
  };
  test("records keep their values, and references follow the project's new name", async () => {
    let sent; const e = emulator();
    const r = await restoreAndCompare(async (u, b) => { if (u.endsWith(":commit")) sent = b.writes[0].update; return e(u, b); }, emulatorTarget(env), data);
    assert.deepEqual(r, { docs: 1, users: 1, wrong: [] });
    assert.ok(sent.name.startsWith("projects/demo-darknode/") && sent.fields.a.referenceValue.startsWith("projects/demo-darknode/"));
    assert.equal(sent.fields.note.stringValue, "projects/p1/ as text");
  });
  test("a value that came back different is reported, without showing it", async () => {
    const r = await restoreAndCompare(emulator((f) => ({ ...f, b: s("2") })), emulatorTarget(env), data);
    assert.deepEqual(r.wrong, ["a record in users"]);
  });
});

group("backup: where files go", () => {
  test("a folder inside a git repository is refused, also one that does not exist yet", () => {
    const d = mkdtempSync(join(tmpdir(), "dnbk-t-"));
    try {
      assert.equal(repoAround(join(d, "new/deep")), "");
      mkdirSync(join(d, "r/.git"), { recursive: true }); assert.ok(repoAround(join(d, "r/new")).endsWith("/r"));
      writeFileSync(join(d, "wt.git"), ""); assert.equal(repoAround(d), "");
      const run = spawnSync(process.execPath, [join(ROOT, "scripts/backup.mjs"), "--out", join(d, "r/x")], { input: PW + "\n", encoding: "utf8" });
      assert.equal(run.status, 1); assert.ok(/inside a git repository/.test(run.stderr), run.stderr);
    } finally { rmSync(d, { recursive: true, force: true }); }
  });
  test("backups older than 28 days are removed, because the Terms promise deleted data is gone in 30", () => {
    const now = Date.parse("2026-12-28T12:00:00Z");
    assert.deepEqual(expired(["darknode-2026-11-29T120000Z.dnbak", "darknode-2026-12-01T120000Z.dnbak", "darknode-2026-12-28T110000Z.dnbak", "notes.txt", "old-2020-01-01T000000Z.dnbak"], now), ["darknode-2026-11-29T120000Z.dnbak"]);
    assert.ok(/purged within 30 days/.test(readFileSync(join(ROOT, "public/js/legal.js"), "utf8")));
  });
  test("no backup is in the repository, and git ignores them", () => {
    assert.ok(/^\*\.dnbak$/m.test(readFileSync(join(ROOT, ".gitignore"), "utf8")));
    assert.equal(execFileSync("git", ["ls-files", "*.dnbak*"], { cwd: ROOT, encoding: "utf8" }), "");
  });
});
