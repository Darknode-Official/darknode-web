// The download check: GitHub's digest, one command per system, and nothing else in it.
import { test, group, assert } from "../harness.mjs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256Of, checkCommand, checksumHtml } from "../../public/js/checksum.js";

const sha = createHash("sha256").update("installer").digest("hex"), A = (name, digest = "sha256:" + sha) => ({ name, digest });

group("downloads: checksum", () => {
  test("only a full sha256 digest counts", () => {
    assert.equal(sha256Of(A("x")), sha);
    for (const d of [undefined, null, "", "sha512:" + sha, "sha256:abc", "sha256:" + sha + "<b>"]) assert.equal(sha256Of({ digest: d }), "");
    assert.equal(checksumHtml(A("App-1.0.0.deb", null)), ""); assert.equal(checksumHtml(null), "");
  });
  test("each system gets its own command", () => {
    assert.ok(/^\(Get-FileHash \.\\Darknode-Setup-1\.0\.0\.exe\)\.Hash -eq "/.test(checkCommand("Darknode-Setup-1.0.0.exe", sha).cmd));
    assert.ok(checkCommand("Darknode-1.0.0-universal.dmg", sha).cmd.endsWith("| shasum -a 256 -c"));
    for (const f of ["Darknode-1.0.0.AppImage", "darknode-app_1.0.0_amd64.deb"]) assert.ok(checkCommand(f, sha).cmd.endsWith("| sha256sum -c"));
  });
  test("a file name that is not plain gets no command", () => {
    for (const f of ["", "a b.deb", "$(id).deb", "a;id.deb", '"x.deb', "../x.deb", "-x.deb", "<img>.exe"]) assert.equal(checkCommand(f, sha), null, f);
  });
  test("the Linux command accepts the right file and rejects a changed one", () => {
    if (process.platform !== "linux") return;
    const d = mkdtempSync(join(tmpdir(), "dn-sum-")), f = "Darknode-1.0.0.AppImage", c = checkCommand(f, sha);
    const run = () => { try { return execFileSync("sh", ["-c", c.cmd], { cwd: d, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch (e) { return "bad " + e.status; } };
    try { writeFileSync(join(d, f), "installer"); assert.equal(run(), c.good); writeFileSync(join(d, f), "installer!"); assert.equal(run(), "bad 1"); } finally { rmSync(d, { recursive: true, force: true }); }
  });
});
