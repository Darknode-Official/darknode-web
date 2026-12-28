// The local shell server (public/tools/darknode-shell-server.py) ran arbitrary
// shell commands over a WebSocket with no token and no Origin check: any web page
// could reach it on localhost. It and its browser client (public/js/shell-bridge.js)
// were removed. This test fails if either comes back, or if anything re-imports the
// bridge or re-exposes its window.shell* functions.
import { test, group, assert } from "../harness.mjs";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

group("security: the local shell server stays gone", () => {
  for (const rel of ["public/tools/darknode-shell-server.py", "public/js/shell-bridge.js"]) {
    test(`${rel} does not exist`, () => {
      assert.ok(!existsSync(join(root, rel)), `${rel} must not be reintroduced`);
    });
  }

  test("auth.js does not import shell-bridge or expose window.shell*", () => {
    const src = readFileSync(join(root, "public/js/auth.js"), "utf8");
    assert.ok(!/shell-bridge/.test(src), "auth.js must not import shell-bridge.js");
    assert.ok(!/window\.shell(Connect|Exec|Status|IsConnected|RunUI|AI)/.test(src),
      "auth.js must not expose window.shell* shell-server functions");
  });
});
