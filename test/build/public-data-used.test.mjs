// Everything in public/ is published. 25 data modules that no page loaded, most of them
// attack guides, stayed public for months because nothing noticed. This test fails when
// a file in public/data is not loaded by the site or the Worker.
import { test, group, assert } from "../harness.mjs";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, posix } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
// Published on purpose although no code loads it: the sources and licences of ref/ and controls/.
const NOT_LOADED = new Set(["ref/README.md"]);

const walk = (dir) => readdirSync(join(root, dir), { withFileTypes: true })
  .filter((e) => e.name !== "node_modules" && !e.name.startsWith("."))
  .flatMap((e) => (e.isDirectory() ? walk(dir + "/" + e.name) : [dir + "/" + e.name]));

// A mention in a comment is not a use.
export const stripComments = (src) => src.split("\n").filter((l) => !/^\s*(\/\/|\/\*|\*)/.test(l)).join("\n");

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// Used = one source file names the full path ("/data/feeds/x.json"), or builds it from
// the exact folder ("/data/feeds/" + name) and has the quoted file name.
export function isUsed(rel, sources) {
  const dir = posix.dirname(rel), base = posix.basename(rel), stem = base.replace(/\.[^.]+$/, "");
  const full = new RegExp("[\"'`/]data/" + esc(rel) + "(?![\\w.-])");
  const folder = new RegExp("[\"'`/]data/" + (dir === "." ? "" : esc(dir) + "/") + "(?:[\"'`]|\\$\\{)");
  const name = new RegExp("([\"'`])(?:" + esc(base) + "|" + esc(stem) + ")\\1");
  return sources.some((s) => full.test(s) || (folder.test(s) && name.test(s)));
}

group("public/data: every published file is loaded by something", () => {
  const files = walk("public").filter((f) => !f.startsWith("public/data/") && /\.(m?js|html)$/.test(f))
    .concat(walk("worker").filter((f) => /\.m?js$/.test(f)));
  const sources = files.map((f) => stripComments(readFileSync(join(root, f), "utf8")));
  const data = walk("public/data").map((f) => f.slice("public/data/".length));

  test("no unused file in public/data", () => {
    const unused = data.filter((f) => !NOT_LOADED.has(f) && !isUsed(f, sources));
    assert.ok(!unused.length, "published but never loaded; delete or move out of public/: " + unused.join(", "));
  });

  test("the check itself: comments, longer names and other folders do not count as use", () => {
    assert.ok(isUsed("feeds/a.json", ['fetch("/data/feeds/a.json?v=1")']));
    assert.ok(isUsed("feeds/a.json", ['for (const f of ["a"]) fetch("/data/feeds/" + f + ".json")']));
    assert.notOk(isUsed("feeds/a.json", [stripComments("// see /data/feeds/a.json\n * /data/feeds/a.json")]));
    assert.notOk(isUsed("a.js", ['import "/js/a.js"', 'fetch("/data/feeds/" + "a")', 'fetch("/data/a.json")']));
  });
});
