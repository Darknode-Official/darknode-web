// The assistant draws its own model menu over a real <select>.
// If the wrapper is a <label>, Chrome passes a click on a menu row to the select and
// opens the unstyled native popup right after every pick.

import { readFileSync } from "node:fs";
import { test, group, assert } from "../harness.mjs";

group("ui/assistant-model-menu", () => {
  test("the model select is not inside a <label>", () => {
    const src = readFileSync(new URL("../../public/js/webai.js", import.meta.url), "utf8");
    const at = src.indexOf('id="aiModel"');
    assert.ok(at > 0, "model select found");
    const before = src.slice(0, at);
    assert.ok(before.lastIndexOf("<label") <= before.lastIndexOf("</label>"), "no open <label> around the select");
  });
});
