// Links to other sites inside an embedded Deck tool open in a new tab; the site policy blocks them in the frame.
import { test, group, assert } from "../harness.mjs";
import { openOutside, initEmbedBridge } from "../../public/js/deck/embed-bridge.js";

const O = "https://darknode.ai";
const link = (href, target = "") => { const a = { href, target, rel: "" }; a.closest = () => a; return a; };

group("deck embed · links to other sites", () => {
  test("an installer on GitHub opens in a new tab, without access to the Deck", () => {
    const a = link("https://github.com/Darknode-Official/darknode-app/releases/download/v1/x.deb");
    assert.equal(openOutside({ target: a }, O), true);
    assert.equal(a.target, "_blank"); assert.equal(a.rel, "noopener");
  });
  test("our own pages, generated files, mail links and links that already pick a tab are left alone", () => {
    for (const a of [link(O + "/arsenal.sh"), link("blob:" + O + "/1"), link("data:text/plain,x"), link("mailto:test@darknode.ai"), link("https://example.com", "_blank"), link("not a url")]) {
      const before = a.target;
      assert.equal(openOutside({ target: a }, O), false, a.href);
      assert.equal(a.target, before);
    }
    assert.equal(openOutside({ target: { closest: () => null } }, O), false);
  });
  test("the bridge applies it to every embedded tool, and only inside a frame", () => {
    const on = [];
    const doc = { addEventListener: (t, fn, cap) => on.push([t, fn, cap]), removeEventListener: (t) => on.splice(on.findIndex((x) => x[0] === t), 1) };
    const w = { document: doc, location: { origin: O }, addEventListener() {}, removeEventListener() {}, parent: { postMessage() {} } };
    const api = initEmbedBridge(w), a = link("https://github.com/x");
    assert.deepEqual([on[0][0], on[0][2]], ["click", true]);
    on[0][1]({ target: a }); assert.equal(a.target, "_blank");
    api.teardown(); assert.equal(on.length, 0);
    const top = { document: doc }; top.parent = top;
    assert.equal(initEmbedBridge(top), null); assert.equal(on.length, 0);
  });
});
