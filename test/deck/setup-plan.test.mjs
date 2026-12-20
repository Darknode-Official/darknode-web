import { test, group, assert } from "../harness.mjs";
import { STACK, cleanSetup, setupSteps, progress } from "../../public/js/deck/setup-plan.js";

group("deck/setup-plan", () => {
  const ids = (steps) => steps.map((s) => s.id);

  test("cleanSetup bounds fields, drops unknown services and keeps STACK order", () => {
    const s = cleanSetup({ company: "  Acme\u0000 Ltd  ", domain: "Acme.Example", stack: ["aws", "nope", "m365", "aws"], done: ["spoof", "BAD id", "spoof"], at: 5 });
    assert.deepEqual(s, { company: "Acme Ltd", domain: "acme.example", stack: ["m365", "aws"], done: ["spoof"], at: 5 });
    assert.equal(cleanSetup({}), null);
    assert.equal(cleanSetup(null), null);
    assert.equal(cleanSetup({ company: "x".repeat(80) }).company.length, 48);
  });

  test("a domain and no services gives the core steps, in order", () => {
    const steps = setupSteps({ domain: "acme.example", stack: [] });
    assert.deepEqual(ids(steps), ["domain", "spoof", "watch", "leaks", "digest"]);
    assert.equal(steps[0].label, "Check acme.example");
    assert.deepEqual(steps[0].open, { home: "acme.example" });
    assert.equal(steps[0].auto, "domain");
  });

  test("no domain asks for one and skips the domain-only steps", () => {
    const steps = setupSteps({ company: "Acme", stack: [] });
    assert.deepEqual(ids(steps), ["domain", "leaks", "digest"]);
    assert.deepEqual(steps[0].open, { home: "" });
  });

  test("Microsoft 365 adds identity steps including admin accounts; Google Workspace alone does not", () => {
    const m = ids(setupSteps({ domain: "a.example", stack: ["m365"] }));
    assert.ok(["signins", "mfa", "apps", "admins"].every((x) => m.includes(x)));
    const g = setupSteps({ domain: "a.example", stack: ["gws"] });
    assert.ok(ids(g).includes("signins") && !ids(g).includes("admins"));
    assert.equal(g.find((s) => s.id === "signins").label, "Review Google Workspace sign-ins");
  });

  test("both identity providers share one step each, named together", () => {
    const steps = setupSteps({ domain: "a.example", stack: ["gws", "m365"] });
    assert.equal(steps.filter((s) => s.id === "signins").length, 1);
    assert.equal(steps.find((s) => s.id === "signins").label, "Review Microsoft 365 and Google Workspace sign-ins");
  });

  test("code and clouds map to real tools and sidebar keys", () => {
    const steps = setupSteps({ domain: "a.example", stack: ["code", "aws", "azure", "gcp"] });
    const by = Object.fromEntries(steps.map((s) => [s.id, s]));
    assert.deepEqual(by.secrets.open, { space: "personal", tab: "secrets" });
    assert.equal(by.codescan.key, "tool:codescan");
    assert.equal(by.deps.key, "tool:supplychain");
    assert.equal(by.cloud.label, "Check your AWS, Azure and Google Cloud setup");
    assert.equal(by.cloud.key, "scene:cloud");
    assert.equal(by.trail.key, "tool:cloudtrail");
    assert.equal(steps[steps.length - 1].id, "digest");
  });

  test("every step has a unique id, a label, a reason and a key", () => {
    const steps = setupSteps({ domain: "a.example", stack: STACK.map((s) => s.id) });
    assert.equal(new Set(ids(steps)).size, steps.length);
    for (const s of steps) assert.ok(s.label && s.why && s.key && s.open, s.id);
  });

  test("progress counts done steps", () => {
    const steps = setupSteps({ domain: "a.example", stack: [] });
    assert.deepEqual(progress(steps, (s) => s.id === "spoof"), { done: 1, total: 5 });
  });
});
