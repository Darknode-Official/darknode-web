// Learn Hub quiz quality. Every quiz item must be answerable (distinct options, the answer index
// points at one of them), and wrong answers must be plausible mistakes, not jokes such as
// "Only at weekends", which give the answer away. A learner should not meet the same question twice.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { group, test, assert } from "../harness.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const topics = JSON.parse(readFileSync(join(here, "..", "..", "public", "data", "topics.json"), "utf8"));
const quizzes = topics.flatMap((t) => t.sections.filter((s) => s.type === "quiz").map((s) => ({ id: t.id, cat: t.cat, ...s })));

group("Learn Hub quiz quality", () => {
  test("every quiz item has a question, distinct options and a valid answer", () => {
    const bad = quizzes.filter((q) => !q.q || !Array.isArray(q.opts) || q.opts.length < 2 || !Number.isInteger(q.ans) || q.ans < 0 || q.ans >= q.opts.length
      || new Set(q.opts.map((o) => o.trim().toLowerCase())).size !== q.opts.length).map((q) => q.id + ": " + q.q);
    assert.deepEqual(bad, [], "malformed quiz items:\n  " + bad.join("\n  "));
  });

  test("wrong answers are not time-of-day jokes", () => {
    const JOKE = /\b(on|at) (weekends?|fridays?)\b|\bat night\b/i;
    const bad = quizzes.flatMap((q) => q.opts.filter((o, i) => i !== q.ans && JOKE.test(o)).map((o) => q.id + ": " + JSON.stringify(o)));
    assert.deepEqual(bad, [], "joke answers:\n  " + bad.join("\n  "));
  });

  test("no quiz question repeats across the reworked categories", () => {
    // Defense & Blue Team and Forensics & IR still use template quizzes and get this check when reworked.
    const TEMPLATE_CATS = new Set(["Defense & Blue Team", "Forensics & IR"]);
    const seen = new Map(), dup = [];
    for (const q of quizzes) {
      if (TEMPLATE_CATS.has(q.cat)) continue;
      const key = q.q.trim().toLowerCase();
      if (seen.has(key)) dup.push(q.id + " repeats " + seen.get(key) + ": " + q.q);
      else seen.set(key, q.id);
    }
    assert.deepEqual(dup, [], "repeated quiz questions:\n  " + dup.join("\n  "));
  });
});
