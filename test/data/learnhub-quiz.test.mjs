// Learn Hub quiz quality. Every quiz item must be answerable (distinct options, the answer index
// points at one of them), and wrong answers must be plausible mistakes, not jokes such as
// "Only at weekends", which give the answer away.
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
});
