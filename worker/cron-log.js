// How the last run of each scheduled email job went: Firestore cronRuns/{job} = { at, ok, sent,
// note }. The Worker keeps no logs, so without this a failing cron looks the same as a quiet one.
// Only this Worker writes it (no client rules, so clients are denied); the Owner page shows it.
import { googleToken } from "./digest.js";
import { firestore, plainFields } from "./account-delete.js";

// result: what the job returned, or the Error it threw -> the record, or null for a job that is
// switched off on this server (staging).
export function runRecord(result, now = Date.now()) {
  if (result instanceof Error) return { at: now, ok: false, sent: 0, note: result.message.slice(0, 200) };
  if (!result || result.skipped) return null;
  return { at: now, ok: true, sent: Number(result.sent) || 0, note: "" };
}

export async function recordRun(env, job, result, now = Date.now()) {
  const rec = runRecord(result, now);
  if (!rec) return;
  const token = await googleToken(env);
  const fields = { at: { integerValue: String(rec.at) }, ok: { booleanValue: rec.ok }, sent: { integerValue: String(rec.sent) }, note: { stringValue: rec.note } };
  const r = await fetch("https://firestore.googleapis.com/v1/" + firestore(env, token).name("cronRuns/" + job), { method: "PATCH", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify({ fields }) });
  if (!r.ok) throw new Error("run record " + r.status);
}

// -> { winback: {...}, digest: {...} }, only the jobs that have run
export async function lastRuns(fs) {
  return Object.fromEntries((await fs.list("cronRuns")).map((d) => [d.path.split("/").pop(), plainFields(d.fields)]));
}

// Run a job and record the outcome. Never throws: a cron has no one to throw to.
export async function runJob(job, env) {
  const log = (type, e) => console.error(JSON.stringify({ type, message: String((e && e.message) || e).slice(0, 300) }));
  let result;
  try { result = await job.run(env); }
  catch (e) { result = e instanceof Error ? e : new Error(String(e)); log(job.name + "-error", e); }
  try { await recordRun(env, job.name, result); } catch (e) { log("cron-log-error", e); }
}
