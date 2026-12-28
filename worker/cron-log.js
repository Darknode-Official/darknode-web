// How the last run of each scheduled email job went: Firestore cronRuns/{job} = { at, ok, sent,
// note }. The Worker keeps no logs, so without this a failing cron looks the same as a quiet one.
// Only this Worker writes it (no client rules, so clients are denied); the Owner page shows it.
import { googleToken } from "./digest.js";
import { firestore, plainFields } from "./account-delete.js";

// result: what the job returned, or the Error it threw -> the record, or null for a job that is
// switched off on this server (staging). "not configured" is a missing key, so it is a failure.
export function runRecord(result, now = Date.now()) {
  if (result instanceof Error) return { at: now, ok: false, sent: 0, note: result.message.slice(0, 200) };
  if (result && result.skipped === "not configured") return { at: now, ok: false, sent: 0, note: "Not configured: a key is missing on the server" };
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

// Tell an outside monitor how the run went, so a failed or missing run is reported by a service
// that uses neither Resend nor Cloudflare. HEARTBEAT_URL (secret) is a healthchecks.io ping
// address, https://hc-ping.com/<ping key>; each job has its own check there, named after it.
// Unset = off. The note goes to that service, so email addresses are taken out of it.
export async function heartbeat(env, job, rec) {
  if (!env.HEARTBEAT_URL || !rec) return;
  const r = await fetch(env.HEARTBEAT_URL.replace(/\/+$/, "") + "/" + job + (rec.ok ? "" : "/fail"), { method: "POST", signal: AbortSignal.timeout(10000), body: rec.ok ? "sent " + rec.sent : rec.note.replace(/\S+@\S+/g, "[address]") });
  if (!r.ok) throw new Error("heartbeat " + r.status);
}

// Run a job and record the outcome. Never throws: a cron has no one to throw to.
export async function runJob(job, env) {
  const log = (type, e) => console.error(JSON.stringify({ type, message: String((e && e.message) || e).slice(0, 300) }));
  let result;
  try { result = await job.run(env); }
  catch (e) { result = e instanceof Error ? e : new Error(String(e)); log(job.name + "-error", e); }
  let rec = runRecord(result);
  try { await recordRun(env, job.name, result); } catch (e) { log("cron-log-error", e); if (rec && rec.ok) rec = { ...rec, ok: false, note: "The run went well but could not be recorded: " + e.message }; }
  try { await heartbeat(env, job.name, rec); } catch (e) { log("heartbeat-error", e); }
}
