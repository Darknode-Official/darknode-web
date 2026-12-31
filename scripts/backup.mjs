#!/usr/bin/env node
// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// Encrypted backup of Firestore and the account list, by hand, on the owner's computer.
//   npm run backup                          save one to ~/darknode-backups
//   npm run backup -- --out /media/usb      save it somewhere else
//   npm run backup:test -- FILE             restore FILE into the local emulator and compare
// Uses the `firebase login` already on this computer. Data is encrypted in memory: only the
// encrypted file is ever written, and never inside a git repository. docs/BACKUP.md has the rest.
import { execFileSync, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { closeSync, existsSync, fsyncSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync, writeSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { seal, open, repoAround, readFirestore, readAccounts, countByCollection, expired, KEEP_DAYS, emulatorTarget, restoreAndCompare, MIN_PASSWORD } from "./lib/backup-core.mjs";

const PROJECT = "sentinel-b4194";
const FREE_READS = 50000; // a day, for everything that uses the database
const say = (s) => process.stderr.write(s + "\n");
const args = process.argv.slice(2), opt = (n) => { const i = args.indexOf(n); return i < 0 ? "" : args[i + 1] || ""; };

let piped;
async function ask(label) {
  if (!process.stdin.isTTY) { piped ??= readFileSync(0, "utf8").split("\n"); return piped.shift() || ""; }
  process.stderr.write(label);
  process.stdin.setRawMode(true); process.stdin.setEncoding("utf8"); process.stdin.resume();
  return new Promise((done, fail) => {
    let s = "";
    const end = (f, v) => { process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.off("data", on); say(""); f(v); };
    const on = (d) => { for (const c of d) { if (c === "\r" || c === "\n") return end(done, s); if (c === "\u0003") return end(fail, new Error("Cancelled.")); if (c === "\u007f" || c === "\b") s = s.slice(0, -1); else s += c; } };
    process.stdin.on("data", on);
  });
}

async function googleToken() {
  try {
    const lib = join(execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim(), "firebase-tools", "lib"), load = createRequire(import.meta.url);
    const auth = load(join(lib, "auth")), o = {};
    auth.setActiveAccount(o, auth.getGlobalDefaultAccount());
    await load(join(lib, "requireAuth")).requireAuth(o);
    return await load(join(lib, "apiv2")).getAccessToken();
  } catch (_) { throw new Error("Not signed in to Firebase. Run: npx firebase login"); }
}

const caller = (headers) => async (url, body) => {
  for (let i = 0; ; i++) {
    const r = await fetch(url, { method: body ? "POST" : "GET", headers: { "Content-Type": "application/json", ...headers }, body: body && JSON.stringify(body), signal: AbortSignal.timeout(30000) }).catch((e) => ({ status: 0, text: async () => e.message }));
    if (r.ok) return r.json();
    if (i < 2 && (r.status === 0 || r.status === 429 || r.status >= 500)) { await new Promise((ok) => setTimeout(ok, 1000 * (i + 1))); continue; }
    let why = await r.text(); try { why = JSON.parse(why).error.message; } catch (_) {}
    throw new Error("Request failed (" + r.status + "): " + String(why).slice(0, 200));
  }
};

// Two checks at healthchecks.io: "backup-reminder" goes late after 7 days, "backup" after 10.
async function heartbeat() {
  let url = process.env.HEARTBEAT_URL || "";
  try { url ||= /^HEARTBEAT_URL=(\S+)/m.exec(readFileSync(join(homedir(), ".config/darknode/api-keys.txt"), "utf8"))?.[1] || ""; } catch (_) {}
  if (!url) return say("Reminders are not set up on this computer: docs/BACKUP.md, step 1.");
  for (const slug of ["backup", "backup-reminder"]) {
    const r = await fetch(url.replace(/\/+$/, "") + "/" + slug, { method: "POST", signal: AbortSignal.timeout(10000) }).catch(() => null);
    say(r && r.ok ? "Told the monitor: " + slug : "Could not tell the monitor (" + slug + "). The backup itself is fine.");
  }
}

async function backup() {
  const dir = resolve(opt("--out") || join(homedir(), "darknode-backups"));
  const repo = repoAround(dir);
  if (repo) throw new Error("That folder is inside a git repository (" + repo + "), where a backup could be committed. Choose another with --out.");
  const maxReads = Number(opt("--max-reads") || 10000);
  if (!(maxReads > 0 && maxReads <= FREE_READS * 0.8)) throw new Error("--max-reads must be between 1 and " + FREE_READS * 0.8 + ".");
  const password = await ask("Backup password (" + MIN_PASSWORD + " characters or more, not shown): ");
  if (password.length < MIN_PASSWORD) throw new Error("The password needs at least " + MIN_PASSWORD + " characters.");
  if (process.stdin.isTTY && password !== await ask("The same password again: ")) throw new Error("The two passwords are different.");

  const api = caller({ Authorization: "Bearer " + await googleToken(), "x-goog-user-project": PROJECT });
  // One moment for every record, so the copy is consistent while the site is in use.
  const readTime = new Date(Date.now() - 5000).toISOString();
  const [{ docs, reads }, accounts] = await Promise.all([readFirestore(api, PROJECT, { maxReads, readTime }), readAccounts(api, PROJECT)]);
  if (!docs.length || !accounts.length) throw new Error("Nothing came back from Google, so no backup was saved.");

  const file = seal({ project: PROJECT, readTime, firestore: docs, accounts }, password, { createdAt: readTime });
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, "darknode-" + readTime.slice(0, 19).replace(/:/g, "") + "Z.dnbak"), tmp = path + ".part";
  try {
    const fd = openSync(tmp, "wx", 0o600);
    try { writeSync(fd, file); fsyncSync(fd); } finally { closeSync(fd); }
    // Open what is really on the disk before calling it a backup.
    const back = open(readFileSync(tmp), password);
    if (back.firestore.length !== docs.length || back.accounts.length !== accounts.length) throw new Error("The saved file does not match. Try again.");
    renameSync(tmp, path);
  } catch (e) { rmSync(tmp, { force: true }); throw e; }
  say("Saved " + path + " (" + Math.ceil(file.length / 1024) + " KB)");
  say(docs.length + " records: " + Object.entries(countByCollection(docs)).map(([k, n]) => k + " " + n).join(", "));
  say(accounts.length + " accounts. " + reads + " of the " + FREE_READS + " free daily reads used.");
  for (const old of expired(readdirSync(dir), Date.now())) { rmSync(join(dir, old)); say("Deleted " + old + ", older than " + KEEP_DAYS + " days."); }
  await heartbeat();
}

// Starts the emulator for one restore. It runs in its own folder, because it writes log files
// where it starts; the folder is removed at the end. Records live in the emulator's memory.
function test(path) {
  if (!path || !existsSync(path)) throw new Error("Give the backup file to test.");
  const dir = mkdtempSync(join(tmpdir(), "dnbak-"));
  try {
    writeFileSync(join(dir, "firebase.json"), JSON.stringify({ emulators: { firestore: { port: 18080 }, auth: { port: 19099 }, ui: { enabled: false } } }));
    const r = spawnSync("npx", ["firebase", "emulators:exec", "--only", "firestore,auth", "--project", "demo-darknode", 'node "$DNBAK_SCRIPT" restore "$DNBAK_FILE"'], { cwd: dir, stdio: "inherit", env: { ...process.env, DNBAK_SCRIPT: fileURLToPath(import.meta.url), DNBAK_FILE: resolve(path) } });
    if (r.status !== 0) throw new Error("The restore test failed; the reason is above. If the emulator did not start, it needs Java 21 or newer.");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

async function restore(path) {
  const target = emulatorTarget(process.env);
  if (!path || !existsSync(path)) throw new Error("Give the backup file to restore.");
  const data = open(readFileSync(path), await ask("Backup password: "));
  const r = await restoreAndCompare(caller({ Authorization: "Bearer owner" }), target, data);
  if (r.wrong.length) throw new Error(r.wrong.length + " differences after the restore: " + [...new Set(r.wrong)].join(", "));
  say("Restored into the local emulator and compared: " + r.docs + " records and " + r.users + " accounts, all the same. Backup made " + data.readTime + ".");
}

try { await (args[0] === "restore" ? restore(args[1]) : args[0] === "test" ? test(args[1]) : backup()); }
catch (e) { say("Error: " + e.message); process.exitCode = 1; }
