// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// The parts of scripts/backup.mjs that can be tested without Google: the encrypted file format,
// reading everything within a budget, and putting it back into the local emulator.
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import { gzipSync, gunzipSync } from "node:zlib";
import { existsSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";

// ---- the file: magic line, one JSON header line, AES-256-GCM of the gzipped JSON, 16-byte tag.
// The header is authenticated too, so a changed file never opens.
const MAGIC = "DARKNODE-BACKUP 1\n";
const KDF = { N: 2 ** 17, r: 8, p: 1 }; // about 128 MB and half a second for each password guess
export const MIN_PASSWORD = 16;
const keyFor = (password, salt, { N, r, p }) => scryptSync(password.normalize("NFKC"), salt, 32, { N, r, p, maxmem: 256 * 1024 * 1024 });

export function seal(data, password, info = {}) {
  if (String(password).length < MIN_PASSWORD) throw new Error("The password needs at least " + MIN_PASSWORD + " characters.");
  const salt = randomBytes(16), iv = randomBytes(12);
  const head = Buffer.from(MAGIC + JSON.stringify({ ...info, kdf: KDF, salt: salt.toString("base64"), iv: iv.toString("base64") }) + "\n");
  const c = createCipheriv("aes-256-gcm", keyFor(password, salt, KDF), iv);
  c.setAAD(head);
  return Buffer.concat([head, c.update(gzipSync(JSON.stringify(data))), c.final(), c.getAuthTag()]);
}

export function open(file, password) {
  const end = file.indexOf(10, MAGIC.length) + 1;
  if (!end || file.subarray(0, MAGIC.length).toString() !== MAGIC) throw new Error("This is not a Darknode backup file.");
  const h = JSON.parse(file.subarray(MAGIC.length, end).toString());
  if (h.kdf.N > 2 ** 20 || h.kdf.r > 16 || h.kdf.p > 4) throw new Error("This is not a Darknode backup file.");
  try {
    const d = createDecipheriv("aes-256-gcm", keyFor(password, Buffer.from(h.salt, "base64"), h.kdf), Buffer.from(h.iv, "base64"));
    d.setAAD(file.subarray(0, end)); d.setAuthTag(file.subarray(-16));
    return JSON.parse(gunzipSync(Buffer.concat([d.update(file.subarray(end, -16)), d.final()])).toString());
  } catch (_) { throw new Error("Wrong password, or the file is damaged."); }
}

// The git repository a folder is in, or "". A backup must never be committed.
export function repoAround(dir) {
  let d = dir;
  while (!existsSync(d)) d = dirname(d);
  for (d = realpathSync(d); ; d = dirname(d)) {
    if (existsSync(join(d, ".git"))) return d;
    if (d === dirname(d)) return "";
  }
}

// The Terms say deleted data is gone within 30 days, so a backup may not outlive that.
export const KEEP_DAYS = 28;
export const expired = (names, now) => names.filter((n) => {
  const m = /^darknode-(\d{4}-\d\d-\d\dT\d\d)(\d\d)(\d\d)Z\.dnbak$/.exec(n);
  return m && now - Date.parse(m[1] + ":" + m[2] + ":" + m[3] + "Z") > KEEP_DAYS * 86400000;
});

// ---- reading. `api(url, body?)` returns parsed JSON or throws. Every document read and every
// "which collections are here" question is one billed read; the run stops at maxReads.
export async function readFirestore(api, project, { maxReads, readTime }) {
  const base = "https://firestore.googleapis.com/v1/", root = "projects/" + project + "/databases/(default)/documents";
  let reads = 0;
  const docs = [];
  const spend = (n) => { reads += n; if (reads > maxReads) throw new Error("Stopped at " + maxReads + " reads to stay inside the free daily limit. No backup was saved. Raise it with --max-reads if the limit allows."); };
  const collections = async (parent) => {
    const ids = []; let pageToken;
    do { spend(1); const r = await api(base + parent + ":listCollectionIds", { pageSize: 100, readTime, ...(pageToken ? { pageToken } : {}) }); ids.push(...(r.collectionIds || [])); pageToken = r.nextPageToken; } while (pageToken);
    return ids;
  };
  const walk = async (parent) => {
    for (const id of await collections(parent)) {
      let pageToken = "";
      do {
        // showMissing: a deleted record can still have records under it.
        const r = await api(base + parent + "/" + encodeURIComponent(id) + "?pageSize=100&showMissing=true&readTime=" + encodeURIComponent(readTime) + (pageToken ? "&pageToken=" + encodeURIComponent(pageToken) : ""));
        const page = r.documents || [];
        spend(page.length);
        for (const d of page) if (d.createTime) docs.push(d);
        for (let i = 0; i < page.length; i += 10) await Promise.all(page.slice(i, i + 10).map((d) => walk(d.name.split("/").map((p, k) => (k < 5 ? p : encodeURIComponent(p))).join("/"))));
        pageToken = r.nextPageToken || "";
      } while (pageToken);
    }
  };
  await walk(root);
  return { docs, reads };
}

export async function readAccounts(api, project) {
  const users = []; let next = "";
  do {
    const r = await api("https://identitytoolkit.googleapis.com/v1/projects/" + project + "/accounts:batchGet?maxResults=1000" + (next ? "&nextPageToken=" + encodeURIComponent(next) : ""));
    users.push(...(r.users || [])); next = (r.users || []).length ? r.nextPageToken || "" : "";
  } while (next);
  return users;
}

export const countByCollection = (docs) => docs.reduce((o, d) => { const k = d.name.split("/documents/")[1].split("/").filter((_, i) => i % 2 === 0).join("/"); o[k] = (o[k] || 0) + 1; return o; }, {});

// ---- restoring, into the emulator only. Both addresses must be this computer and the project
// must be a demo- one, which Google's tools never connect to the real service.
export function emulatorTarget(env) {
  const local = (h) => /^(127\.0\.0\.1|localhost|\[::1\]):\d+$/.test(String(h || ""));
  const { FIRESTORE_EMULATOR_HOST: fs, FIREBASE_AUTH_EMULATOR_HOST: auth, GCLOUD_PROJECT: project } = env;
  if (!local(fs) || !local(auth) || !/^demo-[a-z0-9-]+$/.test(String(project || ""))) throw new Error("Restore works only in the local emulator. Start it with the command in docs/BACKUP.md.");
  return { fs: "http://" + fs + "/v1/", auth: "http://" + auth + "/identitytoolkit.googleapis.com/v1/projects/" + project, project };
}

const sorted = (v) => Array.isArray(v) ? v.map(sorted) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v;
const same = (a, b) => JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));
const ACCOUNT_FIELDS = ["localId", "email", "emailVerified", "displayName", "photoUrl", "phoneNumber", "disabled", "customAttributes", "createdAt"];
const pick = (u) => Object.fromEntries(ACCOUNT_FIELDS.filter((k) => u[k] !== undefined && u[k] !== false && u[k] !== "").map((k) => [k, String(u[k])]));

// Writes everything, reads it back and compares. -> { docs, users, wrong: [what differs] }
export async function restoreAndCompare(api, target, backup) {
  const from = "projects/" + backup.project + "/", to = "projects/" + target.project + "/";
  // Record names, and references between records, carry the project's name.
  const move = (v) => JSON.parse(JSON.stringify(v), (k, x) => ((k === "name" || k === "referenceValue") && typeof x === "string" && x.startsWith(from) ? to + x.slice(from.length) : x));
  const docs = move(backup.firestore).map(({ name, fields }) => ({ name, fields: fields || {} }));
  const dbRoot = target.fs + to + "databases/(default)/documents";
  for (let i = 0; i < docs.length; i += 100) await api(dbRoot + ":commit", { writes: docs.slice(i, i + 100).map((update) => ({ update })) });
  const users = backup.accounts.map(({ validSince, lastRefreshAt, passwordUpdatedAt, ...u }) => u);
  for (let i = 0; i < users.length; i += 500) {
    const r = await api(target.auth + "/accounts:batchCreate", { users: users.slice(i, i + 500), allowOverwrite: true });
    if (r.error && r.error.length) throw new Error(r.error.length + " accounts were refused: " + r.error[0].message);
  }
  const wrong = [];
  for (let i = 0; i < docs.length; i += 100) {
    const part = docs.slice(i, i + 100), got = new Map((await api(dbRoot + ":batchGet", { documents: part.map((d) => d.name) })).filter((x) => x.found).map((x) => [x.found.name, x.found.fields || {}]));
    for (const d of part) if (!got.has(d.name) || !same(got.get(d.name), d.fields)) wrong.push("a record in " + d.name.split("/documents/")[1].split("/")[0]);
  }
  const back = new Map((await api(target.auth + "/accounts:batchGet?maxResults=1000")).users?.map((u) => [u.localId, u]));
  for (const u of users) if (!back.has(u.localId) || !same(pick(back.get(u.localId)), pick(u))) wrong.push("an account");
  return { docs: docs.length, users: users.length, wrong };
}
