// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// Lookalike preview (Deck home): are look-alike names of the company's main domain already
// registered? It takes the closest variants from the Domains tool's own generator
// (exposure/domainguard-engine.js: homoglyphs, omission, transposition, repetition, keyboard
// slips, TLD swaps...), asks public DNS (DNS-over-HTTPS) whether each one exists, and grades
// the answers with the same gradeLookalike the tool uses. Nothing is guessed: a name that no
// resolver answered for counts as "could not check", never as registered or free.
//
// The DNS query function is passed in, so the runner is testable without a network.

import { generateLookalikes, gradeLookalike, dohStatus } from "../exposure/domainguard-engine.js?v=1";

export const PREVIEW_N = 60; // closest variants checked here; the Domains tool checks up to 2,000

/** The `n` closest lookalike candidates of `domain` (never the domain itself). */
export function previewCandidates(domain, n = PREVIEW_N) {
  const own = String(domain || "").toLowerCase();
  return generateLookalikes(own, { max: n + 1 }).filter((c) => c.domain !== own).slice(0, n);
}

/** Grade one candidate's DNS answers -> { domain, status, mail, web }. */
export function gradeOne(domain, obs) {
  const g = gradeLookalike(obs, 0);
  return { domain, status: g.status, mail: !!g.mx, web: !!g.web };
}

/** results -> { checked, registered, mail, web, errors, found:[{domain, mail, web}] } */
export function tally(results) {
  const rows = Array.isArray(results) ? results : [];
  const found = rows.filter((r) => r.status === "registered").map((r) => ({ domain: r.domain, mail: r.mail, web: r.web }));
  const errors = rows.filter((r) => r.status === "error").length;
  return {
    checked: rows.length - errors, errors, registered: found.length,
    mail: found.filter((f) => f.mail).length, web: found.filter((f) => f.web).length,
    // mail first (phishing and invoice fraud), then websites
    found: found.sort((a, b) => (b.mail - a.mail) || (b.web - a.web) || a.domain.localeCompare(b.domain)),
  };
}

/**
 * runPreview(domain, { query(name, type) -> DoH JSON, concurrency, n, onProgress(done, total), isCancelled() })
 * -> tally + { domain, total }
 * A query that throws is recorded as { error } and the candidate as "could not check".
 */
export async function runPreview(domain, { query, concurrency = 4, n = PREVIEW_N, onProgress, isCancelled } = {}) {
  const cands = previewCandidates(domain, n);
  const ask = async (name, type) => { try { return await query(name, type); } catch (e) { return { error: String((e && e.message) || e) }; } };
  const results = new Array(cands.length);
  let next = 0, done = 0;
  const lane = async () => {
    while (next < cands.length) {
      if (isCancelled && isCancelled()) return;
      const i = next++, name = cands[i].domain;
      const obs = { NS: await ask(name, "NS") };
      if (dohStatus(obs.NS) !== "nxdomain") { obs.A = await ask(name, "A"); obs.MX = await ask(name, "MX"); }
      results[i] = gradeOne(name, obs);
      done++;
      if (onProgress) onProgress(done, cands.length);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, cands.length)) }, lane));
  return Object.assign({ domain: String(domain).toLowerCase(), total: cands.length }, tally(results.filter(Boolean)));
}

/** One plain sentence for the home. */
export function previewLine(r) {
  if (!r) return "";
  if (!r.checked) return `Public DNS did not answer for the variants of ${r.domain}. Try again later.`;
  const base = `${r.registered} of the ${r.checked} closest look-alike names of ${r.domain} ${r.registered === 1 ? "is" : "are"} registered`;
  if (!r.registered) return `None of the ${r.checked} closest look-alike names of ${r.domain} are registered.`;
  const parts = [];
  if (r.mail) parts.push(`${r.mail} can receive email`);
  if (r.web) parts.push(`${r.web} ${r.web === 1 ? "has" : "have"} a website`);
  return base + (parts.length ? ": " + parts.join(", ") : "") + ". Some may be yours.";
}
