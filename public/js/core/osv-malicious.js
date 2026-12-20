// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
// Known-malicious packages in OSV.dev records. Shared by the Code Scanner's dependency check
// (codescan/rules.js, also run by the Node CLI and the GitHub Action) and the Supply Chain
// analyzer (supply-chain-engine.js). Pure: no DOM, no network.
//
// OSV.dev carries two kinds of package advisory. A vulnerability is a bug in a real package,
// fixed by upgrading. A malicious-package record (OpenSSF Malicious Packages, "MAL-" ids, or a
// GitHub "Malicious code in ..." advisory) means the package itself is harmful: there is no
// fixed version, and installing it may already have run its payload. These records carry no
// CVSS score, so a plain severity lookup put them at "medium" with an "upgrade" fix.
//
//   osvMalicious(vuln, id?) -> null | { id, ghsa, sources: string[], iocs: { domains, ips, urls } }

const MAX_IOCS = 10; // per kind: enough to search logs, short enough to show

export function osvMalicious(v, id) {
  const vid = String((v && v.id) || id || "");
  const ds = (v && v.database_specific) || {};
  const origins = Array.isArray(ds["malicious-packages-origins"]) ? ds["malicious-packages-origins"] : null;
  const summary = String((v && v.summary) || "");
  if (!/^MAL-/i.test(vid) && !/^MAL-/i.test(String(id || "")) && !origins && !/^Malicious code in /i.test(summary)) return null;
  const io = ds.iocs && typeof ds.iocs === "object" ? ds.iocs : {};
  const take = (a) => (Array.isArray(a) ? [...new Set(a.filter((x) => typeof x === "string" && x))].slice(0, MAX_IOCS) : []);
  const sources = origins ? [...new Set(origins.map((o) => o && o.source).filter((s) => typeof s === "string" && s))] : [];
  const ghsa = ((v && v.aliases) || []).find((a) => /^GHSA-/i.test(a)) || "";
  return { id: vid, ghsa: ghsa === vid ? "" : ghsa, sources, iocs: { domains: take(io.domains), ips: take(io.ips), urls: take(io.urls) } };
}

// "Remove it" advice shared by both tools; names the indicators to search for when the record has any.
export function maliciousFix(name, m) {
  const ioc = m ? [...m.iocs.domains, ...m.iocs.ips] : [];
  return `Remove ${name} from the manifest and the lockfile, and do not install any version of it. ` +
    `Treat every machine and CI runner that installed it as exposed: rotate the secrets it could read` +
    (ioc.length ? ` and search network and DNS logs for ${ioc.join(", ")}.` : ` and check its network logs.`);
}
