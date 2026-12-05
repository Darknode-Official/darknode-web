// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
// Web / application-security mini-tools: JWT, header, CSP, cookie and email-auth
// analyzers and builders for hardening your own sites. See _schema.md.

function b64urlEncodeBytes(u8) {
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecodeToBytes(s) {
  let t = String(s).trim().replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  const bin = atob(t);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}
function jsonPretty(obj) { return JSON.stringify(obj, null, 2); }
function splitJwt(token) {
  const parts = String(token || "").trim().split(".");
  if (parts.length < 2) return null;
  return parts;
}

// ---------------- JWT flagship: shared helpers ----------------
// bits for the HS* / RS* / ES* / PS* family -> SHA size and a human label.
const JWT_ALGS = {
  none: { kind: "none", bits: 0, note: "unsigned" },
  HS256: { kind: "hmac", bits: 256, note: "HMAC-SHA256, symmetric (shared secret)" },
  HS384: { kind: "hmac", bits: 384, note: "HMAC-SHA384, symmetric (shared secret)" },
  HS512: { kind: "hmac", bits: 512, note: "HMAC-SHA512, symmetric (shared secret)" },
  RS256: { kind: "rsa", bits: 256, note: "RSASSA-PKCS1 + SHA256, asymmetric" },
  RS384: { kind: "rsa", bits: 384, note: "RSASSA-PKCS1 + SHA384, asymmetric" },
  RS512: { kind: "rsa", bits: 512, note: "RSASSA-PKCS1 + SHA512, asymmetric" },
  PS256: { kind: "rsa", bits: 256, note: "RSASSA-PSS + SHA256, asymmetric" },
  PS384: { kind: "rsa", bits: 384, note: "RSASSA-PSS + SHA384, asymmetric" },
  PS512: { kind: "rsa", bits: 512, note: "RSASSA-PSS + SHA512, asymmetric" },
  ES256: { kind: "ec", bits: 256, note: "ECDSA P-256 + SHA256, asymmetric" },
  ES384: { kind: "ec", bits: 384, note: "ECDSA P-384 + SHA384, asymmetric" },
  ES512: { kind: "ec", bits: 512, note: "ECDSA P-521 + SHA512, asymmetric" },
  EdDSA: { kind: "ec", bits: 512, note: "Ed25519/Ed448, asymmetric" },
};
// Registered-claim one-liners (RFC 7519) for the decoded-claims table.
const JWT_CLAIM_DESC = {
  iss: "Issuer", sub: "Subject", aud: "Audience", exp: "Expires", nbf: "Not before",
  iat: "Issued at", jti: "JWT ID", azp: "Authorized party", scope: "Scope",
  scp: "Scope", roles: "Roles", role: "Role", groups: "Groups", email: "Email",
  name: "Name", preferred_username: "Username", client_id: "Client ID",
};
const JWT_TIME_CLAIMS = ["exp", "nbf", "iat", "auth_time"];
// A compact, realistic weak-secret wordlist used both by the auto-check in Analyze
// and the Crack mode. Kept inline per the mini-tool contract (no external data).
const JWT_WEAK_SECRETS = [
  "secret", "secret123", "password", "password123", "123456", "changeme", "admin",
  "administrator", "root", "test", "jwt", "jwtsecret", "jwt_secret", "jwtkey",
  "mysecret", "mysecretkey", "supersecret", "supersecretkey", "topsecret",
  "key", "private", "privatekey", "default", "example", "demo", "dev", "development",
  "prod", "production", "staging", "qwerty", "letmein", "welcome", "hello",
  "your-256-bit-secret", "your_jwt_secret", "s3cr3t", "s3cret", "p@ssw0rd",
  "P@ssw0rd", "0000", "1234", "12345678", "iloveyou", "token", "auth", "authsecret",
  "sessionsecret", "session_secret", "signingkey", "signing_key", "hmac", "hmackey",
  "shhhhh", "shhh", "null", "undefined", "none", "foo", "bar", "foobar", "baz",
];
// Payload keys that should never be inside a (non-encrypted) JWS payload.
const JWT_SENSITIVE_RE = /pass(word|wd)?|secret|api[_-]?key|private[_-]?key|\bpwd\b|\bssn\b|credit|card(num)?|cvv|cvc|pin\b|token|bank|routing|iban|mother'?s?[_-]?maiden/i;
// Characters / patterns in a kid that suggest injection (path traversal, SQLi, cmd).
const JWT_KID_BAD = /\.\.|[\/\\]|['"`;]|--|\bunion\b|\bselect\b|\bor\b\s+\d|%00|\$\(|\bfile:/i;

function jwtHumanTime(sec) {
  const n = Number(sec);
  if (!isFinite(n)) return "(not a number)";
  const d = new Date(n * 1000);
  if (isNaN(d.getTime())) return "(out of range)";
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}
function jwtRel(sec, now) {
  const diff = Number(sec) - now;
  const a = Math.abs(diff);
  const u = a < 60 ? `${Math.round(a)}s` : a < 3600 ? `${Math.round(a / 60)}m`
    : a < 86400 ? `${Math.round(a / 3600)}h` : a < 31536000 ? `${Math.round(a / 86400)}d`
      : `${(a / 31536000).toFixed(1)}y`;
  return diff >= 0 ? `in ${u}` : `${u} ago`;
}
function jwtDecodePart(part, H) { return JSON.parse(H.fromBytes(b64urlDecodeToBytes(part))); }
// HMAC-sign the signing input with the right SHA size for an HS* alg -> base64url sig.
async function jwtHsSign(signingInput, secret, bits, H) {
  const hex = await H.hmac(`SHA-${bits}`, secret, signingInput);
  return b64urlEncodeBytes(H.fromHex(hex));
}
// Recursively collect "path -> value" leaves of the payload for the sensitive-data scan.
function jwtLeaves(obj, prefix, out) {
  if (obj && typeof obj === "object") {
    for (const k of Object.keys(obj)) jwtLeaves(obj[k], prefix ? `${prefix}.${k}` : k, out);
  } else {
    out.push([prefix, obj]);
  }
  return out;
}

export const TOOLS = [
  // ---------------- JWT flagship ----------------
  { id: "w-jwt-analyzer", name: "JWT Security Auditor", cat: "websec",
    desc: "Decode a JWT and run a full security audit (alg:none, RS→HS key confusion, kid/jku/jwk injection, weak-secret auto-crack, expiry & claim hygiene), brute-force the HMAC secret, or forge a tampered token — all client-side, for authorized testing.",
    tags: ["jwt", "jose", "jws", "token", "alg none", "kid", "jku", "jwk", "key confusion", "hs256", "crack", "forge", "audit", "scanner"],
    button: "Run",
    inputs: [
      { k: "token", label: "JWT", type: "textarea", rows: 4, placeholder: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.XXXXX" },
      { k: "mode", label: "Mode", type: "select", value: "analyze", opts: [["analyze", "Analyze — decode + security audit"], ["crack", "Crack — brute-force the HMAC secret"], ["forge", "Forge — tamper claims + re-sign"]] },
      { k: "wordlist", label: "Crack: extra secrets (one per line)", type: "textarea", rows: 3, placeholder: "candidate secrets, one per line — tried in addition to the built-in weak-secret list" },
      { k: "patch", label: "Forge: claim changes (JSON merged into payload)", type: "textarea", rows: 2, placeholder: '{"role":"admin"}' },
      { k: "forgeAlg", label: "Forge: output", type: "select", value: "none", opts: [["none", "alg:none — strip the signature"], ["hs256", "HS256 — re-sign with secret below"], ["keep", "Keep header alg — HS-sign with secret below"]] },
      { k: "forgeSecret", label: "Forge: HMAC secret (for re-sign)", type: "text", placeholder: "secret" },
    ],
    async run(v, H) {
      const token = String(v.token || "").trim();
      if (!token) return "";
      const parts = splitJwt(token);
      if (!parts || parts.length < 2) return { error: "Not a JWT — expected at least header.payload separated by dots." };
      let header, payload;
      try { header = jwtDecodePart(parts[0], H); } catch (e) { return { error: "Header is not valid base64url JSON." }; }
      try { payload = jwtDecodePart(parts[1], H); } catch (e) { return { error: "Payload is not valid base64url JSON." }; }
      if (payload === null || typeof payload !== "object") payload = { _value: payload };
      const sigB64 = parts[2] || "";
      const signingInput = `${parts[0]}.${parts[1]}`;
      const alg = header.alg;
      const spec = JWT_ALGS[alg] || null;
      const now = Math.floor(Date.now() / 1000);

      // ---- CRACK MODE ----
      if (v.mode === "crack") {
        if (!sigB64) return { error: "This token has no signature to crack (it is unsigned)." };
        if (!spec || spec.kind !== "hmac") return { error: `Cracking only applies to HMAC tokens (HS256/384/512). This token is alg "${alg}".` };
        const extra = String(v.wordlist || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        const list = Array.from(new Set([...JWT_WEAK_SECRETS, ...extra]));
        let hit = null;
        for (const cand of list) {
          if (await jwtHsSign(signingInput, cand, spec.bits, H) === sigB64) { hit = cand; break; }
        }
        const head = `CRACK  (${alg}, HMAC-SHA${spec.bits})\nTried ${list.length} candidate secret${list.length === 1 ? "" : "s"}${extra.length ? ` (${extra.length} of yours + built-in list)` : " from the built-in weak-secret list"}.\n`;
        if (hit) {
          return `${head}\nSECRET FOUND:  ${JSON.stringify(hit)}\n\nThe HMAC secret is guessable. An attacker who recovers it can mint arbitrary valid tokens.\nFix: use a long (>= 32 byte) random secret, or switch to an asymmetric alg (RS256/ES256) so the signing key never reaches clients.`;
        }
        return `${head}\nNot found in ${list.length} candidates. Add a real wordlist above (one secret per line) to go further.\nNote: this is an online guess over the list you provide — it does not try every possible string.`;
      }

      // ---- FORGE MODE ----
      if (v.mode === "forge") {
        let patch = {};
        const pt = String(v.patch || "").trim();
        if (pt) { try { patch = JSON.parse(pt); } catch (e) { return { error: "Claim changes are not valid JSON." }; } }
        if (patch === null || typeof patch !== "object" || Array.isArray(patch)) return { error: "Claim changes must be a JSON object, e.g. {\"role\":\"admin\"}." };
        const newPayload = Object.assign({}, payload, patch);
        const changed = Object.keys(patch).map((k) => `  ${k}: ${payload[k] === undefined ? "(not set)" : JSON.stringify(payload[k])} -> ${JSON.stringify(newPayload[k])}`);
        const newHeader = Object.assign({}, header);
        let out, how;
        if (v.forgeAlg === "none") {
          newHeader.alg = "none";
          const h64 = b64urlEncodeBytes(H.bytes(JSON.stringify(newHeader)));
          const p64 = b64urlEncodeBytes(H.bytes(JSON.stringify(newPayload)));
          out = `${h64}.${p64}.`;
          how = "alg set to \"none\", signature stripped (trailing dot). Works only against servers that fail to reject unsigned tokens.";
        } else {
          const useAlg = v.forgeAlg === "hs256" ? "HS256" : alg;
          const useSpec = JWT_ALGS[useAlg];
          if (!useSpec || useSpec.kind !== "hmac") return { error: `"Keep header alg" needs an HMAC alg; this token is "${alg}". Choose HS256 instead.` };
          if (!v.forgeSecret) return { error: "Enter the HMAC secret to re-sign with." };
          newHeader.alg = useAlg;
          const h64 = b64urlEncodeBytes(H.bytes(JSON.stringify(newHeader)));
          const p64 = b64urlEncodeBytes(H.bytes(JSON.stringify(newPayload)));
          const sig = await jwtHsSign(`${h64}.${p64}`, v.forgeSecret, useSpec.bits, H);
          out = `${h64}.${p64}.${sig}`;
          how = `re-signed with ${useAlg} using the secret you supplied. This is a valid token iff the server trusts that secret (e.g. after a successful crack, or RS->HS key confusion using the public key as the HMAC secret).`;
        }
        return `FORGED TOKEN\n${out}\n\nClaims changed:\n${changed.length ? changed.join("\n") : "  (none — add JSON above)"}\n\nMethod: ${how}\n\nFor authorized testing only.`;
      }

      // ---- ANALYZE MODE (default) ----
      const F = []; // findings: {sev, msg}
      const add = (sev, msg) => F.push({ sev, msg });
      const L = [];
      L.push("JWT ANALYSIS");
      L.push("============");
      L.push(`Structure : ${parts.length} parts (${parts.length === 3 ? "header.payload.signature" : parts.length === 2 ? "header.payload — NO signature segment" : "unexpected"}), ${token.length} chars`);
      L.push(`Algorithm : ${alg === undefined ? "(missing)" : alg}${spec ? "  — " + spec.note : "  — unrecognized"}`);
      if (header.typ) L.push(`Type      : ${header.typ}`);
      if (header.kid !== undefined) L.push(`Key ID    : ${JSON.stringify(header.kid)}`);
      const tnum = (k) => typeof payload[k] === "number";
      L.push(`Status    : ${tnum("exp") && payload.exp < now ? `EXPIRED ${jwtRel(payload.exp, now)}`
        : tnum("nbf") && payload.nbf > now ? `NOT YET VALID (nbf ${jwtRel(payload.nbf, now)})`
          : tnum("exp") ? `valid, expires ${jwtRel(payload.exp, now)}` : "exp" in payload ? `exp is not a number (${JSON.stringify(payload.exp)})` : "no exp claim (never expires)"}  [now ${now} = ${jwtHumanTime(now)}]`);
      L.push("");
      L.push("-- HEADER --");
      L.push(jsonPretty(header));
      L.push("");
      L.push("-- PAYLOAD --");
      L.push(jsonPretty(payload));

      // Decoded claims table (human-readable times + descriptions)
      const order = ["iss", "sub", "aud", "azp", "exp", "nbf", "iat", "jti", "scope", "scp", "roles", "role"];
      const keys = [...order.filter((k) => k in payload), ...Object.keys(payload).filter((k) => !order.includes(k))];
      if (keys.length) {
        L.push("");
        L.push("-- CLAIMS --");
        for (const k of keys) {
          const desc = JWT_CLAIM_DESC[k] || "";
          let val = payload[k];
          if (JWT_TIME_CLAIMS.includes(k) && typeof val === "number") {
            val = `${val}  (${jwtHumanTime(val)}, ${jwtRel(val, now)})`;
          } else {
            val = JSON.stringify(val);
            if (val && val.length > 80) val = val.slice(0, 77) + "...";
          }
          L.push(`  ${k.padEnd(10)} ${desc.padEnd(13)} ${val}`);
        }
      }

      L.push("");
      L.push("-- SIGNATURE --");
      if (!sigB64) L.push("  (none) — this token is unsigned");
      else {
        let slen = "?";
        try { slen = b64urlDecodeToBytes(sigB64).length; } catch (e) {}
        L.push(`  base64url: ${sigB64.length > 60 ? sigB64.slice(0, 57) + "..." : sigB64}  (${slen} bytes)`);
      }

      // ---------- SECURITY AUDIT ----------
      const algL = String(alg || "").toLowerCase();
      if (alg === undefined) add("HIGH", "Header has no \"alg\" — some libraries default to no verification.");
      if (algL === "none") add("CRITICAL", "alg is \"none\": the signature is not verified. Any party can forge tokens by editing the payload. Server must reject \"none\".");
      if (!sigB64 && algL !== "none") add("CRITICAL", "Signature segment is empty although alg is not \"none\" — the token is effectively unsigned.");
      if (spec && spec.kind === "hmac") {
        add("INFO", `${alg} is symmetric: the same secret signs and verifies. If the API also accepts RS256, it may be vulnerable to RS->HS key confusion (sign with the RSA public key as the HMAC secret).`);
        // Auto weak-secret check
        if (sigB64) {
          let weak = null;
          for (const cand of JWT_WEAK_SECRETS) {
            if (await jwtHsSign(signingInput, cand, spec.bits, H) === sigB64) { weak = cand; break; }
          }
          if (weak !== null) add("CRITICAL", `Weak HMAC secret recovered automatically: ${JSON.stringify(weak)}. Switch to a long random secret or an asymmetric alg. (Use Crack mode with a wordlist to go further.)`);
          else add("OK", `Secret is not in the built-in weak-secret list (${JWT_WEAK_SECRETS.length} tried). Try Crack mode with a real wordlist to confirm.`);
        }
      }
      if (spec && (spec.kind === "rsa" || spec.kind === "ec")) add("INFO", `${alg} is asymmetric — the signing (private) key must never reach a client. Verify the server pins the expected alg so it can't be downgraded to HS*/none.`);
      if (header.jwk !== undefined) add("CRITICAL", "Header embeds a \"jwk\" (public key). If the server verifies against this self-provided key, an attacker signs with their own key pair. Keys must come from server config, never the token.");
      if (header.jku !== undefined) add("HIGH", `Header has \"jku\" (${JSON.stringify(header.jku)}) — the server may fetch verification keys from this URL (SSRF + key injection). The host must be allow-listed.`);
      if (header.x5u !== undefined) add("HIGH", `Header has \"x5u\" (${JSON.stringify(header.x5u)}) — remote X.509 cert URL, same SSRF/key-injection risk as jku.`);
      if (header.x5c !== undefined) add("MEDIUM", "Header embeds \"x5c\" (cert chain). Ensure the chain is validated to a trusted root, not trusted blindly.");
      if (header.kid !== undefined) {
        const kid = String(header.kid);
        if (JWT_KID_BAD.test(kid)) add("HIGH", `"kid" contains injection-looking characters (${JSON.stringify(header.kid)}) — if used in a file path or SQL lookup this enables path traversal / SQLi to control the key.`);
        else add("INFO", "\"kid\" selects the verification key server-side; confirm it is looked up safely (no path/SQL concatenation).");
      }
      if (header.crit !== undefined) add("INFO", `Header declares \"crit\" (${JSON.stringify(header.crit)}); the server must understand every listed extension or reject the token.`);

      // Expiry / temporal hygiene
      if (!("exp" in payload)) add("HIGH", "No \"exp\" claim — this token never expires. A leaked token is valid forever.");
      else if (typeof payload.exp !== "number") add("MEDIUM", `"exp" is ${JSON.stringify(payload.exp)}, not a NumericDate (seconds since 1970). RFC 7519 requires a number; libraries that skip a non-numeric exp treat the token as never expiring, others reject it.`);
      else if (typeof payload.exp === "number" && payload.exp < now) add("MEDIUM", `Token is EXPIRED (exp ${jwtRel(payload.exp, now)}). Valid only against servers that skip expiry checks.`);
      if ("nbf" in payload && typeof payload.nbf === "number" && payload.nbf > now) add("INFO", `"nbf" is in the future (${jwtRel(payload.nbf, now)}) — not yet valid.`);
      if ("iat" in payload && typeof payload.iat === "number" && payload.iat > now + 60) add("MEDIUM", `"iat" is in the future (${jwtRel(payload.iat, now)}) — clock skew or a forged/re-dated token.`);
      if ("iat" in payload && "exp" in payload && typeof payload.iat === "number" && typeof payload.exp === "number") {
        const life = payload.exp - payload.iat;
        if (life > 86400) add("LOW", `Long lifetime (${(life / 86400).toFixed(1)} days). Long-lived access tokens widen the theft window; prefer short expiry + refresh tokens.`);
      }
      if (!("iat" in payload)) add("LOW", "No \"iat\" — harder to reason about token age and to revoke by issue time.");
      if (!("jti" in payload)) add("INFO", "No \"jti\" — nothing to key replay/blacklist detection on.");
      if (!("aud" in payload)) add("LOW", "No \"aud\" — a token for one service may be replayable against another that shares the key.");
      if (!("iss" in payload)) add("LOW", "No \"iss\" — the verifier can't confirm which issuer minted this token.");

      // Sensitive data + privilege claims
      const leaves = jwtLeaves(payload, "", []);
      const sens = leaves.filter(([k, val]) => JWT_SENSITIVE_RE.test(k) || (typeof val === "string" && JWT_SENSITIVE_RE.test(k)));
      if (sens.length) add("HIGH", `Sensitive-looking claim(s): ${sens.map(([k]) => k).slice(0, 6).join(", ")}. A JWS payload is base64 — NOT encrypted — so anyone can read it. Never put secrets/PII in a JWT.`);
      const priv = leaves.filter(([k, val]) => /\b(admin|is[_-]?admin|role|roles|scope|scp|superuser|root|privilege|perm)/i.test(k) && /admin|root|super|\*|true|all/i.test(JSON.stringify(val)));
      if (priv.length) add("INFO", `Privilege claim(s) present: ${priv.map(([k]) => `${k}=${JSON.stringify(leaves.find((l) => l[0] === k)[1])}`).slice(0, 4).join(", ")}. Prime tamper targets — verify the server derives authz from its own store, not the token alone.`);

      // Assemble audit, ordered by severity
      const RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4, OK: 5 };
      F.sort((a, b) => RANK[a.sev] - RANK[b.sev]);
      const counts = {};
      for (const f of F) if (f.sev !== "OK") counts[f.sev] = (counts[f.sev] || 0) + 1;
      const sevLine = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].filter((s) => counts[s]).map((s) => `${counts[s]} ${s.toLowerCase()}`).join(", ") || "no issues flagged";
      L.push("");
      L.push("-- SECURITY AUDIT --");
      L.push(`Summary: ${sevLine}`);
      L.push("");
      for (const f of F) L.push(`[${f.sev}] ${f.msg}`);
      L.push("");
      L.push("Switch Mode to Crack (brute-force the HMAC secret) or Forge (tamper + re-sign). Authorized testing only.");
      return L.join("\n");
    } },

  // ---------------- Headers / CSP / CORS ----------------
  { id: "w-csp-builder", name: "CSP Policy Builder", cat: "websec", desc: "Compose a Content-Security-Policy header from per-directive source lists.", tags: ["csp", "header"],
    inputs: [
      { k: "defaultSrc", label: "default-src", type: "text", value: "'self'" },
      { k: "scriptSrc", label: "script-src", type: "text", value: "'self'" },
      { k: "styleSrc", label: "style-src", type: "text", value: "'self'" },
      { k: "imgSrc", label: "img-src", type: "text", value: "'self' data:" },
      { k: "connectSrc", label: "connect-src", type: "text", value: "'self'" },
      { k: "fontSrc", label: "font-src", type: "text" },
      { k: "frameAncestors", label: "frame-ancestors", type: "text", value: "'none'" },
      { k: "objectSrc", label: "object-src", type: "text", value: "'none'" },
      { k: "baseUri", label: "base-uri", type: "text", value: "'self'" },
      { k: "formAction", label: "form-action", type: "text", value: "'self'" },
      { k: "upgradeInsecure", label: "upgrade-insecure-requests", type: "checkbox", value: true },
      { k: "extra", label: "Extra directives (one per line)", type: "textarea", rows: 3, placeholder: "worker-src 'self'" },
    ],
    run(v) {
      const parts = [];
      const push = (name, val) => { if (val && val.trim()) parts.push(`${name} ${val.trim()}`); };
      push("default-src", v.defaultSrc); push("script-src", v.scriptSrc); push("style-src", v.styleSrc);
      push("img-src", v.imgSrc); push("connect-src", v.connectSrc); push("font-src", v.fontSrc);
      push("frame-ancestors", v.frameAncestors); push("object-src", v.objectSrc); push("base-uri", v.baseUri); push("form-action", v.formAction);
      if (v.upgradeInsecure) parts.push("upgrade-insecure-requests");
      String(v.extra || "").split("\n").map((l) => l.trim().replace(/;+$/, "").replace(/\s+/g, " ")).filter(Boolean).forEach((l) => parts.push(l));
      if (!parts.length) return { error: "Set at least one directive." };
      return `Content-Security-Policy: ${parts.join("; ")}`;
    } },

  { id: "w-csp-evaluator", name: "CSP Policy Evaluator", cat: "websec", desc: "Parse a Content-Security-Policy header and flag weak directives ('unsafe-inline', '*', missing object-src, etc).", tags: ["csp", "audit", "header"],
    inputs: [{ k: "policy", label: "CSP header value", type: "textarea", rows: 4, placeholder: "default-src 'self'; script-src 'self' 'unsafe-inline'" }],
    run(v) {
      if (!v.policy) return "";
      const directives = v.policy.split(";").map((d) => d.trim()).filter(Boolean);
      if (!directives.length) return { error: "Empty policy." };
      const findings = [];
      const map = {};
      for (const d of directives) {
        const [name, ...vals] = d.split(/\s+/);
        map[name] = vals;
        if (vals.includes("'unsafe-inline'")) findings.push(`WARN ${name}: 'unsafe-inline' allows inline scripts/styles (XSS risk).`);
        if (vals.includes("'unsafe-eval'")) findings.push(`WARN ${name}: 'unsafe-eval' allows eval()/Function() (injection risk).`);
        if (vals.includes("*")) findings.push(`WARN ${name}: wildcard '*' allows any origin.`);
        if (vals.some((s) => /^https?:$/.test(s))) findings.push(`WARN ${name}: bare scheme (http:/https:) allows any host on that scheme.`);
      }
      if (!map["object-src"]) findings.push("WARN missing object-src — should be 'none' to block plugin-based XSS.");
      if (!map["base-uri"]) findings.push("WARN missing base-uri — allows <base> tag injection to hijack relative URLs.");
      if (!map["frame-ancestors"]) findings.push("INFO missing frame-ancestors — no clickjacking protection from CSP.");
      if (!map["script-src"] && !map["default-src"]) findings.push("WARN no script-src or default-src — scripts unrestricted.");
      return findings.length ? findings.join("\n") : "No obvious weaknesses found in the directives present.";
    } },

  { id: "w-security-headers", name: "Security Headers Generator", cat: "websec", desc: "Generate a recommended baseline set of HTTP security response headers.", tags: ["headers", "hardening"],
    inputs: [
      { k: "hsts", label: "Include HSTS", type: "checkbox", value: true },
      { k: "hstsMaxAge", label: "HSTS max-age (seconds)", type: "text", value: "31536000" },
      { k: "frameOptions", label: "X-Frame-Options", type: "select", opts: ["DENY", "SAMEORIGIN"], value: "DENY" },
      { k: "referrer", label: "Referrer-Policy", type: "select", opts: ["no-referrer", "strict-origin-when-cross-origin", "same-origin"], value: "strict-origin-when-cross-origin" },
    ],
    run(v) {
      const lines = [
        v.hsts ? `Strict-Transport-Security: max-age=${v.hstsMaxAge || 31536000}; includeSubDomains; preload` : null,
        `X-Content-Type-Options: nosniff`,
        `X-Frame-Options: ${v.frameOptions}`,
        `Referrer-Policy: ${v.referrer}`,
        `Permissions-Policy: geolocation=(), microphone=(), camera=()`,
        `Cross-Origin-Opener-Policy: same-origin`,
        `Cross-Origin-Resource-Policy: same-origin`,
        `X-XSS-Protection: 0`,
      ].filter(Boolean);
      return lines.join("\n");
    } },

  { id: "w-cors-preflight", name: "CORS Preflight Explainer", cat: "websec", desc: "Given a request Origin/Method/Headers, show what the server's preflight response must contain for it to succeed.", tags: ["cors", "preflight"],
    inputs: [
      { k: "origin", label: "Request Origin", type: "text", placeholder: "https://evil.example" },
      { k: "method", label: "Request Method", type: "select", opts: ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"], value: "PUT" },
      { k: "headers", label: "Custom request headers (comma-sep)", type: "text", placeholder: "Content-Type, X-Auth-Token" },
      { k: "credentials", label: "Request includes credentials (cookies)", type: "checkbox" },
    ],
    run(v) {
      if (!v.origin) return "";
      const hdrs = (v.headers || "").split(",").map((h) => h.trim()).filter(Boolean);
      const lines = [];
      lines.push(`Browser sends OPTIONS preflight to the target with:`);
      lines.push(`  Origin: ${v.origin}`);
      lines.push(`  Access-Control-Request-Method: ${v.method}`);
      if (hdrs.length) lines.push(`  Access-Control-Request-Headers: ${hdrs.join(", ")}`);
      lines.push("");
      lines.push(`For the real request to succeed, the server's OPTIONS response must include:`);
      lines.push(`  Access-Control-Allow-Origin: ${v.origin}${v.credentials ? " (must be exact, not *)" : ""}`);
      lines.push(`  Access-Control-Allow-Methods: ${v.method}`);
      if (hdrs.length) lines.push(`  Access-Control-Allow-Headers: ${hdrs.join(", ")}`);
      if (v.credentials) lines.push(`  Access-Control-Allow-Credentials: true`);
      lines.push(`  Access-Control-Max-Age: 600  (optional: lets the browser cache this preflight, in seconds)`);
      lines.push("");
      lines.push(v.credentials
        ? "NOTE: with credentials, Allow-Origin can never be '*' and Allow-Credentials must be exactly 'true' — misconfigurations here (origin reflection + credentials) are a common CORS vuln to test for."
        : "NOTE: without credentials, a wildcard Allow-Origin: * is valid but still worth flagging if the endpoint returns sensitive data.");
      return lines.join("\n");
    } },

  { id: "w-set-cookie-analyzer", name: "Set-Cookie Flag Analyzer", cat: "websec", desc: "Parse a Set-Cookie header and report missing Secure/HttpOnly/SameSite protections.", tags: ["cookie", "audit"],
    inputs: [{ k: "cookie", label: "Set-Cookie value", type: "textarea", rows: 3, placeholder: "session=abc123; Path=/" }],
    run(v) {
      if (!v.cookie) return "";
      const parts = v.cookie.split(";").map((p) => p.trim()).filter(Boolean);
      if (!parts.length) return { error: "Empty cookie." };
      const nameVal = parts[0];
      const attrs = parts.slice(1).map((p) => p.split("=")[0].toLowerCase());
      const findings = [];
      findings.push(`Cookie: ${nameVal}`);
      findings.push(attrs.includes("secure") ? "OK   Secure set — not sent over plain HTTP." : "WARN Secure missing — cookie can be sent over HTTP, exposing it to network attackers.");
      findings.push(attrs.includes("httponly") ? "OK   HttpOnly set — not readable via document.cookie (mitigates XSS theft)." : "WARN HttpOnly missing — cookie is readable by JavaScript, stealable via XSS.");
      const sameSite = parts.slice(1).find((p) => p.toLowerCase().startsWith("samesite="));
      if (sameSite) {
        const val = sameSite.split("=")[1];
        findings.push(/^none$/i.test(val) && !attrs.includes("secure") ? `WARN SameSite=${val} without Secure — browsers reject this cookie outright.` : `INFO SameSite=${val}`);
      } else findings.push("WARN SameSite missing — defaults vary by browser; set explicitly (Strict/Lax/None) for CSRF protection.");
      if (!parts.slice(1).some((p) => /^path=/i.test(p))) findings.push("INFO Path not set — defaults to the request path, may over-scope or under-scope the cookie.");
      // name prefixes (RFC 6265bis 4.1.3, matched case-insensitively): a cookie that breaks
      // its prefix's rules is dropped by the browser, not just weakened
      const cname = nameVal.split("=")[0].trim();
      const path = (parts.slice(1).find((p) => /^path=/i.test(p)) || "").replace(/^path=\s*/i, "");
      const broke = [];
      if (/^__(secure|host)-/i.test(cname) && !attrs.includes("secure")) broke.push("Secure");
      if (/^__host-/i.test(cname)) {
        if (attrs.includes("domain")) broke.push("no Domain attribute");
        if (path !== "/") broke.push("Path=/");
      }
      if (broke.length) findings.push(`FAIL ${cname.slice(0, cname.indexOf("-") + 1)} prefix requires ${broke.join(", ")} — browsers reject this cookie.`);
      else if (/^__(secure|host)-/i.test(cname)) findings.push(`OK   ${cname.slice(0, cname.indexOf("-") + 1)} prefix rules met.`);
      return findings.join("\n");
    } },

  { id: "w-csp-nonce", name: "CSP Nonce Generator", cat: "websec", desc: "Generate a cryptographically random nonce for script-src/style-src 'nonce-...' CSP directives.", tags: ["csp", "nonce"],
    button: "Generate", live: false,
    inputs: [{ k: "bytes", label: "Entropy bytes", type: "range", min: 8, max: 32, step: 8, value: 16 }],
    run(v, H) {
      const n = H.clampInt(v.bytes, 8, 32, 16);
      const b64 = btoa(String.fromCharCode(...H.randBytes(n)));
      return `nonce value: ${b64}\n\nHeader:  Content-Security-Policy: script-src 'nonce-${b64}'\nHTML:    <script nonce="${b64}">...</script>`;
    } },

  // ---------------- Output encoding ----------------
  { id: "w-xss-context-encoder", name: "XSS Context Encoder", cat: "websec", desc: "Encode a payload for injection into a specific output context (HTML entities / JS string / URL / Base64).", tags: ["xss", "encode"],
    inputs: [{ k: "payload", label: "Payload", type: "textarea", rows: 2, placeholder: "<script>alert(1)</script>" }, { k: "context", label: "Target context", type: "select", opts: ["HTML entities", "JS string escape", "URL encode", "Base64 (for data:)"], value: "HTML entities" }],
    run(v, H) {
      if (!v.payload) return "";
      switch (v.context) {
        case "HTML entities": return v.payload.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
        case "JS string escape": return JSON.stringify(v.payload).slice(1, -1);
        case "URL encode": return encodeURIComponent(v.payload);
        case "Base64 (for data:)": return H.b64encode(v.payload);
        default: return { error: "Unknown context." };
      }
    } },

  // ---------------- Access control snippets ----------------
  { id: "w-htaccess-basicauth", name: ".htaccess Basic Auth Snippet", cat: "websec", desc: "Generate an Apache .htaccess + .htpasswd snippet to password-protect a directory during testing/staging.", tags: ["apache", "htaccess", "auth"],
    inputs: [{ k: "realm", label: "Auth realm", type: "text", placeholder: "Restricted Area" }, { k: "user", label: "Username", type: "text", placeholder: "tester" }, { k: "passwordHashHint", label: "(hash password separately with htpasswd -c)", type: "text", placeholder: "", inputType: "text" }],
    run(v) {
      const realm = v.realm || "Restricted Area";
      const user = v.user || "tester";
      return [
        `# .htaccess`,
        `AuthType Basic`,
        `AuthName "${realm}"`,
        `AuthUserFile /path/to/.htpasswd`,
        `Require valid-user`,
        ``,
        `# generate .htpasswd (bcrypt) separately:`,
        `htpasswd -B -c /path/to/.htpasswd ${user}`,
      ].join("\n");
    } },

  // ---------------- Email / DNS auth ----------------
  { id: "w-spf-builder", name: "SPF Record Builder", cat: "websec", desc: "Build a DNS SPF TXT record from allowed senders (authorized mail-domain hardening).", tags: ["spf", "dns", "email"],
    inputs: [
      { k: "includes", label: "include: domains (comma-sep)", type: "text", placeholder: "_spf.google.com, sendgrid.net" },
      { k: "ip4", label: "ip4 addresses (comma-sep)", type: "text", placeholder: "203.0.113.10" },
      { k: "a", label: "Allow sending 'a' record host", type: "checkbox" },
      { k: "mx", label: "Allow sending MX hosts", type: "checkbox", value: true },
      { k: "all", label: "All mechanism", type: "select", opts: [["-all", "hard fail (-all)"], ["~all", "soft fail (~all)"], ["?all", "neutral (?all)"]], value: "-all" },
    ],
    run(v) {
      const parts = ["v=spf1"];
      if (v.mx) parts.push("mx");
      if (v.a) parts.push("a");
      (v.ip4 || "").split(",").map((s) => s.trim()).filter(Boolean).forEach((ip) => parts.push(`ip4:${ip}`));
      (v.includes || "").split(",").map((s) => s.trim()).filter(Boolean).forEach((d) => parts.push(`include:${d}`));
      parts.push(v.all);
      return parts.join(" ");
    } },

  { id: "w-dkim-explainer", name: "DKIM Explainer", cat: "websec", desc: "Explain DKIM record structure and how signature verification works, for auditing a domain's mail auth setup.", tags: ["dkim", "dns", "email"],
    inputs: [{ k: "selector", label: "Selector", type: "text", placeholder: "default" }, { k: "domain", label: "Domain", type: "text", placeholder: "example.com" }],
    run(v) {
      const selector = v.selector || "default";
      const domain = v.domain || "example.com";
      return [
        `DNS lookup location: ${selector}._domainkey.${domain}  (TXT record)`,
        ``,
        `Record format:  v=DKIM1; k=rsa; p=<base64 public key>`,
        ``,
        `How it works:`,
        `1. Sending server signs selected headers + body hash with its RSA/Ed25519 private key.`,
        `2. Signature + selector go in the DKIM-Signature header (d=domain; s=selector; bh=; b=).`,
        `3. Receiver fetches the public key from ${selector}._domainkey.${domain} and verifies the signature.`,
        `4. Pass proves the message wasn't altered in transit and came from a holder of the private key — it does NOT verify the From: address (that's what DMARC alignment does).`,
        ``,
        `Audit checks: key length >= 2048 bit RSA, rotate selectors periodically, ensure p= is not empty (revoked key), confirm alignment with DMARC.`,
      ].join("\n");
    } },

  { id: "w-dmarc-builder", name: "DMARC Record Builder", cat: "websec", desc: "Build a DNS DMARC TXT record with policy and aggregate-report address.", tags: ["dmarc", "dns", "email"],
    inputs: [
      { k: "policy", label: "Policy (p=)", type: "select", opts: ["none", "quarantine", "reject"], value: "quarantine" },
      { k: "subPolicy", label: "Subdomain policy (sp=)", type: "select", opts: [["", "(inherit)"], "none", "quarantine", "reject"], value: "" },
      { k: "rua", label: "Aggregate report email (rua)", type: "text", placeholder: "mailto:dmarc-reports@example.com" },
      { k: "pct", label: "pct (%)", type: "range", min: 0, max: 100, step: 5, value: 100 },
    ],
    run(v) {
      const parts = ["v=DMARC1", `p=${v.policy}`];
      if (v.subPolicy) parts.push(`sp=${v.subPolicy}`);
      if (v.rua) parts.push(`rua=${v.rua.startsWith("mailto:") ? v.rua : "mailto:" + v.rua}`);
      parts.push(`pct=${v.pct}`);
      parts.push("adkim=r", "aspf=r");
      return `_dmarc.example.com TXT "${parts.join("; ")}"`;
    } },


  // ---------------- Misc AppSec utilities ----------------
  { id: "w-sri-hash", name: "Subresource Integrity Hash", cat: "websec", desc: "Compute a sha384 hash of provided content and format it as an SRI integrity attribute.", tags: ["sri", "integrity", "hash"],
    inputs: [{ k: "content", label: "Script/style file contents", type: "textarea", rows: 6, placeholder: "console.log('hi');" }],
    async run(v, H) {
      if (!v.content) return "";
      const hex = await H.sha384(v.content);
      const bytes = H.fromHex(hex);
      const b64 = btoa(String.fromCharCode(...bytes));
      return `integrity="sha384-${b64}"\ncrossorigin="anonymous"\n\n<script src="..." integrity="sha384-${b64}" crossorigin="anonymous"></script>`;
    } },

  { id: "w-password-policy-check", name: "Password Policy Checker", cat: "websec", desc: "Check a candidate password against configurable complexity rules (for authorized policy audits).", tags: ["password", "policy", "audit"],
    inputs: [
      { k: "password", label: "Password", type: "text", inputType: "password", placeholder: "candidate password" },
      { k: "minLen", label: "Minimum length", type: "range", min: 4, max: 32, step: 1, value: 12 },
      { k: "reqUpper", label: "Require uppercase", type: "checkbox", value: true },
      { k: "reqLower", label: "Require lowercase", type: "checkbox", value: true },
      { k: "reqDigit", label: "Require digit", type: "checkbox", value: true },
      { k: "reqSpecial", label: "Require special char", type: "checkbox", value: true },
      { k: "noSpaces", label: "Disallow spaces", type: "checkbox" },
    ],
    run(v, H) {
      const p = v.password || "";
      if (!p) return "";
      const len = H.clampInt(v.minLen, 1, 128, 12);
      const checks = [
        [`Length >= ${len}`, p.length >= len],
        v.reqUpper ? ["Contains uppercase", /[A-Z]/.test(p)] : null,
        v.reqLower ? ["Contains lowercase", /[a-z]/.test(p)] : null,
        v.reqDigit ? ["Contains digit", /[0-9]/.test(p)] : null,
        v.reqSpecial ? ["Contains special character", /[^A-Za-z0-9]/.test(p)] : null,
        v.noSpaces ? ["No spaces", !/\s/.test(p)] : ["No spaces at either end", p === p.trim()],
      ].filter(Boolean);
      const lines = checks.map(([label, pass]) => `${pass ? "PASS" : "FAIL"}  ${label}`);
      const passed = checks.filter(([, pass]) => pass).length;
      const allPass = passed === checks.length;
      lines.push("", `${passed}/${checks.length} rules met. ` + (allPass ? "Overall: MEETS policy." : "Overall: DOES NOT meet policy."));
      return lines.join("\n");
    } },

  { id: "w-security-txt", name: "security.txt Generator", cat: "websec", desc: "Generate an RFC 9116 security.txt file for a domain's vulnerability-disclosure process.", tags: ["security.txt", "disclosure", "rfc9116"],
    inputs: [
      { k: "contact", label: "Contact (mailto: or https:)", type: "text", placeholder: "mailto:security@example.com" },
      { k: "expires", label: "Expires (YYYY-MM-DD)", type: "text", placeholder: "2027-01-01" },
      { k: "policy", label: "Policy URL", type: "text", placeholder: "https://example.com/security-policy" },
      { k: "acknowledgments", label: "Acknowledgments URL", type: "text", placeholder: "https://example.com/hall-of-fame" },
      { k: "preferredLang", label: "Preferred languages", type: "text", value: "en" },
    ],
    run(v) {
      if (!v.contact || !v.expires) return { error: "Set Contact and Expires." };
      const lines = [`Contact: ${v.contact}`, `Expires: ${v.expires}T00:00:00.000Z`];
      if (v.policy) lines.push(`Policy: ${v.policy}`);
      if (v.acknowledgments) lines.push(`Acknowledgments: ${v.acknowledgments}`);
      if (v.preferredLang) lines.push(`Preferred-Languages: ${v.preferredLang}`);
      lines.push("Canonical: https://example.com/.well-known/security.txt");
      return lines.join("\n");
    } },

  { id: "w-tls-cipher-decoder", name: "TLS Cipher Suite Decoder", cat: "websec", desc: "Look up an IANA TLS cipher-suite name and explain its key exchange, authentication, encryption and MAC components.", tags: ["tls", "ssl", "cipher"],
    inputs: [{ k: "name", label: "Cipher suite name (or partial)", type: "text", placeholder: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" }],
    run(v) {
      const table = {
        "TLS_AES_128_GCM_SHA256": "TLS 1.3 | kx: (EC)DHE via key_share | auth: n/a (handshake signed) | enc: AES-128-GCM (AEAD) | mac: integrated (GCM)",
        "TLS_AES_256_GCM_SHA384": "TLS 1.3 | kx: (EC)DHE via key_share | auth: n/a (handshake signed) | enc: AES-256-GCM (AEAD) | mac: integrated (GCM)",
        "TLS_CHACHA20_POLY1305_SHA256": "TLS 1.3 | kx: (EC)DHE via key_share | auth: n/a (handshake signed) | enc: ChaCha20-Poly1305 (AEAD) | mac: integrated",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "kx: ECDHE (forward secrecy) | auth: RSA cert | enc: AES-128-GCM | mac: integrated (AEAD), PRF SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": "kx: ECDHE (forward secrecy) | auth: RSA cert | enc: AES-256-GCM | mac: integrated (AEAD), PRF SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": "kx: ECDHE (forward secrecy) | auth: ECDSA cert | enc: AES-128-GCM | mac: integrated (AEAD)",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": "kx: ECDHE (forward secrecy) | auth: ECDSA cert | enc: AES-256-GCM | mac: integrated (AEAD)",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": "kx: ECDHE | auth: RSA cert | enc: ChaCha20-Poly1305 (AEAD, fast on mobile) | mac: integrated",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": "kx: ECDHE | auth: ECDSA cert | enc: ChaCha20-Poly1305 (AEAD) | mac: integrated",
        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256": "kx: DHE (forward secrecy, no EC) | auth: RSA cert | enc: AES-128-GCM | mac: integrated (AEAD)",
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384": "kx: DHE | auth: RSA cert | enc: AES-256-GCM | mac: integrated (AEAD)",
        "TLS_RSA_WITH_AES_128_GCM_SHA256": "kx: RSA (NO forward secrecy) | auth: RSA cert | enc: AES-128-GCM | mac: integrated — WEAK: static RSA key exchange",
        "TLS_RSA_WITH_AES_256_GCM_SHA384": "kx: RSA (NO forward secrecy) | auth: RSA cert | enc: AES-256-GCM | mac: integrated — WEAK: static RSA key exchange",
        "TLS_RSA_WITH_AES_128_CBC_SHA": "kx: RSA (no PFS) | auth: RSA | enc: AES-128-CBC | mac: HMAC-SHA1 — WEAK: CBC padding-oracle risk (Lucky13), no PFS",
        "TLS_RSA_WITH_AES_256_CBC_SHA256": "kx: RSA (no PFS) | auth: RSA | enc: AES-256-CBC | mac: HMAC-SHA256 — WEAK: CBC risk, no PFS",
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA": "kx: RSA (no PFS) | auth: RSA | enc: 3DES-CBC | mac: HMAC-SHA1 — BROKEN: 3DES SWEET32, deprecated",
        "TLS_RSA_WITH_RC4_128_SHA": "kx: RSA | auth: RSA | enc: RC4 | mac: HMAC-SHA1 — BROKEN: RC4 biases, must not be used",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA": "kx: ECDHE (PFS) | auth: RSA | enc: AES-128-CBC | mac: HMAC-SHA1 — legacy CBC suite, prefer GCM variant",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384": "kx: ECDHE (PFS) | auth: RSA | enc: AES-256-CBC | mac: HMAC-SHA384 — legacy CBC suite",
        "TLS_DH_anon_WITH_AES_128_CBC_SHA": "kx: DH anonymous | auth: NONE — BROKEN: no authentication, trivial MITM, must never be enabled",
      };
      const q = (v.name || "").trim().toUpperCase();
      if (!q) return "";
      if (table[q]) return `${q}\n${table[q]}`;
      const matches = Object.keys(table).filter((k) => k.includes(q));
      if (!matches.length) return { error: "No matching cipher suite in the reference table." };
      return matches.map((k) => `${k}\n  ${table[k]}`).join("\n\n");
    } },

  { id: "w-graphql-introspection", name: "GraphQL Introspection Query Builder", cat: "websec", desc: "Build a GraphQL introspection query to enumerate an API's schema, types and fields for authorized recon.", tags: ["graphql", "introspection", "recon"],
    inputs: [{ k: "depth", label: "Field-nesting depth", type: "select", opts: ["Full schema (types+fields)", "Query/Mutation root names only", "Minimal (__schema.types.name)"], value: "Full schema (types+fields)" }],
    run(v) {
      if (v.depth === "Minimal (__schema.types.name)") {
        return `{ __schema { types { name } } }`;
      }
      if (v.depth === "Query/Mutation root names only") {
        return `{\n  __schema {\n    queryType { name fields { name } }\n    mutationType { name fields { name } }\n  }\n}`;
      }
      return [
        "query IntrospectionQuery {",
        "  __schema {",
        "    queryType { name }",
        "    mutationType { name }",
        "    types {",
        "      kind",
        "      name",
        "      fields(includeDeprecated: true) {",
        "        name",
        "        args { name type { name kind ofType { name kind } } }",
        "        type { name kind ofType { name kind } }",
        "      }",
        "    }",
        "  }",
        "}",
      ].join("\n");
    } },
];
