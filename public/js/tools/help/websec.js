// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
// Plain-English help for the websec.js mini-tools. See help/README.md for the contract.
// These are for security testing of systems you are authorised to test.
export const HELP = {
  "w-jwt-analyzer": {
    what: "One flagship tool for JSON Web Tokens. Analyze mode decodes the header and data, turns the timestamps into real dates, and runs a full security audit - it flags alg:none, RS->HS key confusion, dangerous kid/jku/jwk headers, missing or far-off expiry, sensitive data in the payload, and even auto-tries a built-in list of weak secrets. Crack mode brute-forces the HMAC secret against your wordlist. Forge mode tampers with claims and re-signs (or strips the signature) so you can test how a server reacts.",
    when: "You have a login token and want more than a decoder: to understand what it claims, grade how safely it was built, recover a weak signing secret, or craft a tampered token. For systems you own or are authorised to test - a JWT is base64, not encrypted, so never put secrets in one.",
    example: { token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", mode: "analyze" },
  },
  "w-csp-builder": {
    what: "Builds a Content-Security-Policy header (a browser rule that limits where a page may load scripts, images and other content from) out of the values you fill in per category, plus any extra directives you add one per line.",
    when: "You are hardening a website and want a ready-to-paste CSP header that restricts content to trusted sources.",
    example: { defaultSrc: "'self'", scriptSrc: "'self'", styleSrc: "'self'", imgSrc: "'self' data:", frameAncestors: "'none'", upgradeInsecure: true },
  },
  "w-csp-evaluator": {
    what: "Reads a Content-Security-Policy header you paste in and flags weak settings that could let attackers run scripts, such as unsafe-inline or a wildcard *.",
    when: "You want to review an existing site's CSP and find gaps before an attacker does.",
    example: { policy: "default-src 'self'; script-src 'self' 'unsafe-inline'" },
  },
  "w-security-headers": {
    what: "Produces a recommended starter set of HTTP security response headers (such as HSTS, nosniff and X-Frame-Options) to add to a web server.",
    when: "You are setting up or hardening a website and want sensible security headers to copy in.",
    example: { hsts: true, hstsMaxAge: "31536000", frameOptions: "DENY", referrer: "strict-origin-when-cross-origin" },
  },
  "w-cors-preflight": {
    what: "Explains, for a cross-site browser request, exactly which CORS response headers a server must send back for that request to be allowed. CORS is the rule that controls which other websites may call an API.",
    when: "You are debugging why a cross-origin request is blocked, or checking an API for an over-permissive CORS setup.",
    example: { origin: "https://app.example.com", method: "PUT", headers: "Content-Type, X-Auth-Token", credentials: true },
  },
  "w-set-cookie-analyzer": {
    what: "Reads a Set-Cookie header and reports which protective flags (Secure, HttpOnly, SameSite) are missing and why that matters.",
    when: "You are reviewing how an app sets its session cookie and want to catch missing protections that could expose it to theft or CSRF.",
    example: { cookie: "session=abc123; Path=/" },
  },
  "w-csp-nonce": {
    what: "Generates a random nonce (a one-time random value) you can put in a CSP header and on a script tag so only your own inline scripts are allowed to run.",
    when: "You use a strict Content-Security-Policy and need a fresh nonce for an inline script or style.",
    example: { bytes: "16" },
  },
  "w-xss-context-encoder": {
    what: "Takes a payload and encodes it for a specific spot on a page (HTML, a JavaScript string, a URL, or Base64) so it survives being placed there.",
    when: "You are crafting an XSS test and your payload needs the right encoding for where it is injected. Authorised testing only.",
    example: { payload: "<script>alert(1)</script>", context: "HTML entities" },
  },
  "w-htaccess-basicauth": {
    what: "Generates the Apache .htaccess and .htpasswd lines needed to put a simple username/password prompt in front of a folder.",
    when: "You want to quickly password-protect a staging or test directory on an Apache server.",
    example: { realm: "Restricted Area", user: "tester", passwordHashHint: "" },
  },
  "w-spf-builder": {
    what: "Builds an SPF DNS record (a TXT line that lists which servers may send email for your domain) from the senders you allow.",
    when: "You are setting up email for a domain and want an SPF record to reduce spoofing of your address.",
    example: { includes: "_spf.google.com", ip4: "192.0.2.20", a: false, mx: true, all: "-all" },
  },
  "w-dkim-explainer": {
    what: "Explains the parts of a DKIM DNS record and how DKIM proves an email really came from your domain and was not altered.",
    when: "You are auditing or setting up a domain's email authentication and want to understand its DKIM record.",
    example: { selector: "default", domain: "example.com" },
  },
  "w-dmarc-builder": {
    what: "Builds a DMARC DNS record that tells receivers what to do with email that fails your SPF/DKIM checks and where to send reports.",
    when: "You have SPF and DKIM set up and want to add a DMARC policy to protect your domain from spoofing.",
    example: { policy: "quarantine", subPolicy: "", rua: "mailto:dmarc@example.com", pct: "100" },
  },
  "w-sri-hash": {
    what: "Computes a SHA-384 hash of the content you paste and formats it as an integrity attribute. SRI (Subresource Integrity) lets a browser refuse a script or stylesheet if it has been tampered with.",
    when: "You load a script or stylesheet from a CDN and want an integrity value so the browser checks it has not been changed.",
    example: { content: "console.log('hello world');" },
  },
  "w-password-policy-check": {
    what: "Checks a password against the length and character rules you set (uppercase, digits, symbols and so on) and reports which rules it meets and how many.",
    when: "You are reviewing or demonstrating a password policy and want to see whether a sample password passes it.",
    example: { password: "Sup3r-Secret!23", minLen: "12", reqUpper: true, reqLower: true, reqDigit: true, reqSpecial: true, noSpaces: false },
  },
  "w-security-txt": {
    what: "Generates a security.txt file (the standard file that tells researchers how to report a vulnerability) for your domain.",
    when: "You want to publish clear contact and disclosure details so people can report security issues to you responsibly.",
    example: { contact: "mailto:security@example.com", expires: "2027-01-01", policy: "https://example.com/security-policy", acknowledgments: "", preferredLang: "en" },
  },
  "w-tls-cipher-decoder": {
    what: "Takes an official TLS cipher-suite name and breaks it into plain parts: how keys are exchanged, how the server is authenticated, how data is encrypted and how integrity is checked.",
    when: "You see a cipher suite name in a scan or config and want to understand what protection it actually provides.",
    example: { name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" },
  },
  "w-graphql-introspection": {
    what: "Builds a GraphQL introspection query, which asks a GraphQL API to describe its own schema (all its types and fields).",
    when: "You are testing or exploring a GraphQL API you are authorised to access and want to list everything it exposes.",
    example: { depth: "Full schema (types+fields)" },
  },
};
