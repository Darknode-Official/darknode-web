// Who may make the Worker send which request (/api/fetch). The relay sends requests from
// Darknode's servers, so the rules are enforced here, not only in browser code.
//   - Signed out: passive reads only. That is a site's home page, its security.txt,
//     robots.txt and MTA-STS policy, plus public data sources (certificate logs, DNS, RDAP,
//     vulnerability feeds). This is what the free domain
//     check needs, and it is the same set of requests any visitor makes.
//   - Signed in: any public page can be read, the way a browser would read it, up to
//     PAGE_BUDGET requests a day per site that the user has not proven they own.
//   - Proof of ownership (worker/ownership.js) is needed for sensitive paths (/.git, /.env,
//     backups, server status pages), for any method other than GET or HEAD, and for going
//     over the daily budget.
// decideFetch() is PURE; the caller supplies the sign-in state and the async lookups.

export const PAGE_BUDGET = 300;

const PASSIVE_PATHS = new Set(["/", "/.well-known/security.txt", "/security.txt", "/robots.txt", "/.well-known/mta-sts.txt"]);
// Public data sources that read no one's site, so they are open signed out too: certificate
// transparency (the free domain check, dataprotect/ct-fetch.js), public DNS-over-HTTPS, RDAP, and
// the vulnerability and breach feeds the Deck reads (CISA KEV, NVD, OSV, EPSS and others).
const PUBLIC_DATA_HOSTS = new Set(["crt.sh", "api.certspotter.com", "cloudflare-dns.com", "1.1.1.1", "1.0.0.1", "dns.google", "rdap.org",
  "www.cisa.gov", "services.nvd.nist.gov", "api.osv.dev", "api.first.org", "internetdb.shodan.io", "api.ransomware.live", "haveibeenpwned.com"]);

// Paths that only make sense when looking for something left exposed.
const PROBE_RE = new RegExp([
  "(^|/)\\.(git|svn|hg|bzr|env|aws|ssh|docker|npmrc|htpasswd|htaccess|ds_store|idea|vscode)(/|$|\\.|[a-z0-9_-]*$)",
  "\\.(sql|sqlite|db|bak|old|orig|swp|save|zip|tar|tgz|gz|7z|rar|backup|dump|pem|key|pfx|p12|log)$",
  "(^|/)(wp-config\\.php|phpinfo\\.php|info\\.php|server-status|server-info|actuator(/|$)|web\\.config|config\\.php|configuration\\.php|settings\\.py|id_rsa|id_ed25519|credentials(\\.[a-z]+)?$|\\.?secrets?(\\.|/|$))",
].join("|"), "i");

export function isProbePath(pathname) {
  let p = String(pathname || "/");
  try { p = decodeURIComponent(p); } catch (_) {}
  return PROBE_RE.test(p.replace(/\/+$/, "") || "/");
}

export function isPassive(u, method = "GET") {
  if (method !== "GET" && method !== "HEAD") return false;
  if (PUBLIC_DATA_HOSTS.has(u.hostname.toLowerCase())) return true;
  return PASSIVE_PATHS.has(u.pathname || "/") && !u.search && !u.username && !u.password;
}

// The site a request counts against: the registrable part of the host, roughly (two labels,
// three under a short second-level label such as co.uk), so rotating subdomains does not
// reset the budget.
export function siteOf(hostname) {
  const l = String(hostname || "").toLowerCase().replace(/\.$/, "").split(".");
  if (l.length <= 2) return l.join(".");
  const n = l[l.length - 1].length === 2 && l[l.length - 2].length <= 3 ? 3 : 2;
  return l.slice(-n).join(".");
}

// decideFetch({ url: URL, method, signedIn, owned: async (host) => bool, spend: async (site) => bool })
//   -> { allow: true, kind? } | { allow: false, status, code, error, host?, kind? }
// kind says what a signed-in request was, for the scan log: page (within the daily budget),
// method (POST), probe (a sensitive path) or budget (over the daily budget). Passive reads
// and signed-out refusals carry no kind.
// spend(site) charges one request to the user's daily budget for that site and says whether
// it was still within the budget. owned() is only called when proof is needed.
export async function decideFetch({ url, method = "GET", signedIn, owned, spend }) {
  if (isPassive(url, method)) return { allow: true };
  const host = url.hostname.toLowerCase();
  if (!signedIn) return { allow: false, status: 401, code: "signin", error: "Sign in to read this page through Darknode. Signed out, only a site's home page, security.txt and robots.txt can be read." };
  const needProof = (why, kind) => async () => {
    let ok = false;
    try { ok = !!(await owned(host)); } catch (_) {}
    return ok ? { allow: true, kind } : { allow: false, status: 403, code: "ownership", host, kind, error: why + " Prove you own " + host + " first (Settings, Data, Verified domains)." };
  };
  if (method !== "GET" && method !== "HEAD") return needProof(method + " requests are sent only to sites you have proven you own.", "method")();
  if (isProbePath(url.pathname)) return needProof("That path is only requested on sites you have proven you own, because it looks for files left exposed.", "probe")();
  let within = true;
  try { within = await spend(siteOf(host)); } catch (_) {}
  if (within) return { allow: true, kind: "page" };
  return needProof("You have read " + PAGE_BUDGET + " pages from " + siteOf(host) + " through Darknode today.", "budget")();
}

// The method for the next hop of a redirect, as browsers do it: 303 turns anything but HEAD
// into GET, 301 and 302 turn POST into GET, 307 and 308 keep the method.
export function redirectMethod(status, method) {
  if (status === 303 && method !== "HEAD") return "GET";
  if ((status === 301 || status === 302) && method === "POST") return "GET";
  return method;
}

// Every redirect hop is a new request, so it is decided again with the same rules: a passive
// home page cannot redirect the relay to /.git on another site, a page on a site you proved
// cannot hand a POST to one you did not, and each hop counts against the site's daily budget.
// The one allowance: signed out, a site may send the request on to its own ordinary pages (a
// home page that moves to /en/ or to www.), never to a sensitive path or to another site.
//   decideRedirect({ from: URL, url: URL, method, signedIn, owned, spend }) -> as decideFetch
export async function decideRedirect({ from, url, method = "GET", signedIn, owned, spend }) {
  if (!signedIn && !isPassive(url, method) && (method === "GET" || method === "HEAD")
    && siteOf(url.hostname) === siteOf(from.hostname) && !isProbePath(url.pathname) && !url.username && !url.password) return { allow: true };
  return decideFetch({ url, method, signedIn, owned, spend });
}
