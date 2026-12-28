// Darknode is for defending systems you own or are authorized to protect. Attack tools, attack
// pages and the old Darknode OS pages were removed from the product; this keeps them from coming
// back. It checks the toolkit catalog, the provisioning script, the product pages that list
// tools or downloads, the Learn Hub paths and reworked topics, the CITADEL tab labels, and that
// the removed attack modules and data files stay deleted.
import { test, group, assert } from "../harness.mjs";
import { readFileSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { CATALOG, MORE } from "../../public/js/toolkit.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const read = (f) => readFileSync(join(ROOT, f), "utf8");

// Toolkit ids that must not return: attack, cracking, exploitation, post-exploitation,
// wireless attack, anonymity and people-lookup tools, and the reverse-shell and obfuscator pages.
const BANNED_IDS = [
  "masscan", "theharvester", "gobuster", "ffuf", "feroxbuster", "wafw00f", "sqlmap", "dalfox", "hydra",
  "hashcat", "john", "crackmapexec", "metasploit", "searchsploit", "impacket", "linpeas", "aircrack",
  "wifite", "proxychains", "tor", "arjun", "dirb", "wfuzz", "commix", "medusa", "patator", "responder",
  "bloodhound", "recon-ng", "alterx", "puredns", "uncover", "enum4linux-ng", "smbmap", "ldapdomaindump",
  "paramspider", "xsstrike", "nosqlmap", "graphqlmap", "crlfuzz", "smuggler", "jwt-tool", "msfvenom",
  "evil-winrm", "chisel", "ligolo-ng", "pwncat", "sliver", "mitm6", "bettercap", "ettercap", "cewl",
  "cupp", "mentalist", "ophcrack", "rainbowcrack", "crunch", "winpeas", "pspy", "kerbrute", "lazagne",
  "pypykatz", "seatbelt", "bully", "reaver", "fluxion", "stegseek", "objection", "pacu", "enumerate-iam",
  "cloudfox", "torsocks", "anonsurf", "sherlock", "maigret", "phoneinfoga", "holehe", "pwntools",
  "whatwaf-tool", "seclists", "revshell", "obfuscate",
];

// Names and phrases that must not appear on the pages below.
const TERMS = [
  /\bhydra\b/i,
  /google[ -]?dorks?|\bdorks?\b|\bghdb\b/i,
  /exploit lab/i,
  /red team operator/i,
  /darknode[ -]os/i,
  /\bsqlmap\b|\bcommix\b|\bxsstrike\b/i,
  /\/pentest\b/i,
  /rev(erse)?[ _-]?shells?|\brevshell/i,
  /metasploit|msfvenom|meterpreter|searchsploit/i,
  /hashcat|john the ripper|\bjohn\s+--|aircrack|wifite|\bmedusa\b|\bpatator\b/i,
  /mimikatz|crackmapexec|impacket|bloodhound|evil-winrm|kerbrute|\blinpeas\b|\bwinpeas\b/i,
];

const PAGES = [
  "public/js/landing.js", "public/js/getapp.js", "public/js/toolkit.js", "public/js/osint-dashboard.js",
  "public/js/console-nav.js", "public/js/site-meta.js", "public/sitemap.xml", "public/llms.txt",
  "public/version.txt", "public/arsenal.sh",
];

function hits(file, text) {
  const out = [];
  text.split("\n").forEach((line, i) => {
    for (const re of TERMS) { const m = line.match(re); if (m) out.push(file + ":" + (i + 1) + ": " + JSON.stringify(m[0])); }
  });
  return out;
}

group("defensive-only: removed attack content stays removed", () => {
  test("the toolkit catalog has no attack tools", () => {
    const ids = new Set(CATALOG.map((t) => t.id));
    const back = BANNED_IDS.filter((id) => ids.has(id));
    assert.deepEqual(back, [], "removed tools are back in the toolkit: " + back.join(", "));
    assert.ok(CATALOG.length > 50, "the catalog still loads");
  });

  test("the toolkit's install-everything line has no attack tools", () => {
    const body = MORE.map((m) => JSON.stringify(m)).join("\n");
    assert.deepEqual(hits("MORE", body), []);
  });

  test("product pages, downloads and the provisioning script name no attack tools", () => {
    const all = PAGES.flatMap((f) => hits(f, read(f)));
    assert.deepEqual(all, [], "attack content found:\n  " + all.join("\n  "));
  });

  test("arsenal.sh installs no attack packages", () => {
    const sh = read("public/arsenal.sh");
    for (const pkg of ["sqlmap", "hydra", "metasploit-framework", "aircrack-ng", "john", "hashcat", "medusa", "responder", "exploitdb", "seclists", "crackmapexec", "netexec", "bloodhound"])
      assert.notOk(new RegExp("(^|[\\s\"'(])" + pkg + "($|[\\s\"')])", "m").test(sh), "arsenal.sh installs " + pkg);
    assert.ok(/defending systems you own or are authorized to protect/.test(sh), "arsenal.sh states the defensive use");
  });

  test("Learn Hub has the Detection Engineer path and no Red Team Operator path", () => {
    const src = read("public/js/learn-hub.js");
    const paths = src.slice(src.indexOf("const PATHS=["), src.indexOf("];", src.indexOf("const PATHS=[")));
    assert.ok(/name:'Detection Engineer'/.test(paths), "Detection Engineer path present");
    assert.notOk(/red team operator|'red-team'|Post-Exploitation/i.test(paths), "Red Team Operator path is back");
  });

  test("CITADEL's simulated-attack tab is Detection testing, not adversary emulation", () => {
    const src = read("public/js/citadel.js");
    assert.ok(/\{id:'purple',\s*label:'Detection testing'/.test(src), "tab renamed to Detection testing");
    assert.notOk(/label:'Adversary Emulation'/.test(src), "old Adversary Emulation label is back");
    assert.ok(/Detection testing &middot; Training range/.test(src), "panel framed as the training range");
  });

  test("removed attack modules and the Darknode OS pages stay deleted", () => {
    for (const f of [
      "public/js/aegis-web.js", "public/js/osint-engine.js", "public/js/hydra-engine.js", "public/js/ghdb.js",
      "public/js/exploit-framework.js", "public/js/exploit-writer.js", "public/js/payload-gen.js",
      "public/js/payload-studio.js", "public/js/reverse-shell.js", "public/js/pentest-console.js",
      "public/js/password-cracking-lab.js", "public/js/privesc-toolkit.js", "public/js/redteam-engine.js",
      "public/js/wireless-lab.js", "public/js/vmlab.js", "public/js/exploitdb.js",
    ]) assert.notOk(existsSync(join(ROOT, f)), f + " is back");
    const fb = read("firebase.json");
    assert.notOk(/darknode-os|"\^\/\(\?:[^"]*\bvmlab\b/.test(fb), "firebase.json still routes a removed page");
  });

  test("the attack data files in public/data stay deleted and unloaded", () => {
    const files = [
      "binary-exploitation.js", "cheatsheets.js", "cheatsheets-mega.js", "cloud-pentesting-db.js",
      "default-creds-full.js", "exploit-payloads.js", "exploit-techniques.js", "payload-encyclopedia.js",
      "payloads.js", "pentest-cheatsheets-db.js", "pentest-methodology.js", "web-app-pentesting.js",
      "web-payloads-db.js", "attack-commands.js", "attack-commands-db.js", "red-team-playbooks.js",
      "attack-surface-db.js", "google-dorks-full.js",
      "ad-attacks.js", "privilege-escalation.js", "defense-evasion.js", "social-engineering.js",
      "default-credentials.js", "wordlists.js", "bluetooth-security.js", "commands.js",
    ];
    for (const f of files) assert.notOk(existsSync(join(ROOT, "public/data", f)), "public/data/" + f + " is back");
    const fb = read("firebase.json"), idx = read("public/index.html");
    for (const f of files) assert.notOk(fb.includes(f) || idx.includes(f), f + " is referenced again");
  });

  test("the cheat sheets have no reverse-shell or TTY-upgrade entries", () => {
    const src = read("public/js/cyber.js");
    assert.notOk(/id:\s*"revshell"|id:\s*"tty"|revshells\.com|Upgrade shell \(TTY\)/.test(src), "reverse-shell cheat sheet is back in cyber.js");
  });

  test("cyber.js has no privesc, file-transfer or web brute-force cheat sheets and no attack links", () => {
    const src = read("public/js/cyber.js");
    for (const id of ["privesc", "transfer", "web"])
      assert.notOk(new RegExp('id:\\s*"' + id + '"').test(src), "cheat sheet " + id + " is back in cyber.js");
    assert.notOk(/gobuster|ffuf|sqlmap|linpeas|find \/ -perm -4000/i.test(src), "a brute-force or privesc command is back in cyber.js");
    assert.notOk(/exploit-db\.com|PayloadsAllTheThings|crackstation\.net|SecLists|hacktricks/i.test(src), "an attack resource link is back in cyber.js");
    // GTFOBins and LOLBAS are allowed only as labelled detection references.
    const res = src.slice(src.indexOf("export const RESOURCES"), src.indexOf("export const DETECTION_REFS"));
    assert.ok(res.length > 0 && !/gtfobins|lolbas/i.test(res), "GTFOBins or LOLBAS is back in the general resources");
    assert.ok(/export const DETECTION_REFS[\s\S]*LOLBAS[\s\S]*GTFOBins/.test(src), "detection references list LOLBAS and GTFOBins");
  });

  test("the offensive Toolbox tools and the Exploit Search Launcher stay removed", () => {
    const removed = ["sx-jwt-none", "sx-xss-cheatsheet", "sx-unicode-bypass", "sx-xss-mutator", "sx-path-wordlist"];
    const sources = ["public/js/tools/appsec.js", "public/js/tools/help/appsec.js", "public/js/tools-manifest.js", "public/js/console-nav.js", "public/js/mini-tools.js"];
    for (const f of sources) for (const id of removed) assert.notOk(read(f).includes('"' + id + '"'), id + " is back in " + f);
    const auth = read("public/js/auth.js"), nav = read("public/js/console-nav.js"), learndo = read("public/js/learndo-data.js");
    assert.notOk(/sec === "exploitdb"|\["exploitdb", ?"|exploitdb\.js/.test(auth), "auth.js routes the Exploit Search Launcher");
    assert.notOk(/\["exploitdb",/.test(nav), "console-nav lists the Exploit Search Launcher");
    assert.notOk(/sec: "exploitdb"|id: "offense"/.test(learndo), "Learn & Do has the exploit search activity or the offense collection");
    assert.notOk(/Exploit Search Launcher/.test(read("public/js/section-help-a.js")), "hover help describes the Exploit Search Launcher");
  });

  test("Learn Hub paths use the defensive names", () => {
    const src = read("public/js/learn-hub.js");
    const paths = src.slice(src.indexOf("const PATHS=["), src.indexOf("];", src.indexOf("const PATHS=[")));
    for (const name of ["Web App Defender", "Network Defender", "Privilege Hardening", "Cloud Security", "Applied Cryptography"])
      assert.ok(paths.includes("name:'" + name + "'"), name + " path present");
    assert.notOk(/Web Hacker|Network Ninja|Privilege Escalation Pro|Cloud Hunter|Crypto Breaker|'web-hacker'|'network-ninja'|'privesc-pro'|'cloud-hunter'|'crypto-breaker'/.test(paths), "an old offensive path name is back");
  });

  // The Attack Techniques & Detection, Post-Compromise Detection, Privilege Hardening & Detection and
  // Network Defense & Detection categories (formerly Exploitation, Post-Exploitation, Privilege
  // Escalation and Network Attacks), reworked to how it works / how to detect it /
  // how to prevent it, one topic per subject (duplicates folded in and deleted). Every topic in those
  // categories must be listed here, so a re-added attack topic or duplicate fails. Web Application,
  // Cloud & Container, Reconnaissance and Cryptography were reworked the same way.
  const REWORKED = [
    "bof-intro", "stack-bof", "heap-bof", "rop", "fmt-str", "shellcode", "exploit-framework-detection", "staged-payload-detection",
    "rev-shell", "bind-shell", "web-shell", "malicious-file-detection", "defense-evasion-detection", "exploit-mitigations", "fuzz-basics",
    "persist-lin", "persist-win", "lat-move", "lsass-credential-theft", "pth", "ptt", "kerb-roast", "golden-tkt",
    "silver-tkt", "dcsync", "eternalblue", "log4shell", "shellshock", "heartbleed", "dirty-pipe",
    "ex-pwnkit2", "ex-printnightmare2", "ex-sudo-cve-2019", "gdb-debug", "aslr-info-leaks",
    "use-after-free", "heap-allocator-hardening", "race-conditions", "ex2-race-web", "integer-overflow",
    "type-confusion", "seh-overwrites", "linux-kernel-hardening", "windows-kernel-protections",
    "browser-sandboxing", "ex-phishing-infra", "ex-social-eng", "ex-password-spray",
    "online-password-guessing", "password-cracking-resistance", "adcs-security", "llmnr-nbtns-poisoning", "ntlm-relay",
    "ex-php-filter-chain", "ex-template-rce", "ex2-deserialization-overview", "ex-pickle-rce",
    "ex-dns-rebind", "websocket-security", "c2-detection", "data-exfil", "px-px-exfil-dns", "lolbins",
    "ad-recon-detection", "ad-attack-path-reduction", "asreproast", "pivoting-detection", "ssh-tunnelling-detection",
    "ntds-dump", "sam-dump", "file-xfer", "cleanup", "process-injection", "process-hollow",
    "rootkits-overview", "methodology-report-writing", "ad-persistence-detection", "post-dcshadow",
    "domain-compromise-recovery", "dpapi-secret-theft", "kerberos-delegation-risks",
    "px-situational-awareness", "px-token-priv", "px-exposed-credentials", "ad-hardening-checklist",
    "px-wmi-exec", "wmi-persistence", "com-hijacking",
    // Privilege Hardening & Detection (formerly Privilege Escalation)
    "lin-overview", "lin-suid", "lin-sudo", "lin-cron", "lin-wildcard", "lin-kernel", "lin-path",
    "lin-cap", "lin-nfs", "lin-docker", "pe-container-escape", "lin-lxd", "lin-writable",
    "lin-ldpreload", "pe-shared-lib", "pe-systemd", "pe-snap-vulnerabilities", "pe-linux-mysql-udf",
    "pe-network-services", "pe-ssh-keys-and-agents", "pe-pam-tampering", "pe-root-file-races",
    "win-overview", "win-token", "win-potato", "win-uac", "win-svc", "unquoted-service-path",
    "win-dll", "win-reg", "always-install-elevated", "win-schtask", "win-autologon",
    "gpo-permissions", "ad-acl-hardening",
    // Network Defense & Detection (formerly Network Attacks)
    "mitm-overview", "arp-spoof", "dns-poison", "vlan-hop", "wpa2-passphrase-security", "wps-pin", "evil-twin",
    "wifi-deauth", "net-wifi-wpa3", "bluetooth-security", "pkt-sniff", "g-n-wireshark-filter",
    "ids-evasion-tuning", "n-kerberos-basics", "dhcp-starve", "mac-flood", "ssl-strip", "icmp-tun",
    "smb-enum", "rdp-hardening", "ssh-hardening", "coerce-auth", "ipv6-on-ipv4-networks", "net-8021x-nac",
    "network-ad-trusts", "n-ethernet", "n-snmp-enum", "n-ntp-amplification",
    "n-port-knocking", "n-shadow-credentials", "n-zerologon", "n-routing-protocol-security",
    // Web Application
    "sqli-union", "sqli-blind", "sqli-second", "xss-reflect", "xss-stored", "xss-dom",
    "g-w-xss-prevention", "csrf", "ssrf", "idor", "file-upload", "file-inclusion",
    "path-trav", "cmd-inj", "jwt-weaknesses", "xxe", "ssti", "cors-vuln", "clickjk",
    "smuggle", "cache-poison", "graphql", "oauth-vuln", "api-auth", "nosql-inj",
    "proto-poll", "type-juggle", "header-inj", "host-header", "waf-limits", "open-redir",
    "csp-design", "passwd-reset", "biz-logic", "mass-assign", "insecure-cookie",
    "w-broken-auth", "web-rate-limiting", "wa-http-methods", "subdom-take",
    "g-w-burp-basics", "g-w-http-headers-sec", "g-w-error-handling", "g-w-input-validation",
    "w-request-param-pollution", "w2-service-worker", "w-electron-rce",
    // Cloud & Container
    "aws-iam-basics", "iam-escalation-detection", "cloud-recon-detection", "cloud-imds-v2", "s3-misconfig", "cloud-keys",
    "cl-secrets", "serverless-security", "g-cl-aws-ssm", "cl-aws-rds", "cloud-lateral-cloud",
    "cloud-multi-account", "cl-denial-of-wallet", "cloudtrail-analysis", "cloud-guardduty",
    "g-cl-aws-config", "cloud-incident-response", "cl-cl-shared-resp", "cl-cl-sg",
    "azure-ad-intro", "entra-id-attack-detection", "azure-blob-storage", "gcp-iam",
    "gcp-bucket-misconfig", "container-basics", "docker-security", "dockerfile-hardening",
    "cl-container-scanning", "cloud-container-registry", "cloud-supply-chain-container",
    "cicd-security", "terraform-security", "k8s-intro", "k8s-rbac", "cl-k8s-sa", "k8s-secrets",
    "k8s-network-policies", "etcd-security", "pod-sec", "cl-k8s-ingress",
    "g-cl-k8s-dashboard", "cl2-cis-k8s", "helm-chart-security", "service-mesh-security",
    "cl2-falco", "managed-k8s-security",
    // Reconnaissance
    "passive-recon", "active-recon", "osint-fw", "methodology-recon-workflow",
    "methodology-scope-rules", "nmap-basics", "host-disc", "net-map", "nmap-advanced", "svc-enum",
    "nmap-scripts", "r-scan-evasion-detection", "r-nmap-ipv6", "g-nmap-udp", "masscan",
    "recon-dns-records", "dns-enum", "dns-zone-transfer", "subdomain-disc", "passive-dns", "cert-trans",
    "whois-intel", "asn-recon", "r-bgp-hijack-detect", "search-engine-exposure", "shodan-recon", "wayback",
    "github-recon", "meta-analysis", "email-harv", "r-leaked-creds", "r-dark-web", "se-recon",
    "r-phone-vishing", "r-physical-recon", "r-watering-hole-recon", "tech-fp", "recon-robots-sitemap",
    "r-security-txt", "content-disc", "web-crawl", "js-analysis", "param-disc", "vhost-enum",
    "api-disc", "screenshot-rc", "g-recon-httpx", "r2-403-access-gaps", "r-cdn-origin", "r-ntlm-info",
    "r2-enum-users", "r-sso-recon", "vuln-scan", "email-sec", "smtp-enum", "r-enum-ldap",
    "r-ssl-analysis", "cloud-recon", "wireless-recon", "iot-recon", "r-threat-intel-gathering",
    "r-threat-actor-tracking", "r-attack-surface-mgmt", "recon-supply-chain-mapping",
    // Cryptography (and stego in Forensics & IR, rewritten when the crypto steganography topic folded into it)
    "substitution-cipher", "xor-cipher", "cr-encoding-vs-encryption", "cr-entropy", "cr-cryptanalysis-basics",
    "sym-enc", "cr-cr-aes-detail", "cr-des-triple", "cipher-modes", "cr-aes-xts", "cr-aead",
    "cr-gcm-nonce-reuse", "cr-stream", "cr-rc4", "padding-oracle", "cr-rng", "cr-key-management",
    "crypto-ransomware-crypto", "hash-basics", "cr-hash-algorithm-choice", "cr-collision", "birthday-bound",
    "hash-length-extension", "hmac", "cr-mac-forgery", "rainbow", "cr-password-storage", "kdf",
    "cr-merkle-tree", "side-channel", "timing-side-channel", "cr-fault-injection", "cr-shamir-secret", "cr-mpc",
    "homomorphic-encryption", "zero-knowledge-proofs", "asym-enc", "rsa-math", "rsa-weak-keys",
    "cr-rsa-padding", "bleichenbacher", "digital-sig", "cr-ecdsa", "elliptic-curve-basics",
    "ecc-implementation-flaws", "dh-exchange", "cr-dh-logjam", "cr-forward-secrecy", "pki",
    "cr-certificate-analysis", "tls-handshake", "cr-ssl-tls-versions", "tls-protocol-flaws", "cr-cert-pinning",
    "pgp", "cr-post-quantum", "stego",
    // Defense & Blue Team: A detection and monitoring, B hardening and architecture, C operations, threat and governance.
    "siem", "defense-siem-use-cases", "sigma-rules", "splunk", "elk-stack", "df-wazuh", "log-management",
    "defense-audit-logging", "df-sysmon", "df-windows-audit", "df-osquery", "edr", "yara-def", "g-df-clamav",
    "g-df-aide", "ids-vs-ips", "snort-rules", "df-zeek2", "df-net-monitor", "defense-detection-engineering", "threat-hunt",
    "cis-benchmarks", "linux-hard", "win-hard", "df-endpoint-hardening", "apparmor-selinux", "fail2ban-defense", "patch-mgmt",
    "firewall-fundamentals", "iptables-nftables", "net-seg", "zero-trust", "df-dns-security", "df-mfa-types", "df-password-policy",
    "df-security-architecture", "df-df-least-privilege", "df-vuln-mgmt", "df-asset-inventory", "df-change-mgmt", "df-backup-security", "df-dlp",
    "soc-ops", "df-soc-triage", "defense-soc-automation", "df-incident-classification", "ir-playbook", "df-ir-communication", "df-security-metrics",
    "mitre", "threat-intel", "purple-teaming", "tabletop-exercises", "deception", "honeypot", "canary-tokens",
    "threat-modeling-stride", "df-risk-assessment", "nist-framework", "df-compliance", "security-awareness",
    // Forensics & IR (stego was rewritten with Cryptography and is listed above).
    "ir-process", "containment-strategies", "eradication-recovery", "forensics-ransomware-ir", "fo-report-writing", "chain-custody", "fo-ioc-creation",
    "fo-live", "memory-acquisition", "disk-imaging", "disk-forensics", "fo-disk-encryption", "autopsy", "file-carve",
    "win-artifacts", "ntfs-mft-analysis", "usn-journal", "registry-forensics", "fo-registry-deep", "prefetch-analysis", "amcache-shimcache",
    "fo-srum", "fo-lnk", "fo-recycle-bin", "event-log-analysis", "browser-forensics", "fo-mac-forensics", "linux-artifacts",
    "mem-forensics", "process-analysis-forensics", "malfind-forensics", "forensics-memory-rootkit-detection", "vol-advanced", "timeline", "log-analysis",
    "net-forensics", "fo-network-tap", "email-forensics", "mobile-forensics-intro", "fo-docker-forensics", "fo2-strings", "malware-static-analysis",
    "malware-dynamic-analysis", "reverse-eng", "g-fo-ole-analysis", "forensics-firmware-analysis",
  ];
  // Categories where every topic must be one of the reworked ones above.
  const REWORKED_CATS = ["Attack Techniques & Detection", "Post-Compromise Detection", "Privilege Hardening & Detection", "Network Defense & Detection", "Web Application", "Cloud & Container", "Reconnaissance", "Cryptography", "Defense & Blue Team", "Forensics & IR"];
  // Topics that teach a defender skill rather than an attack, so their section names differ.
  const OWN_SECTIONS = new Set(["methodology-report-writing", "g-n-wireshark-filter", "g-w-burp-basics", "cl-cl-shared-resp"]);
  // Defense & Blue Team and Forensics & IR teach defender skills (running a SIEM, hardening hosts, imaging a disk,
  // parsing the registry), so their reworked topics name their own sections too. Only these two categories; every
  // attack-technique category keeps the three names below.
  const OWN_SECTION_CATS = new Set(["Defense & Blue Team", "Forensics & IR"]);
  // Attack commands and payload fragments that must not appear in a reworked topic.
  const ATTACK_CODE = /msfconsole|msfvenom|use exploit\/|set payload|set lhost|\bnc(at)?\s+(-\w+\s+)*-e\b|bash -i\s*>&|\/dev\/tcp\/|pty\.spawn|sekurlsa|lsadump::|kerberos::|dpapi::|Invoke-Mimikatz|GetUserSPNs|secretsdump|psexec\.py|hashcat\s+-m|john\s+--|rubeus|\\x[0-9a-f]{2}\\x[0-9a-f]{2}|%n%n|AAAA+|\bp64\(|pattern_(create|offset)|backdoor\.exe|\/tmp\/shell\.sh|reg add .{0,60}Run\b|schtasks \/create|\(\)\s*\{\s*:;\s*\};|urlcache\s+-split\s+-f|SharpHound\.exe|--CollectionMethods|generate --mtls|sshuttle -r|ligolo-proxy|\bssh -[LDR] \d|history -c|wevtutil\s+cl\s+\w|ln -sf \/etc\/shadow|\x27 OR 1=1|evil\.dll|nslookup \$|rockyou\.txt|padbuster\s+https?:|hash_extender\s+-|hashpump\s+-|\brtgen\s+(md5|sha1|ntlm|lm)\b|\brcrack\s+\S+\s+-[hl]\b|sslpinning\s+disable|objection\s+(-g|--gadget|explore)|steghide\s+embed/i;

  test("reworked Learn Hub topics teach detection and prevention, with no attack steps", () => {
    const topics = JSON.parse(read("public/data/topics.json"));
    const byId = new Map(topics.map((t) => [t.id, t]));
    const bad = [];
    for (const id of REWORKED) {
      const t = byId.get(id);
      if (!t) { bad.push(id + ": missing"); continue; }
      const labels = t.sections.filter((s) => s.type === "text").map((s) => s.label);
      if (OWN_SECTIONS.has(id) || OWN_SECTION_CATS.has(t.cat)) { if (labels.length < 3) bad.push(id + ": fewer than 3 text sections"); }
      else for (const want of ["How it works", "How to detect it", "How to prevent it"])
        if (!labels.includes(want)) bad.push(id + ": no '" + want + "' section");
      if (t.sections.filter((s) => s.type === "quiz").length < 5) bad.push(id + ": fewer than 5 quiz items");
      const body = [t.title, t.intro, ...t.sections.flatMap((s) => [s.label, s.content, s.q, ...(s.opts || [])])].filter(Boolean).join("\n");
      const m = body.match(ATTACK_CODE);
      if (m) bad.push(id + ": attack content " + JSON.stringify(m[0]));
    }
    assert.deepEqual(bad, [], "reworked topics:\n  " + bad.join("\n  "));
    const unreviewed = topics.filter((t) => REWORKED_CATS.includes(t.cat) && !REWORKED.includes(t.id)).map((t) => t.id);
    assert.deepEqual(unreviewed, [], "a topic in a reworked category is not a reworked one (re-added duplicate or new attack topic)");
    const oldTitles = ["Metasploit Basics", "MSF Payloads", "Reverse Shell Techniques", "Web Shell Deployment", "Payload Crafting", "AV Evasion", "Mimikatz Credentials", "DCSync Attack", "Kerberoasting Detail", "Exploit Development", "ROP Chains", "Heap Exploitation",
      "Hash Cracking", "John the Ripper", "Cert Pinning Bypass", "Hashcat Rules for Cracking", "Password Cracking Techniques", "Rainbow Table Generation",
      "RSA Attacks", "SSL/TLS Attacks", "TLS/SSL Attack Catalog", "Elliptic Curve Cryptography Attacks"];
    const back = topics.filter((t) => REWORKED.includes(t.id) && (oldTitles.includes(t.title) || /Exploits\b|Exploitation(?! Frameworks: Detection)|Exploit Development|(?<!^Incident Response )Playbook|Cheat Sheet|\bRCE\b|Setup$|Hash Capture|Extraction/i.test(t.title))).map((t) => t.id + " " + t.title);
    assert.deepEqual(back, [], "an old attack topic title is back");
  });

  test("Learn Hub categories use detection names, not attack names", () => {
    const hub = read("public/js/learn-hub.js"), topics = JSON.parse(read("public/data/topics.json"));
    const cats = hub.match(/const CATS=\[([^\]]*)\]/)[1];
    for (const old of ["Exploitation", "Post-Exploitation", "Privilege Escalation", "Network Attacks"]) {
      assert.notOk(cats.includes("'" + old + "'"), "learn-hub.js CATS has " + old);
      assert.notOk(hub.includes("cats:['" + old + "'"), "a learning path uses " + old);
      assert.equal(topics.filter((t) => t.cat === old).length, 0, "a topic is still in " + old);
    }
    const known = new Set(cats.split(",").map((c) => c.trim().replace(/^'|'$/g, "")));
    assert.deepEqual([...new Set(topics.map((t) => t.cat))].filter((c) => !known.has(c)), [], "a topic category is not in CATS");
  });

  test("no Learn Hub quiz asks the old attacker-side privilege-escalation questions", () => {
    // The old privilege-escalation quiz template ("The first command after getting a Linux shell
    // should be...") had been copied into Defense & Blue Team topics. The reworked categories
    // cover the same techniques from the defender's side.
    const OLD_Q = /^(LinPEAS is a tool for|WinPEAS and LinPEAS are|What tool checks for Windows privesc vectors|The first command after getting a Linux shell|GTFOBins lists|NFS no_root_squash allows|PATH hijacking works when a script uses|SeImpersonatePrivilege on Windows allows|What does 'find \/ -writable' find|cron jobs run as which user|SUID bit means the binary runs as|What is persistence in post-exploitation)/;
    const PHRASE = /after getting a (Linux |Windows )?shell|\bpost-exploitation\b/i;
    const topics = JSON.parse(read("public/data/topics.json"));
    const back = topics.flatMap((t) => t.sections.filter((s) => s.type === "quiz" && (OLD_Q.test(s.q) || PHRASE.test([s.q, ...s.opts].join(" ")))).map((s) => t.id + ": " + s.q));
    assert.deepEqual(back, [], "old attacker-side quiz items:\n  " + back.join("\n  "));
  });

  test("reworked topic ids match their defensive titles, and renamed ids keep saved progress", () => {
    const hub = read("public/js/learn-hub.js"), topics = JSON.parse(read("public/data/topics.json"));
    const ids = new Set(topics.map((t) => t.id));
    // An id that names an attacker's tool, action or goal. Technique and CVE names the title uses (dcsync, log4shell) are fine.
    const ATTACK_ID = /(^|-)atk(-|$)|abuse|bypass|privesc|pentest|postexploit|postex(-|$)|exploitation|exploit-dev|(^|-)crack(-|$)|(^|-)hack(-|$)|dork|brute|(^|-)msf-|gobuster|ntlmrelayx|certipy|responder|bloodhound|mimikatz|payload-craft|wordlist-gen|credential-hunting|keys-found|pivot-tools|(^|-)attacks?$|backdoor|(^|-)exploit$/;
    assert.deepEqual(topics.filter((t) => REWORKED_CATS.includes(t.cat) && ATTACK_ID.test(t.id)).map((t) => t.id), [], "a reworked topic id still names an attack");
    const renamed = [...hub.match(/const RENAMED=\{([^}]*)\}/)[1].matchAll(/'([^']+)':'([^']+)'/g)];
    assert.ok(renamed.length >= 292, "RENAMED lost entries");
    // Named crypto attacks stay findable by their real names, in the id and the title.
    for (const [id, name] of [["padding-oracle", "Padding Oracle"], ["bleichenbacher", "Bleichenbacher"], ["cr-dh-logjam", "Logjam"], ["hash-length-extension", "Length Extension"], ["cr-gcm-nonce-reuse", "Nonce Reuse"]]) {
      const t = topics.find((x) => x.id === id);
      assert.ok(t && t.title.includes(name), id + " should exist with " + name + " in its title");
    }
    for (const [, from, to] of renamed) {
      assert.notOk(ids.has(from), "renamed id " + from + " is still a topic");
      assert.ok(ids.has(to), "renamed id " + from + " points at a missing topic " + to);
    }
  });

  test("the Deck nav and the console sections list no removed page", () => {
    const auth = read("public/js/auth.js"), nav = read("public/js/console-nav.js");
    for (const id of ["aegis", "hydra", "vmlab", "pentest", "exploitlab"]) {
      assert.notOk(new RegExp("\\[\"" + id + "\", ?\"").test(auth), "auth.js sections list " + id);
      assert.notOk(new RegExp("\\[\"" + id + "\",\"").test(nav), "console-nav lists " + id);
    }
    assert.notOk(/href="\/darknode-os"/.test(auth), "the Products menu links to Darknode OS");
  });
});
