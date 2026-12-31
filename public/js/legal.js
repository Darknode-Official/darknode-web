// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
// The binding Terms of Service, in one place: the sign-in gate (auth.js) shows it for
// acceptance and the public /terms page shows it to visitors. Always update the
// "Last updated" date when this text changes. Raise TOS_VERSION in auth.js, which asks every
// account to accept again, when we collect something new that isn't optional, share data with
// someone new, or change people's rights or duties.
import { CLAUDE_ON } from "./core/builtin-claude.js?v=1";
export const TOS_HTML = `
<h3>Darknode Terms of Service</h3>
<p><strong>Last updated:</strong> December 30, 2026</p>
<p>By using Darknode ("the Platform"), including darknode.ai, the Darknode command center, the Darknode Deck and its Personal and Organization spaces, the code, cloud, dependency and web-exposure analysis engines, the Darknode CLI, the Nexus agent, the API and MCP server, and all associated tools, you (and, where you act for an organization, that organization) agree to these terms. If you do not agree, do not use the Platform.</p>

<h4>1. Defensive Use Only</h4>
<p>Darknode is <strong>for defending systems you own or are authorized to protect</strong>: hardening, detection, monitoring, incident response, compliance review and fixing what its tools find. It is used by and for organizations on their own code, systems and data, or on those of clients who have authorized the work in writing. It is not a tool for attacking anyone.</p>
<p><strong>You MUST have explicit written authorization before checking any system, network, or application you do not own.</strong> This includes vulnerability scans and any other check that sends requests to it. Unauthorized access to computer systems is a criminal offense under the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act, and equivalent laws worldwide.</p>
<p><strong>Proof of ownership.</strong> Deck tools that send many requests to a target, such as API Fuzzer's fuzz runs and Subdomain Enum's wordlist, run only against your own computer or a domain you have proven you control, by publishing a DNS TXT record or a file on the site that we give you. The website monitor asks for /.git and /.env only on domains you have proven; on other domains it makes the passive checks alone. IP addresses and address ranges cannot be proven this way. Pages that Deck tools read through our edge proxy follow the same rule: signed out, the proxy reads only a site's home page, security.txt and robots.txt and public data sources (certificate logs, DNS, registration data, vulnerability feeds); signed in, it reads ordinary pages up to a daily limit per site; paths that look for exposed files, requests other than GET or HEAD, and reading past the daily limit need a domain you have proven. A redirect is followed only when the new address passes the same rules. A proof is checked again after 30 days. Proving control of a domain does not replace any authorization you need from others, such as your hosting provider or the owner of a service the domain uses.</p>
<p><strong>What Darknode enforces, and what it cannot.</strong> Darknode refuses to point its own scanning tools at targets you have not proven, and it keeps a record of the scans those tools run: the CLI and the desktop app write a scan log on your computer, and the website keeps the history of each monitor run and a scan log of the requests its edge proxy sends for your account. It cannot stop you from running other programs, scripts, aliases or AI agents on your own computer, and you alone are responsible for them. A single request for a site's headers or a single certificate check is ordinary web traffic, so those run without a proof as long as each stays a single request. The command guards in the CLI and the desktop app check the commands Darknode runs for you, such as an AI agent's shell commands, and they are not a sandbox: they know a fixed list of scanning tools, they read only what is written on the command line (not a script, an alias or a value built while the command runs), and a tool's own scripts or templates can contact hosts the command does not name. Commands you run in your own terminal, or in the desktop app's Terminal (including ones the app types there for you to send), are not checked. A verified domain covers that name, not the addresses it points to, so keep it pointed at systems you own or are authorized to protect.</p>

<h4>2. No Guarantee of Security, Detection, or Compliance</h4>
<p>Darknode's tools perform <strong>automated analysis</strong> of code, dependencies, cloud configuration, systems and records. They identify <em>some</em> potential issues; they <strong>do not and cannot detect all vulnerabilities, misconfigurations, weaknesses, errors, or weaknesses</strong>, and may produce both false positives and false negatives.</p>
<p><strong>A clean, passing, or "no findings" result is NOT a certification, warranty, or representation that your code, systems, or data are secure, correct, compliant, or free of defects.</strong> Severity scores, risk ratings and compliance or framework mappings are informational aids only and are not a certification of compliance with any law, standard, or framework. The tools are an aid to — never a substitute for — qualified human review, professional penetration testing, and independent audit. <strong>You remain solely responsible for the security, correctness, and compliance of your own code, systems, and data, and for any decision to act or not act on any result.</strong></p>

<h4>3. No Professional Advice</h4>
<p>Nothing Darknode provides — including scan results, findings, scores, compliance mappings, reports, or recommendations — constitutes legal, accounting, tax, financial, audit, regulatory, or other professional advice, or a certification of compliance. You are responsible for obtaining independent professional advice before relying on any output.</p>
<p>Deadlines, including Cyber Resilience Act and CISA BOD 22-01 clocks, are reminders worked out from what you tell us and from public catalogues. Darknode does not decide whether a law or directive applies to you and does not submit any notification or report for you. A deadline it shows, or does not show, does not change your own obligations or their timing.</p>

<h4>4. Disclaimer of Warranties</h4>
<p>The Platform is provided <strong>"as is" and "as available"</strong> without warranties of any kind, express, implied, or statutory, including but not limited to merchantability, fitness for a particular purpose, title, non-infringement, accuracy, completeness, reliability, security, or availability. Darknode does not warrant that the Platform will be uninterrupted or error-free, that defects will be corrected, or that results will be accurate or complete.</p>

<h4>5. Limitation of Liability</h4>
<p><strong>To the maximum extent permitted by applicable law, Darknode, its owners, creators, contributors, affiliates, and suppliers shall NOT be liable for any indirect, incidental, special, consequential, exemplary, or punitive damages, or for any loss of profits, revenue, data, goodwill, or business, business interruption, security breach, or third-party claim, arising out of or relating to the Platform or any result it produces — even if advised of the possibility of such damages, and regardless of the legal theory (contract, tort, negligence, strict liability, statute, or otherwise).</strong> This includes, without limitation, damages arising from: any undetected vulnerability, misconfiguration, or error; reliance on, or any action or inaction based on, any finding or the absence of a finding; any security incident, breach, or loss affecting your systems or data; any business decision; and the output or behavior of any automated tool or AI feature.</p>
<p><strong>In all cases, Darknode's total aggregate liability for all claims arising out of or relating to the Platform shall not exceed the greater of (a) the total fees you actually paid to Darknode for the Platform in the twelve (12) months immediately before the event giving rise to the claim, or (b) one hundred U.S. dollars (US$100).</strong> Some jurisdictions do not allow certain exclusions or limitations; in those jurisdictions the above applies to the maximum extent permitted, and nothing here limits liability that cannot lawfully be limited.</p>
<p><strong>Indemnification.</strong> You agree to defend, indemnify, and hold harmless Darknode, its owners, creators, contributors, and affiliates from and against any and all claims, liabilities, damages, losses, and expenses (including reasonable legal fees) arising out of or related to: your use of the Platform; your reliance on any result; your code, systems, or data; or your violation of these terms or of any law or third-party right.</p>

<h4>6. Self-Hosted and On-Premises Use</h4>
<p>Where you install or run Darknode in your own browser, infrastructure, or environment (including self-hosted, on-premises, or air-gapped deployments), <strong>you alone control and are responsible for that deployment</strong> — its configuration, access controls, updates, and all data processed within it. Darknode has no access to, and accepts no responsibility or liability for, your self-hosted instance, its security, or the data you process with it. Darknode does not receive, store, or have access to the source code, systems, or data you analyze client-side or in your own environment.</p>

<h4>7. Real Security Data</h4>
<p>Darknode provides real-world security intelligence including CVE databases, exploit references, MITRE ATT&amp;CK mappings, APT group profiles, vulnerability data, and detection guidance. This information is sourced from publicly available databases and is provided for <strong>defending systems you own or are authorized to protect, and for education</strong>. Darknode does not create exploits — it references publicly known vulnerabilities to help defenders understand and mitigate threats.</p>

<h4>8. AI Features</h4>
<p>The built-in web assistant sends your messages through Darknode's edge proxy to a third-party model provider (${CLAUDE_ON ? "Google Gemini by default, or Anthropic when a signed-in user picks a Claude model" : "Google Gemini"}) and returns the answer. Darknode does not log or store those prompts or responses; the provider processes them under its own terms. <strong>Gemini:</strong> Darknode currently uses Google's unpaid Gemini service. Under Google's terms for it, Google may use what you send and the answers to provide, improve and develop its products and machine learning technologies, and human reviewers may read them. This also applies to messages you sent before we added this notice on December 28, 2026. Do not send passwords, personal or customer data, or anything confidential to a Gemini model or to Smart mode. Gemini models and Smart mode are not available in the European Economic Area, the United Kingdom or Switzerland, because Google allows only its paid service there; to apply this, our edge proxy looks at the country of your connection and does not store it. A short summary of your Security Graph (how many items it holds, and the names, severities and status of the five most recent) goes to a Gemini model only when you add it to a message; earlier versions sent it with every message. If you connect a model with your own key, the assistant sends that summary to it with each message. In Nexus, the CLI, and the desktop app you choose the engine: local models (such as Ollama) keep everything on your machine, and cloud engines use your own account or API key with that provider. When you connect a security integration in the Deck, the assistant can run lookups on it (for example an IP, domain, hash or CVE); it shows each call and asks before sending it, unless you choose Always allow for that service. With a Gemini model it asks every time, because the result goes to Google. The model is told which of these services you have connected. If you switch a chat to another model, its earlier messages go to that model; lookup results you got with another model are held back from Gemini. AI output can be wrong; review it before acting on it. The assistant is set up for defence: it helps you secure systems, detect attacks and respond to incidents, and declines to write exploits, malware or step-by-step intrusion instructions. You are responsible for your own API usage and costs and for any actions taken by AI agents you run.</p>

<h4>9. Plans and Feature Availability</h4>
<p>Which tools and spaces you can use depends on your plan. Features outside your plan are not shown, except that the setup checklist and the look-alike domains panel on the Deck home may name the plan that includes a step or a full result. We may move features between plans, and features marked as coming soon may change before release.</p>

<h4>10. User Responsibility</h4>
<p><strong>You are solely and entirely responsible for:</strong></p>
<ul>
  <li>Obtaining proper written authorization before checking any system you do not own</li>
  <li>Complying with all applicable local, state, national, and international laws</li>
  <li>Any code, payloads, exploits, or tools you generate, modify, or execute</li>
  <li>Securing your own API keys, credentials, and sensitive data</li>
  <li>Understanding the legal implications of your actions in your jurisdiction</li>
  <li>Any damage caused to systems, networks, or data by your use of the Platform</li>
</ul>

<h4>11. Prohibited Activities</h4>
<p>You agree NOT to use Darknode for:</p>
<ul>
  <li>Attacking, scanning, or probing systems without explicit written authorization, including with the web-security toolkit</li>
  <li>Creating, distributing, or deploying malware for malicious purposes</li>
  <li>Conducting denial-of-service attacks against unauthorized targets</li>
  <li>Stealing, selling, or exposing personal data or credentials</li>
  <li>Reverse-engineering, reselling, or redistributing the Platform or its source code in violation of the license</li>
  <li>Any activity that violates applicable cybercrime laws</li>
</ul>
<p>Violation of these terms may result in immediate account termination and reporting to appropriate authorities.</p>

<h4>12. Intellectual Property</h4>
<p>The Platform, its design, code, branding, documentation, and all related assets are the intellectual property of Darknode and its contributors, protected by copyright and trademark law. You may not copy, modify, distribute, or create derivative works from the Platform except as expressly permitted by the applicable open-source license.</p>
<p><strong>Your content:</strong> You retain all rights to data, reports, scan results, and other outputs you create using the Platform. By using collaborative or cloud features, you grant Darknode a limited, non-exclusive license to process that content solely to provide the service.</p>
<p>The Platform incorporates open-source components distributed under their respective licenses. A list is available in the project repository.</p>

<h4>13. Intended Users</h4>
<p>Darknode is intended for individuals, organizations, and security, engineering, and compliance professionals defending systems, code, and data they own or are authorized to protect. Training and lab features are provided for building defensive skills within that context. We do not endorse, encourage, or condone any unlawful activity.</p>

<h4>14. Data &amp; Privacy</h4>
<p>We store minimal user data in Firebase (Google Cloud):</p>
<ul>
  <li><strong>What we collect:</strong> email address, display name, profile photo URL, login timestamps, the dates you used the Deck in the last 60 days with a count of such days, and ToS acceptance records.</li>
  <li><strong>Legal basis:</strong> legitimate interest (providing the service) and your consent (accepting these terms).</li>
  <li><strong>Data retention:</strong> your data is retained while your account is active. After deletion, data is purged within 30 days, except where retention is required by law.</li>
  <li><strong>Integration relay:</strong> Deck integrations with providers that do not accept calls from a browser (such as VirusTotal, Shodan or AbuseIPDB) send your API key and the value you look up through Darknode's edge relay to that provider only. The relay uses the key for that one request and does not log or store the key, the value or the result; the provider processes them under its own terms. Keys stay in your browser, under your account.</li>
  <li><strong>AI assistant:</strong> what you send to a Gemini model or Smart mode, including any Security Graph summary or integration result you choose to send (Section 8), goes to Google, which may use it to improve its products and have human reviewers read it. That includes messages sent before December 28, 2026, when we added this notice.${CLAUDE_ON ? " What you send to a Claude model goes to Anthropic. We do not log or store either." : " We do not log or store it."}</li>
  <li><strong>Weekly email digest (optional):</strong> only if you turn it on, we store your watched domains and latest certificate-check results to build a weekly email, sent to your account email through our email provider (Resend). You can turn it off at any time in Settings or from the unsubscribe link.</li>
  <li><strong>Monthly summary email (optional, Pro):</strong> only if you turn it on, we store a summary of your workspace to email you on the 1st of each month: your workspace name, each checked domain with its grade and counts, the number of open issues, the titles, severities and fixes of the 10 most serious, and your Readiness counts. It is refreshed when you open the Deck home and sent to your verified account email through our email provider (Resend). Turning it off in Settings or with the unsubscribe link deletes the stored summary.</li>
  <li><strong>Account emails:</strong> verification and password reset emails go to your account email through our email provider (Resend), or through Firebase if that is unavailable.</li>
  <li><strong>Plan upgrade requests:</strong> if you request an upgrade, we store the plan, your note and your account email, and email them to Darknode's own administrators through our email provider (Resend) so we can answer.</li>
  <li><strong>One reminder email:</strong> if you used the service on a single day and set up no watch or digest, we may send one email, once, to your verified account email (through Resend) explaining how to set up a watch, and we record when it was sent. Each one has a link to turn reminders off.</li>
  <li><strong>Company setup (optional):</strong> if you fill it in on the Deck home, we store your company name, your main domain, the services you say you use (such as Microsoft 365 or AWS) and which setup steps you ticked, to choose the checks shown to you. Nothing is connected to those services. Change the answers or dismiss the card at any time.</li>
  <li><strong>Monitors and domain watch (optional):</strong> only if you set up a monitor, including the Free plan's one-domain watch, we store the domains it watches, its settings and latest results, and a log of its runs and alert deliveries, so it can run on a schedule and report what changed. Email alerts are sent only to your own verified account email, through our email provider (Resend), at most 5 a day. You can turn a watch off under Monitors or from the stop link in any alert email.</li>
  <li><strong>Deadlines (optional):</strong> the deadlines your monitors find, the opt-ins you set, the assets you mark as shipped in a product, and for a Cyber Resilience Act case the times, Member States and measures you enter. Nothing is sent to a CSIRT, ENISA or anyone else.</li>
  <li><strong>Domain verification (optional):</strong> when a tool asks you to prove you own a domain, we store the domain, how it was proven (DNS record or file) and when. The token you publish is computed from your account and the domain, so it is not stored. To apply the daily page limit of our edge proxy, we count the pages each account reads from each site per day; the count is kept under a one-way identifier and is not used for anything else. To check, our edge proxy looks up the TXT record through Cloudflare's DNS-over-HTTPS service and reads the file from your site; it keeps nothing from either beyond that result. Remove a domain in the Deck under Settings, Data, Verified domains.</li>
  <li><strong>Scan log:</strong> when you are signed in, every page, path or request our edge proxy sends to a site for you, other than reading a home page, security.txt, robots.txt or a public data source, is recorded in your scan log: the day, the site, the last path asked for (without its query string), what kind of check it was, whether it was allowed, and how many times. We keep it for 30 days so the scans Darknode runs can be accounted for. See it in the Deck under Settings, Data, Scan log; it is included in your data export and deleted with your account.</li>
  <li><strong>Product usage:</strong> when you are signed in to the Nexus terminal agent or the Darknode desktop app, it tells us about every 6 hours that your account uses it, with the app version and operating system; the desktop app also reports how many virtual machines its VM manager holds and when one last started (never their names, disks or contents). We use this to know which products and versions to support. Turn it off with <code>/shareusage off</code> in Nexus or Settings &gt; Share app usage in the desktop app.</li>
  <li><strong>Nexus sign-in (optional):</strong> when you connect Nexus with a code from Settings, we store a one-way hash of the key that Nexus keeps on that computer, your account id, the dates the key was created and last used, and the computer name you gave it, if any. Nexus asks for that name, suggests the computer's name and sends nothing until you confirm; you can change it or leave it blank. Only you can see it, in Settings and in your data export. We don't log it or send it to an AI model. The key can only read your plan, name and email and send the product usage above. It stops working after 90 days without use. You can sign out any computer in Settings, which deletes its record and name. All of them are deleted with your account.</li>
  <li><strong>No selling or sharing:</strong> we do not sell, rent, or share your personal data with third parties for marketing purposes.</li>
  <li><strong>Cookies:</strong> we use only essential cookies and localStorage for session management and user preferences. We do not use tracking cookies or third-party analytics.</li>
  <li><strong>International transfers:</strong> data is processed and stored in Google Cloud data centers. By using the Platform, you consent to transfer of data to servers that may be outside your country of residence.</li>
</ul>
<p><strong>Your rights (GDPR, CCPA, and similar laws):</strong> depending on your jurisdiction, you may have the right to access, correct, delete, or export your personal data, restrict processing, object to processing, or withdraw consent. You can download everything our servers hold about you, export your Deck state and security graph, and delete your account yourself in the Deck under Settings, Data. To exercise any other right, email <strong>contact@darknode.ai</strong>. We will respond within 30 days. You also have the right to lodge a complaint with your local data protection authority.</p>

<h4>15. Account Termination</h4>
<p><strong>By you:</strong> you may stop using the Platform and delete your account at any time in the Deck under Settings, Data, Delete account (or by emailing contact@darknode.ai). Deletion removes your account and its stored data at once, including any team workspace you hold alone; while a team workspace you created still has other members, remove them first. Data is otherwise removed in accordance with Section 14.</p>
<p><strong>By us:</strong> we may suspend or terminate your account immediately, without prior notice, if we reasonably believe you have violated these terms. We may also discontinue the Platform or any feature at any time with reasonable notice.</p>

<h4>16. Paid Plans &amp; Pricing</h4>
<p>The core Platform is free. Paid plans (when available) unlock additional professional features. Prices are listed on the pricing page and may change with at least <strong>30 days' notice</strong> before your next billing cycle. Refunds are handled on a case-by-case basis. Cancellation takes effect at the end of the current billing period. You are responsible for any applicable taxes.</p>

<h4>17. Service Availability</h4>
<p>We aim for high availability but do not guarantee uninterrupted access. We are not liable for downtime caused by events beyond our reasonable control, including but not limited to: natural disasters, internet outages, hosting provider failures, government actions, cyberattacks, or other force majeure events. Scheduled maintenance will be announced when feasible.</p>

<h4>18. Dispute Resolution</h4>
<p>If a dispute arises, you agree to first attempt resolution by emailing contact@darknode.ai. If we cannot resolve it within 60 days, either party may pursue binding arbitration under the rules of a mutually agreed arbitration provider, conducted in English. <strong>You agree to resolve disputes on an individual basis and waive the right to participate in a class action.</strong> Nothing in this section prevents either party from seeking injunctive relief in court for intellectual property violations or imminent harm.</p>

<h4>19. Governing Law</h4>
<p>These terms are governed by and construed in accordance with the laws of the State of California, United States, without regard to conflict-of-law principles. Any legal proceedings not subject to arbitration shall be brought in the state or federal courts located in California.</p>

<h4>20. Changes to These Terms</h4>
<p>We may update these terms from time to time. When we make material changes, we will notify you by email or by posting a notice on the Platform at least <strong>14 days before</strong> the changes take effect. If you continue to use the Platform after the effective date, you accept the updated terms. If you disagree, you may close your account before the changes take effect.</p>

<h4>21. General Provisions</h4>
<ul>
  <li><strong>Entire agreement:</strong> these terms, together with any referenced policies, constitute the entire agreement between you and Darknode regarding the Platform and supersede all prior agreements.</li>
  <li><strong>Severability:</strong> if any provision of these terms is found to be unenforceable or invalid, that provision will be limited or eliminated to the minimum extent necessary, and the remaining provisions will remain in full force.</li>
  <li><strong>No waiver:</strong> failure to enforce any right or provision does not constitute a waiver of that right or provision.</li>
  <li><strong>Assignment:</strong> you may not assign these terms without our written consent. We may assign our rights and obligations without restriction.</li>
</ul>

<h4>Contact</h4>
<p>Questions about these terms? Email <strong>contact@darknode.ai</strong>.</p>

<!-- The pointing-up emoji below is the one emoji the owner explicitly asked to keep here (points up at the terms); no other emojis in the UI. -->
<p class="tos-aside">Our lawyers made us say all of that. <span aria-hidden="true">&#9757;&#65039;</span> They were, regrettably, correct. The short version, which changes none of the legally binding version above: the tools help, they are not magic, nothing here is a guarantee, and you are responsible for your own systems, data, and decisions. Read a real audit before you bet the company on anything.</p>
`;

// Public legal pages for signed-out visitors (/terms, /privacy, /acceptable-use).
export async function renderLegal(mount, id) {
  let html = TOS_HTML;
  // The docs sections carry no heading of their own (the docs sidebar names them).
  // (the /acceptable-use page asks for the docs section id "aup")
  if (id !== "terms") html = "<h3>" + ({ privacy: "Privacy Policy", aup: "Acceptable Use Policy" }[id] || "") + "</h3>" + (id === "aup" ? "<p><strong>Last updated:</strong> December 5, 2026</p>" : "") + (await import("/js/docs.js?v=20261102a")).docSectionHTML(id);
  // the document's own title is the page's h1 (the source keeps h3 for the docs and the TOS modal)
  html = html.replace(/<h3>([\s\S]*?)<\/h3>/, "<h1>$1</h1>");
  mount.innerHTML = '<article class="dn-legal">' + html + "</article>";
}
