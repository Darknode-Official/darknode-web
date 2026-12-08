// Learn Hub — interactive security topics: how attacks work, how to detect them, how to prevent them
const esc=(s)=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const CATS=['Reconnaissance','Web Application','Network Defense & Detection','Privilege Hardening & Detection','Attack Techniques & Detection','Post-Compromise Detection','Cryptography','Forensics & IR','Cloud & Container','Defense & Blue Team'];
const CAT_EMOJI={'Reconnaissance':'[R]','Web Application':'[W]','Network Defense & Detection':'[N]','Privilege Hardening & Detection':'[PH]','Attack Techniques & Detection':'[AT]','Post-Compromise Detection':'[PC]','Cryptography':'[CR]','Forensics & IR':'[FR]','Cloud & Container':'[CL]','Defense & Blue Team':'[DF]'};
const RANKS=[[0,'Analyst'],[2000,'Responder'],[10000,'Threat Hunter'],[40000,'Lead']];
const DIFF_LABEL={1:'Beginner',2:'Intermediate',3:'Advanced',4:'Expert',5:'Master'};
const DIFF_COLOR={1:'#3fb950',2:'#d29922',3:'#f85149',4:'#bc4dff',5:'#ff4d4d'};
const SK='sw_learn_progress';
// Old id -> current id: topics renamed when their content was reworked for defence and, from the Cryptography rework on, topics folded into another one. Saved progress moves with them.
const RENAMED={'waf-bypass':'waf-limits','etcd-exploitation':'etcd-security','cloud-eks-pentesting':'managed-k8s-security','privesc-ad-acl-abuse':'ad-acl-hardening','net-802.1x-bypass':'net-8021x-nac','csrf-atk':'csrf','ssrf-atk':'ssrf','idor-atk':'idor','lfi-atk':'file-inclusion','jwt-atk':'jwt-weaknesses','xxe-atk':'xxe','ssti-atk':'ssti','api-bypass':'api-auth','csp-bypass':'csp-design','web-rate-limit-bypass':'web-rate-limiting','google-dork':'search-engine-exposure','r-nmap-firewall-evasion':'r-scan-evasion-detection','r2-403-bypass':'r2-403-access-gaps','mitm-atk':'mitm-overview','rdp-atk':'rdp-hardening','ssh-atk':'ssh-hardening','ipv6-atk':'ipv6-on-ipv4-networks','wpa-crack':'wpa2-passphrase-security','bt-hack':'bluetooth-security','fw-evasion':'ids-evasion-tuning','n-routing-protocol-attack':'n-routing-protocol-security','net-wifi-wpa3-attacks':'net-wifi-wpa3','network-ad-trusts-abuse':'network-ad-trusts','msf-payloads':'staged-payload-detection','payload-craft':'malicious-file-detection','av-evasion':'defense-evasion-detection','exploit-dev':'exploit-mitigations','aslr-bypass':'aslr-info-leaks','exploit-type-confusion':'type-confusion','exploit-kernel-exploit-dev':'linux-kernel-hardening','exploit-browser-exploitation':'browser-sandboxing','exploit-windows-kernel':'windows-kernel-protections','g-ex-gobuster-bruteforce':'online-password-guessing','g-ex-ntlmrelayx':'ntlm-relay','ex-tcache-poison':'heap-allocator-hardening','ex2-websocket-inject':'websocket-security','c2-basics':'c2-detection','postexploit-bloodhound':'ad-attack-path-reduction','postexploit-ad-persistence':'ad-persistence-detection','postexploit-domain-dominance':'domain-compromise-recovery','post-dpapi-abuse':'dpapi-secret-theft','px-ad-attacks':'ad-hardening-checklist','privesc-ad-gpo-abuse':'gpo-permissions','pe-snap-privesc':'pe-snap-vulnerabilities','pe-logrotate-exploit':'pe-root-file-races','pe-pam-backdoor':'pe-pam-tampering','cloud-azure-ad-abuse':'entra-id-attack-detection','iam-privesc':'iam-escalation-detection','cicd-atk':'cicd-security','cl-cost-attack':'cl-denial-of-wallet','msf-basics':'exploit-framework-detection','ex-wordlist-gen':'password-cracking-resistance','g-ex-certipy':'adcs-security','g-ex-responder':'llmnr-nbtns-poisoning','px-credential-hunting':'px-exposed-credentials','pe-ssh-keys-found':'pe-ssh-keys-and-agents','pivot-tools':'pivoting-detection','ssh-tunneling-postex':'ssh-tunnelling-detection','ad-enum-post':'ad-recon-detection','aws-enum':'cloud-recon-detection','mimikatz':'lsass-credential-theft','post-kerberos-delegation-chain':'kerberos-delegation-risks','caesar-cipher':'substitution-cipher','vigenere-cipher':'substitution-cipher','cr-substitution':'substitution-cipher','xor-encryption':'xor-cipher','cr-cr-encoding':'cr-encoding-vs-encryption','cr-entropy-analysis':'cr-entropy','cr-cr-symmetric':'sym-enc','cr-aes-key-schedule':'cr-cr-aes-detail','cr-blowfish':'cr-des-triple','aes-modes':'cipher-modes','cr-block-modes':'cipher-modes','cr-aes-ctr':'cipher-modes','crypto-aes-gcm':'cr-aead','cr-chacha20':'cr-aead','cr-otp':'cr-stream','cr-rc4-weaknesses':'cr-rc4','pad-oracle':'padding-oracle','cr-rng-weaknesses':'cr-rng','cr-steganography':'stego','hash-functions':'hash-basics','cr-cr-hash-functions':'hash-basics','cr-sha3':'cr-hash-algorithm-choice','cr-blake2':'cr-hash-algorithm-choice','cr-cr-md5-weakness':'cr-collision','hmac-crypto':'hmac','cr-cr-hmac2':'hmac','cr-cr-rainbow':'rainbow','cr2-rainbow-gen':'rainbow','bcrypt-scrypt':'cr-password-storage','bcrypt-scrypt-argon2':'cr-password-storage','cr-argon2':'cr-password-storage','cr-scrypt':'cr-password-storage','cr2-hash-id':'cr-password-storage','key-derivation':'kdf','cr-cr-kdf':'kdf','cr-pbkdf2':'kdf','cr-kdf-comparison':'kdf','crypto-side-channel-attacks':'side-channel','cr-side-channel':'side-channel','cr-homomorphic':'homomorphic-encryption','cr-homomorphic-ops':'homomorphic-encryption','cr-zkp':'zero-knowledge-proofs','hash-crack':'password-cracking-resistance','john':'password-cracking-resistance','password-cracking-tech':'password-cracking-resistance','cr2-wordlist-rules':'password-cracking-resistance','cr-cr-asymmetric':'asym-enc','cr-cr-rsa-detail':'rsa-math','rsa-attacks':'rsa-weak-keys','cr-dsa':'cr-ecdsa','digital-signatures':'digital-sig','cr-cr-digital-sig':'digital-sig','cr-x25519':'elliptic-curve-basics','cr-ecc-attacks':'ecc-implementation-flaws','diffie-hellman':'dh-exchange','cr-cr-dh-detail':'dh-exchange','cr-key-exchange':'dh-exchange','pki-chain':'pki','pki-chain-of-trust':'pki','cr-cr-cert-chain':'pki','certificate-transparency':'cert-trans','cr-cr-tls-versions':'cr-ssl-tls-versions','ssl-atk':'tls-protocol-flaws','cr-ssl-tls-attacks':'tls-protocol-flaws','cert-pin':'cr-cert-pinning','pgp-gpg':'pgp','cr-cr-pgp':'pgp','cr-gpg-advanced':'pgp','cr-jwt-structure':'jwt-weaknesses','crypto-quantum-threats':'cr-post-quantum','cr-quantum':'cr-post-quantum','cr-lattice-crypto':'cr-post-quantum','padding-oracle-attack':'padding-oracle','birthday-attack':'birthday-bound','timing-attacks':'timing-side-channel','rsa-atk':'rsa-weak-keys','bleichenbacher-attack':'bleichenbacher','crypto-elliptic-curve-attacks':'ecc-implementation-flaws','crypto-tls-attacks':'tls-protocol-flaws','df-df-backup-321':'df-backup-security','defense-deception':'deception','df-deception2':'deception','df-deception-adv':'deception','defense-deception-advanced':'deception','defense-honeypot-design':'honeypot','g-df-canary':'canary-tokens','honey-tokens':'canary-tokens','g-df-apparmor':'apparmor-selinux','g-df-selinux':'apparmor-selinux','df-hardening-checklist':'cis-benchmarks','hardening-linux':'linux-hard','df-df-harden-linux':'linux-hard','hardening-windows':'win-hard','df-df-harden-windows':'win-hard','df-yara2':'yara-def','df2-yara-create':'yara-def','df-df-fail2ban':'fail2ban-defense','g-df-crowdsec':'fail2ban-defense','df-data-loss':'df-dlp','df-detection-eng':'defense-detection-engineering','edr-basics':'edr','df-edr2':'edr','df-df-elk':'elk-stack','df2-splunk-queries':'splunk','df-df-splunk':'splunk','splunk-basics':'splunk','fw-basics':'firewall-fundamentals','df-firewall':'firewall-fundamentals','df-df-iptables':'iptables-nftables','df-df-ufw':'iptables-nftables','g-df-windows-fw':'iptables-nftables','df-nids-vs-hids':'ids-vs-ips','df-df-snort':'snort-rules','df-df-suricata':'snort-rules','suricata-rules':'snort-rules','df-ossec':'df-wazuh','df-df-ir-playbook':'ir-playbook','defense-incident-playbook':'ir-playbook','df-tabletop2':'tabletop-exercises','df2-incident-metrics':'df-security-metrics','g-df-auditd':'defense-audit-logging','df-log-centralization':'log-management','mitre-attack-mapping':'mitre','df-mitre-navigator':'mitre','df-df-mfa':'df-mfa-types','network-segmentation':'net-seg','df-df-seg':'net-seg','threat-intel-feeds':'threat-intel','df-patch':'patch-mgmt','df-purple-team':'purple-teaming','df-df-awareness':'security-awareness','siem-fundamentals':'siem','df-sigma':'sigma-rules','defense-sigma-rules':'sigma-rules','soc-analyst-workflow':'df-soc-triage','df-soar':'defense-soc-automation','df-threat-hunt2':'threat-hunt','df-zero-trust2':'zero-trust','df-email-sec':'email-sec','df-container-security':'container-basics','df-container-security-ops':'container-basics','df-waf-deployment':'waf-limits','df-waf2':'waf-limits','df-ids-tuning':'ids-evasion-tuning','defense-threat-intel-ops':'r-threat-intel-gathering','df-threat-ops':'r-threat-intel-gathering','df-log-forensics':'log-analysis','incident-response-process':'ir-process','fo-fo-incident-lifecycle':'ir-process','fo-fo-containment':'containment-strategies','fo-ransomware':'forensics-ransomware-ir','chain-of-custody':'chain-custody','fo-evidence-handling':'chain-custody','fo-fo-volatile-order':'fo-live','fo-fo-disk-image':'disk-imaging','fo-acquisition-tools':'disk-imaging','fo-fo-write-block':'disk-imaging','fo-fo-hash-verification':'disk-imaging','g-fo-sleuthkit':'disk-forensics','autopsy-intro':'autopsy','fo-fo-autopsy':'autopsy','file-carving':'file-carve','fo-fo-carving':'file-carve','g-fo-photorec':'file-carve','fo-win-artifacts':'win-artifacts','ntfs-artifacts':'ntfs-mft-analysis','fo-ntfs2':'ntfs-mft-analysis','fo-fo-registry':'registry-forensics','fo-fo-prefetch':'prefetch-analysis','amcache-analysis':'amcache-shimcache','shimcache-analysis':'amcache-shimcache','fo-amcache':'amcache-shimcache','fo-shimcache2':'amcache-shimcache','fo-jumplist':'fo-lnk','fo-fo-event-log':'event-log-analysis','fo-windows-evtx':'event-log-analysis','fo-browser-forensics':'browser-forensics','fo-linux-forensics':'linux-artifacts','volatility-basics':'mem-forensics','forensics-volatility3':'mem-forensics','g-fo-volatility-install':'mem-forensics','fo-volatility-plugins':'mem-forensics','fo-memory-volatility':'mem-forensics','network-forensics-mem':'process-analysis-forensics','fo-rootkit':'forensics-memory-rootkit-detection','pcap-deep':'net-forensics','pcap-analysis':'net-forensics','fo-fo-wireshark-forensics':'net-forensics','g-fo-wireshark-analysis':'net-forensics','fo-log-analysis':'log-analysis','forensics-log-correlation':'log-analysis','fo-timeline':'timeline','g-fo-plaso':'timeline','fo2-plaso':'timeline','fo-timeline-analysis':'timeline','fo-artifact-timeline':'timeline','malware-basics':'malware-static-analysis','fo-fo-malware-static':'malware-static-analysis','fo-fo-malware-dynamic':'malware-dynamic-analysis','fo-malware-sandbox':'malware-dynamic-analysis','fo2-procmon':'malware-dynamic-analysis','forensics-malware-reversing':'reverse-eng','fo-malware-re':'reverse-eng','fo-fo-strings-analysis':'fo2-strings','forensics-memory-strings':'fo2-strings','fo-firmware':'forensics-firmware-analysis','g-fo-binwalk':'forensics-firmware-analysis','fo-email-analysis':'email-forensics','email-header-forensics':'email-forensics','fo-mobile':'mobile-forensics-intro','fo-mobile-extraction':'mobile-forensics-intro','fo-network-ioc':'fo-ioc-creation','steganography-detection':'stego','yara-rules':'yara-def','fo-yara-advanced':'yara-def','fo-yara-writing':'yara-def','sigma':'sigma-rules','wireshark-filters':'g-n-wireshark-filter','wireshark-advanced':'g-n-wireshark-filter','network-forensics-flows':'df-net-monitor','forensics-anti-forensics':'cleanup','fo-anti-forensics':'cleanup','fo-cloud-forensics':'cloud-incident-response','fo-cloud-forensics2':'cloudtrail-analysis','g-fo-exiftool':'meta-analysis'};
const BADGES=[
{id:'first-blood',title:'First Topic',desc:'Complete your first topic',icon:'*',check:p=>p.completedTopics.length>=1},
{id:'ten-down',title:'Ten Down',desc:'Complete 10 topics',icon:'x10',check:p=>p.completedTopics.length>=10},
{id:'fifty',title:'Half Century',desc:'Complete 50 topics',icon:'50',check:p=>p.completedTopics.length>=50},
{id:'century',title:'Century',desc:'Complete 100 topics',icon:'100',check:p=>p.completedTopics.length>=100},
{id:'scholar',title:'Scholar',desc:'Earn 10000 XP',icon:'S',check:p=>p.xp>=10000},
{id:'legend',title:'Legend',desc:'Earn 40000 XP',icon:'L',check:p=>p.xp>=40000}];
const PATHS=[
  {id:'web-app-defender',name:'Web App Defender',desc:'How web attacks from SQLi to SSRF work, and how to find, fix and detect them',cats:['Web Application'],icon:'[W]'},
  {id:'network-defender',name:'Network Defender',desc:'Map your own network, spot interception and lateral movement, segment it',cats:['Network Defense & Detection','Reconnaissance'],icon:'[N]'},
  {id:'privilege-hardening',name:'Privilege Hardening',desc:'Close the paths from user to root and admin: SUID, sudo, services, tokens',cats:['Privilege Hardening & Detection'],icon:'[PH]'},
  {id:'detection-engineer',name:'Detection Engineer',desc:'Write, tune and test detections: Sigma, YARA, IDS rules, SIEM queries',cats:['Defense & Blue Team','Forensics & IR'],match:/detect|sigma|yara|snort|suricata|zeek|siem|splunk|elk|wazuh|ossec|sysmon|osquery|auditd|\bids\b|edr|hunt|att&ck|alert|\blog|honeypot|canary|netflow|integrity monitoring|clamav|\bsoc\b/i,icon:'[DE]'},
  {id:'blue-defender',name:'Blue Team Defender',desc:'Detect, respond, and harden',cats:['Defense & Blue Team','Forensics & IR'],icon:'[DF]'},
  {id:'cloud-security',name:'Cloud Security',desc:'Secure AWS, Azure, GCP and containers: IAM, exposure, logging',cats:['Cloud & Container'],icon:'[CL]'},
  {id:'applied-cryptography',name:'Applied Cryptography',desc:'Choose and use ciphers, hashes and keys correctly, and spot weak ones',cats:['Cryptography'],icon:'[CR]'},
];
function loadP(){
  try{
    const d=JSON.parse(localStorage.getItem(SK))||{};
    return {completedTopics:[...new Set((d.completedTopics||[]).map(id=>RENAMED[id]||id))],xp:d.xp||0,streak:d.streak||0,lastActive:d.lastActive||'',totalQuizCorrect:d.totalQuizCorrect||0,totalQuizAttempted:d.totalQuizAttempted||0};
  }catch(_){return {completedTopics:[],xp:0,streak:0,lastActive:'',totalQuizCorrect:0,totalQuizAttempted:0};}
}
function saveP(p){try{localStorage.setItem(SK,JSON.stringify(p));}catch(_){}}
function updateStreak(p){
  const today=new Date().toISOString().slice(0,10);
  if(p.lastActive===today)return;
  const yesterday=new Date(Date.now()-86400000).toISOString().slice(0,10);
  if(p.lastActive===yesterday){p.streak=(p.streak||0)+1;}
  else if(p.lastActive&&p.lastActive!==today){p.streak=1;}
  else{p.streak=1;}
  p.lastActive=today;
  saveP(p);
}
function getRank(xp){let r=RANKS[0];for(const[t,n]of RANKS)if(xp>=t)r=[t,n];return r[1];}
function getRankClass(xp){const r=getRank(xp).toLowerCase().replace(/\s/g,'');return 'lh-rank-'+r;}
let TOPICS=[];
async function _loadTopics(){
  if(TOPICS.length)return;
  const r=await fetch('/data/topics.json');
  if(!r.ok)throw new Error('topics.json returned '+r.status);
  TOPICS=await r.json();
}

export async function renderLearnHub(main){
try{await _loadTopics();}
catch(e){main.innerHTML=`<div class="lh"><h1 class="pg-h1">Learn Hub</h1><p class="muted pg-sub">Couldn't load the learning content.<br><span style="font-size:.8rem">${esc(e&&e.message||e)} — check your connection and reload.</span></p></div>`;return;}
const TOTAL_XP=TOPICS.reduce((s,t)=>s+t.xp,0);

const prog=loadP();
let fCat='',fDiff=0,search='';
// Show the grid a page at a time; 1,400+ cards at once made an 80-screen page.
const PAGE=48;let shown=PAGE;
function renderMain(){
const fl=TOPICS.filter(t=>{
if(fCat&&t.cat!==fCat)return false;
if(fDiff&&t.diff!==fDiff)return false;
if(search&&!t.title.toLowerCase().includes(search.toLowerCase())&&!t.cat.toLowerCase().includes(search.toLowerCase()))return false;
return true;});
const cc={};CATS.forEach(c=>{cc[c]={total:0,done:0};});
TOPICS.forEach(t=>{if(!cc[t.cat])cc[t.cat]={total:0,done:0};cc[t.cat].total++;if(prog.completedTopics.includes(t.id))cc[t.cat].done++;});
const rank=getRank(prog.xp),nr=RANKS.find(r=>r[0]>prog.xp);
main.innerHTML=`<div class="lh">
<h1 class="pg-h1">Learn Hub</h1>
<p class="muted pg-sub">Build defensive skills through ${TOPICS.length} hands-on challenges. Learn how each attack works, how to detect it and how to prevent it.</p>
<div class="lh-stats">
<div class="lh-st"><h3>Rank</h3><div class="v" style="color:var(--accent)">${esc(rank)}</div>${nr?`<div class="lh-bar"><div style="width:${Math.round((prog.xp/nr[0])*100)}%"></div></div><div style="font-size:.68rem;color:var(--mut)">${prog.xp}/${nr[0]} XP to ${nr[1]}</div>`:'<div style="font-size:.72rem;color:#3fb950">Max rank!</div>'}</div>
<div class="lh-st"><h3>XP</h3><div class="v" style="color:#3fb950">${prog.xp.toLocaleString()}</div><div style="font-size:.68rem;color:var(--mut)">${Math.round((prog.xp/TOTAL_XP)*100)}% of ${TOTAL_XP.toLocaleString()}</div></div>
<div class="lh-st"><h3>Completed</h3><div class="v">${TOPICS.filter(t=>prog.completedTopics.includes(t.id)).length}</div><div style="font-size:.68rem;color:var(--mut)">of ${TOPICS.length}</div></div>
<div class="lh-st"><h3>Streak</h3><div class="v ${prog.streak>=3?'streak-active':''}">${prog.streak||0} day${prog.streak!==1?'s':''}</div><div style="font-size:.68rem;color:var(--mut)">${prog.streak>=7?'On fire!':prog.streak>=3?'Keep going!':'Start learning daily'}</div></div>
<div class="lh-st"><h3>Accuracy</h3><div class="v">${prog.totalQuizAttempted?Math.round((prog.totalQuizCorrect/prog.totalQuizAttempted)*100):0}%</div><div style="font-size:.68rem;color:var(--mut)">${prog.totalQuizCorrect}/${prog.totalQuizAttempted} correct</div></div>
</div>
<div style="margin:16px 0">
<div style="font-size:.82rem;font-weight:600;margin-bottom:10px">Learning Paths</div>
<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:10px">
${PATHS.map(path=>{
  const pathTopics=TOPICS.filter(t=>path.cats.includes(t.cat)&&(!path.match||path.match.test(t.title)));
  const done=pathTopics.filter(t=>prog.completedTopics.includes(t.id)).length;
  const pct=pathTopics.length?Math.round((done/pathTopics.length)*100):0;
  return '<div class="lh-path" data-pathcat="'+esc(path.cats[0])+'"><div style="display:flex;justify-content:space-between;align-items:center"><span style="font-weight:600;font-size:.85rem">'+esc(path.icon)+' '+esc(path.name)+'</span><span style="font-size:.7rem;color:var(--mut)">'+done+'/'+pathTopics.length+'</span></div><div style="font-size:.72rem;color:var(--mut);margin-top:4px">'+esc(path.desc)+'</div><div class="lh-path-progress"><div style="width:'+pct+'%"></div></div></div>';
}).join('')}
</div></div>
<div style="display:flex;gap:8px;flex-wrap:wrap;margin:8px 0">${BADGES.map(b=>{const earned=b.check(prog);return '<div style="padding:6px 10px;border-radius:6px;font-size:.78rem;background:'+(earned?'var(--card,#161b22)':'transparent')+';border:1px solid '+(earned?'#3fb950':'var(--line,#30363d)')+';opacity:'+(earned?'1':'.4')+'" title="'+esc(b.desc)+'">'+(b.icon||'')+' '+esc(b.title)+'</div>';}).join('')}</div>
<div style="margin:16px 0">${CATS.map(c=>{const d=cc[c],p=d.total?Math.round((d.done/d.total)*100):0;return`<div class="lh-cb"><span class="nm">${CAT_EMOJI[c]||''} ${esc(c)}</span><div class="br"><div style="width:${p}%"></div></div><span class="pc">${d.done}/${d.total}</span></div>`;}).join('')}</div>
<input class="lh-inp" id="lhS" placeholder="Search ${TOPICS.length} topics..." value="${esc(search)}">
<div class="lh-chips">
<button class="lh-ch${fCat?'':' on'}" data-cat="">All</button>
${CATS.map(c=>`<button class="lh-ch${fCat===c?' on':''}" data-cat="${esc(c)}">${CAT_EMOJI[c]||''} ${esc(c)}</button>`).join('')}
</div>
<div class="lh-chips">
<button class="lh-ch${fDiff===0?' on':''}" data-diff="0">All levels</button>
<button class="lh-ch${fDiff===1?' on':''}" data-diff="1" style="border-color:#3fb95060">Beginner</button>
<button class="lh-ch${fDiff===2?' on':''}" data-diff="2" style="border-color:#d2992260">Intermediate</button>
<button class="lh-ch${fDiff===3?' on':''}" data-diff="3" style="border-color:#f8514960">Advanced</button>
<button class="lh-ch${fDiff===4?' on':''}" data-diff="4" style="border-color:#bc4dff60">Expert</button>
<button class="lh-ch${fDiff===5?' on':''}" data-diff="5" style="border-color:#ff4d4d60">Master</button>
</div>
<div class="lh-cnt">${fl.length>shown?`Showing ${shown} of ${fl.length} topics`:`${fl.length} topic${fl.length===1?'':'s'}`}</div>
<div class="lh-grid">
${fl.slice(0,shown).map(t=>{const d=prog.completedTopics.includes(t.id);return`<div class="lh-c${d?' done':''}" data-tid="${esc(t.id)}">
${d?'<span class="lh-ck" style="color:#3fb950">done</span>':''}
<span class="cat">${CAT_EMOJI[t.cat]||''} ${esc(t.cat)}</span>
<h4>${esc(t.title)}</h4>
<div class="intro">${esc(t.intro)}</div>
<div class="ft"><span class="lh-df" style="color:${DIFF_COLOR[t.diff]};border:1px solid ${DIFF_COLOR[t.diff]}30">${DIFF_LABEL[t.diff]}</span><span class="lh-xp">${t.xp} XP</span></div>
</div>`;}).join('')}
</div>${fl.length>shown?`<div style="text-align:center;margin:16px 0"><button class="btn" id="lhMore">Show ${Math.min(PAGE,fl.length-shown)} more</button></div>`:''}</div>`;
const _s=main.querySelector('#lhS');if(_s)_s.oninput=e=>{search=e.target.value;shown=PAGE;renderMain();const n=main.querySelector('#lhS');if(n){n.focus();n.setSelectionRange(n.value.length,n.value.length);}};
const _m=main.querySelector('#lhMore');if(_m)_m.onclick=()=>{shown+=PAGE;renderMain();};
main.querySelectorAll('[data-cat]').forEach(b=>b.onclick=()=>{fCat=b.dataset.cat;shown=PAGE;renderMain();});
main.querySelectorAll('[data-pathcat]').forEach(b=>b.onclick=()=>{fCat=b.dataset.pathcat;shown=PAGE;renderMain();});
main.querySelectorAll('[data-diff]').forEach(b=>b.onclick=()=>{fDiff=+b.dataset.diff;shown=PAGE;renderMain();});
main.querySelectorAll('[data-tid]').forEach(c=>c.onclick=()=>openTopic(c.dataset.tid));
}
function openTopic(tid){
const t=TOPICS.find(x=>x.id===tid);if(!t)return;
const d=prog.completedTopics.includes(t.id);
const qs={};
main.innerHTML=`<div class="lh-tp">
<button class="lh-bk" id="lhB">← Back to topics</button>
<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
<div><span class="cat" style="font-size:.75rem">${CAT_EMOJI[t.cat]||''} ${esc(t.cat)}</span><h1 style="margin:4px 0;font-size:1.3rem">${esc(t.title)}</h1></div>
<div><span class="lh-df" style="color:${DIFF_COLOR[t.diff]};border:1px solid ${DIFF_COLOR[t.diff]}30">${DIFF_LABEL[t.diff]}</span><span class="lh-xp" style="margin-left:8px">${t.xp} XP</span>${d?' [done]':''}</div>
</div>
<div style="background:var(--card,#161b22);border:1px solid var(--line,#30363d);border-radius:8px;padding:16px;margin:16px 0">
<div style="font-size:.68rem;font-weight:600;color:var(--accent);text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">Overview</div>
<p style="margin:0;font-size:.92rem;line-height:1.8;color:var(--txt)">${esc(t.intro)}</p>
${t.wild?`<div class="lh-wild" style="margin-top:12px">${esc(t.wild)}</div>`:''}
<div style="display:flex;gap:16px;margin-top:12px;font-size:.78rem;color:var(--mut)">
<span>${t.sections.filter(s=>s.type==='text').length} concept${t.sections.filter(s=>s.type==='text').length!==1?'s':''}</span>
<span>${t.sections.filter(s=>s.type==='code').length} code example${t.sections.filter(s=>s.type==='code').length!==1?'s':''}</span>
<span>${t.sections.filter(s=>s.type==='quiz').length} knowledge check${t.sections.filter(s=>s.type==='quiz').length!==1?'s':''}</span>
</div>
</div>
${t.sections.map((s,i)=>rSec(s,i)).join('')}
${d?'<div style="text-align:center;padding:16px;font-size:1.1rem;color:#3fb950">Completed · +'+t.xp+' XP earned</div>':`<button class="lh-done" id="lhD">Complete & earn ${t.xp} XP</button>`}
</div>`;
const _b=main.querySelector('#lhB');if(_b)_b.onclick=()=>renderMain();
main.querySelectorAll('.lh-qsel').forEach(o=>{o.onclick=()=>{
const qi=o.dataset.qi;if(qs[qi])return;
main.querySelectorAll(`.lh-qsel[data-qi="${qi}"]`).forEach(b=>b.classList.remove('sel'));
o.classList.add('sel');
const sub=main.querySelector(`.lh-qsub[data-qi="${qi}"]`);
if(sub){sub.disabled=false;sub.dataset.pick=o.dataset.idx;}
};});
main.querySelectorAll('.lh-qsub').forEach(sub=>{sub.onclick=()=>{
const qi=sub.dataset.qi;if(qs[qi]||sub.disabled)return;
const pick=+sub.dataset.pick;const ans=+sub.dataset.ans;
const picked=main.querySelector(`.lh-qsel[data-qi="${qi}"][data-idx="${pick}"]`);
prog.totalQuizAttempted=(prog.totalQuizAttempted||0)+1;
if(pick===ans){picked.classList.add('ok');sub.textContent='Correct!';sub.classList.add('lh-qsub-ok');prog.totalQuizCorrect=(prog.totalQuizCorrect||0)+1;}
else{picked.classList.add('no');main.querySelectorAll(`.lh-qsel[data-qi="${qi}"][data-idx="${ans}"]`).forEach(c=>c.classList.add('ok'));sub.textContent='Incorrect - see the correct answer above';sub.classList.add('lh-qsub-no');}
qs[qi]=true;sub.disabled=true;saveP(prog);
};});
main.querySelectorAll('.lh-cp').forEach(b=>{b.onclick=e=>{e.stopPropagation();const c=b.parentElement.querySelector('code');navigator.clipboard?.writeText(c.textContent);b.textContent='copied!';setTimeout(()=>b.textContent='copy',1000);};});
const db=main.querySelector('#lhD');
if(db)db.onclick=()=>{const totalQ=t.sections.filter(s=>s.type==='quiz').length;const answered=Object.keys(qs).length;if(totalQ>0&&answered<totalQ){db.textContent='Answer all knowledge checks first';db.classList.add('lh-qsub-no');setTimeout(()=>{db.textContent=`Complete & earn ${t.xp} XP`;db.classList.remove('lh-qsub-no');},1500);return;}if(!prog.completedTopics.includes(t.id)){prog.completedTopics.push(t.id);prog.xp+=t.xp;updateStreak(prog);saveP(prog);}db.textContent=`+${t.xp} XP earned!`;db.disabled=true;db.classList.add('lhp');db.classList.add('xp-earned');setTimeout(()=>renderMain(),1200);};
}
function rSec(s,i){
if(s.type==='text')return`<div class="lh-sec"><div style="font-size:.68rem;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">${esc(s.label||'Concept')}</div><p style="margin:0;font-size:.9rem;line-height:1.8">${esc(s.content)}</p></div>`;
if(s.type==='code')return`<div class="lh-sec"><div style="font-size:.68rem;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">${esc(s.label||((s.lang||'code')+' - try this in your terminal'))}</div><div class="lh-code"><button class="lh-cp">copy</button><code>${esc(s.content)}</code></div></div>`;
if(s.type==='quiz')return`<div class="lh-sec"><div style="font-size:.68rem;font-weight:600;color:var(--accent);text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">Knowledge Check</div><p style="margin:0 0 12px;font-weight:600;font-size:.92rem">${esc(s.q)}</p><div class="lh-qo">${s.opts.map((o,j)=>`<button class="lh-qsel" data-qi="${i}" data-idx="${j}" data-ans="${s.ans}">${String.fromCharCode(65+j)}) ${esc(o)}</button>`).join('')}</div><button class="lh-qsub" data-qi="${i}" data-ans="${s.ans}" disabled>Submit Answer</button></div>`;
if(s.type==='task')return`<div class="lh-sec task"><div style="font-size:.68rem;font-weight:600;color:var(--accent);text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">Hands-on Challenge</div><p style="margin:0;font-size:.9rem;line-height:1.7">${esc(s.content)}</p></div>`;
if(s.type==='tip')return`<div class="lh-sec tip"><div style="font-size:.68rem;font-weight:600;color:#3fb950;text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">Pro Tip</div><p style="margin:0;font-size:.88rem;line-height:1.7">${esc(s.content)}</p></div>`;
if(s.type==='warning')return`<div class="lh-sec warning"><div style="font-size:.68rem;font-weight:600;color:#f85149;text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">Warning</div><p style="margin:0;font-size:.88rem;line-height:1.7">${esc(s.content)}</p></div>`;
return'';
}
renderMain();
}
