// CITADEL library: detection rules, threat intel, hunt playbooks and the incident war room.
// Moved here from the retired AEGIS console. Reference content plus the user's own
// incident, evidence and custody notes, kept in this browser under the same keys as before.
// Copyright (c) 2026 Darknode-Official. All rights reserved.
import { acctKey } from "/js/core/account.js"; // per-account storage key
import { feedAge, feedWarnText } from "/js/core/feed-age.js?v=20261230a";

const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const SIGMA_TEMPLATES = [
  { title: 'Mimikatz LSASS Access', level: 'critical', logsource: 'sysmon', detection: 'EventID: 10, TargetImage: *lsass.exe', mitre: 'T1003.001' },
  { title: 'PowerShell Encoded Command', level: 'high', logsource: 'powershell', detection: 'EventID: 4104, ScriptBlockText contains -enc or -EncodedCommand', mitre: 'T1059.001' },
  { title: 'Suspicious Service Installation', level: 'high', logsource: 'system', detection: 'EventID: 7045, ServiceFileName contains cmd.exe or powershell', mitre: 'T1543.003' },
  { title: 'DCSync Attack', level: 'critical', logsource: 'security', detection: 'EventID: 4662, Properties contains 1131f6aa-9c07-11d1-f79f', mitre: 'T1003.006' },
  { title: 'Kerberoasting', level: 'high', logsource: 'security', detection: 'EventID: 4769, TicketEncryptionType: 0x17, ServiceName not krbtgt', mitre: 'T1558.003' },
  { title: 'PsExec Service', level: 'medium', logsource: 'system', detection: 'EventID: 7045, ServiceName: PSEXESVC', mitre: 'T1569.002' },
  { title: 'Scheduled Task Creation', level: 'medium', logsource: 'security', detection: 'EventID: 4698', mitre: 'T1053.005' },
  { title: 'Registry Run Key Modification', level: 'medium', logsource: 'sysmon', detection: 'EventID: 13, TargetObject contains CurrentVersion\\Run', mitre: 'T1547.001' },
  { title: 'WMI Process Creation', level: 'medium', logsource: 'sysmon', detection: 'EventID: 1, ParentImage: *wmiprvse.exe', mitre: 'T1047' },
  { title: 'Suspicious DLL Load', level: 'medium', logsource: 'sysmon', detection: 'EventID: 7, ImageLoaded from Temp or Downloads', mitre: 'T1574.001' },
  { title: 'Log Clearing', level: 'high', logsource: 'security', detection: 'EventID: 1102', mitre: 'T1070.001' },
  { title: 'RDP Brute Force', level: 'high', logsource: 'security', detection: 'EventID: 4625, LogonType: 10, count > 10 in 5 min', mitre: 'T1110' },
  { title: 'Golden Ticket Usage', level: 'critical', logsource: 'security', detection: 'EventID: 4769, anomalous TGT lifetime > 10 hours', mitre: 'T1558.001' },
  { title: 'Web Shell Detection', level: 'critical', logsource: 'sysmon', detection: 'EventID: 1, ParentImage: *w3wp.exe, Image: *cmd.exe or *powershell.exe', mitre: 'T1505.003' },
  { title: 'LOLBIN Execution', level: 'medium', logsource: 'sysmon', detection: 'EventID: 1, Image: *mshta.exe or *certutil.exe or *regsvr32.exe', mitre: 'T1218' },
  { title: 'SSH Brute Force', level: 'high', logsource: 'auth', detection: 'Failed password in auth.log > 10 from same IP', mitre: 'T1110.001' },
  { title: 'Sudo Privilege Escalation', level: 'high', logsource: 'auth', detection: 'sudo command from unexpected user', mitre: 'T1548.003' },
  { title: 'Cron Persistence', level: 'medium', logsource: 'syslog', detection: 'crontab REPLACE or new file in /etc/cron.d', mitre: 'T1053.003' },
  { title: 'DNS Tunneling', level: 'high', logsource: 'dns', detection: 'TXT queries > 100 chars or high query volume to single domain', mitre: 'T1572' },
  { title: 'Data Exfiltration Large Transfer', level: 'high', logsource: 'proxy', detection: 'Outbound transfer > 100MB to external host', mitre: 'T1048' },
  { title: 'Process Injection', level: 'critical', logsource: 'sysmon', detection: 'EventID: 8 (CreateRemoteThread) or 10 (ProcessAccess to foreign process)', mitre: 'T1055' },
  { title: 'AV/EDR Tampering', level: 'critical', logsource: 'system', detection: 'Security product service stopped or disabled', mitre: 'T1562.001' },
  { title: 'NTDS.dit Access', level: 'critical', logsource: 'sysmon', detection: 'File access to ntds.dit or SYSTEM registry hive', mitre: 'T1003.003' },
  { title: 'AS-REP Roasting', level: 'high', logsource: 'security', detection: 'EventID: 4768, PreAuthType: 0, multiple accounts', mitre: 'T1558.004' },
  { title: 'Ransomware File Encryption', level: 'critical', logsource: 'sysmon', detection: 'EventID: 11, mass file creation with unusual extensions', mitre: 'T1486' },
  { title: 'Shadow Copy Deletion', level: 'critical', logsource: 'sysmon', detection: 'EventID: 1, Image: *vssadmin.exe, CommandLine: *delete shadows*', mitre: 'T1490' },
  { title: 'BloodHound Collection', level: 'high', logsource: 'sysmon', detection: 'EventID: 1, Image: *SharpHound* or CommandLine: *Invoke-BloodHound*', mitre: 'T1087.002' },
  { title: 'Impacket Execution', level: 'critical', logsource: 'security', detection: 'Service creation with random 8-char name or known Impacket patterns', mitre: 'T1569.002' },
  { title: 'Pass-the-Hash', level: 'critical', logsource: 'security', detection: 'EventID: 4624, LogonType: 9, AuthPackage: NTLM', mitre: 'T1550.002' },
  { title: 'Cobalt Strike Beacon', level: 'critical', logsource: 'network', detection: 'Regular interval HTTPS connections with consistent size to single host', mitre: 'T1071.001' },
];

const SNORT_TEMPLATES = [
  { sid: 100001, msg: 'SQL Injection Attempt', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"SQL Injection Attempt"; content:"UNION"; nocase; content:"SELECT"; nocase; distance:0; sid:100001; rev:1;)' },
  { sid: 100002, msg: 'XSS Attempt', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"XSS Attempt"; content:"<script"; nocase; sid:100002; rev:1;)' },
  { sid: 100003, msg: 'Command Injection', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Command Injection Attempt"; content:"|3b|"; content:"cat"; distance:0; sid:100003; rev:1;)' },
  { sid: 100004, msg: 'Path Traversal', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Path Traversal Attempt"; content:"../"; sid:100004; rev:1;)' },
  { sid: 100005, msg: 'Log4Shell JNDI', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"Log4Shell JNDI Injection"; content:"${jndi:"; nocase; sid:100005; rev:1;)' },
  { sid: 100006, msg: 'EternalBlue SMB', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET 445 (msg:"EternalBlue Exploit Attempt"; content:"|ff|SMB"; depth:4; content:"|23 00 00 00 07 00|"; distance:0; sid:100006; rev:1;)' },
  { sid: 100007, msg: 'Shellshock CGI', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"Shellshock Attempt"; content:"() {"; sid:100007; rev:1;)' },
  { sid: 100008, msg: 'DNS Zone Transfer', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET 53 (msg:"DNS Zone Transfer Attempt"; content:"|00 fc|"; offset:14; sid:100008; rev:1;)' },
  { sid: 100009, msg: 'Nmap SYN Scan', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"Nmap SYN Scan Detected"; flags:S; threshold:type threshold, track by_src, count 20, seconds 60; sid:100009; rev:1;)' },
  { sid: 100010, msg: 'SSH Brute Force', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"SSH Brute Force Attempt"; threshold:type threshold, track by_src, count 5, seconds 60; sid:100010; rev:1;)' },
  { sid: 100011, msg: 'ICMP Tunnel Suspected', rule: 'alert icmp $HOME_NET any -> $EXTERNAL_NET any (msg:"ICMP Tunnel Suspected"; dsize:>100; threshold:type threshold, track by_src, count 50, seconds 60; sid:100011; rev:1;)' },
  { sid: 100012, msg: 'Reverse Shell Detected', rule: 'alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Reverse Shell Connection"; content:"/bin/sh"; sid:100012; rev:1;)' },
  { sid: 100013, msg: 'Cobalt Strike Beacon', rule: 'alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"Cobalt Strike Beacon Suspected"; content:"Accept: */*"; content:"Cookie:"; distance:0; threshold:type threshold, track by_src, count 10, seconds 300; sid:100013; rev:1;)' },
  { sid: 100014, msg: 'DNS Tunneling', rule: 'alert udp $HOME_NET any -> any 53 (msg:"DNS Tunneling - Long Query"; content:"|00 10|"; byte_test:1,>,50,0,relative; sid:100014; rev:1;)' },
  { sid: 100015, msg: 'SMB Lateral Movement', rule: 'alert tcp $HOME_NET any -> $HOME_NET 445 (msg:"Internal SMB Admin Share Access"; content:"|ff|SMB"; content:"ADMIN$"; nocase; sid:100015; rev:1;)' },
  { sid: 100016, msg: 'LDAP Enumeration', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET 389 (msg:"LDAP Enumeration - Anonymous Bind"; content:"|30|"; depth:1; content:"|60|"; distance:0; sid:100016; rev:1;)' },
  { sid: 100017, msg: 'ProxyLogon Exploit', rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET 443 (msg:"ProxyLogon SSRF Attempt"; content:"/ecp/"; content:"X-BEResource"; nocase; sid:100017; rev:1;)' },
  { sid: 100018, msg: 'Data Exfiltration', rule: 'alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Large Outbound Transfer - Possible Exfiltration"; threshold:type both, track by_src, count 1, seconds 60; dsize:>50000; sid:100018; rev:1;)' },
  { sid: 100019, msg: 'Ransomware Extension', rule: 'alert tcp $HOME_NET any -> $HOME_NET 445 (msg:"Ransomware File Extension Detected"; content:".encrypted"; sid:100019; rev:1;)' },
  { sid: 100020, msg: 'Kerberoast TGS Request', rule: 'alert tcp $HOME_NET any -> $HOME_NET 88 (msg:"Potential Kerberoasting - Excessive TGS Requests"; threshold:type threshold, track by_src, count 10, seconds 60; sid:100020; rev:1;)' },
];

const IR_PLAYBOOKS = [
  { name: 'Ransomware', severity: 'Critical', steps: ['Isolate affected systems from network immediately','Preserve evidence - do NOT wipe or rebuild yet','Identify ransomware variant from ransom note or encrypted file extensions','Determine scope: which systems, data, and backups are affected','Check if backups are intact and unencrypted','Engage legal counsel and cyber insurance carrier','Report to law enforcement (FBI IC3, CISA)','Begin recovery from clean backups (if available)','Change all credentials domain-wide','Conduct root cause analysis - how did they get in','Implement detection for the initial access vector','Document timeline and lessons learned'] },
  { name: 'Data Breach', severity: 'Critical', steps: ['Confirm the breach - verify scope and data types affected','Preserve all logs and evidence','Engage forensics team for investigation','Determine regulatory notification requirements (GDPR 72hr, HIPAA 60 days, state laws)','Notify legal counsel and cyber insurance','Begin drafting notification to affected individuals','Set up credit monitoring for affected persons','Issue public statement if required','Remediate the vulnerability that led to the breach','Review and update data handling procedures','File required regulatory notifications','Conduct post-incident review'] },
  { name: 'Phishing Compromise', severity: 'High', steps: ['Identify all recipients of the phishing email','Determine who clicked/opened - check email gateway and proxy logs','Reset passwords for compromised accounts immediately','Enable MFA if not already active','Scan endpoints of affected users for malware','Check for email forwarding rules set by attacker','Review login history for compromised accounts','Block sender domain/IP at email gateway','Search for similar phishing emails in quarantine','Send security awareness reminder to organization','Update phishing detection rules','Document IOCs and share with threat intel'] },
  { name: 'DDoS Attack', severity: 'High', steps: ['Confirm DDoS vs legitimate traffic spike','Engage DDoS mitigation provider (Cloudflare, Akamai, AWS Shield)','Enable rate limiting and geo-blocking if applicable','Identify attack type (volumetric, protocol, application layer)','Work with ISP for upstream filtering','Document attack patterns for post-incident analysis','Monitor for secondary attacks during the DDoS (distraction technique)','Restore normal operations once attack subsides','Review and improve DDoS resilience','Update incident response runbook'] },
  { name: 'Insider Threat', severity: 'High', steps: ['Preserve all evidence before confronting the insider','Review access logs, file access, email, and USB activity','Determine what data was accessed or exfiltrated','Coordinate with HR and legal before taking action','Disable the insider access immediately when ready','Image their workstation and mobile devices','Review their access to all systems and revoke','Check for backdoors or additional accounts created','Assess damage and data exposure','Report to law enforcement if criminal activity suspected','Implement enhanced monitoring for similar behavior','Review access controls and principle of least privilege'] },
  { name: 'Unauthorized Access', severity: 'High', steps: ['Identify the compromised account or system','Determine how access was gained (stolen creds, exploit, misconfiguration)','Reset compromised credentials','Review all actions taken by the unauthorized party','Check for persistence mechanisms (backdoors, new accounts, SSH keys)','Remove any attacker-installed tools or malware','Patch or remediate the initial access vector','Review and restrict access controls','Enable enhanced logging on affected systems','Monitor for re-compromise','Update detection rules','Document incident timeline'] },
  { name: 'Malware Infection', severity: 'Medium', steps: ['Isolate infected system from network','Identify malware variant using AV/EDR alerts','Determine infection vector (email, web, USB, lateral)','Check for lateral spread to other systems','Collect malware sample for analysis','Remove malware and clean affected systems','Reset credentials used on infected system','Scan all systems with updated signatures','Block IOCs (hashes, domains, IPs) at perimeter','Review and update endpoint protection','Submit sample to AV vendors','Document and close incident'] },
  { name: 'Web Application Attack', severity: 'Medium', steps: ['Identify attack type (SQLi, XSS, RCE, etc.) from WAF/application logs','Block attacker IP at WAF/firewall','Assess if attack was successful - check for data access or code execution','Preserve web server logs as evidence','If compromised: take application offline, preserve evidence','Patch the vulnerability immediately','Review application for similar vulnerabilities','Deploy WAF rules to prevent similar attacks','Reset any compromised credentials or sessions','Conduct security code review','Perform penetration test after remediation','Update secure coding guidelines'] },
  { name: 'Cloud Account Compromise', severity: 'Critical', steps: ['Identify compromised cloud credentials/tokens','Revoke all active sessions and rotate credentials','Review CloudTrail/Activity Logs for unauthorized actions','Check for new IAM users, roles, or policies created','Review resource creation (EC2, Lambda, S3 buckets)','Check for data access or exfiltration from storage','Remove any attacker-created resources','Review and restrict IAM policies (least privilege)','Enable MFA on all cloud accounts','Review security group and network ACL changes','Set up billing alerts for unusual spending','Enable GuardDuty/Security Hub/Defender'] },
  { name: 'Supply Chain Compromise', severity: 'Critical', steps: ['Identify the compromised software/vendor/component','Determine which systems have the affected component installed','Isolate affected systems if active compromise is suspected','Contact the vendor for remediation guidance','Review network logs for C2 communications from affected systems','Check for signs of post-compromise activity','Remove or downgrade the compromised component','Scan affected systems for backdoors or implants','Review software update mechanisms and integrity checks','Implement software composition analysis (SCA)','Review vendor security assessment process','Report to CISA/relevant authorities'] },
];

const APT_DB = [
  { name: 'APT28', aliases: ['Fancy Bear','Sofacy','Sednit','Strontium'], nation: 'Russia', unit: 'GRU Unit 26165', sectors: ['Government','Military','Media','Defense'], techniques: ['T1566','T1190','T1059.001','T1003','T1550.002','T1048'], tools: ['X-Agent','X-Tunnel','Sofacy','Zebrocy','LoJax'], campaigns: ['DNC Hack (2016)','Olympic Destroyer (2018)','Bundestag (2015)'] },
  { name: 'APT29', aliases: ['Cozy Bear','The Dukes','Nobelium','Midnight Blizzard'], nation: 'Russia', unit: 'SVR', sectors: ['Government','Think Tanks','Healthcare','Technology'], techniques: ['T1195.002','T1059.001','T1053.005','T1550.003','T1567.002'], tools: ['Cobalt Strike','WellMess','EnvyScout','BoomBox','SUNBURST'], campaigns: ['SolarWinds SUNBURST (2020)','DNC (2015)','COVID-19 Vaccine (2020)'] },
  { name: 'Lazarus Group', aliases: ['Hidden Cobra','Guardians of Peace','Zinc'], nation: 'North Korea', unit: 'RGB', sectors: ['Financial','Cryptocurrency','Defense','Media'], techniques: ['T1566.001','T1059','T1543.003','T1003','T1048'], tools: ['FALLCHILL','Bankshot','AppleJeus','DTrack','BLINDINGCAN'], campaigns: ['Sony Pictures (2014)','Bangladesh Bank SWIFT ($81M, 2016)','WannaCry (2017)','Ronin Bridge ($620M, 2022)'] },
  { name: 'APT1', aliases: ['Comment Crew','PLA Unit 61398'], nation: 'China', unit: 'PLA 2nd Bureau', sectors: ['Technology','Aerospace','Energy','Manufacturing'], techniques: ['T1566.001','T1059','T1003','T1074','T1048'], tools: ['WEBC2','BISCUIT','CALENDAR'], campaigns: ['Operation Shady RAT','141+ organizations breached over 7 years'] },
  { name: 'Volt Typhoon', aliases: ['Bronze Silhouette','Vanguard Panda'], nation: 'China', unit: 'MSS', sectors: ['Critical Infrastructure','Telecom','Government','Energy'], techniques: ['T1190','T1059.001','T1218','T1003','T1021.006'], tools: ['Living-off-the-land only (LOLBins)','certutil','netsh','wmic','ntdsutil'], campaigns: ['US critical infrastructure pre-positioning (2023-2024)','Guam telecom (2023)'] },
  { name: 'Salt Typhoon', aliases: ['GhostEmperor','FamousSparrow'], nation: 'China', unit: 'MSS', sectors: ['Telecom','ISP'], techniques: ['T1190','T1059','T1003','T1021'], tools: ['Demodex rootkit','custom implants'], campaigns: ['US telecom providers (AT&T, Verizon, T-Mobile — 2024)'] },
  { name: 'Sandworm', aliases: ['Voodoo Bear','IRIDIUM','Seashell Blizzard'], nation: 'Russia', unit: 'GRU Unit 74455', sectors: ['Energy','Government','Media','Elections'], techniques: ['T1190','T1059','T1485','T1489','T1561'], tools: ['NotPetya','Industroyer','BlackEnergy','Olympic Destroyer','CaddyWiper'], campaigns: ['Ukraine power grid (2015, 2016)','NotPetya ($10B damage, 2017)','Viasat (2022)'] },
  { name: 'Turla', aliases: ['Snake','Venomous Bear','Waterbug','Krypton'], nation: 'Russia', unit: 'FSB', sectors: ['Government','Military','Diplomatic','Research'], techniques: ['T1195','T1059','T1573','T1090.003'], tools: ['Snake','Carbon','ComRAT','Kazuar','LightNeuron'], campaigns: ['Operation Turla (30+ countries, 15+ years)','Agent.BTZ (Pentagon, 2008)'] },
  { name: 'Kimsuky', aliases: ['Velvet Chollima','Black Banshee','Thallium'], nation: 'North Korea', unit: 'RGB', sectors: ['Think Tanks','Government','Nuclear','Academic'], techniques: ['T1566','T1059','T1003','T1071'], tools: ['BabyShark','AppleSeed','GoldDragon','FlowerPower'], campaigns: ['Korean nuclear/foreign policy targeting','Academic credential theft'] },
  { name: 'Charming Kitten', aliases: ['APT35','Phosphorus','Mint Sandstorm'], nation: 'Iran', unit: 'IRGC', sectors: ['Government','Media','Academic','Activists'], techniques: ['T1566','T1059','T1003','T1071'], tools: ['HYPERSCRAPE','PowerStar','CharmPower'], campaigns: ['US election interference attempts','Middle East journalist targeting'] },
  { name: 'OilRig', aliases: ['APT34','Helix Kitten','Hazel Sandstorm'], nation: 'Iran', unit: 'MOIS', sectors: ['Energy','Government','Financial','Telecom'], techniques: ['T1566','T1059','T1003','T1071','T1048'], tools: ['Helminth','RDAT','SideTwist','Karkoff'], campaigns: ['Middle East government targeting','DNS hijacking campaigns'] },
  { name: 'MuddyWater', aliases: ['Mercury','Mango Sandstorm','Static Kitten'], nation: 'Iran', unit: 'MOIS', sectors: ['Government','Telecom','Oil & Gas','Defense'], techniques: ['T1566','T1059.001','T1219','T1071'], tools: ['PowGoop','PhonyC2','MuddyC2Go','POWERSTAT'], campaigns: ['Middle East/South Asia targeting','Turkey government compromise'] },
  { name: 'Scattered Spider', aliases: ['0ktapus','Starfraud','UNC3944'], nation: 'USA/UK', unit: 'Cybercrime collective', sectors: ['Telecom','Hospitality','Technology','Finance'], techniques: ['T1566','T1078','T1556','T1098'], tools: ['Social engineering','SIM swap','MFA fatigue','Okta abuse'], campaigns: ['MGM Resorts ($100M impact, 2023)','Caesars ($15M ransom paid, 2023)','Twilio/Okta (2022)'] },
  { name: 'LockBit', aliases: ['LockBit 3.0','LockBit Black'], nation: 'Russia', unit: 'Ransomware-as-a-Service', sectors: ['Healthcare','Education','Government','Manufacturing'], techniques: ['T1190','T1059','T1486','T1567'], tools: ['LockBit ransomware','StealBit','Cobalt Strike','Mimikatz'], campaigns: ['Boeing data leak (2023)','ICBC (2023)','Royal Mail (2023)','Biggest ransomware gang globally'] },
  { name: 'BlackCat/ALPHV', aliases: ['ALPHV','Noberus'], nation: 'Russia', unit: 'Ransomware-as-a-Service', sectors: ['Healthcare','Technology','Government','Finance'], techniques: ['T1190','T1059','T1486','T1567'], tools: ['BlackCat ransomware (Rust-based)','ExMatter','Eamfo'], campaigns: ['Change Healthcare ($22M ransom, 2024)','MGM (2023)','Reddit (2023)'] },
  { name: 'Cl0p', aliases: ['TA505','FIN11'], nation: 'Russia/Ukraine', unit: 'Cybercrime', sectors: ['Any (mass exploitation)'], techniques: ['T1190','T1005','T1567','T1486'], tools: ['Cl0p ransomware','TrueBot','FlawedAmmyy'], campaigns: ['MOVEit mass exploitation (2,700+ orgs, 2023)','GoAnywhere MFT (2023)','Accellion FTA (2021)'] },
  { name: 'Conti', aliases: ['Wizard Spider','Gold Ulrick'], nation: 'Russia', unit: 'Cybercrime syndicate', sectors: ['Healthcare','Government','Critical Infrastructure'], techniques: ['T1566','T1059','T1486','T1003','T1021'], tools: ['Conti ransomware','TrickBot','BazarLoader','Cobalt Strike'], campaigns: ['Ireland HSE ($600M recovery, 2021)','Costa Rica government (2022)','Leaked internal chats (2022)'] },
  { name: 'REvil', aliases: ['Sodinokibi','Gold Southfield'], nation: 'Russia', unit: 'Ransomware-as-a-Service', sectors: ['Technology','Manufacturing','Legal','MSP'], techniques: ['T1190','T1195.002','T1486','T1567'], tools: ['REvil ransomware','QakBot'], campaigns: ['Kaseya VSA supply chain ($70M demand, 2021)','JBS Foods ($11M paid, 2021)','Travelex (2020)'] },
  { name: 'DarkSide', aliases: ['Carbon Spider'], nation: 'Russia', unit: 'Cybercrime', sectors: ['Energy','Critical Infrastructure'], techniques: ['T1190','T1059','T1486','T1567'], tools: ['DarkSide ransomware','Cobalt Strike'], campaigns: ['Colonial Pipeline ($4.4M ransom, 2021)','Toshiba (2021)'] },
  { name: 'Gamaredon', aliases: ['Primitive Bear','Actinium','Aqua Blizzard'], nation: 'Russia', unit: 'FSB (Crimea)', sectors: ['Ukrainian Government','Military','NGOs'], techniques: ['T1566','T1059','T1071','T1547'], tools: ['Pteranodon','Giddome','EvilGnome'], campaigns: ['Ongoing Ukraine targeting since 2013','Thousands of attacks per year'] },
  { name: 'SideWinder', aliases: ['Rattlesnake','T-APT-04'], nation: 'India', unit: 'Unknown', sectors: ['Military','Government','Diplomatic (Pakistan/China/Nepal)'], techniques: ['T1566','T1203','T1059','T1071'], tools: ['WarHawk','SideWinder RAT','custom .NET implants'], campaigns: ['Pakistan military targeting','Chinese diplomatic targeting'] },
  { name: 'Ocean Lotus', aliases: ['APT32','SeaLotus','Canvas Cyclone'], nation: 'Vietnam', unit: 'MPS/Ministry of Public Security', sectors: ['Government','Media','Dissidents','Manufacturing'], techniques: ['T1566','T1059','T1071','T1055'], tools: ['METALJACK','Ratsnif','Kerrdown','Denis backdoor'], campaigns: ['Southeast Asia targeting','Foreign government espionage','Automotive industry'] },
  { name: 'FIN7', aliases: ['Carbanak','Navigator Group'], nation: 'Russia', unit: 'Cybercrime', sectors: ['Retail','Hospitality','Restaurant','Financial'], techniques: ['T1566','T1059','T1005','T1567'], tools: ['Carbanak','Lizar/Tirion','PowerSploit','Cobalt Strike'], campaigns: ['$1B+ stolen from banks globally','US restaurant/retail PoS breaches'] },
  { name: 'Evil Corp', aliases: ['Indrik Spider','Dridex Gang'], nation: 'Russia', unit: 'Cybercrime (sanctioned)', sectors: ['Financial','Government','Technology'], techniques: ['T1566','T1059','T1486','T1003'], tools: ['Dridex','WastedLocker','Hades','PhoenixLocker','Macaw Locker'], campaigns: ['$100M+ stolen via banking trojans','Multiple ransomware rebrandings to evade sanctions'] },
  { name: 'Winnti', aliases: ['APT41','Barium','Wicked Panda'], nation: 'China', unit: 'MSS contractor', sectors: ['Gaming','Technology','Healthcare','Telecom'], techniques: ['T1195.002','T1059','T1003','T1071'], tools: ['ShadowPad','PlugX','Winnti backdoor','CROSSWALK'], campaigns: ['Gaming industry supply chain attacks','ShadowPad supply chain (CCleaner)','US indictments (2020)'] },
  { name: 'Hafnium', aliases: ['Silk Typhoon'], nation: 'China', unit: 'MSS', sectors: ['Think Tanks','Government','Defense','Legal','Healthcare'], techniques: ['T1190','T1059','T1003','T1505.003'], tools: ['China Chopper','ASPXSPY','Covenant','Nishang'], campaigns: ['Microsoft Exchange mass exploitation (2021)','30,000+ organizations compromised'] },
];

const LIVE_FEEDS = [
  { file: 'cisa-kev-index.json', name: 'CISA Known Exploited Vulns', type: 'JSON Feed', categories: ['CVE'] },
  { file: 'epss-top.json', name: 'FIRST EPSS (top scores)', type: 'CSV Feed', categories: ['CVE'] },
  { file: 'malicious-ips.json', name: 'FireHOL + IPSUM', type: 'Blocklist', categories: ['IP'] },
];
let _feedStatus = null;
function loadFeedStatus() {
  if (_feedStatus) return _feedStatus;
  _feedStatus = Promise.all(LIVE_FEEDS.map(function (f) {
    return fetch('/data/feeds/' + f.file, { cache: 'no-cache' }).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); }).then(function (d) {
      var rows = Array.isArray(d.data) ? d.data : [];
      var t = Date.parse(d.updated || '');
      return Object.assign({}, f, { count: parseInt(d.count, 10) || rows.length, updated: isNaN(t) ? null : t, stale: feedAge(d.updated).old, rows: rows });
    }).catch(function (e) { return Object.assign({}, f, { error: String(e.message || e), count: 0, rows: [] }); });
  }));
  _feedStatus.catch(function () { _feedStatus = null; });
  return _feedStatus;
}
function feedTime(t) { return t ? new Date(t).toISOString().slice(0, 16).replace('T', ' ') + ' UTC' : 'unknown'; }

const HUNT_HYPOTHESES = [
  { id: 'HH-001', name: 'Compromised Service Account', hypothesis: 'An attacker has compromised a service account and is using it for lateral movement during off-hours.', datasources: ['Windows Security Event Logs','Active Directory Logs','Network Flow Data'], queries: ['EventCode=4624 AND LogonType=3 AND Account_Name="svc_*" AND (hour>=20 OR hour<=6)','index=dns query_type=TXT src_ip IN (service_account_ips)'], indicators: ['Service account login outside business hours','Service account authenticating from new endpoints','Unusual network connections from service account hosts'], mitre: ['T1078.002','T1021.002','T1550.002'], status: 'Open' },
  { id: 'HH-002', name: 'Living off the Land (LOL)', hypothesis: 'An APT actor is using legitimate Windows binaries (LOLBins) to execute malicious actions and evade detection.', datasources: ['Sysmon Process Creation','PowerShell Script Block Logging','Command Line Auditing'], queries: ['EventCode=1 AND (Image="*certutil*" OR Image="*mshta*" OR Image="*regsvr32*" OR Image="*rundll32*") AND CommandLine="*http*"','EventCode=4104 AND ScriptBlockText="*DownloadString*"'], indicators: ['certutil downloading files from internet','mshta executing remote HTA','regsvr32 loading remote scriptlet','bitsadmin downloading to temp directory'], mitre: ['T1218','T1059.001','T1197'], status: 'Open' },
  { id: 'HH-003', name: 'DNS-Based Data Exfiltration', hypothesis: 'Sensitive data is being exfiltrated via DNS queries to an attacker-controlled domain.', datasources: ['DNS Query Logs','Network Flow Data','Proxy Logs'], queries: ['index=dns | eval qlen=len(query) | where qlen>50 | stats count avg(qlen) by src_ip query_type','index=dns | stats dc(query) as unique_queries sum(answer_count) by src_ip | where unique_queries>1000'], indicators: ['DNS queries with high entropy subdomains','Unusual volume of TXT record queries','DNS queries to recently registered domains','Large number of unique subdomains per domain'], mitre: ['T1048.003','T1572'], status: 'Open' },
  { id: 'HH-004', name: 'Credential Harvesting Campaign', hypothesis: 'An attacker is conducting a credential harvesting campaign using LSASS dumping, Kerberoasting, or DCSync.', datasources: ['Sysmon Event Logs','Windows Security Logs','EDR Telemetry'], queries: ['EventCode=10 AND TargetImage="*lsass.exe" AND NOT SourceImage IN ("csrss.exe","lsass.exe","MsMpEng.exe")','EventCode=4769 AND Ticket_Encryption_Type=0x17 | stats count by Account_Name | where count>5'], indicators: ['Non-standard process accessing LSASS','Spike in TGS requests with RC4 encryption','4662 events with Replicating Directory Changes','procdump or comsvcs.dll MiniDump of lsass'], mitre: ['T1003.001','T1558.003','T1003.006'], status: 'Open' },
  { id: 'HH-005', name: 'Persistence via Scheduled Tasks', hypothesis: 'An attacker has established persistence using scheduled tasks or cron jobs that execute on a recurring basis.', datasources: ['Windows Task Scheduler Logs','Sysmon','cron logs'], queries: ['EventCode=4698 AND NOT SubjectUserName IN (known_admin_accounts)','EventCode=1 AND ParentImage="*schtasks.exe" AND (CommandLine="*powershell*" OR CommandLine="*cmd*" OR CommandLine="*wscript*")'], indicators: ['Scheduled tasks created by non-admin users','Tasks executing scripts from temp or user directories','Tasks running at unusual intervals (every 1 minute)','Tasks with obfuscated or encoded commands'], mitre: ['T1053.005','T1053.003'], status: 'Open' },
  { id: 'HH-006', name: 'Cloud Resource Hijacking', hypothesis: 'Compromised cloud credentials are being used to spin up cryptocurrency mining instances.', datasources: ['CloudTrail/Activity Logs','Billing Data','VPC Flow Logs'], queries: ['eventName=RunInstances AND NOT sourceIPAddress IN (corporate_ips)','eventName=CreateAccessKey AND NOT sourceIPAddress IN (corporate_ips)'], indicators: ['EC2 instances launched in unusual regions','GPU instances (p3/p4) launched','Sudden billing spike','API calls from foreign IP addresses','New access keys created for existing users'], mitre: ['T1578','T1496'], status: 'Open' },
];

const HUNT_PLAYBOOKS = [
  { name: 'C2 Beacon Detection', steps: ['Export proxy/firewall logs for last 7 days','Run frequency analysis on outbound connections (interval, jitter)','Identify connections with consistent beacon interval (30-90 seconds)','Cross-reference destination IPs/domains against threat intel','Analyze JA3/JA4 fingerprints for known C2 profiles','Check for domain fronting or CDN abuse patterns','Investigate any confirmed beacons on endpoint via EDR'] },
  { name: 'Lateral Movement Detection', steps: ['Pull all logon events (4624) with LogonType 3, 9, 10 for last 30 days','Build authentication graph: source IP -> destination host','Identify new edges (first-time connections between hosts)','Focus on admin-level authentications to non-standard hosts','Check for Pass-the-Hash patterns (LogonType 9, NTLM)','Correlate with Sysmon EID 1 for remote execution tools','Review SMB access to ADMIN$ and C$ shares (5140, 5145)'] },
  { name: 'Data Staging and Exfiltration', steps: ['Identify large file creation events in temp/staging directories','Search for archive creation (7z, zip, rar) by unusual processes','Monitor outbound data volume per host over last 14 days','Flag hosts with outbound transfers > 100MB to single destination','Check for uploads to cloud storage services (S3, GDrive, Mega)','Review DNS query patterns for tunneling indicators','Correlate staging activity with subsequent network transfers'] },
  { name: 'Privilege Escalation Hunt', steps: ['Audit all accounts with admin group membership changes (4728, 4732, 4756)','Review scheduled task creation by non-admin users (4698)','Check for new service installations with suspicious binaries (7045)','Look for UAC bypass attempts (fodhelper, eventvwr, sdclt)','Hunt for token manipulation or impersonation events','Review sudo/su usage on Linux systems','Check for SUID binary abuse on Linux hosts'] },
];

const WARROOM_TEMPLATES = {
  executive_brief: 'EXECUTIVE INCIDENT BRIEFING\n========================\nIncident ID: [INC-XXXX]\nDate/Time: [DATE TIME UTC]\nSeverity: [P1/P2/P3/P4]\nStatus: [INVESTIGATING | CONTAINED | ERADICATED | RECOVERED]\n\nSITUATION SUMMARY\n-----------------\n[Brief description of what happened, when it was detected, and current status.]\n\nIMPACT ASSESSMENT\n-----------------\nSystems Affected: [NUMBER]\nData at Risk: [DESCRIPTION]\nBusiness Impact: [LOW/MEDIUM/HIGH/CRITICAL]\nCustomer Impact: [YES/NO - DESCRIPTION]\n\nCURRENT ACTIONS\n-----------------\n1. [Action taken]\n2. [Action taken]\n3. [Action in progress]\n\nNEXT STEPS\n-----------------\n1. [Planned action with ETA]\n2. [Planned action with ETA]\n\nESCALATION\n-----------------\nIncident Commander: [NAME]\nTechnical Lead: [NAME]\nNext Briefing: [TIME]',
  technical_report: 'TECHNICAL INCIDENT REPORT\n========================\nIncident ID: [INC-XXXX]\nDate: [DATE]\nClassification: [CLASSIFICATION LEVEL]\n\n1. INCIDENT OVERVIEW\n   - Detection Time: [TIME UTC]\n   - Detection Method: [HOW WAS IT DETECTED]\n   - Initial Indicator: [WHAT TRIGGERED THE ALERT]\n\n2. TECHNICAL ANALYSIS\n   - Attack Vector: [INITIAL ACCESS METHOD]\n   - Vulnerability Exploited: [CVE OR DESCRIPTION]\n   - Malware/Tools Used: [LIST]\n   - MITRE ATT&CK Techniques: [LIST]\n\n3. SCOPE OF COMPROMISE\n   - Systems Compromised: [LIST WITH IPs]\n   - Accounts Compromised: [LIST]\n   - Data Accessed/Exfiltrated: [DESCRIPTION]\n   - Persistence Mechanisms: [LIST]\n\n4. INDICATORS OF COMPROMISE\n   - IP Addresses: [LIST]\n   - Domains: [LIST]\n   - File Hashes: [LIST]\n   - Other: [LIST]\n\n5. CONTAINMENT ACTIONS\n   [LIST OF ACTIONS TAKEN]\n\n6. ERADICATION STEPS\n   [LIST OF STEPS]\n\n7. RECOVERY PLAN\n   [LIST OF RECOVERY STEPS]\n\n8. LESSONS LEARNED\n   [RECOMMENDATIONS]',
  legal_notification: 'LEGAL/REGULATORY BREACH NOTIFICATION\n====================================\nTO: [REGULATORY BODY / DPA]\nFROM: [ORGANIZATION NAME]\nDATE: [DATE]\nREF: Data Breach Notification pursuant to [GDPR Art. 33 / HIPAA / State Law]\n\n1. NATURE OF THE BREACH\n   [Description of the personal data breach]\n\n2. CATEGORIES OF DATA AFFECTED\n   [ ] Names\n   [ ] Email addresses\n   [ ] Physical addresses\n   [ ] Phone numbers\n   [ ] Financial data (credit cards, bank accounts)\n   [ ] Social Security / National ID numbers\n   [ ] Health information (PHI)\n   [ ] Login credentials\n   [ ] Other: [SPECIFY]\n\n3. APPROXIMATE NUMBER OF INDIVIDUALS AFFECTED\n   [NUMBER]\n\n4. DATE OF DISCOVERY\n   [DATE/TIME]\n\n5. ESTIMATED DATE OF BREACH\n   [DATE/TIME or RANGE]\n\n6. MEASURES TAKEN\n   [List of measures taken to address and mitigate]\n\n7. DATA PROTECTION OFFICER CONTACT\n   Name: [NAME]\n   Email: [EMAIL]\n   Phone: [PHONE]',
  containment_checklist: 'CONTAINMENT ACTION CHECKLIST\n============================\n\nIMMEDIATE (0-1 HOUR)\n[ ] Isolate affected systems from network\n[ ] Block attacker IPs at firewall/WAF\n[ ] Disable compromised accounts\n[ ] Revoke compromised API keys/tokens\n[ ] Enable enhanced logging on affected systems\n[ ] Preserve volatile evidence (memory dumps)\n[ ] Activate incident response team\n[ ] Notify incident commander\n\nSHORT-TERM (1-4 HOURS)\n[ ] Reset passwords for compromised accounts\n[ ] Review and block malicious domains at DNS\n[ ] Deploy emergency detection signatures\n[ ] Scan for lateral movement indicators\n[ ] Preserve forensic images of affected systems\n[ ] Check backup integrity\n[ ] Notify legal counsel\n[ ] Notify cyber insurance carrier\n\nMEDIUM-TERM (4-24 HOURS)\n[ ] Complete scope assessment\n[ ] Remove persistence mechanisms\n[ ] Patch exploited vulnerabilities\n[ ] Rotate all potentially compromised credentials\n[ ] Review and update firewall rules\n[ ] Conduct enterprise-wide IOC sweep\n[ ] Begin recovery from clean backups\n[ ] Prepare stakeholder communications',
};

const EVIDENCE_TYPES = [
  { type: 'Disk Image', format: 'E01/DD/VMDK', tool: 'FTK Imager, dd, ewfacquire', notes: 'Full forensic image with hash verification' },
  { type: 'Memory Dump', format: 'DMP/RAW/LIME', tool: 'WinPMEM, LiME, Magnet RAM Capture', notes: 'Volatile data - capture before shutdown' },
  { type: 'Network Capture', format: 'PCAP/PCAPNG', tool: 'Wireshark, tcpdump, NetworkMiner', notes: 'Full packet capture of incident traffic' },
  { type: 'Log Files', format: 'EVTX/LOG/JSON', tool: 'Event Viewer, wevtutil, rsyslog', notes: 'Security, System, Sysmon, Application logs' },
  { type: 'Malware Sample', format: 'ZIP (password protected)', tool: 'Sandbox, IDA Pro, Ghidra', notes: 'Password: "infected" - do not execute on production' },
  { type: 'Registry Hive', format: 'REG/SAM/SYSTEM', tool: 'Registry Explorer, RegRipper', notes: 'SAM, SYSTEM, SOFTWARE, NTUSER.DAT, UsrClass.dat' },
  { type: 'Browser Artifacts', format: 'DB/JSON/LNKK', tool: 'BrowsingHistoryView, Hindsight', notes: 'History, downloads, cache, cookies, sessions' },
  { type: 'Timeline', format: 'CSV/XLSX/JSON', tool: 'Plaso, KAPE, Autopsy', notes: 'Unified timeline from all evidence sources' },
];

const SIEM_QUERIES = [
  {name: 'Brute Force Login', category: 'Authentication', splunk: 'index=security sourcetype=WinEventLog:Security EventCode=4625 | stats count by Account_Name src_ip | where count > 5 | sort -count', elk: 'event.code: "4625" | stats count by user.name, source.ip | where count > 5'},
  {name: 'Successful Login After Multiple Failures', category: 'Authentication', splunk: 'index=security EventCode=4625 OR EventCode=4624 | transaction src_ip maxspan=10m | where eventcount>5 AND EventCode=4624', elk: '(event.code: "4625" OR event.code: "4624") | transaction source.ip'},
  {name: 'Impossible Travel', category: 'Authentication', splunk: 'index=security EventCode=4624 | iplocation src_ip | stats earliest(_time) as first latest(_time) as last values(Country) as countries by Account_Name | where mvcount(countries)>1', elk: 'event.code: "4624" | geoip source.ip | stats earliest, latest, countries by user.name'},
  {name: 'PowerShell Encoded Command', category: 'Execution', splunk: 'index=sysmon EventCode=1 Image="*powershell*" CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*" | table _time ComputerName User CommandLine', elk: 'process.name: "powershell.exe" AND process.command_line: (*-enc* OR *-EncodedCommand*)'},
  {name: 'Suspicious Process Creation', category: 'Execution', splunk: 'index=sysmon EventCode=1 (Image="*cmd.exe" OR Image="*powershell*" OR Image="*wscript*" OR Image="*cscript*" OR Image="*mshta*") ParentImage="*winword*" OR ParentImage="*excel*" OR ParentImage="*outlook*" | table _time ParentImage Image CommandLine User', elk: 'event.code: "1" AND process.parent.name: (winword.exe OR excel.exe OR outlook.exe) AND process.name: (cmd.exe OR powershell.exe)'},
  {name: 'LSASS Memory Access', category: 'Credential Access', splunk: 'index=sysmon EventCode=10 TargetImage="*lsass.exe" NOT SourceImage="*csrss.exe" NOT SourceImage="*lsass.exe" | table _time SourceImage TargetImage GrantedAccess', elk: 'event.code: "10" AND process.target.name: "lsass.exe" AND NOT process.name: (csrss.exe OR lsass.exe)'},
  {name: 'New Service Installed', category: 'Persistence', splunk: 'index=security EventCode=7045 | table _time Service_Name Service_File_Name Service_Type Service_Start_Type Account_Name', elk: 'event.code: "7045" | table timestamp, winlog.event_data.ServiceName, winlog.event_data.ImagePath'},
  {name: 'Scheduled Task Created', category: 'Persistence', splunk: 'index=security EventCode=4698 | table _time SubjectUserName TaskName TaskContent', elk: 'event.code: "4698"'},
  {name: 'Registry Run Key Modified', category: 'Persistence', splunk: 'index=sysmon EventCode=13 TargetObject="*CurrentVersion\\\\Run*" | table _time Image TargetObject Details', elk: 'event.code: "13" AND registry.path: *CurrentVersion\\\\Run*'},
  {name: 'WMI Event Subscription', category: 'Persistence', splunk: 'index=sysmon EventCode=19 OR EventCode=20 OR EventCode=21 | table _time EventCode Operation User', elk: 'event.code: ("19" OR "20" OR "21")'},
  {name: 'PsExec Remote Execution', category: 'Lateral Movement', splunk: 'index=sysmon EventCode=1 Image="*PSEXESVC*" OR Image="*psexec*" | table _time ComputerName User Image CommandLine', elk: 'process.name: (PSEXESVC.exe OR psexec.exe)'},
  {name: 'RDP Lateral Movement', category: 'Lateral Movement', splunk: 'index=security EventCode=4624 Logon_Type=10 | stats count by src_ip Account_Name dest | where count>1 | sort -count', elk: 'event.code: "4624" AND winlog.event_data.LogonType: "10"'},
  {name: 'WinRM Remote Shell', category: 'Lateral Movement', splunk: 'index=security EventCode=4624 Logon_Type=3 AuthenticationPackageName="Negotiate" | search dest_port=5985 OR dest_port=5986', elk: 'event.code: "4624" AND destination.port: (5985 OR 5986)'},
  {name: 'Large Outbound Data Transfer', category: 'Exfiltration', splunk: 'index=proxy | stats sum(bytes_out) as total by src_ip dest_ip | where total>104857600 | eval MB=round(total/1048576,2) | sort -MB', elk: 'network.bytes > 104857600 | stats sum by source.ip, destination.ip'},
  {name: 'DNS Tunneling Detection', category: 'Exfiltration', splunk: 'index=dns | eval querylen=len(query) | where querylen>50 | stats count avg(querylen) as avg_len by query_type src_ip | where count>100 AND avg_len>40', elk: 'dns.question.name: * | eval length(dns.question.name) > 50 | stats count by source.ip'},
  {name: 'Cloud Storage Upload', category: 'Exfiltration', splunk: 'index=proxy (dest="*.s3.amazonaws.com" OR dest="*.blob.core.windows.net" OR dest="*.storage.googleapis.com") method=PUT | stats count sum(bytes_out) as total by src_ip dest', elk: 'destination.domain: (*.s3.amazonaws.com OR *.blob.core.windows.net) AND http.request.method: "PUT"'},
  {name: 'Ransomware File Extension Change', category: 'Impact', splunk: 'index=sysmon EventCode=11 | regex TargetFilename="\\.(encrypted|locked|crypt|enc|cry|lock|dharma|cerber|locky|wannacry)$" | stats count by ComputerName | where count>10', elk: 'event.code: "11" AND file.extension: (encrypted OR locked OR crypt OR enc)'},
  {name: 'Shadow Copy Deletion', category: 'Impact', splunk: 'index=sysmon EventCode=1 CommandLine="*vssadmin*delete*shadows*" OR CommandLine="*wmic*shadowcopy*delete*" | table _time ComputerName User CommandLine', elk: 'process.command_line: (*vssadmin*delete*shadows* OR *wmic*shadowcopy*delete*)'},
  {name: 'Kerberoasting TGS Request', category: 'Credential Access', splunk: 'index=security EventCode=4769 Ticket_Encryption_Type=0x17 Service_Name!="krbtgt" | stats count by Account_Name Service_Name Client_Address | where count>3', elk: 'event.code: "4769" AND winlog.event_data.TicketEncryptionType: "0x17"'},
  {name: 'DCSync Attack', category: 'Credential Access', splunk: 'index=security EventCode=4662 AccessMask=0x100 Properties="*Replicating Directory Changes*" | table _time SubjectUserName ObjectName', elk: 'event.code: "4662" AND winlog.event_data.AccessMask: "0x100" AND winlog.event_data.Properties: *Replicating*'},
  {name: 'Golden Ticket Usage', category: 'Credential Access', splunk: 'index=security EventCode=4769 | where Ticket_Options="0x40810000" AND Service_Name="krbtgt" | table _time Account_Name Client_Address', elk: 'event.code: "4769" AND winlog.event_data.TicketOptions: "0x40810000"'},
  {name: 'Process Injection (CreateRemoteThread)', category: 'Defense Evasion', splunk: 'index=sysmon EventCode=8 | where SourceImage!=TargetImage | table _time SourceImage TargetImage NewThreadId StartAddress', elk: 'event.code: "8" AND NOT process.name: process.target.name'},
  {name: 'AMSI Bypass Attempt', category: 'Defense Evasion', splunk: 'index=sysmon EventCode=1 CommandLine="*AmsiUtils*" OR CommandLine="*amsiInitFailed*" OR CommandLine="*SetField*NonPublic*" | table _time Image CommandLine', elk: 'process.command_line: (*AmsiUtils* OR *amsiInitFailed*)'},
  {name: 'Suspicious DNS Query', category: 'Command and Control', splunk: 'index=dns query_type=TXT | stats count by src_ip query | where count>10 | sort -count', elk: 'dns.question.type: "TXT" | stats count by source.ip, dns.question.name | where count > 10'},
  {name: 'Firewall Rule Modification', category: 'Defense Evasion', splunk: 'index=security EventCode=4946 OR EventCode=4947 OR EventCode=4948 | table _time RuleName RuleAttr ChangedBy', elk: 'event.code: ("4946" OR "4947" OR "4948")'},
  {name: 'Audit Log Cleared', category: 'Defense Evasion', splunk: 'index=security EventCode=1102 | table _time SubjectUserName SubjectDomainName', elk: 'event.code: "1102"'},
  {name: 'Account Lockout', category: 'Authentication', splunk: 'index=security EventCode=4740 | table _time TargetUserName CallerComputerName', elk: 'event.code: "4740"'},
  {name: 'User Added to Admin Group', category: 'Privilege Escalation', splunk: 'index=security EventCode=4728 OR EventCode=4732 OR EventCode=4756 | table _time TargetUserName GroupName SubjectUserName', elk: 'event.code: ("4728" OR "4732" OR "4756")'},
  {name: 'Suspicious Parent-Child Process', category: 'Execution', splunk: 'index=sysmon EventCode=1 (ParentImage="*svchost.exe" AND (Image="*cmd.exe" OR Image="*powershell*")) OR (ParentImage="*spoolsv.exe" AND Image!="*splwow64*") | table _time ParentImage Image CommandLine', elk: '(process.parent.name: "svchost.exe" AND process.name: (cmd.exe OR powershell.exe)) OR (process.parent.name: "spoolsv.exe")'},
  {name: 'Network Share Enumeration', category: 'Discovery', splunk: 'index=security EventCode=5140 | stats dc(ShareName) as shares by SubjectUserName src_ip | where shares>3 | sort -shares', elk: 'event.code: "5140" | stats distinct_count(winlog.event_data.ShareName) by user.name, source.ip'},
];

const CSS =
  '.ag-panel{background:var(--card);border:1px solid var(--line);border-radius:4px;overflow:hidden;margin-bottom:10px}' +
  '.ag-panel-h{padding:8px 12px;border-bottom:1px solid var(--line);background:rgba(0,0,0,.15);font-size:.68rem;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--mut);display:flex;align-items:center;gap:8px}' +
  '.ag-panel-b{padding:12px}' +
  '.ag-grid2{display:grid;grid-template-columns:1fr 1fr;gap:8px}' +
  '.ag-grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px}' +
  '.ag-grid4{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:8px}' +
  '.ag-stat{background:rgba(0,0,0,.2);border:1px solid var(--line);border-radius:4px;padding:10px 14px}' +
  '.ag-stat-v{font-size:1.3rem;font-weight:700;font-variant-numeric:tabular-nums}' +
  '.ag-stat-l{font-size:.6rem;color:var(--mut);letter-spacing:.04em;text-transform:uppercase;margin-top:2px}' +
  '.ag-btn{background:transparent;border:1px solid var(--acc);color:var(--acc);padding:6px 14px;font-size:.68rem;font-weight:600;letter-spacing:.04em;text-transform:uppercase;border-radius:3px;cursor:pointer;font-family:inherit;transition:all .15s}' +
  '.ag-btn:hover{background:var(--acc);color:var(--bg);box-shadow:0 0 12px color-mix(in srgb,var(--acc) 40%,transparent)}' +
  '.ag-btn-ghost{border-color:var(--line);color:var(--mut)}' +
  '.ag-btn-ghost:hover{border-color:var(--txt);color:var(--txt);background:rgba(255,255,255,.05);box-shadow:none}' +
  '.ag-btn-danger{border-color:#ff1744;color:#ff1744}' +
  '.ag-btn-danger:hover{background:#ff1744;color:#fff}' +
  '.ag-sel{background:rgba(0,0,0,.3);color:var(--txt);border:1px solid var(--line);padding:6px 10px;border-radius:3px;font-size:.72rem;font-family:inherit}' +
  '.ag-sel:focus{border-color:var(--acc);outline:none}' +
  '.ag-inp{background:rgba(0,0,0,.3);color:var(--txt);border:1px solid var(--line);padding:6px 10px;border-radius:3px;font-size:.72rem;font-family:inherit;width:100%;box-sizing:border-box}' +
  '.ag-inp:focus{border-color:var(--acc);outline:none}' +
  '.ag-textarea{background:rgba(0,0,0,.3);color:var(--txt);border:1px solid var(--line);padding:8px 10px;border-radius:3px;font-size:.72rem;font-family:inherit;width:100%;box-sizing:border-box;resize:vertical;min-height:80px}' +
  '.ag-textarea:focus{border-color:var(--acc);outline:none}' +
  '.ag-tbl{width:100%;border-collapse:collapse;font-size:.72rem}' +
  '.ag-tbl th{padding:6px 8px;text-align:left;color:var(--mut);border-bottom:2px solid var(--line);font-weight:600;letter-spacing:.03em;text-transform:uppercase;font-size:.62rem}' +
  '.ag-tbl td{padding:6px 8px;border-bottom:1px solid var(--line)}' +
  '.ag-tbl tr:hover{background:rgba(255,255,255,.02)}' +
  '.ag-badge{display:inline-block;padding:2px 8px;border-radius:2px;font-size:.6rem;font-weight:600;letter-spacing:.03em;text-transform:uppercase}' +
  '.ag-crit{background:rgba(255,23,68,.15);color:#ff1744;border:1px solid rgba(255,23,68,.3)}' +
  '.ag-high{background:rgba(255,145,0,.15);color:#ff9100;border:1px solid rgba(255,145,0,.3)}' +
  '.ag-med{background:rgba(255,214,0,.15);color:#ffd600;border:1px solid rgba(255,214,0,.3)}' +
  '.ag-low{background:rgba(0,230,118,.15);color:#00e676;border:1px solid rgba(0,230,118,.3)}' +
  '.ag-info{background:rgba(0,229,255,.15);color:#00e5ff;border:1px solid rgba(0,229,255,.3)}' +
  '.ag-threat-bar{display:flex;gap:2px;margin:8px 0}' +
  '.ag-threat-seg{height:24px;flex:1;border-radius:2px;text-align:center;font-size:.6rem;line-height:24px;font-weight:600;cursor:pointer;transition:all .2s}' +
  '.ag-feed-item{padding:6px 0;border-bottom:1px solid var(--line);font-size:.7rem;display:flex;gap:8px;align-items:flex-start}' +
  '.ag-feed-time{color:var(--mut);white-space:nowrap;font-size:.62rem}' +
  '.ag-scanline{position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,var(--acc),transparent);opacity:.2;animation:ag-scan 5s linear infinite;pointer-events:none}' +
  '@keyframes ag-scan{0%{transform:translateY(0)}100%{transform:translateY(600px)}}' +
  '.ag-apt-card{background:var(--card);border:1px solid var(--line);border-radius:4px;padding:14px;transition:border-color .2s}' +
  '.ag-apt-card:hover{border-color:var(--acc)}' +
  '.ag-topo-node{position:absolute;padding:6px 10px;border:1px solid var(--line);border-radius:3px;font-size:.6rem;font-weight:600;text-align:center;cursor:pointer;transition:all .2s;letter-spacing:.03em;text-transform:uppercase}' +
  '.ag-topo-node:hover{border-color:var(--acc);z-index:10}' +
  '.ag-defcon{display:flex;gap:4px;align-items:center;justify-content:center}' +
  '.ag-defcon-level{width:40px;height:40px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:1rem;transition:all .3s}' +
  '.ag-gauge{position:relative;width:120px;height:60px;margin:0 auto}' +
  '.ag-health-bar{height:6px;background:var(--line);border-radius:3px;overflow:hidden;margin:2px 0}' +
  '.ag-health-fill{height:100%;border-radius:3px;transition:width .5s}' +
  '.ag-mitre-cell{padding:4px 6px;border:1px solid var(--line);font-size:.55rem;cursor:pointer;transition:all .15s;text-align:center}' +
  '.ag-mitre-cell:hover{background:rgba(0,229,255,.15);border-color:var(--acc)}' +
  '.ag-mitre-cell.active{background:rgba(255,23,68,.2);border-color:#ff1744;color:#ff1744}' +
  '.ag-chain-step{display:flex;align-items:center;gap:8px;padding:8px;border-left:3px solid var(--line);margin-left:12px;font-size:.7rem}' +
  '.ag-chain-step.crit{border-left-color:#ff1744}' +
  '.ag-chain-step.high{border-left-color:#ff9100}' +
  '.ag-evidence-row{display:flex;align-items:center;gap:12px;padding:8px;border-bottom:1px solid var(--line);font-size:.7rem}' +
  '.ag-seg-tbl{border-collapse:collapse;font-size:.55rem;width:100%}' +
  '.ag-seg-tbl th{padding:4px 3px;color:var(--mut);text-align:center;font-weight:600;letter-spacing:.02em;border-bottom:2px solid var(--line);white-space:nowrap}' +
  '.ag-seg-tbl th.ag-seg-rowh,.ag-seg-tbl td.ag-seg-rowh{text-align:left;color:var(--txt);font-weight:600;border-right:2px solid var(--line);white-space:nowrap;padding-right:8px}' +
  '.ag-seg-cell{padding:4px 2px;text-align:center;font-weight:700;border:1px solid var(--line);border-radius:2px;font-size:.5rem}' +
  '.ag-fw-mono{font-variant-numeric:tabular-nums}' +
  '.ag-fw-diag{border-left:3px solid var(--line);padding:6px 10px;margin:4px 0;font-size:.68rem;background:rgba(0,0,0,.15)}';

function ensureStyle() {
  if (document.getElementById('ct-lib-css')) return;
  var s = document.createElement('style');
  s.id = 'ct-lib-css';
  s.textContent = CSS.replace(/^'|'$/g, '');
  document.head.appendChild(s);
}

function renderDetectionLibrary(c) {
  var defTab = 'sigma';
  c.innerHTML =
    '<div style="display:flex;gap:4px;margin-bottom:10px">' +
      ['sigma:Sigma Rules','snort:Snort Rules','playbooks:IR Playbooks','siemq:SIEM Queries'].map(function(t) {
        var p = t.split(':');
        return '<button class="ag-btn' + (defTab === p[0] ? '' : ' ag-btn-ghost') + '" data-dt="' + p[0] + '">' + p[1] + '</button>';
      }).join('') +
    '</div>' +
    '<div id="ag-defcontent"></div>';

  function renderDefContent(tab) {
    var dc = c.querySelector('#ag-defcontent');
    if (tab === 'sigma') {
      dc.innerHTML = '<div class="ag-panel"><div class="ag-panel-h"><span style="color:var(--acc)">SIGMA DETECTION RULES</span><span style="flex:1"></span><span style="color:var(--mut)">' + SIGMA_TEMPLATES.length + ' rules</span></div><div class="ag-panel-b">' +
        SIGMA_TEMPLATES.map(function(s) {
          var lvlCls = s.level === 'critical' ? 'ag-crit' : s.level === 'high' ? 'ag-high' : 'ag-med';
          return '<div style="border-bottom:1px solid var(--line);padding:8px 0"><div style="display:flex;align-items:center;gap:8px"><span class="ag-badge ' + lvlCls + '">' + esc(s.level) + '</span><span style="font-weight:600;font-size:.72rem">' + esc(s.title) + '</span><span style="flex:1"></span><span style="color:var(--acc);font-size:.62rem">' + esc(s.mitre) + '</span></div><div style="color:var(--mut);font-size:.65rem;margin-top:4px">' + esc(s.logsource) + ': ' + esc(s.detection) + '</div></div>';
        }).join('') +
        '</div></div>';
    } else if (tab === 'snort') {
      dc.innerHTML = '<div class="ag-panel"><div class="ag-panel-h"><span style="color:var(--acc)">SNORT/SURICATA RULES</span><span style="flex:1"></span><span style="color:var(--mut)">' + SNORT_TEMPLATES.length + ' rules</span></div><div class="ag-panel-b">' +
        SNORT_TEMPLATES.map(function(s) {
          return '<div style="border-bottom:1px solid var(--line);padding:8px 0"><div style="font-weight:600;font-size:.72rem;color:var(--txt)">' + esc(s.msg) + ' <span style="color:var(--mut);font-weight:400">(SID:' + s.sid + ')</span></div><pre style="background:rgba(0,0,0,.3);padding:8px;border-radius:3px;font-size:.65rem;color:var(--acc);overflow-x:auto;margin:6px 0 0;white-space:pre-wrap">' + esc(s.rule) + '</pre></div>';
        }).join('') +
        '</div></div>';
    } else if (tab === 'playbooks') {
      dc.innerHTML = '<div class="ag-panel"><div class="ag-panel-h"><span style="color:var(--acc)">INCIDENT RESPONSE PLAYBOOKS</span><span style="flex:1"></span><span style="color:var(--mut)">' + IR_PLAYBOOKS.length + ' playbooks</span></div><div class="ag-panel-b">' +
        IR_PLAYBOOKS.map(function(p) {
          var svCls = p.severity === 'Critical' ? 'ag-crit' : p.severity === 'High' ? 'ag-high' : 'ag-med';
          return '<details style="border-bottom:1px solid var(--line);padding:8px 0"><summary style="cursor:pointer;display:flex;align-items:center;gap:8px"><span class="ag-badge ' + svCls + '">' + esc(p.severity) + '</span><span style="font-weight:600;font-size:.75rem">' + esc(p.name) + '</span></summary><ol style="margin:8px 0 0;padding-left:20px;font-size:.7rem;line-height:1.8;color:var(--mut)">' + p.steps.map(function(s) { return '<li>' + esc(s) + '</li>'; }).join('') + '</ol></details>';
        }).join('') +
        '</div></div>';
    } else if (tab === 'siemq') {
      var cats = [];
      SIEM_QUERIES.forEach(function(q) { if (cats.indexOf(q.category) < 0) cats.push(q.category); });
      var siemFilter = '';
      dc.innerHTML = '<div class="ag-panel"><div class="ag-panel-h"><span style="color:var(--acc)">SIEM QUERY LIBRARY</span><span style="flex:1"></span><span style="color:var(--mut)">' + SIEM_QUERIES.length + ' queries</span></div><div class="ag-panel-b">' +
        '<div style="display:flex;gap:4px;flex-wrap:wrap;margin-bottom:10px"><button class="ag-btn' + (!siemFilter ? '' : ' ag-btn-ghost') + '" data-sf="">All</button>' +
        cats.map(function(cat) { return '<button class="ag-btn ag-btn-ghost" data-sf="' + esc(cat) + '" style="font-size:.6rem;padding:4px 10px">' + esc(cat) + '</button>'; }).join('') + '</div>' +
        '<div id="ag-siemlist">' +
        SIEM_QUERIES.map(function(q) {
          return '<div class="ag-siem-entry" data-cat="' + esc(q.category) + '" style="border-bottom:1px solid var(--line);padding:10px 0">' +
            '<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px"><span style="font-weight:600;font-size:.75rem;color:var(--txt)">' + esc(q.name) + '</span><span class="ag-badge ag-med" style="font-size:.55rem">' + esc(q.category) + '</span></div>' +
            '<div style="margin-bottom:4px"><span style="color:var(--acc);font-size:.6rem;font-weight:600">SPLUNK SPL</span></div>' +
            '<pre style="background:rgba(0,0,0,.3);padding:8px;border-radius:3px;font-size:.62rem;color:#00e5ff;overflow-x:auto;margin:0 0 8px;white-space:pre-wrap">' + esc(q.splunk) + '</pre>' +
            '<div style="margin-bottom:4px"><span style="color:#00e676;font-size:.6rem;font-weight:600">ELK KQL</span></div>' +
            '<pre style="background:rgba(0,0,0,.3);padding:8px;border-radius:3px;font-size:.62rem;color:#00e676;overflow-x:auto;margin:0;white-space:pre-wrap">' + esc(q.elk) + '</pre>' +
          '</div>';
        }).join('') +
        '</div></div>';
      dc.querySelectorAll('[data-sf]').forEach(function(b) {
        b.onclick = function() {
          siemFilter = b.dataset.sf;
          dc.querySelectorAll('[data-sf]').forEach(function(x) { x.classList.toggle('ag-btn-ghost', x.dataset.sf !== siemFilter); });
          dc.querySelectorAll('.ag-siem-entry').forEach(function(e) { e.style.display = (!siemFilter || e.dataset.cat === siemFilter) ? '' : 'none'; });
        };
      });
    }
  }
  renderDefContent(defTab);
  c.querySelectorAll('[data-dt]').forEach(function(b) {
    b.onclick = function() {
      defTab = b.dataset.dt;
      c.querySelectorAll('[data-dt]').forEach(function(x) { x.classList.toggle('ag-btn-ghost', x.dataset.dt !== defTab); });
      renderDefContent(defTab);
    };
  });
}

function renderThreatIntel(c) {
  var intelTab = 'apt';
  c.innerHTML =
    '<div style="display:flex;gap:4px;margin-bottom:10px;flex-wrap:wrap">' +
      ['apt:APT Groups','feeds:Threat Feeds'].map(function(t) {
        var p = t.split(':');
        return '<button class="ag-btn' + (intelTab === p[0] ? '' : ' ag-btn-ghost') + '" data-it="' + p[0] + '">' + p[1] + '</button>';
      }).join('') +
    '</div>' +
    '<div id="ag-intelcontent"></div>';

  function renderIntelContent(tab) {
    var ic = c.querySelector('#ag-intelcontent');
    if (tab === 'apt') {
      ic.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">APT GROUP DATABASE</span><span style="flex:1"></span><span style="color:var(--mut)">' + APT_DB.length + ' groups</span></div>' +
          '<div class="ag-panel-b">' +
            '<input class="ag-inp" id="ag-aptsearch" placeholder="Search by name, nation, sector, or technique..." style="margin-bottom:10px">' +
            '<div id="ag-aptlist" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:8px"></div>' +
          '</div>' +
        '</div>';
      function renderApts(filter) {
        var list = APT_DB.filter(function(a) {
          if (!filter) return true;
          var q = filter.toLowerCase();
          return a.name.toLowerCase().indexOf(q) >= 0 || a.nation.toLowerCase().indexOf(q) >= 0 ||
            a.aliases.some(function(al) { return al.toLowerCase().indexOf(q) >= 0; }) ||
            a.sectors.some(function(s) { return s.toLowerCase().indexOf(q) >= 0; });
        });
        ic.querySelector('#ag-aptlist').innerHTML = list.map(function(a) {
          return '<div class="ag-apt-card">' +
            '<div style="font-weight:700;color:var(--txt)">' + esc(a.name) + '</div>' +
            '<div style="font-size:.62rem;color:var(--acc);letter-spacing:.04em;text-transform:uppercase">' + esc(a.nation) + (a.unit ? ' / ' + esc(a.unit) : '') + '</div>' +
            '<div style="font-size:.65rem;color:var(--mut);margin:6px 0">' + esc(a.aliases.join(', ')) + '</div>' +
            '<div style="font-size:.65rem;margin:4px 0"><span style="color:var(--mut)">Targets:</span> ' + a.sectors.slice(0,4).map(function(s) { return esc(s); }).join(', ') + '</div>' +
            '<div style="font-size:.65rem;margin:4px 0"><span style="color:var(--mut)">Tools:</span> ' + a.tools.slice(0,3).map(function(t) { return esc(t); }).join(', ') + '</div>' +
            '<div style="font-size:.65rem;margin:4px 0"><span style="color:var(--mut)">Campaigns:</span> ' + a.campaigns.slice(0,2).map(function(ca) { return esc(ca); }).join('; ') + '</div>' +
          '</div>';
        }).join('');
      }
      renderApts('');
      ic.querySelector('#ag-aptsearch').oninput = function(e) { renderApts(e.target.value); };
    } else if (tab === 'feeds') {
      ic.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">THREAT FEEDS</span><span style="flex:1"></span><span style="color:var(--mut)">' + LIVE_FEEDS.length + ' feeds, saved copies</span></div>' +
          '<div class="ag-panel-b" id="ag-feedtbl"><div style="color:var(--mut);font-size:.72rem;padding:12px 0">Reading feed status…</div></div>' +
        '</div>';
      loadFeedStatus().then(function (fs) {
        var box = ic.querySelector('#ag-feedtbl'); if (!box || !box.isConnected) return;
        box.innerHTML = '<table class="ag-tbl"><thead><tr><th>Feed Name</th><th>Type</th><th>Status</th><th>Records</th><th>Updated</th><th>Categories</th></tr></thead><tbody>' +
          fs.map(function (f) {
            var st = f.error ? 'Unavailable' : f.stale ? 'Stale' : 'Current';
            var stColor = st === 'Current' ? '#00e676' : st === 'Stale' ? '#ffd600' : '#ff1744';
            return '<tr><td style="font-weight:600">' + esc(f.name) + '</td><td style="color:var(--mut);font-size:.62rem">' + esc(f.type) + '</td><td><span class="ag-badge" style="background:' + stColor + '22;color:' + stColor + ';border:1px solid ' + stColor + '44">' + st + '</span></td><td style="font-variant-numeric:tabular-nums">' + (f.error ? '-' : f.count.toLocaleString()) + '</td><td style="color:var(--mut);font-size:.62rem">' + esc(f.error ? f.error : feedTime(f.updated)) + (f.stale && !f.error ? '<br><b style="color:var(--warn,#8a6314)">' + feedWarnText(f.updated) + '</b>' : '') + '</td><td style="font-size:.62rem">' + f.categories.join(', ') + '</td></tr>';
          }).join('') + '</tbody></table>' +
          '<p style="color:var(--mut);font-size:.68rem;margin:10px 0 0">abuse.ch ThreatFox, URLhaus and Feodo Tracker now require an API key and are not connected.</p>';
      });
    }
  }
  renderIntelContent(intelTab);
  c.querySelectorAll('[data-it]').forEach(function(b) {
    b.onclick = function() {
      intelTab = b.dataset.it;
      c.querySelectorAll('[data-it]').forEach(function(x) { x.classList.toggle('ag-btn-ghost', x.dataset.it !== intelTab); });
      renderIntelContent(intelTab);
    };
  });
}

function renderHuntLibrary(c) {
  var huntTab = 'hypotheses';
  c.innerHTML =
    '<div style="display:flex;gap:4px;margin-bottom:10px;flex-wrap:wrap">' +
      ['hypotheses:Hunt Hypotheses','queries:Query Builder','playbooks:Hunt Playbooks','evidence:Evidence Timeline'].map(function(t) {
        var p = t.split(':');
        return '<button class="ag-btn' + (huntTab === p[0] ? '' : ' ag-btn-ghost') + '" data-ht="' + p[0] + '">' + p[1] + '</button>';
      }).join('') +
    '</div>' +
    '<div id="ag-huntcontent"></div>';

  function renderHuntContent(tab) {
    var hc = c.querySelector('#ag-huntcontent');
    if (tab === 'hypotheses') {
      hc.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">HUNT HYPOTHESES</span><span style="flex:1"></span><span style="color:var(--mut)">' + HUNT_HYPOTHESES.length + ' active hunts</span></div>' +
          '<div class="ag-panel-b">' +
            HUNT_HYPOTHESES.map(function(h) {
              return '<details style="border-bottom:1px solid var(--line);padding:10px 0">' +
                '<summary style="cursor:pointer;display:flex;align-items:center;gap:8px">' +
                  '<span class="ag-badge ag-info" style="font-size:.5rem">' + esc(h.id) + '</span>' +
                  '<span style="font-weight:700;font-size:.75rem;color:var(--txt)">' + esc(h.name) + '</span>' +
                  '<span style="flex:1"></span>' +
                  '<span class="ag-badge ag-low">' + esc(h.status) + '</span>' +
                  h.mitre.map(function(m) { return '<span style="color:var(--acc);font-size:.55rem">' + esc(m) + '</span>'; }).join(' ') +
                '</summary>' +
                '<div style="margin-top:10px;font-size:.7rem">' +
                  '<div style="color:var(--mut);margin-bottom:8px;font-style:italic">"' + esc(h.hypothesis) + '"</div>' +
                  '<div style="margin-bottom:6px"><span style="color:var(--acc);font-weight:600;font-size:.62rem">DATA SOURCES:</span></div>' +
                  '<div style="display:flex;gap:4px;flex-wrap:wrap;margin-bottom:8px">' +
                    h.datasources.map(function(d) { return '<span class="ag-badge ag-med" style="font-size:.5rem">' + esc(d) + '</span>'; }).join('') +
                  '</div>' +
                  '<div style="margin-bottom:6px"><span style="color:var(--acc);font-weight:600;font-size:.62rem">DETECTION QUERIES:</span></div>' +
                  h.queries.map(function(q) {
                    return '<pre style="background:rgba(0,0,0,.3);padding:6px;border-radius:3px;font-size:.6rem;color:#00e5ff;overflow-x:auto;white-space:pre-wrap;margin:0 0 4px">' + esc(q) + '</pre>';
                  }).join('') +
                  '<div style="margin-top:8px;margin-bottom:6px"><span style="color:var(--acc);font-weight:600;font-size:.62rem">INDICATORS TO LOOK FOR:</span></div>' +
                  '<ul style="margin:0;padding-left:16px;color:var(--mut)">' +
                    h.indicators.map(function(ind) { return '<li style="font-size:.65rem;margin-bottom:2px">' + esc(ind) + '</li>'; }).join('') +
                  '</ul>' +
                '</div>' +
              '</details>';
            }).join('') +
          '</div>' +
        '</div>';
    } else if (tab === 'queries') {
      hc.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">DETECTION QUERY BUILDER</span></div>' +
          '<div class="ag-panel-b">' +
            '<div class="ag-grid3" style="margin-bottom:10px">' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Query Language</label>' +
                '<select class="ag-sel" id="ag-huntlang" style="width:100%"><option>Splunk SPL</option><option>Elastic KQL</option><option>Sigma</option><option>Microsoft KQL</option></select></div>' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Data Source</label>' +
                '<select class="ag-sel" id="ag-huntds" style="width:100%"><option>Windows Security</option><option>Sysmon</option><option>PowerShell</option><option>DNS</option><option>Proxy</option><option>Network Flow</option><option>EDR</option><option>Cloud Trail</option></select></div>' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Detection Category</label>' +
                '<select class="ag-sel" id="ag-huntcat" style="width:100%"><option>Credential Access</option><option>Lateral Movement</option><option>Execution</option><option>Persistence</option><option>Exfiltration</option><option>Defense Evasion</option><option>C2 Communication</option></select></div>' +
            '</div>' +
            '<div style="margin-bottom:8px"><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Custom Parameters</label><input class="ag-inp" id="ag-huntparam" placeholder="e.g. timerange=24h, threshold=5, source_ip=10.0.0.0/8"></div>' +
            '<button class="ag-btn" id="ag-huntbuild">BUILD QUERY</button>' +
            '<div id="ag-huntqout" style="margin-top:10px"></div>' +
          '</div>' +
        '</div>';

      hc.querySelector('#ag-huntbuild').onclick = function() {
        var lang = hc.querySelector('#ag-huntlang').value;
        var ds = hc.querySelector('#ag-huntds').value;
        var cat = hc.querySelector('#ag-huntcat').value;
        var query = '';
        if (lang === 'Splunk SPL') {
          if (cat === 'Credential Access') query = 'index=security sourcetype=WinEventLog:Security\n| search (EventCode=4769 AND Ticket_Encryption_Type=0x17 AND Service_Name!="krbtgt")\n  OR (EventCode=4768 AND Pre_Authentication_Type=0)\n  OR (EventCode=4662 AND Properties="*Replicating Directory Changes*")\n| eval attack_type=case(\n    EventCode=4769, "Kerberoasting",\n    EventCode=4768, "AS-REP Roasting",\n    EventCode=4662, "DCSync"\n  )\n| stats count by attack_type, Account_Name, src_ip\n| where count > 3\n| sort -count';
          else if (cat === 'Lateral Movement') query = 'index=security sourcetype=WinEventLog:Security EventCode=4624\n| search (Logon_Type=3 OR Logon_Type=9 OR Logon_Type=10)\n| stats count dc(dest) as unique_hosts by Account_Name, src_ip, Logon_Type\n| where unique_hosts > 3\n| sort -unique_hosts';
          else if (cat === 'Execution') query = 'index=sysmon EventCode=1\n| search (ParentImage="*\\\\winword.exe" OR ParentImage="*\\\\excel.exe" OR ParentImage="*\\\\outlook.exe")\n  AND (Image="*\\\\cmd.exe" OR Image="*\\\\powershell.exe" OR Image="*\\\\wscript.exe" OR Image="*\\\\mshta.exe")\n| table _time, ComputerName, User, ParentImage, Image, CommandLine';
          else query = 'index=* sourcetype=*\n| search EventCode=*\n| stats count by source, EventCode\n| sort -count\n| head 20';
        } else if (lang === 'Elastic KQL') {
          if (cat === 'Credential Access') query = 'event.code: ("4769" OR "4768" OR "4662")\nAND NOT user.name: "krbtgt"\nAND winlog.event_data.TicketEncryptionType: "0x17"';
          else query = 'event.code: * | stats count by event.code, source.ip';
        } else if (lang === 'Sigma') {
          query = 'title: Custom ' + cat + ' Detection\nstatus: experimental\nlevel: high\nlogsource:\n  product: windows\n  service: security\ndetection:\n  selection:\n    EventID:\n      - 4624\n      - 4625\n  condition: selection\nfalsepositives:\n  - Legitimate admin activity\ntags:\n  - attack.' + cat.toLowerCase().replace(/ /g, '_');
        } else {
          query = '// Microsoft KQL (Sentinel)\nSecurityEvent\n| where EventID in (4624, 4625, 4648)\n| where TimeGenerated > ago(24h)\n| summarize count() by Account, Computer, EventID\n| where count_ > 5\n| sort by count_ desc';
        }
        hc.querySelector('#ag-huntqout').innerHTML =
          '<div class="ag-panel"><div class="ag-panel-h"><span style="color:var(--acc)">' + esc(lang) + ' - ' + esc(cat) + '</span></div><div class="ag-panel-b">' +
          '<pre style="background:rgba(0,0,0,.3);padding:12px;border-radius:3px;font-size:.65rem;color:var(--acc);overflow-x:auto;white-space:pre-wrap">' + esc(query) + '</pre></div></div>';
      };
    } else if (tab === 'playbooks') {
      hc.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">HUNT PLAYBOOKS</span><span style="flex:1"></span><span style="color:var(--mut)">' + HUNT_PLAYBOOKS.length + ' playbooks</span></div>' +
          '<div class="ag-panel-b">' +
            HUNT_PLAYBOOKS.map(function(pb) {
              return '<details style="border-bottom:1px solid var(--line);padding:10px 0">' +
                '<summary style="cursor:pointer;font-weight:700;font-size:.78rem;color:var(--txt)">' + esc(pb.name) + '</summary>' +
                '<ol style="margin:8px 0 0;padding-left:20px">' +
                  pb.steps.map(function(step) {
                    return '<li style="font-size:.7rem;line-height:1.8;color:var(--mut)">' + esc(step) + '</li>';
                  }).join('') +
                '</ol>' +
              '</details>';
            }).join('') +
          '</div>' +
        '</div>';
    } else if (tab === 'evidence') {
      hc.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">EVIDENCE COLLECTION TIMELINE</span></div>' +
          '<div class="ag-panel-b">' +
            '<p style="font-size:.68rem;color:var(--mut);margin:0 0 10px">Log evidence collected during the hunt. Maintain chain of custody for forensic integrity.</p>' +
            '<div class="ag-grid3" style="margin-bottom:8px">' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Evidence Type</label>' +
                '<select class="ag-sel" id="ag-evidtype" style="width:100%">' + EVIDENCE_TYPES.map(function(e) { return '<option>' + esc(e.type) + '</option>'; }).join('') + '</select></div>' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Source System</label><input class="ag-inp" id="ag-evidsrc" placeholder="e.g. DC-01, WEB-01"></div>' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Description</label><input class="ag-inp" id="ag-eviddesc" placeholder="What was collected"></div>' +
            '</div>' +
            '<button class="ag-btn" id="ag-evidadd">LOG EVIDENCE</button>' +
            '<div id="ag-evidlog" style="margin-top:10px"></div>' +
          '</div>' +
        '</div>' +
        '<div class="ag-panel" style="margin-top:10px">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">EVIDENCE TYPE REFERENCE</span></div>' +
          '<div class="ag-panel-b">' +
            '<table class="ag-tbl"><thead><tr><th>Type</th><th>Format</th><th>Collection Tool</th><th>Notes</th></tr></thead><tbody>' +
            EVIDENCE_TYPES.map(function(e) {
              return '<tr><td style="font-weight:600;color:var(--acc)">' + esc(e.type) + '</td><td style="font-size:.65rem">' + esc(e.format) + '</td><td style="font-size:.65rem;color:var(--mut)">' + esc(e.tool) + '</td><td style="font-size:.62rem;color:var(--mut)">' + esc(e.notes) + '</td></tr>';
            }).join('') +
            '</tbody></table>' +
          '</div>' +
        '</div>';

      var evidenceLog = [];
      try { evidenceLog = JSON.parse(localStorage.getItem(acctKey('aegis_evidence')) || '[]'); } catch(_) {}
      function renderEvidLog() {
        var el = hc.querySelector('#ag-evidlog');
        if (evidenceLog.length === 0) {
          el.innerHTML = '<div style="color:var(--mut);font-size:.72rem;text-align:center;padding:16px">No evidence logged yet.</div>';
          return;
        }
        el.innerHTML =
          '<table class="ag-tbl"><thead><tr><th>#</th><th>Time</th><th>Type</th><th>Source</th><th>Description</th><th>Hash</th></tr></thead><tbody>' +
          evidenceLog.map(function(e, i) {
            return '<tr><td style="color:var(--acc)">' + (i+1) + '</td><td style="color:var(--mut);font-size:.62rem;white-space:nowrap">' + esc(e.time) + '</td><td style="font-weight:600;font-size:.65rem">' + esc(e.type) + '</td><td>' + esc(e.source) + '</td><td style="font-size:.65rem;color:var(--mut)">' + esc(e.desc) + '</td><td style="font-size:.55rem;color:var(--acc);font-family:inherit">' + esc(e.hash) + '</td></tr>';
          }).join('') +
          '</tbody></table>';
      }
      renderEvidLog();
      hc.querySelector('#ag-evidadd').onclick = function() {
        var type = hc.querySelector('#ag-evidtype').value;
        var source = hc.querySelector('#ag-evidsrc').value.trim();
        var desc = hc.querySelector('#ag-eviddesc').value.trim();
        if (!source || !desc) return;
        var hash = Array.from(crypto.getRandomValues(new Uint8Array(16))).map(function(b){return b.toString(16).padStart(2,'0')}).join('');
        evidenceLog.push({ time: new Date().toISOString(), type: type, source: source, desc: desc, hash: hash });
        try { localStorage.setItem(acctKey('aegis_evidence'), JSON.stringify(evidenceLog)); } catch(_) {}
        renderEvidLog();
        hc.querySelector('#ag-evidsrc').value = '';
        hc.querySelector('#ag-eviddesc').value = '';
      };
    }
  }
  renderHuntContent(huntTab);
  c.querySelectorAll('[data-ht]').forEach(function(b) {
    b.onclick = function() {
      huntTab = b.dataset.ht;
      c.querySelectorAll('[data-ht]').forEach(function(x) { x.classList.toggle('ag-btn-ghost', x.dataset.ht !== huntTab); });
      renderHuntContent(huntTab);
    };
  });
}

function renderWarRoom(c) {
  var wrTab = 'timeline';
  c.innerHTML =
    '<div style="display:flex;gap:4px;margin-bottom:10px;flex-wrap:wrap">' +
      ['timeline:Incident Timeline','containment:Containment','templates:Comm Templates','custody:Chain of Custody','review:Post-Incident'].map(function(t) {
        var p = t.split(':');
        return '<button class="ag-btn' + (wrTab === p[0] ? '' : ' ag-btn-ghost') + '" data-wr="' + p[0] + '">' + p[1] + '</button>';
      }).join('') +
    '</div>' +
    '<div id="ag-wrcontent"></div>';

  function renderWRContent(tab) {
    var wc = c.querySelector('#ag-wrcontent');
    if (tab === 'timeline') {
      var incidents = [];
      try { incidents = JSON.parse(localStorage.getItem(acctKey('aegis_incidents')) || '[]'); } catch(_) {}
      wc.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:#ff1744">INCIDENT TIMELINE</span><span style="flex:1"></span><span style="color:var(--mut)">' + incidents.length + ' events</span></div>' +
          '<div class="ag-panel-b">' +
            '<div class="ag-grid3" style="margin-bottom:8px">' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Severity</label>' +
                '<select class="ag-sel" id="ag-incsev" style="width:100%"><option>P1 - Critical</option><option>P2 - High</option><option>P3 - Medium</option><option>P4 - Low</option></select></div>' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Event Type</label>' +
                '<select class="ag-sel" id="ag-inctype" style="width:100%"><option>Detection</option><option>Triage</option><option>Containment</option><option>Eradication</option><option>Recovery</option><option>Escalation</option><option>Communication</option><option>Evidence</option></select></div>' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Description</label><input class="ag-inp" id="ag-incdesc" placeholder="What happened..."></div>' +
            '</div>' +
            '<button class="ag-btn" id="ag-incadd">ADD EVENT</button>' +
            '<div id="ag-inclist" style="margin-top:10px"></div>' +
          '</div>' +
        '</div>';

      function renderIncList() {
        var el = wc.querySelector('#ag-inclist');
        if (incidents.length === 0) {
          el.innerHTML = '<div style="color:var(--mut);font-size:.72rem;text-align:center;padding:20px">No incident events recorded. Add the first event to start the timeline.</div>';
          return;
        }
        el.innerHTML = incidents.slice().reverse().map(function(inc) {
          var sevColor = inc.severity.indexOf('P1') >= 0 ? '#ff1744' : inc.severity.indexOf('P2') >= 0 ? '#ff9100' : inc.severity.indexOf('P3') >= 0 ? '#ffd600' : '#00e676';
          var typeColors = { Detection: '#ff1744', Triage: '#ff9100', Containment: '#ffd600', Eradication: '#2196f3', Recovery: '#00e676', Escalation: '#d500f9', Communication: '#00e5ff', Evidence: '#7c4dff' };
          return '<div style="display:flex;gap:12px;padding:8px 0;border-bottom:1px solid var(--line)">' +
            '<div style="min-width:80px;text-align:right">' +
              '<div style="font-size:.62rem;color:var(--mut)">' + esc(inc.time) + '</div>' +
            '</div>' +
            '<div style="width:3px;background:' + sevColor + ';border-radius:2px;flex-shrink:0"></div>' +
            '<div style="flex:1">' +
              '<div style="display:flex;align-items:center;gap:8px;margin-bottom:2px">' +
                '<span class="ag-badge" style="background:' + (typeColors[inc.type] || 'var(--acc)') + '22;color:' + (typeColors[inc.type] || 'var(--acc)') + ';border:1px solid ' + (typeColors[inc.type] || 'var(--acc)') + '44;font-size:.5rem">' + esc(inc.type) + '</span>' +
                '<span style="font-size:.62rem;color:' + sevColor + '">' + esc(inc.severity) + '</span>' +
              '</div>' +
              '<div style="font-size:.7rem;color:var(--txt)">' + esc(inc.desc) + '</div>' +
            '</div>' +
          '</div>';
        }).join('');
      }
      renderIncList();
      wc.querySelector('#ag-incadd').onclick = function() {
        var desc = wc.querySelector('#ag-incdesc').value.trim();
        if (!desc) return;
        incidents.push({
          time: new Date().toLocaleString(),
          severity: wc.querySelector('#ag-incsev').value,
          type: wc.querySelector('#ag-inctype').value,
          desc: desc
        });
        try { localStorage.setItem(acctKey('aegis_incidents'), JSON.stringify(incidents)); } catch(_) {}
        wc.querySelector('#ag-incdesc').value = '';
        renderIncList();
      };
    } else if (tab === 'containment') {
      wc.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">CONTAINMENT ACTION CHECKLIST</span></div>' +
          '<div class="ag-panel-b">' +
            '<pre style="background:rgba(0,0,0,.3);padding:12px;border-radius:3px;font-size:.68rem;color:var(--txt);overflow-x:auto;white-space:pre-wrap;line-height:1.8">' + esc(WARROOM_TEMPLATES.containment_checklist) + '</pre>' +
          '</div>' +
        '</div>';
    } else if (tab === 'templates') {
      var tplNames = { executive_brief: 'Executive Briefing', technical_report: 'Technical Report', legal_notification: 'Legal/Regulatory Notification' };
      wc.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">COMMUNICATION TEMPLATES</span></div>' +
          '<div class="ag-panel-b">' +
            '<div style="display:flex;gap:4px;margin-bottom:10px">' +
              Object.keys(tplNames).map(function(k) {
                return '<button class="ag-btn ag-btn-ghost" data-wrtpl="' + k + '">' + tplNames[k] + '</button>';
              }).join('') +
            '</div>' +
            '<div id="ag-wrtplout"></div>' +
          '</div>' +
        '</div>';
      wc.querySelectorAll('[data-wrtpl]').forEach(function(b) {
        b.onclick = function() {
          wc.querySelector('#ag-wrtplout').innerHTML =
            '<pre style="background:rgba(0,0,0,.3);padding:12px;border-radius:3px;font-size:.68rem;color:var(--txt);overflow-x:auto;white-space:pre-wrap;line-height:1.6">' + esc(WARROOM_TEMPLATES[b.dataset.wrtpl]) + '</pre>';
        };
      });
    } else if (tab === 'custody') {
      wc.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">EVIDENCE CHAIN OF CUSTODY</span></div>' +
          '<div class="ag-panel-b">' +
            '<p style="font-size:.68rem;color:var(--mut);margin:0 0 10px">Track evidence handling to maintain forensic integrity. Each transfer or access must be documented.</p>' +
            '<div class="ag-grid2" style="margin-bottom:8px">' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Evidence ID</label><input class="ag-inp" id="ag-cocid" placeholder="EVID-001"></div>' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Action</label>' +
                '<select class="ag-sel" id="ag-cocaction" style="width:100%"><option>Collected</option><option>Transferred</option><option>Analyzed</option><option>Stored</option><option>Released</option></select></div>' +
            '</div>' +
            '<div class="ag-grid2" style="margin-bottom:8px">' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Handler</label><input class="ag-inp" id="ag-cochandler" placeholder="Analyst name"></div>' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Notes</label><input class="ag-inp" id="ag-cocnotes" placeholder="Additional details"></div>' +
            '</div>' +
            '<button class="ag-btn" id="ag-cocadd">LOG CUSTODY EVENT</button>' +
            '<div id="ag-coclist" style="margin-top:10px"></div>' +
          '</div>' +
        '</div>';

      var cocLog = [];
      try { cocLog = JSON.parse(localStorage.getItem(acctKey('aegis_coc')) || '[]'); } catch(_) {}
      function renderCOC() {
        var el = wc.querySelector('#ag-coclist');
        if (cocLog.length === 0) {
          el.innerHTML = '<div style="color:var(--mut);font-size:.72rem;text-align:center;padding:16px">No custody events recorded.</div>';
          return;
        }
        el.innerHTML =
          '<table class="ag-tbl"><thead><tr><th>Time</th><th>Evidence ID</th><th>Action</th><th>Handler</th><th>Notes</th></tr></thead><tbody>' +
          cocLog.slice().reverse().map(function(e) {
            return '<tr><td style="color:var(--mut);font-size:.62rem;white-space:nowrap">' + esc(e.time) + '</td><td style="color:var(--acc);font-weight:600">' + esc(e.id) + '</td><td><span class="ag-badge ag-info" style="font-size:.5rem">' + esc(e.action) + '</span></td><td>' + esc(e.handler) + '</td><td style="font-size:.65rem;color:var(--mut)">' + esc(e.notes) + '</td></tr>';
          }).join('') +
          '</tbody></table>';
      }
      renderCOC();
      wc.querySelector('#ag-cocadd').onclick = function() {
        var id = wc.querySelector('#ag-cocid').value.trim();
        var handler = wc.querySelector('#ag-cochandler').value.trim();
        if (!id || !handler) return;
        cocLog.push({
          time: new Date().toISOString(),
          id: id,
          action: wc.querySelector('#ag-cocaction').value,
          handler: handler,
          notes: wc.querySelector('#ag-cocnotes').value.trim()
        });
        try { localStorage.setItem(acctKey('aegis_coc'), JSON.stringify(cocLog)); } catch(_) {}
        renderCOC();
      };
    } else if (tab === 'review') {
      wc.innerHTML =
        '<div class="ag-panel">' +
          '<div class="ag-panel-h"><span style="color:var(--acc)">POST-INCIDENT REVIEW GENERATOR</span></div>' +
          '<div class="ag-panel-b">' +
            '<div class="ag-grid2" style="gap:8px;margin-bottom:8px">' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Incident Title</label><input class="ag-inp" id="ag-pirtitle" placeholder="e.g. Ransomware Attack on Web Servers"></div>' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Incident Date</label><input class="ag-inp" id="ag-pirdate" type="date"></div>' +
            '</div>' +
            '<div class="ag-grid2" style="gap:8px;margin-bottom:8px">' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Root Cause</label><input class="ag-inp" id="ag-pirroot" placeholder="e.g. Unpatched Exchange server exploited via ProxyShell"></div>' +
              '<div><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Impact</label><input class="ag-inp" id="ag-pirimpact" placeholder="e.g. 3 servers encrypted, 48hr downtime"></div>' +
            '</div>' +
            '<div style="margin-bottom:8px"><label style="font-size:.62rem;color:var(--mut);text-transform:uppercase">Lessons Learned</label><textarea class="ag-textarea" id="ag-pirlessons" rows="3" placeholder="What went well? What could be improved?"></textarea></div>' +
            '<button class="ag-btn" id="ag-pirgen">GENERATE REVIEW</button>' +
            '<div id="ag-pirout" style="margin-top:10px"></div>' +
          '</div>' +
        '</div>';

      wc.querySelector('#ag-pirgen').onclick = function() {
        var title = wc.querySelector('#ag-pirtitle').value || 'Untitled Incident';
        var date = wc.querySelector('#ag-pirdate').value || new Date().toISOString().split('T')[0];
        var root = wc.querySelector('#ag-pirroot').value || 'Under investigation';
        var impact = wc.querySelector('#ag-pirimpact').value || 'Under assessment';
        var lessons = wc.querySelector('#ag-pirlessons').value || 'To be documented';
        var review = 'POST-INCIDENT REVIEW\n';
        review += '====================\n\n';
        review += 'Incident: ' + title + '\n';
        review += 'Date: ' + date + '\n';
        review += 'Review Date: ' + new Date().toISOString().split('T')[0] + '\n';
        review += 'Prepared By: \n\n';
        review += '1. INCIDENT SUMMARY\n';
        review += '   ' + title + '\n\n';
        review += '2. ROOT CAUSE ANALYSIS\n';
        review += '   ' + root + '\n\n';
        review += '3. IMPACT ASSESSMENT\n';
        review += '   ' + impact + '\n\n';
        review += '4. TIMELINE\n';
        var tl = [];
        try { tl = JSON.parse(localStorage.getItem(acctKey('aegis_incidents')) || '[]'); } catch (_) {}
        if (tl.length) {
          tl.forEach(function(a) {
            review += '   [' + (a.time || '') + '] ' + (a.severity ? a.severity + ' ' : '') + (a.type ? a.type + ': ' : '') + (a.desc || '') + '\n';
          });
        } else {
          review += '   (No events in the incident timeline)\n';
        }
        review += '\n5. LESSONS LEARNED\n';
        review += '   ' + lessons + '\n\n';
        review += '6. RECOMMENDATIONS\n';
        review += '   - Implement automated patching for critical systems\n';
        review += '   - Enhance monitoring and alerting capabilities\n';
        review += '   - Conduct regular tabletop exercises\n';
        review += '   - Review and update incident response procedures\n';
        review += '   - Implement network segmentation improvements\n';

        wc.querySelector('#ag-pirout').innerHTML =
          '<div class="ag-panel"><div class="ag-panel-h"><span style="color:var(--acc)">POST-INCIDENT REVIEW</span></div><div class="ag-panel-b">' +
          '<pre style="background:rgba(0,0,0,.3);padding:12px;border-radius:3px;font-size:.68rem;color:var(--txt);overflow-x:auto;white-space:pre-wrap;line-height:1.6">' + esc(review) + '</pre></div></div>';
      };
    }
  }
  renderWRContent(wrTab);
  c.querySelectorAll('[data-wr]').forEach(function(b) {
    b.onclick = function() {
      wrTab = b.dataset.wr;
      c.querySelectorAll('[data-wr]').forEach(function(x) { x.classList.toggle('ag-btn-ghost', x.dataset.wr !== wrTab); });
      renderWRContent(wrTab);
    };
  });
}

// Entry point used by CITADEL's tab bar.
export function renderLibrary(c, section) {
  ensureStyle();
  if (section === 'detectlib') renderDetectionLibrary(c);
  else if (section === 'intel') renderThreatIntel(c);
  else if (section === 'huntlib') renderHuntLibrary(c);
  else if (section === 'warroom') renderWarRoom(c);
}
