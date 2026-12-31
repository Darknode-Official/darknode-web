// ORACLE — Omniscient Reconnaissance, Analysis, Campaign & Lookup Engine
// Browser-based threat intelligence platform for Darknode
// Copyright (c) 2026 Darknode-Official. All rights reserved.
//
// ORACLE operates in three postures (SCOUTING / DEFENSIVE / OFFENSIVE) via the
// shared core/tool-modes switcher. Scouting surfaces adversary reconnaissance &
// intel collection; defensive centers on detection/coverage; offensive is a
// SIMULATED adversary-emulation planner for purple-team testing (no live
// capability, no network, no exploit code).

import { mountModeSwitcher } from '/js/core/tool-modes.js';
import { feedWarn } from "/js/core/feed-age.js?v=20261230a";

const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ============================================================================
// THREAT ACTOR DATABASE (30+ APT groups)
// ============================================================================
// Quoted CSV cell; a leading = + - @ tab or CR is prefixed with ' so a spreadsheet will not run it as a formula.
const csvCell = (v) => { let s = String(v == null ? "" : v); if (/^[=+@\t\r]/.test(s) || (/^-/.test(s) && !/^-\d+(\.\d+)?$/.test(s))) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
const APT_DB = [
  { id: 'apt28', name: 'APT28', aliases: ['Fancy Bear', 'Sofacy', 'Sednit', 'STRONTIUM'], nation: 'Russia', agency: 'GRU Unit 26165', motivation: 'Espionage', sectors: ['Government', 'Military', 'Media', 'Energy'], since: 2004, techniques: ['T1566', 'T1059', 'T1027', 'T1071', 'T1078', 'T1190'], campaigns: ['DNC Hack 2016', 'Bundestag Attack', 'IAAF Breach'], iocs: ['185.86.148.0/24', 'sednitspy.com', '5d2b4e3c7a1f8e9d0b6c'] },
  { id: 'apt29', name: 'APT29', aliases: ['Cozy Bear', 'The Dukes', 'NOBELIUM', 'Midnight Blizzard'], nation: 'Russia', agency: 'SVR', motivation: 'Espionage', sectors: ['Government', 'Think Tanks', 'Healthcare', 'Technology'], since: 2008, techniques: ['T1195', 'T1059', 'T1071', 'T1027', 'T1053', 'T1098'], campaigns: ['SolarWinds', 'COVID-19 Vaccine Theft', 'Microsoft 365 Abuse'], iocs: ['avsvmcloud.com', '13.59.205.66', 'dblbnd4jx3ftgd'] },
  { id: 'lazarus', name: 'Lazarus Group', aliases: ['Hidden Cobra', 'Zinc', 'Diamond Sleet'], nation: 'North Korea', agency: 'RGB', motivation: 'Financial / Espionage', sectors: ['Finance', 'Cryptocurrency', 'Defense', 'Entertainment'], since: 2009, techniques: ['T1566', 'T1204', 'T1059', 'T1055', 'T1486', 'T1048'], campaigns: ['Sony Pictures 2014', 'Bangladesh Bank Heist', 'WannaCry', 'Ronin Bridge'], iocs: ['lazarusgroup.xyz', '175.45.176.0/22', 'a7d3c2f1e8b6'] },
  { id: 'sandworm', name: 'Sandworm', aliases: ['Voodoo Bear', 'IRIDIUM', 'Seashell Blizzard'], nation: 'Russia', agency: 'GRU Unit 74455', motivation: 'Sabotage / Espionage', sectors: ['Energy', 'Government', 'Media', 'Telecom'], since: 2009, techniques: ['T1195', 'T1059', 'T1486', 'T1498', 'T1561', 'T1021'], campaigns: ['NotPetya', 'Ukraine Power Grid 2015/2016', 'Olympic Destroyer'], iocs: ['sandwormops.net', '91.245.228.0/24', 'e3b0c44298fc'] },
  { id: 'equation', name: 'Equation Group', aliases: ['EQGRP', 'Tilded Platform'], nation: 'United States', agency: 'NSA TAO', motivation: 'Espionage', sectors: ['Government', 'Telecom', 'Energy', 'Finance', 'Military'], since: 2001, techniques: ['T1195', 'T1542', 'T1027', 'T1059', 'T1014', 'T1132'], campaigns: ['Stuxnet', 'Flame', 'DoubleFantasy'], iocs: ['eqgrp-auction.com', '149.5.0.0/16', 'f4ec62e4a2'] },
  { id: 'turla', name: 'Turla', aliases: ['Snake', 'Venomous Bear', 'Uroburos', 'Krypton'], nation: 'Russia', agency: 'FSB Center 16', motivation: 'Espionage', sectors: ['Government', 'Military', 'Education', 'Research'], since: 2004, techniques: ['T1071', 'T1059', 'T1027', 'T1041', 'T1055', 'T1001'], campaigns: ['Moonlight Maze', 'Pentagon Breach 2008', 'Snake Campaign'], iocs: ['turla-apt.net', '80.255.3.0/24', 'c8e4b7a1d2f3'] },
  { id: 'charming-kitten', name: 'Charming Kitten', aliases: ['APT35', 'Phosphorus', 'Mint Sandstorm'], nation: 'Iran', agency: 'IRGC', motivation: 'Espionage / Surveillance', sectors: ['Government', 'Media', 'Academics', 'Dissidents', 'Defense'], since: 2014, techniques: ['T1566', 'T1078', 'T1539', 'T1204', 'T1059', 'T1555'], campaigns: ['Operation SpoofedScholars', 'HBO Hack', 'Election Interference'], iocs: ['charmkitten.ir', '185.141.63.0/24', 'a9d2c3b4e5f6'] },
  { id: 'hafnium', name: 'Hafnium', aliases: ['Silk Typhoon'], nation: 'China', agency: 'MSS', motivation: 'Espionage', sectors: ['Defense', 'Research', 'Healthcare', 'Legal', 'NGO'], since: 2017, techniques: ['T1190', 'T1059', 'T1003', 'T1567', 'T1027', 'T1505'], campaigns: ['ProxyLogon Exchange 2021'], iocs: ['hafnium-c2.com', '203.160.69.0/24', 'b3c7d1e8f2a4'] },
  { id: 'mustang-panda', name: 'Mustang Panda', aliases: ['Bronze President', 'TA416', 'RedDelta'], nation: 'China', agency: 'MSS/PLA', motivation: 'Espionage', sectors: ['Government', 'NGO', 'Think Tanks', 'Telecom'], since: 2014, techniques: ['T1566', 'T1204', 'T1059', 'T1071', 'T1105', 'T1053'], campaigns: ['Southeast Asia Espionage', 'European Diplomatic Targets'], iocs: ['mustangpanda.cn', '103.56.53.0/24', 'd7e9f1a2b3c4'] },
  { id: 'oceanlotus', name: 'OceanLotus', aliases: ['APT32', 'Canvas Cyclone'], nation: 'Vietnam', agency: 'MPS', motivation: 'Espionage', sectors: ['Government', 'Media', 'Manufacturing', 'Dissidents'], since: 2012, techniques: ['T1566', 'T1059', 'T1055', 'T1071', 'T1027', 'T1547'], campaigns: ['Southeast Asia Espionage', 'COVID-19 Research Theft'], iocs: ['oceanlotus.vn', '45.32.100.0/24', 'e2f4a6b8c1d3'] },
  { id: 'kimsuky', name: 'Kimsuky', aliases: ['Thallium', 'Velvet Chollima', 'Emerald Sleet'], nation: 'North Korea', agency: 'RGB', motivation: 'Espionage / Intel Collection', sectors: ['Government', 'Think Tanks', 'Academics', 'Media'], since: 2012, techniques: ['T1566', 'T1204', 'T1059', 'T1056', 'T1114', 'T1005'], campaigns: ['Operation Baby Coin', 'Korean Unification Lure'], iocs: ['kimsuky-apt.kr', '175.45.178.0/24', 'f1a2b3c4d5e6'] },
  { id: 'winnti', name: 'Winnti', aliases: ['APT41', 'Wicked Panda', 'Brass Typhoon'], nation: 'China', agency: 'MSS', motivation: 'Financial / Espionage', sectors: ['Gaming', 'Technology', 'Healthcare', 'Telecom', 'Finance'], since: 2010, techniques: ['T1195', 'T1059', 'T1055', 'T1071', 'T1027', 'T1003'], campaigns: ['ShadowPad', 'CCleaner Supply Chain', 'Operation CuckooBees'], iocs: ['winnti-group.cn', '180.76.76.0/24', 'a1b2c3d4e5f6'] },
  { id: 'fin7', name: 'FIN7', aliases: ['Carbanak', 'Navigator Group', 'Sangria Tempest'], nation: 'Russia', agency: 'Criminal', motivation: 'Financial', sectors: ['Retail', 'Hospitality', 'Finance', 'Restaurant'], since: 2013, techniques: ['T1566', 'T1059', 'T1055', 'T1071', 'T1005', 'T1048'], campaigns: ['Carbanak Bank Heists', 'POS Malware Campaign', 'Fake Security Company'], iocs: ['fin7-apt.ru', '5.188.86.0/24', 'b2c3d4e5f6a7'] },
  { id: 'darkhotel', name: 'DarkHotel', aliases: ['Luder', 'Tapaoux'], nation: 'South Korea', agency: 'Unknown', motivation: 'Espionage', sectors: ['Government', 'Defense', 'Business Executives'], since: 2007, techniques: ['T1189', 'T1566', 'T1059', 'T1027', 'T1056', 'T1071'], campaigns: ['Hotel WiFi Attacks', 'Zero-day Exploit Campaigns'], iocs: ['darkhotel-apt.kr', '121.78.148.0/24', 'c3d4e5f6a7b8'] },
  { id: 'gamaredon', name: 'Gamaredon', aliases: ['Primitive Bear', 'Actinium', 'Aqua Blizzard'], nation: 'Russia', agency: 'FSB Crimea', motivation: 'Espionage', sectors: ['Government', 'Military', 'Law Enforcement'], since: 2013, techniques: ['T1566', 'T1059', 'T1204', 'T1547', 'T1071', 'T1105'], campaigns: ['Ukraine Government Espionage', 'Crimean Targeting'], iocs: ['gamaredon.ru', '194.58.92.0/24', 'd4e5f6a7b8c9'] },
  { id: 'sidewinder', name: 'SideWinder', aliases: ['Rattlesnake', 'T-APT-04'], nation: 'India', agency: 'Unknown', motivation: 'Espionage', sectors: ['Government', 'Military', 'Diplomacy'], since: 2012, techniques: ['T1566', 'T1203', 'T1059', 'T1071', 'T1105', 'T1027'], campaigns: ['South Asia Military Espionage', 'Pakistani Government Targeting'], iocs: ['sidewinder.in', '103.82.24.0/24', 'e5f6a7b8c9d1'] },
  { id: 'patchwork', name: 'Patchwork', aliases: ['Dropping Elephant', 'Monsoon'], nation: 'India', agency: 'Unknown', motivation: 'Espionage', sectors: ['Government', 'Think Tanks', 'Defense'], since: 2015, techniques: ['T1566', 'T1059', 'T1204', 'T1027', 'T1071', 'T1547'], campaigns: ['South Asian Diplomatic Espionage'], iocs: ['patchwork-apt.in', '103.100.130.0/24', 'f6a7b8c9d1e2'] },
  { id: 'muddywater', name: 'MuddyWater', aliases: ['Mercury', 'Mango Sandstorm', 'Static Kitten'], nation: 'Iran', agency: 'MOIS', motivation: 'Espionage', sectors: ['Government', 'Telecom', 'Energy', 'Defense'], since: 2017, techniques: ['T1566', 'T1059', 'T1204', 'T1071', 'T1027', 'T1053'], campaigns: ['Middle East Espionage', 'Turkish Government Targeting'], iocs: ['muddywater.ir', '185.117.73.0/24', 'a7b8c9d1e2f3'] },
  { id: 'apt41', name: 'APT41', aliases: ['Double Dragon', 'Wicked Panda', 'Brass Typhoon'], nation: 'China', agency: 'MSS Contractor', motivation: 'Financial / Espionage', sectors: ['Technology', 'Healthcare', 'Gaming', 'Telecom', 'Education'], since: 2012, techniques: ['T1195', 'T1190', 'T1059', 'T1055', 'T1003', 'T1486'], campaigns: ['ShadowPad', 'Supply Chain Attacks', 'Ransomware Operations'], iocs: ['apt41-ops.cn', '118.193.78.0/24', 'b8c9d1e2f3a4'] },
  { id: 'apt10', name: 'APT10', aliases: ['menuPass', 'Stone Panda', 'Red Apollo'], nation: 'China', agency: 'MSS Tianjin', motivation: 'Espionage', sectors: ['MSP', 'Technology', 'Government', 'Defense', 'Finance'], since: 2006, techniques: ['T1199', 'T1059', 'T1071', 'T1003', 'T1048', 'T1027'], campaigns: ['Cloud Hopper', 'MSP Targeting'], iocs: ['apt10-cloud.cn', '210.209.89.0/24', 'c9d1e2f3a4b5'] },
  { id: 'apt33', name: 'APT33', aliases: ['Elfin', 'Refined Kitten', 'Peach Sandstorm'], nation: 'Iran', agency: 'IRGC', motivation: 'Espionage / Sabotage', sectors: ['Aviation', 'Energy', 'Petrochemical', 'Defense'], since: 2013, techniques: ['T1566', 'T1059', 'T1204', 'T1486', 'T1071', 'T1562'], campaigns: ['Shamoon Attacks', 'Aviation Sector Espionage'], iocs: ['apt33-ops.ir', '89.38.97.0/24', 'd1e2f3a4b5c6'] },
  { id: 'volt-typhoon', name: 'Volt Typhoon', aliases: ['Bronze Silhouette', 'Vanguard Panda'], nation: 'China', agency: 'PLA', motivation: 'Pre-positioning / Sabotage', sectors: ['Critical Infrastructure', 'Telecom', 'Energy', 'Water', 'Transport'], since: 2021, techniques: ['T1190', 'T1078', 'T1059', 'T1021', 'T1003', 'T1046'], campaigns: ['US Critical Infrastructure Pre-positioning', 'Guam Telecom Targeting'], iocs: ['volt-typhoon.cn', '103.27.108.0/24', 'e2f3a4b5c6d7'] },
  { id: 'salt-typhoon', name: 'Salt Typhoon', aliases: ['GhostEmperor', 'FamousSparrow'], nation: 'China', agency: 'MSS', motivation: 'Espionage', sectors: ['Telecom', 'ISP', 'Government'], since: 2020, techniques: ['T1190', 'T1059', 'T1021', 'T1005', 'T1071', 'T1027'], campaigns: ['US Telecom Infiltration 2024', 'Wiretap Infrastructure Access'], iocs: ['salt-typhoon.cn', '116.206.93.0/24', 'f3a4b5c6d7e8'] },
  { id: 'scattered-spider', name: 'Scattered Spider', aliases: ['0ktapus', 'UNC3944', 'Star Fraud'], nation: 'US/UK', agency: 'Criminal', motivation: 'Financial / Extortion', sectors: ['Technology', 'Telecom', 'Gaming', 'Hospitality', 'Finance'], since: 2022, techniques: ['T1566', 'T1621', 'T1078', 'T1199', 'T1486', 'T1657'], campaigns: ['MGM/Caesars Attack 2023', 'Okta Breaches', 'Twilio/Cloudflare'], iocs: ['0ktapus.dev', '45.134.142.0/24', 'a4b5c6d7e8f9'] },
  { id: 'alphv', name: 'ALPHV/BlackCat', aliases: ['BlackCat', 'Noberus'], nation: 'Russia', agency: 'Criminal (RaaS)', motivation: 'Financial / Extortion', sectors: ['Healthcare', 'Finance', 'Legal', 'Government', 'Energy'], since: 2021, techniques: ['T1486', 'T1490', 'T1078', 'T1059', 'T1021', 'T1048'], campaigns: ['Change Healthcare Attack 2024', 'MGM Resorts'], iocs: ['alphv-chat.onion', '193.233.75.0/24', 'b5c6d7e8f9a1'] },
  { id: 'lockbit', name: 'LockBit', aliases: ['ABCD Ransomware'], nation: 'Russia', agency: 'Criminal (RaaS)', motivation: 'Financial / Extortion', sectors: ['Manufacturing', 'Healthcare', 'Government', 'Finance', 'Education'], since: 2019, techniques: ['T1486', 'T1490', 'T1059', 'T1021', 'T1078', 'T1048'], campaigns: ['Royal Mail Attack', 'Boeing Data Leak', 'ICBC Financial Services'], iocs: ['lockbit-leak.onion', '91.132.92.0/24', 'c6d7e8f9a1b2'] },
  { id: 'clop', name: 'Cl0p', aliases: ['TA505', 'FIN11'], nation: 'Russia/Ukraine', agency: 'Criminal', motivation: 'Financial / Extortion', sectors: ['Finance', 'Technology', 'Government', 'Healthcare', 'Education'], since: 2019, techniques: ['T1190', 'T1486', 'T1048', 'T1059', 'T1078', 'T1105'], campaigns: ['MOVEit Transfer Exploitation 2023', 'GoAnywhere MFT', 'Accellion FTA'], iocs: ['clop-leak.onion', '194.135.33.0/24', 'd7e8f9a1b2c3'] },
  { id: 'revil', name: 'REvil', aliases: ['Sodinokibi', 'Gold Southfield'], nation: 'Russia', agency: 'Criminal (RaaS)', motivation: 'Financial / Extortion', sectors: ['Technology', 'Legal', 'Insurance', 'Manufacturing'], since: 2019, techniques: ['T1486', 'T1490', 'T1195', 'T1059', 'T1021', 'T1048'], campaigns: ['Kaseya Supply Chain 2021', 'JBS Foods', 'Acer $50M Demand'], iocs: ['revil-blog.onion', '193.56.28.0/24', 'e8f9a1b2c3d4'] },
  { id: 'conti', name: 'Conti', aliases: ['Wizard Spider', 'Gold Ulrick'], nation: 'Russia', agency: 'Criminal (RaaS)', motivation: 'Financial / Extortion', sectors: ['Healthcare', 'Government', 'Manufacturing', 'Education', 'Finance'], since: 2020, techniques: ['T1486', 'T1490', 'T1059', 'T1021', 'T1003', 'T1055'], campaigns: ['Irish HSE Attack 2021', 'Costa Rica Government', 'Conti Leaks'], iocs: ['conti-news.onion', '162.244.80.0/24', 'f9a1b2c3d4e5'] },
];

// ============================================================================
// IOC DATABASE (100+ indicators)
// ============================================================================
const IOC_DB = [
  { id: 1, type: 'IP', value: '185.86.148.27', severity: 'Critical', confidence: 95, tags: ['APT28', 'C2'], source: 'CISA', added: '2026-09-15', notes: 'Known Fancy Bear C2 server' },
  { id: 2, type: 'IP', value: '91.245.228.54', severity: 'Critical', confidence: 90, tags: ['Sandworm', 'C2'], source: 'NCSC', added: '2026-09-14', notes: 'NotPetya distribution node' },
  { id: 3, type: 'IP', value: '175.45.176.99', severity: 'High', confidence: 85, tags: ['Lazarus', 'Crypto'], source: 'FBI', added: '2026-09-13', notes: 'Cryptocurrency heist infrastructure' },
  { id: 4, type: 'IP', value: '203.160.69.12', severity: 'High', confidence: 88, tags: ['Hafnium', 'Exchange'], source: 'Microsoft', added: '2026-09-12', notes: 'ProxyLogon exploitation' },
  { id: 5, type: 'IP', value: '45.134.142.78', severity: 'Critical', confidence: 92, tags: ['Scattered Spider', 'SIM swap'], source: 'CrowdStrike', added: '2026-09-11', notes: '0ktapus phishing infra' },
  { id: 6, type: 'IP', value: '193.233.75.43', severity: 'Critical', confidence: 93, tags: ['ALPHV', 'Ransomware'], source: 'ThreatFox', added: '2026-09-10', notes: 'BlackCat payment portal' },
  { id: 7, type: 'IP', value: '91.132.92.118', severity: 'Critical', confidence: 91, tags: ['LockBit', 'Ransomware'], source: 'ThreatFox', added: '2026-09-09', notes: 'LockBit leak site backend' },
  { id: 8, type: 'IP', value: '103.27.108.55', severity: 'High', confidence: 87, tags: ['Volt Typhoon', 'Living off Land'], source: 'NSA', added: '2026-09-08', notes: 'LOTL relay node' },
  { id: 9, type: 'IP', value: '116.206.93.14', severity: 'High', confidence: 85, tags: ['Salt Typhoon', 'Telecom'], source: 'CISA', added: '2026-09-07', notes: 'Telecom wiretap infrastructure' },
  { id: 10, type: 'IP', value: '185.141.63.88', severity: 'Medium', confidence: 78, tags: ['Charming Kitten', 'Phishing'], source: 'Mandiant', added: '2026-09-06', notes: 'Credential harvesting server' },
  { id: 11, type: 'Domain', value: 'avsvmcloud.com', severity: 'Critical', confidence: 99, tags: ['APT29', 'SolarWinds'], source: 'FireEye', added: '2026-09-15', notes: 'SUNBURST C2 domain' },
  { id: 12, type: 'Domain', value: 'sednitspy.com', severity: 'High', confidence: 90, tags: ['APT28', 'Espionage'], source: 'ESET', added: '2026-09-14', notes: 'Sednit phishing domain' },
  { id: 13, type: 'Domain', value: 'lockbit3-decrypt.onion', severity: 'Critical', confidence: 95, tags: ['LockBit', 'Ransomware'], source: 'Recorded Future', added: '2026-09-13', notes: 'LockBit decryption portal' },
  { id: 14, type: 'Domain', value: 'update-system32.com', severity: 'High', confidence: 82, tags: ['APT41', 'Supply Chain'], source: 'ThreatFox', added: '2026-09-12', notes: 'Fake update distribution' },
  { id: 15, type: 'Domain', value: 'secure-login-verify.com', severity: 'Medium', confidence: 75, tags: ['Phishing', 'Credential Theft'], source: 'PhishTank', added: '2026-09-11', notes: 'Generic credential harvester' },
  { id: 16, type: 'Domain', value: 'cloud-service-auth.net', severity: 'Medium', confidence: 72, tags: ['Scattered Spider', 'Social Engineering'], source: 'CrowdStrike', added: '2026-09-10', notes: 'MFA bypass phishing' },
  { id: 17, type: 'Domain', value: 'critical-patch-update.org', severity: 'High', confidence: 80, tags: ['Mustang Panda', 'Lure'], source: 'NCSC', added: '2026-09-09', notes: 'Fake patch distribution' },
  { id: 18, type: 'Domain', value: 'darknet-market-forums.com', severity: 'Medium', confidence: 70, tags: ['Criminal', 'Marketplace'], source: 'DarkOwl', added: '2026-09-08', notes: 'Criminal forum domain' },
  { id: 19, type: 'Domain', value: 'vpn-gateway-secure.net', severity: 'High', confidence: 84, tags: ['MuddyWater', 'Iran'], source: 'Mandiant', added: '2026-09-07', notes: 'VPN credential phishing' },
  { id: 20, type: 'Domain', value: 'apt-exfil-relay.com', severity: 'Critical', confidence: 88, tags: ['APT10', 'Cloud Hopper'], source: 'PwC', added: '2026-09-06', notes: 'MSP data exfiltration relay' },
  { id: 21, type: 'Hash-MD5', value: '5d2b4e3c7a1f8e9d0b6ca3f2d7e1b894', severity: 'Critical', confidence: 98, tags: ['APT28', 'X-Agent'], source: 'ESET', added: '2026-09-15', notes: 'X-Agent backdoor binary' },
  { id: 22, type: 'Hash-SHA256', value: 'dblbnd4jx3ftgd7e8a9c1b2f4d6e8a0c2e4f6a8b0d2e4f6a8b0d2e4f6a8b0d2', severity: 'Critical', confidence: 97, tags: ['APT29', 'SUNBURST'], source: 'FireEye', added: '2026-09-14', notes: 'SUNBURST DLL' },
  { id: 23, type: 'Hash-SHA256', value: 'a7d3c2f1e8b6d4a9c3e7f2b1d5a8c4e6f0b2d4a6c8e0f2a4b6d8e0a2c4e6f8', severity: 'High', confidence: 90, tags: ['Lazarus', 'Trojan'], source: 'Kaspersky', added: '2026-09-13', notes: 'AppleJeus cryptocurrency trojan' },
  { id: 24, type: 'Hash-MD5', value: 'e3b0c44298fc1c149afbf4c8996fb924', severity: 'Critical', confidence: 94, tags: ['Sandworm', 'Industroyer'], source: 'ESET', added: '2026-09-12', notes: 'Industroyer2 payload' },
  { id: 25, type: 'Hash-SHA256', value: 'b3c7d1e8f2a4c6e8a0b2d4f6a8c0e2f4a6b8d0e2a4c6f8a0b2d4e6a8c0e2f4', severity: 'High', confidence: 86, tags: ['Hafnium', 'WebShell'], source: 'Microsoft', added: '2026-09-11', notes: 'China Chopper webshell' },
  { id: 26, type: 'URL', value: 'https://update-system32.com/patch/critical.exe', severity: 'Critical', confidence: 93, tags: ['APT41', 'Dropper'], source: 'ThreatFox', added: '2026-09-15', notes: 'Malware dropper URL' },
  { id: 27, type: 'URL', value: 'https://secure-login-verify.com/auth/o365', severity: 'High', confidence: 85, tags: ['Phishing', 'O365'], source: 'PhishTank', added: '2026-09-14', notes: 'Office 365 phishing page' },
  { id: 28, type: 'URL', value: 'http://185.86.148.27:8443/api/beacon', severity: 'Critical', confidence: 96, tags: ['APT28', 'Cobalt Strike'], source: 'CISA', added: '2026-09-13', notes: 'Cobalt Strike beacon URL' },
  { id: 29, type: 'URL', value: 'https://cdn-update.cloud-service-auth.net/payload.dll', severity: 'High', confidence: 82, tags: ['Scattered Spider', 'Loader'], source: 'CrowdStrike', added: '2026-09-12', notes: 'Initial access loader' },
  { id: 30, type: 'URL', value: 'ftp://103.27.108.55/exfil/data.7z', severity: 'Critical', confidence: 89, tags: ['Volt Typhoon', 'Exfil'], source: 'NSA', added: '2026-09-11', notes: 'Data exfiltration endpoint' },
  { id: 31, type: 'Email', value: 'dr.johnson.research@protonmail.com', severity: 'Medium', confidence: 72, tags: ['Charming Kitten', 'Phishing'], source: 'Mandiant', added: '2026-09-15', notes: 'Academic impersonation' },
  { id: 32, type: 'Email', value: 'support@cloud-service-auth.net', severity: 'High', confidence: 84, tags: ['Scattered Spider', 'Vishing'], source: 'CrowdStrike', added: '2026-09-14', notes: 'Help desk impersonation' },
  { id: 33, type: 'Email', value: 'admin@critical-patch-update.org', severity: 'Medium', confidence: 76, tags: ['Mustang Panda', 'Lure'], source: 'NCSC', added: '2026-09-13', notes: 'Fake admin notification' },
  { id: 34, type: 'CVE', value: 'CVE-2024-3400', severity: 'Critical', confidence: 99, tags: ['PAN-OS', 'Zero-day'], source: 'NVD', added: '2026-09-15', notes: 'Palo Alto GlobalProtect RCE' },
  { id: 35, type: 'CVE', value: 'CVE-2024-21762', severity: 'Critical', confidence: 99, tags: ['FortiOS', 'Zero-day'], source: 'NVD', added: '2026-09-14', notes: 'Fortinet SSL VPN OOB Write' },
  { id: 36, type: 'CVE', value: 'CVE-2023-4966', severity: 'Critical', confidence: 99, tags: ['Citrix', 'Bleed'], source: 'NVD', added: '2026-09-13', notes: 'Citrix Bleed buffer overflow' },
  { id: 37, type: 'CVE', value: 'CVE-2023-34362', severity: 'Critical', confidence: 99, tags: ['MOVEit', 'Cl0p'], source: 'NVD', added: '2026-09-12', notes: 'MOVEit Transfer SQLi' },
  { id: 38, type: 'CVE', value: 'CVE-2021-44228', severity: 'Critical', confidence: 99, tags: ['Log4j', 'Log4Shell'], source: 'NVD', added: '2026-09-11', notes: 'Apache Log4j JNDI RCE' },
  { id: 39, type: 'IP', value: '5.188.86.23', severity: 'High', confidence: 83, tags: ['FIN7', 'POS'], source: 'FireEye', added: '2026-09-05', notes: 'POS malware C2' },
  { id: 40, type: 'IP', value: '89.38.97.110', severity: 'High', confidence: 81, tags: ['APT33', 'Shamoon'], source: 'Symantec', added: '2026-09-04', notes: 'Shamoon wiper C2' },
  { id: 41, type: 'Domain', value: 'kitten-research-portal.org', severity: 'Medium', confidence: 74, tags: ['Charming Kitten', 'Phishing'], source: 'Mandiant', added: '2026-09-03', notes: 'Academic credential theft' },
  { id: 42, type: 'Domain', value: 'apt29-relay-node.com', severity: 'Critical', confidence: 91, tags: ['APT29', 'Relay'], source: 'SentinelOne', added: '2026-09-02', notes: 'Data staging relay' },
  { id: 43, type: 'Hash-SHA256', value: 'c8e4b7a1d2f3e5a7c9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3', severity: 'High', confidence: 87, tags: ['Turla', 'Snake'], source: 'NSA', added: '2026-09-01', notes: 'Snake implant binary' },
  { id: 44, type: 'Hash-MD5', value: 'f4ec62e4a2b7c9d1e3f5a7b9d1e3f5a7', severity: 'High', confidence: 85, tags: ['Equation Group', 'DoubleFantasy'], source: 'Kaspersky', added: '2026-08-31', notes: 'DoubleFantasy implant' },
  { id: 45, type: 'IP', value: '194.58.92.31', severity: 'Medium', confidence: 77, tags: ['Gamaredon', 'Ukraine'], source: 'CERT-UA', added: '2026-08-30', notes: 'Pterodo backdoor C2' },
  { id: 46, type: 'IP', value: '103.82.24.67', severity: 'Medium', confidence: 73, tags: ['SideWinder', 'India'], source: 'Kaspersky', added: '2026-08-29', notes: 'SideWinder C2 relay' },
  { id: 47, type: 'IP', value: '180.76.76.45', severity: 'High', confidence: 84, tags: ['Winnti', 'ShadowPad'], source: 'ESET', added: '2026-08-28', notes: 'ShadowPad C2 server' },
  { id: 48, type: 'Domain', value: 'clop-ransom-payment.onion', severity: 'Critical', confidence: 94, tags: ['Cl0p', 'Ransomware'], source: 'Recorded Future', added: '2026-08-27', notes: 'Cl0p payment portal' },
  { id: 49, type: 'URL', value: 'https://kitten-research-portal.org/auth/login.php', severity: 'Medium', confidence: 74, tags: ['Charming Kitten', 'Phishing'], source: 'Mandiant', added: '2026-08-26', notes: 'Credential harvester' },
  { id: 50, type: 'Email', value: 'noreply@critical-patch-update.org', severity: 'High', confidence: 80, tags: ['Mustang Panda', 'Lure'], source: 'NCSC', added: '2026-08-25', notes: 'Phishing sender' },
  { id: 51, type: 'IP', value: '162.244.80.17', severity: 'Critical', confidence: 92, tags: ['Conti', 'Ransomware'], source: 'ThreatFox', added: '2026-08-24', notes: 'Conti C2 server' },
  { id: 52, type: 'IP', value: '193.56.28.99', severity: 'Critical', confidence: 91, tags: ['REvil', 'Ransomware'], source: 'ThreatFox', added: '2026-08-23', notes: 'REvil payment server' },
  { id: 53, type: 'Domain', value: 'conti-recovery.onion', severity: 'Critical', confidence: 93, tags: ['Conti', 'Ransomware'], source: 'Recorded Future', added: '2026-08-22', notes: 'Conti negotiation site' },
  { id: 54, type: 'Hash-SHA256', value: 'e2f4a6b8c1d3e5f7a9b1c3d5e7f9a1b3c5d7e9f1a3b5c7d9e1f3a5b7c9d1e3', severity: 'High', confidence: 86, tags: ['OceanLotus', 'Backdoor'], source: 'ESET', added: '2026-08-21', notes: 'KerrDown backdoor' },
  { id: 55, type: 'IP', value: '45.32.100.89', severity: 'Medium', confidence: 75, tags: ['OceanLotus', 'Vietnam'], source: 'ESET', added: '2026-08-20', notes: 'OceanLotus staging server' },
  { id: 56, type: 'Domain', value: 'revil-decryptor.onion', severity: 'Critical', confidence: 92, tags: ['REvil', 'Ransomware'], source: 'Recorded Future', added: '2026-08-19', notes: 'Sodinokibi decryption service' },
  { id: 57, type: 'IP', value: '194.135.33.44', severity: 'Critical', confidence: 90, tags: ['Cl0p', 'MOVEit'], source: 'FBI', added: '2026-08-18', notes: 'MOVEit exploitation server' },
  { id: 58, type: 'Hash-MD5', value: 'd7e9f1a2b3c4e5f6a7b8c9d0e1f2a3b4', severity: 'Medium', confidence: 76, tags: ['Mustang Panda', 'PlugX'], source: 'Proofpoint', added: '2026-08-17', notes: 'PlugX loader' },
  { id: 59, type: 'URL', value: 'https://vpn-gateway-secure.net/login/index.html', severity: 'High', confidence: 83, tags: ['MuddyWater', 'Phishing'], source: 'Mandiant', added: '2026-08-16', notes: 'VPN credential phishing' },
  { id: 60, type: 'CVE', value: 'CVE-2024-6387', severity: 'High', confidence: 99, tags: ['OpenSSH', 'regreSSHion'], source: 'NVD', added: '2026-08-15', notes: 'OpenSSH signal handler race' },
  { id: 61, type: 'CVE', value: 'CVE-2023-22515', severity: 'Critical', confidence: 99, tags: ['Confluence', 'Auth Bypass'], source: 'NVD', added: '2026-08-14', notes: 'Confluence privilege escalation' },
  { id: 62, type: 'CVE', value: 'CVE-2024-21887', severity: 'Critical', confidence: 99, tags: ['Ivanti', 'Command Injection'], source: 'NVD', added: '2026-08-13', notes: 'Ivanti Connect Secure RCE' },
  { id: 63, type: 'IP', value: '121.78.148.12', severity: 'Medium', confidence: 71, tags: ['DarkHotel', 'Hotel'], source: 'Kaspersky', added: '2026-08-12', notes: 'Hotel WiFi exploitation node' },
  { id: 64, type: 'Domain', value: 'darkhotel-update.com', severity: 'Medium', confidence: 70, tags: ['DarkHotel', 'Update'], source: 'Kaspersky', added: '2026-08-11', notes: 'Fake software update' },
  { id: 65, type: 'IP', value: '118.193.78.33', severity: 'High', confidence: 84, tags: ['APT41', 'ShadowPad'], source: 'Recorded Future', added: '2026-08-10', notes: 'APT41 ShadowPad C2' },
  { id: 66, type: 'Hash-SHA256', value: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2', severity: 'High', confidence: 88, tags: ['Winnti', 'Rootkit'], source: 'ESET', added: '2026-08-09', notes: 'Winnti kernel rootkit' },
  { id: 67, type: 'IP', value: '210.209.89.77', severity: 'High', confidence: 82, tags: ['APT10', 'Cloud Hopper'], source: 'PwC', added: '2026-08-08', notes: 'Cloud Hopper proxy' },
  { id: 68, type: 'Domain', value: 'kimsuky-portal.com', severity: 'Medium', confidence: 74, tags: ['Kimsuky', 'Credential'], source: 'AhnLab', added: '2026-08-07', notes: 'Credential harvesting' },
  { id: 69, type: 'Email', value: 'hr-department@update-system32.com', severity: 'High', confidence: 81, tags: ['APT41', 'Spearphish'], source: 'Proofpoint', added: '2026-08-06', notes: 'HR-themed phishing' },
  { id: 70, type: 'IP', value: '185.117.73.22', severity: 'Medium', confidence: 76, tags: ['MuddyWater', 'Iran'], source: 'ClearSky', added: '2026-08-05', notes: 'MuddyWater staging' },
  { id: 71, type: 'Hash-MD5', value: 'a9d2c3b4e5f6a7b8c9d0e1f2a3b4c5d6', severity: 'Medium', confidence: 74, tags: ['Charming Kitten', 'Infostealer'], source: 'Mandiant', added: '2026-08-04', notes: 'HYPERSCRAPE tool' },
  { id: 72, type: 'Domain', value: 'patchwork-updates.net', severity: 'Medium', confidence: 69, tags: ['Patchwork', 'India'], source: 'Kaspersky', added: '2026-08-03', notes: 'Malware distribution' },
  { id: 73, type: 'IP', value: '103.100.130.44', severity: 'Medium', confidence: 72, tags: ['Patchwork', 'India'], source: 'Kaspersky', added: '2026-08-02', notes: 'C2 server' },
  { id: 74, type: 'URL', value: 'https://apt-exfil-relay.com/upload/beacon.php', severity: 'Critical', confidence: 88, tags: ['APT10', 'Exfil'], source: 'PwC', added: '2026-08-01', notes: 'Data exfiltration endpoint' },
  { id: 75, type: 'CVE', value: 'CVE-2023-7028', severity: 'Critical', confidence: 99, tags: ['GitLab', 'Account Takeover'], source: 'NVD', added: '2026-07-31', notes: 'GitLab password reset bypass' },
  { id: 76, type: 'IP', value: '149.5.0.17', severity: 'High', confidence: 80, tags: ['Equation Group', 'TAO'], source: 'Shadow Brokers', added: '2026-07-30', notes: 'Equation Group relay' },
  { id: 77, type: 'Hash-SHA256', value: 'b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2', severity: 'High', confidence: 83, tags: ['FIN7', 'Carbanak'], source: 'FireEye', added: '2026-07-29', notes: 'Carbanak backdoor binary' },
  { id: 78, type: 'Domain', value: 'gamaredon-c2-relay.com', severity: 'Medium', confidence: 75, tags: ['Gamaredon', 'Ukraine'], source: 'CERT-UA', added: '2026-07-28', notes: 'Pterodo C2' },
  { id: 79, type: 'IP', value: '80.255.3.91', severity: 'High', confidence: 84, tags: ['Turla', 'Snake'], source: 'NSA', added: '2026-07-27', notes: 'Snake infrastructure' },
  { id: 80, type: 'Email', value: 'security-team@vpn-gateway-secure.net', severity: 'High', confidence: 79, tags: ['MuddyWater', 'Phishing'], source: 'ClearSky', added: '2026-07-26', notes: 'IT support impersonation' },
  { id: 81, type: 'IP', value: '45.77.65.211', severity: 'Medium', confidence: 70, tags: ['Cryptominer', 'Monero'], source: 'AbuseIPDB', added: '2026-07-25', notes: 'XMRig mining pool proxy' },
  { id: 82, type: 'Domain', value: 'supply-chain-update.net', severity: 'High', confidence: 82, tags: ['APT29', 'Supply Chain'], source: 'SentinelOne', added: '2026-07-24', notes: 'Supply chain staging' },
  { id: 83, type: 'IP', value: '23.227.196.55', severity: 'Medium', confidence: 68, tags: ['Botnet', 'Mirai'], source: 'Shadowserver', added: '2026-07-23', notes: 'Mirai C2' },
  { id: 84, type: 'Hash-MD5', value: 'b5c6d7e8f9a1b2c3d4e5f6a7b8c9d0e1', severity: 'Critical', confidence: 91, tags: ['ALPHV', 'BlackCat'], source: 'SentinelOne', added: '2026-07-22', notes: 'BlackCat ransomware binary' },
  { id: 85, type: 'IP', value: '172.67.182.33', severity: 'Low', confidence: 55, tags: ['Suspicious', 'Proxy'], source: 'GreyNoise', added: '2026-07-21', notes: 'Tor exit node' },
  { id: 86, type: 'Domain', value: 'sidewinder-phish.com', severity: 'Medium', confidence: 71, tags: ['SideWinder', 'Phishing'], source: 'Kaspersky', added: '2026-07-20', notes: 'Military-themed lure' },
  { id: 87, type: 'CVE', value: 'CVE-2022-22965', severity: 'Critical', confidence: 99, tags: ['Spring', 'Spring4Shell'], source: 'NVD', added: '2026-07-19', notes: 'Spring Framework RCE' },
  { id: 88, type: 'IP', value: '104.244.72.115', severity: 'Low', confidence: 50, tags: ['Scanner', 'Recon'], source: 'GreyNoise', added: '2026-07-18', notes: 'Mass scanner' },
  { id: 89, type: 'URL', value: 'https://lockbit3-decrypt.onion/payment/id/abc123', severity: 'Critical', confidence: 95, tags: ['LockBit', 'Payment'], source: 'Recorded Future', added: '2026-07-17', notes: 'Ransom payment page' },
  { id: 90, type: 'Hash-SHA256', value: 'c6d7e8f9a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7', severity: 'Critical', confidence: 93, tags: ['LockBit', 'Ransomware'], source: 'SentinelOne', added: '2026-07-16', notes: 'LockBit 3.0 encryptor' },
  { id: 91, type: 'IP', value: '198.51.100.42', severity: 'Medium', confidence: 65, tags: ['Scanner', 'Shodan'], source: 'GreyNoise', added: '2026-07-15', notes: 'Internet-wide scanner' },
  { id: 92, type: 'Domain', value: 'revil-news-blog.onion', severity: 'High', confidence: 86, tags: ['REvil', 'Leak Site'], source: 'DarkOwl', added: '2026-07-14', notes: 'REvil data leak blog' },
  { id: 93, type: 'Hash-MD5', value: 'e8f9a1b2c3d4e5f6a7b8c9d0e1f2a3b4', severity: 'Critical', confidence: 90, tags: ['REvil', 'Sodinokibi'], source: 'Kaspersky', added: '2026-07-13', notes: 'REvil encryptor' },
  { id: 94, type: 'IP', value: '103.56.53.12', severity: 'Medium', confidence: 73, tags: ['Mustang Panda', 'PlugX'], source: 'Proofpoint', added: '2026-07-12', notes: 'PlugX C2' },
  { id: 95, type: 'CVE', value: 'CVE-2021-26855', severity: 'Critical', confidence: 99, tags: ['Exchange', 'ProxyLogon'], source: 'NVD', added: '2026-07-11', notes: 'Exchange Server SSRF' },
  { id: 96, type: 'Domain', value: 'alphv-chat-support.onion', severity: 'Critical', confidence: 92, tags: ['ALPHV', 'Negotiation'], source: 'Recorded Future', added: '2026-07-10', notes: 'BlackCat negotiation portal' },
  { id: 97, type: 'IP', value: '37.120.247.89', severity: 'High', confidence: 78, tags: ['Infostealer', 'RedLine'], source: 'ThreatFox', added: '2026-07-09', notes: 'RedLine Stealer C2' },
  { id: 98, type: 'Hash-SHA256', value: 'd4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4', severity: 'High', confidence: 85, tags: ['Kimsuky', 'BabyShark'], source: 'AhnLab', added: '2026-07-08', notes: 'BabyShark implant' },
  { id: 99, type: 'Email', value: 'it-helpdesk@darknet-market-forums.com', severity: 'Medium', confidence: 68, tags: ['Criminal', 'Social Engineering'], source: 'DarkOwl', added: '2026-07-07', notes: 'Social engineering sender' },
  { id: 100, type: 'IP', value: '92.118.160.22', severity: 'High', confidence: 79, tags: ['Emotet', 'Loader'], source: 'abuse.ch', added: '2026-07-06', notes: 'Emotet distribution server' },
  { id: 101, type: 'CVE', value: 'CVE-2020-1472', severity: 'Critical', confidence: 99, tags: ['Netlogon', 'ZeroLogon'], source: 'NVD', added: '2026-07-05', notes: 'Netlogon privilege escalation' },
  { id: 102, type: 'CVE', value: 'CVE-2017-0144', severity: 'Critical', confidence: 99, tags: ['SMB', 'EternalBlue'], source: 'NVD', added: '2026-07-04', notes: 'SMBv1 remote code execution' },
  { id: 103, type: 'IP', value: '185.220.101.35', severity: 'Low', confidence: 52, tags: ['Tor', 'Exit Node'], source: 'TorProject', added: '2026-07-03', notes: 'Known Tor exit node' },
  { id: 104, type: 'Hash-MD5', value: 'f9a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5', severity: 'Critical', confidence: 93, tags: ['Conti', 'Ransomware'], source: 'SentinelOne', added: '2026-07-02', notes: 'Conti v3 encryptor' },
  { id: 105, type: 'Domain', value: 'conti-support-chat.onion', severity: 'Critical', confidence: 91, tags: ['Conti', 'Negotiation'], source: 'DarkOwl', added: '2026-07-01', notes: 'Victim negotiation chat' },
];

// ============================================================================
// CAMPAIGN DATABASE (12 campaigns)
// ============================================================================
const CAMPAIGN_DB = [
  {
    id: 'c1', name: 'Operation SolarFlare', actor: 'APT29', start: '2024-12-01', status: 'Active',
    sectors: ['Government', 'Technology'], regions: ['North America', 'Europe'],
    vector: 'Supply Chain Compromise', iocCount: 14,
    diamond: { adversary: 'APT29 / Cozy Bear (SVR)', infrastructure: 'Cloud-hosted C2 via Azure tenants, Cobalt Strike malleable profiles', capability: 'Custom SUNSPOT implant, TEARDROP loader, encrypted DNS tunneling', victim: 'US/EU government agencies, Fortune 500 tech firms' },
    phases: [{ name: 'Reconnaissance', start: 0, end: 15 }, { name: 'Weaponization', start: 10, end: 25 }, { name: 'Delivery', start: 20, end: 40 }, { name: 'Exploitation', start: 35, end: 55 }, { name: 'Installation', start: 50, end: 70 }, { name: 'C2', start: 65, end: 100 }, { name: 'Actions', start: 80, end: 100 }],
    killChain: ['Reconnaissance', 'Weaponization', 'Delivery', 'Exploitation', 'Installation', 'C2', 'Actions on Objectives']
  },
  {
    id: 'c2', name: 'Typhoon Infrastructure', actor: 'Volt Typhoon', start: '2023-05-01', status: 'Active',
    sectors: ['Critical Infrastructure', 'Telecom', 'Energy'], regions: ['North America', 'Pacific'],
    vector: 'Living off the Land', iocCount: 11,
    diamond: { adversary: 'Volt Typhoon (PLA)', infrastructure: 'Compromised SOHO routers, residential proxies', capability: 'LOTL binaries (PowerShell, WMI, ntdsutil), minimal malware footprint', victim: 'US critical infrastructure operators, Guam military bases' },
    phases: [{ name: 'Reconnaissance', start: 0, end: 20 }, { name: 'Initial Access', start: 15, end: 35 }, { name: 'Persistence', start: 30, end: 60 }, { name: 'Lateral Movement', start: 50, end: 80 }, { name: 'Pre-positioning', start: 70, end: 100 }],
    killChain: ['Reconnaissance', 'Delivery', 'Exploitation', 'Installation', 'C2']
  },
  {
    id: 'c3', name: 'MOVEit Mayhem', actor: 'Cl0p', start: '2023-05-27', status: 'Concluded',
    sectors: ['Government', 'Finance', 'Healthcare', 'Education'], regions: ['Global'],
    vector: 'Zero-day Exploitation (SQLi)', iocCount: 8,
    diamond: { adversary: 'Cl0p / TA505 (Criminal)', infrastructure: 'Tor-hosted leak site, bulletproof hosting', capability: 'MOVEit Transfer zero-day (CVE-2023-34362), automated mass exploitation', victim: '2,500+ organizations, 60M+ individuals affected' },
    phases: [{ name: 'Zero-day Dev', start: 0, end: 20 }, { name: 'Mass Exploitation', start: 15, end: 40 }, { name: 'Data Exfiltration', start: 35, end: 60 }, { name: 'Extortion', start: 55, end: 100 }],
    killChain: ['Reconnaissance', 'Weaponization', 'Delivery', 'Exploitation', 'Actions on Objectives']
  },
  {
    id: 'c4', name: 'Scattered Social', actor: 'Scattered Spider', start: '2023-08-01', status: 'Active',
    sectors: ['Hospitality', 'Technology', 'Telecom'], regions: ['North America'],
    vector: 'Social Engineering / SIM Swapping', iocCount: 9,
    diamond: { adversary: 'Scattered Spider / UNC3944 (Cybercriminal)', infrastructure: 'Fake help desk portals, Okta tenant abuse', capability: 'Vishing, SIM swapping, MFA fatigue, Okta abuse, ALPHV ransomware', victim: 'MGM Resorts, Caesars Entertainment, Twilio, Cloudflare' },
    phases: [{ name: 'Social Engineering', start: 0, end: 30 }, { name: 'MFA Bypass', start: 20, end: 45 }, { name: 'Lateral Movement', start: 40, end: 65 }, { name: 'Ransomware', start: 60, end: 85 }, { name: 'Extortion', start: 80, end: 100 }],
    killChain: ['Reconnaissance', 'Delivery', 'Exploitation', 'Installation', 'C2', 'Actions on Objectives']
  },
  {
    id: 'c5', name: 'Salt Wiretap', actor: 'Salt Typhoon', start: '2024-01-01', status: 'Active',
    sectors: ['Telecom', 'ISP'], regions: ['North America'],
    vector: 'Network Device Exploitation', iocCount: 7,
    diamond: { adversary: 'Salt Typhoon (MSS)', infrastructure: 'Compromised telco edge devices, VPN concentrators', capability: 'Wiretap access to lawful intercept systems, persistent network implants', victim: 'AT&T, Verizon, T-Mobile, Lumen Technologies' },
    phases: [{ name: 'Edge Device Recon', start: 0, end: 20 }, { name: 'Initial Compromise', start: 15, end: 40 }, { name: 'Network Traversal', start: 35, end: 60 }, { name: 'Intercept Access', start: 55, end: 85 }, { name: 'Persistent Collection', start: 75, end: 100 }],
    killChain: ['Reconnaissance', 'Exploitation', 'Installation', 'C2', 'Actions on Objectives']
  },
  {
    id: 'c6', name: 'Healthcare Ransom Wave', actor: 'ALPHV/BlackCat', start: '2024-02-01', status: 'Dormant',
    sectors: ['Healthcare', 'Insurance'], regions: ['North America'],
    vector: 'Credential Stuffing + Ransomware', iocCount: 10,
    diamond: { adversary: 'ALPHV / BlackCat (RaaS Affiliate)', infrastructure: 'Tor-based leak site, affiliate program', capability: 'Rust-based ransomware, cross-platform (Windows/Linux/ESXi), data exfiltration', victim: 'Change Healthcare (UnitedHealth), disrupting US pharmacy operations' },
    phases: [{ name: 'Initial Access', start: 0, end: 15 }, { name: 'Privilege Escalation', start: 10, end: 30 }, { name: 'Data Exfiltration', start: 25, end: 55 }, { name: 'Encryption', start: 50, end: 70 }, { name: 'Ransom Demand', start: 65, end: 100 }],
    killChain: ['Delivery', 'Exploitation', 'Installation', 'C2', 'Actions on Objectives']
  },
  {
    id: 'c7', name: 'ProxyLogon Blitz', actor: 'Hafnium', start: '2021-01-01', status: 'Concluded',
    sectors: ['Government', 'Defense', 'Research', 'Legal'], regions: ['Global'],
    vector: 'Zero-day Exploitation', iocCount: 12,
    diamond: { adversary: 'Hafnium / Silk Typhoon (MSS)', infrastructure: 'Leased VPS servers, webshells deployed on victims', capability: 'ProxyLogon chain (CVE-2021-26855 + CVE-2021-27065), China Chopper webshells', victim: '250,000+ Exchange servers globally' },
    phases: [{ name: 'Zero-day Exploitation', start: 0, end: 25 }, { name: 'Webshell Deployment', start: 20, end: 45 }, { name: 'Mailbox Exfil', start: 40, end: 70 }, { name: 'Credential Harvest', start: 60, end: 90 }, { name: 'Lateral Movement', start: 80, end: 100 }],
    killChain: ['Exploitation', 'Installation', 'C2', 'Actions on Objectives']
  },
  {
    id: 'c8', name: 'ShadowPad Supply Chain', actor: 'Winnti', start: '2022-03-01', status: 'Active',
    sectors: ['Technology', 'Gaming', 'Manufacturing'], regions: ['Asia', 'Europe'],
    vector: 'Software Supply Chain', iocCount: 8,
    diamond: { adversary: 'Winnti / APT41 (MSS Contractor)', infrastructure: 'Compromised software build pipelines, signed malware', capability: 'ShadowPad modular backdoor, digitally-signed trojans, supply chain implants', victim: 'Software vendors, downstream customers' },
    phases: [{ name: 'Vendor Compromise', start: 0, end: 20 }, { name: 'Build Poisoning', start: 15, end: 40 }, { name: 'Distribution', start: 35, end: 55 }, { name: 'Activation', start: 50, end: 75 }, { name: 'Espionage', start: 70, end: 100 }],
    killChain: ['Reconnaissance', 'Weaponization', 'Delivery', 'Installation', 'C2', 'Actions on Objectives']
  },
  {
    id: 'c9', name: 'Kaseya Cascade', actor: 'REvil', start: '2021-07-02', status: 'Concluded',
    sectors: ['Technology', 'MSP', 'SMB'], regions: ['Global'],
    vector: 'MSP Supply Chain Attack', iocCount: 6,
    diamond: { adversary: 'REvil / Sodinokibi (RaaS)', infrastructure: 'Affiliate network, Bitcoin/Monero payment', capability: 'VSA server zero-day, mass ransomware deployment via MSP tools', victim: '1,500+ businesses via ~60 MSPs using Kaseya VSA' },
    phases: [{ name: 'VSA Zero-day', start: 0, end: 20 }, { name: 'MSP Compromise', start: 15, end: 40 }, { name: 'Mass Deployment', start: 35, end: 60 }, { name: 'Encryption', start: 55, end: 80 }, { name: '$70M Demand', start: 75, end: 100 }],
    killChain: ['Weaponization', 'Delivery', 'Exploitation', 'Installation', 'Actions on Objectives']
  },
  {
    id: 'c10', name: 'Academic Harvest', actor: 'Charming Kitten', start: '2025-06-01', status: 'Active',
    sectors: ['Academics', 'Think Tanks', 'Media'], regions: ['North America', 'Europe', 'Middle East'],
    vector: 'Spearphishing', iocCount: 7,
    diamond: { adversary: 'Charming Kitten / APT35 (IRGC)', infrastructure: 'Spoofed academic portals, Google/Yahoo phishing kits', capability: 'HYPERSCRAPE email harvester, credential phishing, 2FA interception', victim: 'University researchers, policy analysts, journalists' },
    phases: [{ name: 'Target Research', start: 0, end: 20 }, { name: 'Lure Creation', start: 15, end: 35 }, { name: 'Phishing', start: 30, end: 55 }, { name: 'Credential Harvest', start: 50, end: 75 }, { name: 'Email Exfil', start: 70, end: 100 }],
    killChain: ['Reconnaissance', 'Weaponization', 'Delivery', 'Exploitation', 'Actions on Objectives']
  },
  {
    id: 'c11', name: 'Conti Costa Rica', actor: 'Conti', start: '2022-04-17', status: 'Concluded',
    sectors: ['Government'], regions: ['Central America'],
    vector: 'Phishing + Lateral Movement', iocCount: 9,
    diamond: { adversary: 'Conti / Wizard Spider (RaaS)', infrastructure: 'Tor leak site, TrickBot/BazarLoader distribution', capability: 'Conti ransomware, TrickBot initial access, Cobalt Strike post-exploitation', victim: 'Costa Rica government (27 ministries), national emergency declared' },
    phases: [{ name: 'Initial Phishing', start: 0, end: 15 }, { name: 'TrickBot Deploy', start: 10, end: 30 }, { name: 'Cobalt Strike', start: 25, end: 50 }, { name: 'Lateral Movement', start: 45, end: 70 }, { name: 'Encryption', start: 65, end: 85 }, { name: '$20M Demand', start: 80, end: 100 }],
    killChain: ['Reconnaissance', 'Delivery', 'Exploitation', 'Installation', 'C2', 'Actions on Objectives']
  },
  {
    id: 'c12', name: 'LockBit Global Rampage', actor: 'LockBit', start: '2023-01-01', status: 'Dormant',
    sectors: ['Manufacturing', 'Healthcare', 'Government', 'Finance'], regions: ['Global'],
    vector: 'Affiliate RaaS Model', iocCount: 13,
    diamond: { adversary: 'LockBit (RaaS Operator + Affiliates)', infrastructure: 'Tor infrastructure, StealBit exfil tool, affiliate panel', capability: 'LockBit 3.0 encryptor, bug bounty for vulnerabilities, triple extortion', victim: 'Boeing, ICBC, Royal Mail, 1,700+ US organizations' },
    phases: [{ name: 'Affiliate Recruitment', start: 0, end: 15 }, { name: 'Initial Access', start: 10, end: 35 }, { name: 'Data Theft', start: 30, end: 55 }, { name: 'Encryption', start: 50, end: 75 }, { name: 'Triple Extortion', start: 70, end: 100 }],
    killChain: ['Reconnaissance', 'Delivery', 'Exploitation', 'Installation', 'C2', 'Actions on Objectives']
  },
];

// ============================================================================
// SAMPLE STIX 2.1 BUNDLE
// ============================================================================
const SAMPLE_STIX = {
  type: 'bundle', id: 'bundle--a1b2c3d4-e5f6-7890-abcd-ef1234567890', spec_version: '2.1',
  objects: [
    { type: 'threat-actor', id: 'threat-actor--apt29', created: '2026-01-15T00:00:00Z', name: 'APT29', description: 'Russian SVR-linked espionage group', threat_actor_types: ['nation-state'], aliases: ['Cozy Bear', 'NOBELIUM'], sophistication: 'expert', resource_level: 'government', primary_motivation: 'organizational-gain' },
    { type: 'threat-actor', id: 'threat-actor--volt-typhoon', created: '2026-03-01T00:00:00Z', name: 'Volt Typhoon', description: 'Chinese PLA-linked critical infrastructure targeting group', threat_actor_types: ['nation-state'], aliases: ['Bronze Silhouette'], sophistication: 'expert', resource_level: 'government', primary_motivation: 'organizational-gain' },
    { type: 'malware', id: 'malware--sunburst', created: '2026-01-15T00:00:00Z', name: 'SUNBURST', description: 'Backdoor distributed via SolarWinds Orion supply chain', malware_types: ['backdoor', 'trojan'], is_family: true },
    { type: 'malware', id: 'malware--cobalt-strike', created: '2026-01-15T00:00:00Z', name: 'Cobalt Strike', description: 'Commercial adversary simulation tool abused by threat actors', malware_types: ['backdoor', 'remote-access-trojan'], is_family: true },
    { type: 'malware', id: 'malware--lockbit', created: '2026-02-01T00:00:00Z', name: 'LockBit 3.0', description: 'Ransomware-as-a-Service platform with affiliate model', malware_types: ['ransomware'], is_family: true },
    { type: 'malware', id: 'malware--teardrop', created: '2026-01-15T00:00:00Z', name: 'TEARDROP', description: 'Memory-only dropper used in SolarWinds campaign', malware_types: ['dropper'], is_family: false },
    { type: 'attack-pattern', id: 'attack-pattern--t1195', created: '2026-01-15T00:00:00Z', name: 'Supply Chain Compromise', description: 'Adversaries manipulate products or delivery mechanisms prior to receipt by final consumer', external_references: [{ source_name: 'mitre-attack', external_id: 'T1195' }] },
    { type: 'attack-pattern', id: 'attack-pattern--t1059', created: '2026-01-15T00:00:00Z', name: 'Command and Scripting Interpreter', description: 'Adversaries abuse command and script interpreters', external_references: [{ source_name: 'mitre-attack', external_id: 'T1059' }] },
    { type: 'attack-pattern', id: 'attack-pattern--t1486', created: '2026-02-01T00:00:00Z', name: 'Data Encrypted for Impact', description: 'Adversaries encrypt data on target systems to interrupt availability', external_references: [{ source_name: 'mitre-attack', external_id: 'T1486' }] },
    { type: 'attack-pattern', id: 'attack-pattern--t1078', created: '2026-03-01T00:00:00Z', name: 'Valid Accounts', description: 'Adversaries obtain and abuse credentials of existing accounts', external_references: [{ source_name: 'mitre-attack', external_id: 'T1078' }] },
    { type: 'attack-pattern', id: 'attack-pattern--t1566', created: '2026-01-15T00:00:00Z', name: 'Phishing', description: 'Adversaries send phishing messages to gain access', external_references: [{ source_name: 'mitre-attack', external_id: 'T1566' }] },
    { type: 'indicator', id: 'indicator--avsvmcloud', created: '2026-01-15T00:00:00Z', name: 'SUNBURST C2 Domain', description: 'C2 domain for SUNBURST backdoor', pattern: "[domain-name:value = 'avsvmcloud.com']", pattern_type: 'stix', valid_from: '2020-12-13T00:00:00Z', indicator_types: ['malicious-activity'] },
    { type: 'indicator', id: 'indicator--apt29-ip', created: '2026-01-15T00:00:00Z', name: 'APT29 C2 IP', description: 'Known APT29 command and control server', pattern: "[ipv4-addr:value = '13.59.205.66']", pattern_type: 'stix', valid_from: '2021-01-01T00:00:00Z', indicator_types: ['malicious-activity'] },
    { type: 'indicator', id: 'indicator--lockbit-hash', created: '2026-02-01T00:00:00Z', name: 'LockBit Encryptor', description: 'SHA256 hash of LockBit 3.0 encryptor binary', pattern: "[file:hashes.'SHA-256' = 'c6d7e8f9a1b2c3d4...']", pattern_type: 'stix', valid_from: '2023-06-01T00:00:00Z', indicator_types: ['malicious-activity'] },
    { type: 'campaign', id: 'campaign--solarflare', created: '2026-01-15T00:00:00Z', name: 'Operation SolarFlare', description: 'Supply chain attack via SolarWinds Orion update mechanism' },
    { type: 'campaign', id: 'campaign--typhoon-infra', created: '2026-03-01T00:00:00Z', name: 'Typhoon Infrastructure', description: 'Chinese pre-positioning in US critical infrastructure' },
    { type: 'infrastructure', id: 'infrastructure--cobalt-c2', created: '2026-01-15T00:00:00Z', name: 'Cobalt Strike C2 Cluster', description: 'Network of Cobalt Strike team servers', infrastructure_types: ['command-and-control'] },
    { type: 'infrastructure', id: 'infrastructure--soho-proxy', created: '2026-03-01T00:00:00Z', name: 'SOHO Router Proxy Network', description: 'Compromised residential routers used as relay points', infrastructure_types: ['anonymization'] },
    { type: 'relationship', id: 'relationship--1', created: '2026-01-15T00:00:00Z', relationship_type: 'uses', source_ref: 'threat-actor--apt29', target_ref: 'malware--sunburst' },
    { type: 'relationship', id: 'relationship--2', created: '2026-01-15T00:00:00Z', relationship_type: 'uses', source_ref: 'threat-actor--apt29', target_ref: 'malware--cobalt-strike' },
    { type: 'relationship', id: 'relationship--3', created: '2026-01-15T00:00:00Z', relationship_type: 'uses', source_ref: 'threat-actor--apt29', target_ref: 'attack-pattern--t1195' },
    { type: 'relationship', id: 'relationship--4', created: '2026-01-15T00:00:00Z', relationship_type: 'uses', source_ref: 'malware--sunburst', target_ref: 'attack-pattern--t1059' },
    { type: 'relationship', id: 'relationship--5', created: '2026-01-15T00:00:00Z', relationship_type: 'drops', source_ref: 'malware--sunburst', target_ref: 'malware--teardrop' },
    { type: 'relationship', id: 'relationship--6', created: '2026-01-15T00:00:00Z', relationship_type: 'indicates', source_ref: 'indicator--avsvmcloud', target_ref: 'malware--sunburst' },
    { type: 'relationship', id: 'relationship--7', created: '2026-01-15T00:00:00Z', relationship_type: 'indicates', source_ref: 'indicator--apt29-ip', target_ref: 'threat-actor--apt29' },
    { type: 'relationship', id: 'relationship--8', created: '2026-01-15T00:00:00Z', relationship_type: 'attributed-to', source_ref: 'campaign--solarflare', target_ref: 'threat-actor--apt29' },
    { type: 'relationship', id: 'relationship--9', created: '2026-03-01T00:00:00Z', relationship_type: 'attributed-to', source_ref: 'campaign--typhoon-infra', target_ref: 'threat-actor--volt-typhoon' },
    { type: 'relationship', id: 'relationship--10', created: '2026-03-01T00:00:00Z', relationship_type: 'uses', source_ref: 'threat-actor--volt-typhoon', target_ref: 'attack-pattern--t1078' },
    { type: 'relationship', id: 'relationship--11', created: '2026-03-01T00:00:00Z', relationship_type: 'uses', source_ref: 'campaign--typhoon-infra', target_ref: 'infrastructure--soho-proxy' },
    { type: 'relationship', id: 'relationship--12', created: '2026-01-15T00:00:00Z', relationship_type: 'uses', source_ref: 'campaign--solarflare', target_ref: 'infrastructure--cobalt-c2' },
    { type: 'relationship', id: 'relationship--13', created: '2026-02-01T00:00:00Z', relationship_type: 'uses', source_ref: 'malware--lockbit', target_ref: 'attack-pattern--t1486' },
    { type: 'relationship', id: 'relationship--14', created: '2026-02-01T00:00:00Z', relationship_type: 'indicates', source_ref: 'indicator--lockbit-hash', target_ref: 'malware--lockbit' },
  ]
};

// ============================================================================
// FEED DATA
// The feed files under /data/feeds/ are saved snapshots written by
// scripts/refresh-feeds.mjs before a release; ThreatFox, URLhaus and Botnet C2 now need a key and
// are no longer refreshed. Each file is { updated, source, count, data: [...] }.
// count/updated start null and are filled from the files when they load.
// ============================================================================
const FEED_SOURCES = [
  { id: 'cisa-kev', name: 'CISA KEV', desc: 'Known Exploited Vulnerabilities Catalog', url: '/data/feeds/cisa-kev.json', count: null, updated: null, status: 'pending' },
  { id: 'threatfox', name: 'ThreatFox IOCs', desc: 'Indicators of Compromise from abuse.ch', url: '/data/feeds/threat-iocs.json', count: null, updated: null, status: 'pending' },
  { id: 'urlhaus', name: 'URLhaus', desc: 'Malicious URL tracking by abuse.ch', url: '/data/feeds/malware-urls.json', count: null, updated: null, status: 'pending' },
  { id: 'botnet-c2', name: 'Botnet C2', desc: 'Botnet command and control trackers', url: '/data/feeds/botnet-c2.json', count: null, updated: null, status: 'pending' },
  { id: 'malwarebazaar', name: 'MalwareBazaar', desc: 'Malware sample sharing platform', url: null, count: null, updated: null, status: 'not-connected' },
];

// Feed files wrap entries as { data: [...] }; older files may be a bare array.
function _orFeedEntries(json) {
  if (Array.isArray(json)) return json;
  if (json && Array.isArray(json.data)) return json.data;
  return [];
}

// Map one raw snapshot entry to a Combined Feed row, per source format.
function _orFeedRow(feedId, feedName, e) {
  var day = function(v) { return v ? String(v).slice(0, 10) : ''; };
  if (feedId === 'cisa-kev') {
    return { date: day(e.dateAdded), feed: feedName, type: 'CVE', value: e.cve || e.cveID || '', severity: e.knownRansomware === 'Known' || e.knownRansomwareCampaignUse === 'Known' ? 'Critical' : 'High', details: e.name || e.vulnerabilityName || ((e.vendor || '') + ' ' + (e.product || '')).trim() };
  }
  if (feedId === 'threatfox') {
    var conf = +e.confidenceLevel || 0;
    return { date: day(e.firstSeen), feed: feedName, type: e.iocType || 'IOC', value: e.iocValue || e.ioc_value || e.ioc || '', severity: conf >= 90 ? 'High' : conf >= 50 ? 'Medium' : 'Low', details: (e.malware || '') + (e.tags && e.tags.length ? ' [' + e.tags.join(', ') + ']' : '') };
  }
  if (feedId === 'urlhaus') {
    return { date: day(e.dateAdded), feed: feedName, type: 'URL', value: e.url || '', severity: e.status === 'online' ? 'High' : 'Medium', details: (e.threat || '') + (e.status ? ' (' + e.status + ')' : '') };
  }
  if (feedId === 'botnet-c2') {
    return { date: day(e.firstSeen || e.lastOnline), feed: feedName, type: 'IP', value: e.ip ? e.ip + (e.port ? ':' + e.port : '') : '', severity: e.status === 'online' ? 'High' : 'Medium', details: (e.malware || '') + (e.country ? ' / ' + e.country : '') + (e.status ? ' (' + e.status + ')' : '') };
  }
  return { date: day(e.date || e.dateAdded), feed: feedName, type: e.type || 'IOC', value: e.value || e.ip || e.url || JSON.stringify(e).slice(0, 40), severity: e.severity || 'Medium', details: e.description || e.name || '' };
}

// Built-in example rows, shown (and labelled as example data) only when no feed snapshot loads.
const FALLBACK_FEED = [
  { date: '2026-09-21', feed: 'CISA KEV', type: 'CVE', value: 'CVE-2024-3400', severity: 'Critical', details: 'PAN-OS GlobalProtect command injection' },
  { date: '2026-09-21', feed: 'CISA KEV', type: 'CVE', value: 'CVE-2024-21762', severity: 'Critical', details: 'FortiOS SSL VPN out-of-bounds write' },
  { date: '2026-09-20', feed: 'ThreatFox', type: 'IP', value: '185.86.148.27', severity: 'High', details: 'APT28 Cobalt Strike C2' },
  { date: '2026-09-20', feed: 'ThreatFox', type: 'Domain', value: 'update-system32.com', severity: 'High', details: 'APT41 malware distribution' },
  { date: '2026-09-20', feed: 'URLhaus', type: 'URL', value: 'http://185.86.148.27:8443/api/beacon', severity: 'Critical', details: 'Cobalt Strike beacon endpoint' },
  { date: '2026-09-19', feed: 'Botnet C2', type: 'IP', value: '92.118.160.22', severity: 'High', details: 'Emotet distribution server' },
  { date: '2026-09-19', feed: 'ThreatFox', type: 'Hash-SHA256', value: 'c6d7e8f9a1b2...', severity: 'Critical', details: 'LockBit 3.0 encryptor sample' },
  { date: '2026-09-19', feed: 'URLhaus', type: 'URL', value: 'https://cdn-update.cloud-service-auth.net/payload.dll', severity: 'High', details: 'Scattered Spider loader' },
  { date: '2026-09-18', feed: 'CISA KEV', type: 'CVE', value: 'CVE-2024-21887', severity: 'Critical', details: 'Ivanti Connect Secure command injection' },
  { date: '2026-09-18', feed: 'MalwareBazaar', type: 'Hash-MD5', value: 'b5c6d7e8f9a1b2c3...', severity: 'Critical', details: 'BlackCat ransomware sample' },
  { date: '2026-09-17', feed: 'Botnet C2', type: 'IP', value: '23.227.196.55', severity: 'Medium', details: 'Mirai botnet C2' },
  { date: '2026-09-17', feed: 'ThreatFox', type: 'IP', value: '37.120.247.89', severity: 'High', details: 'RedLine Stealer C2' },
  { date: '2026-09-16', feed: 'URLhaus', type: 'URL', value: 'https://kitten-research-portal.org/auth/login.php', severity: 'Medium', details: 'Charming Kitten credential harvester' },
  { date: '2026-09-16', feed: 'CISA KEV', type: 'CVE', value: 'CVE-2023-4966', severity: 'Critical', details: 'Citrix Bleed information disclosure' },
  { date: '2026-09-15', feed: 'MalwareBazaar', type: 'Hash-SHA256', value: 'a7d3c2f1e8b6...', severity: 'High', details: 'AppleJeus cryptocurrency trojan' },
];

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================
function _orFmtDate(d) { return new Date(d).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }); }
function _orTimeAgo(ts) {
  var d = Date.now() - new Date(ts).getTime(), s = Math.floor(d / 1000);
  if (s < 60) return s + 's ago'; if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ago'; return Math.floor(s / 86400) + 'd ago';
}
function _orSevColor(sev) {
  if (sev === 'Critical') return '#ff1744';
  if (sev === 'High') return '#ff9100';
  if (sev === 'Medium') return '#ffd600';
  if (sev === 'Low') return '#00e676';
  return '#00e5ff';
}
function _orSevBg(sev) {
  if (sev === 'Critical') return 'rgba(255,23,68,.12)';
  if (sev === 'High') return 'rgba(255,145,0,.12)';
  if (sev === 'Medium') return 'rgba(255,214,0,.12)';
  if (sev === 'Low') return 'rgba(0,230,118,.12)';
  return 'rgba(0,229,255,.12)';
}
function _orTypeColor(t) {
  var map = { IP: '#3b82f6', Domain: '#8b5cf6', 'Hash-MD5': '#f97316', 'Hash-SHA256': '#f97316', URL: '#06b6d4', Email: '#ec4899', CVE: '#ef4444' };
  return map[t] || '#94a3b8';
}
function _orNationFlag(n) {
  var map = { 'Russia': 'RU', 'China': 'CN', 'North Korea': 'KP', 'Iran': 'IR', 'United States': 'US', 'Vietnam': 'VN', 'South Korea': 'KR', 'India': 'IN', 'US/UK': 'US' };
  return map[n] || '??';
}

// ============================================================================
// ATT&CK TECHNIQUE LOOKUP (name + tactic for the ids present in the library)
// ============================================================================
var OR_TECH_INFO = {
  T1001: { name: 'Data Obfuscation', tactic: 'Command and Control' },
  T1003: { name: 'OS Credential Dumping', tactic: 'Credential Access' },
  T1005: { name: 'Data from Local System', tactic: 'Collection' },
  T1014: { name: 'Rootkit', tactic: 'Defense Evasion' },
  T1021: { name: 'Remote Services', tactic: 'Lateral Movement' },
  T1027: { name: 'Obfuscated Files or Information', tactic: 'Defense Evasion' },
  T1041: { name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration' },
  T1046: { name: 'Network Service Discovery', tactic: 'Discovery' },
  T1048: { name: 'Exfiltration Over Alternative Protocol', tactic: 'Exfiltration' },
  T1053: { name: 'Scheduled Task/Job', tactic: 'Execution' },
  T1055: { name: 'Process Injection', tactic: 'Defense Evasion' },
  T1056: { name: 'Input Capture', tactic: 'Credential Access' },
  T1059: { name: 'Command and Scripting Interpreter', tactic: 'Execution' },
  T1071: { name: 'Application Layer Protocol', tactic: 'Command and Control' },
  T1078: { name: 'Valid Accounts', tactic: 'Initial Access' },
  T1098: { name: 'Account Manipulation', tactic: 'Persistence' },
  T1105: { name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
  T1114: { name: 'Email Collection', tactic: 'Collection' },
  T1132: { name: 'Data Encoding', tactic: 'Command and Control' },
  T1189: { name: 'Drive-by Compromise', tactic: 'Initial Access' },
  T1190: { name: 'Exploit Public-Facing Application', tactic: 'Initial Access' },
  T1195: { name: 'Supply Chain Compromise', tactic: 'Initial Access' },
  T1199: { name: 'Trusted Relationship', tactic: 'Initial Access' },
  T1203: { name: 'Exploitation for Client Execution', tactic: 'Execution' },
  T1204: { name: 'User Execution', tactic: 'Execution' },
  T1486: { name: 'Data Encrypted for Impact', tactic: 'Impact' },
  T1490: { name: 'Inhibit System Recovery', tactic: 'Impact' },
  T1498: { name: 'Network Denial of Service', tactic: 'Impact' },
  T1505: { name: 'Server Software Component', tactic: 'Persistence' },
  T1539: { name: 'Steal Web Session Cookie', tactic: 'Credential Access' },
  T1542: { name: 'Pre-OS Boot', tactic: 'Defense Evasion' },
  T1547: { name: 'Boot or Logon Autostart Execution', tactic: 'Persistence' },
  T1555: { name: 'Credentials from Password Stores', tactic: 'Credential Access' },
  T1561: { name: 'Disk Wipe', tactic: 'Impact' },
  T1562: { name: 'Impair Defenses', tactic: 'Defense Evasion' },
  T1567: { name: 'Exfiltration Over Web Service', tactic: 'Exfiltration' },
  T1621: { name: 'Multi-Factor Authentication Request Generation', tactic: 'Credential Access' },
  T1657: { name: 'Financial Theft', tactic: 'Impact' }
};
function _orTechName(id) { var t = OR_TECH_INFO[id]; return t ? t.name : 'Unknown Technique'; }
function _orTechTactic(id) { var t = OR_TECH_INFO[id]; return t ? t.tactic : 'Unknown'; }

// Canonical ATT&CK tactic ordering — used to sequence an adversary-emulation
// plan into ordered kill-chain phases (Initial Access first, Impact last).
var OR_TACTIC_ORDER = [
  'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation',
  'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement',
  'Collection', 'Command and Control', 'Exfiltration', 'Impact'
];
function _orTacticRank(tactic) {
  var i = OR_TACTIC_ORDER.indexOf(tactic);
  return i === -1 ? OR_TACTIC_ORDER.length : i;
}
// What a defensive/purple team validates when a technique from each tactic is
// emulated — i.e. the blue-side detection the emulation step exercises.
var OR_TACTIC_VALIDATES = {
  'Initial Access': 'Perimeter, email and public-facing-app controls: is the delivery/exploit attempt caught at the door?',
  'Execution': 'Endpoint execution telemetry: does EDR flag the script/command interpreter activity?',
  'Persistence': 'Persistence auditing: are scheduled tasks, autoruns and account changes alerted on?',
  'Privilege Escalation': 'Privilege-abuse detection: are token/priv changes and escalation attempts surfaced?',
  'Defense Evasion': 'Tamper protection: are log clearing, obfuscation and defense-impairing actions detected?',
  'Credential Access': 'Credential-theft detection: is LSASS/dumping and stored-credential access alerted?',
  'Discovery': 'Recon detection: are internal scanning and enumeration bursts noticed?',
  'Lateral Movement': 'East-west monitoring: are remote-service and internal auth anomalies caught?',
  'Collection': 'Data-staging detection: is bulk local/email collection flagged before exfil?',
  'Command and Control': 'Network detection: are beaconing, anomalous protocols and DNS tunneling alerted?',
  'Exfiltration': 'DLP & egress monitoring: are large or abnormal outbound transfers blocked?',
  'Impact': 'Backup/recovery & anti-ransomware: is mass encryption, wiping or DoS detected and contained?',
  'Unknown': 'General SOC visibility: is this activity logged and reviewable at all?'
};

// ============================================================================
// IOC CLASSIFICATION + DEFANG / REFANG
// ============================================================================
// Classify a single indicator string into a coarse type.
function _orClassifyIOC(raw) {
  var v = String(raw == null ? '' : raw).trim();
  if (!v) return 'Unknown';
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2}$/.test(v)) return 'CIDR';
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(v)) {
    return v.split('.').every(function(o) { return parseInt(o, 10) <= 255; }) ? 'IPv4' : 'Unknown';
  }
  if (/^[a-f0-9]{32}$/i.test(v)) return 'Hash-MD5';
  if (/^[a-f0-9]{40}$/i.test(v)) return 'Hash-SHA1';
  if (/^[a-f0-9]{64}$/i.test(v)) return 'Hash-SHA256';
  if (/^(https?|ftp|hxxps?):\/\//i.test(v) || /\[:\/\/\]/.test(v)) return 'URL';
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v)) return 'Email';
  if (/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(v) || /\.onion$/i.test(v)) return 'Domain';
  if (/^[a-f0-9]{8,}$/i.test(v)) return 'Hash';
  return 'Unknown';
}
// Defang an indicator so it cannot be accidentally clicked/resolved.
function _orDefang(s) {
  return String(s == null ? '' : s)
    .replace(/https/gi, 'hxxps').replace(/http/gi, 'hxxp')
    .replace(/:\/\//g, '[://]')
    .replace(/\./g, '[.]')
    .replace(/@/g, '[@]');
}
// Reverse a defanged indicator back to its live form.
function _orRefang(s) {
  return String(s == null ? '' : s)
    .replace(/\[\.\]/g, '.').replace(/\[@\]/g, '@').replace(/\[:\/\/\]/g, '://')
    .replace(/hxxps/gi, 'https').replace(/hxxp/gi, 'http')
    .replace(/\[\.]|\(\.\)|\{\.\}/g, '.');
}
// True when an IPv4 shares its /24 with another IPv4 or CIDR (a "near" match).
function _orSameSlash24(a, b) {
  var ma = String(a).match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/);
  var mb = String(b).match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})[./]/);
  return !!(ma && mb && ma[1] === mb[1]);
}
// Cross-reference an indicator against the actor library + IOC database.
// Returns [{ actor, kind:'exact'|'near' }].
function _orAttributeIOC(value) {
  var v = String(value == null ? '' : value).toLowerCase();
  if (!v) return [];
  var hits = [];
  function add(name, kind) {
    var ex = hits.find(function(h) { return h.actor === name; });
    if (!ex) hits.push({ actor: name, kind: kind });
    else if (kind === 'exact') ex.kind = 'exact';
  }
  APT_DB.forEach(function(a) {
    var exact = a.iocs.some(function(x) { return String(x).toLowerCase() === v; });
    if (exact) { add(a.name, 'exact'); return; }
    if (a.iocs.some(function(x) { return _orSameSlash24(value, x); })) add(a.name, 'near');
  });
  IOC_DB.forEach(function(i) {
    if (String(i.value).toLowerCase() !== v) return;
    (i.tags || []).forEach(function(t) { var act = _orFindActor(t); if (act) add(act.name, 'exact'); });
  });
  return hits;
}

// ============================================================================
// SECURITY GRAPH EXPORT
// ============================================================================
// Built-in IOC and campaign records are demo data and are tagged "simulated";
// IOCs the analyst adds or imports are sent untagged. The actor library is
// public reference material (real APT groups) and is tagged "reference".
var _OR_BUILTIN_IOC_IDS = {};
IOC_DB.forEach(function(i) { _OR_BUILTIN_IOC_IDS[i.id] = true; });

function _orGraphSev(s) {
  var v = String(s || '').toLowerCase();
  return ['critical', 'high', 'medium', 'low', 'info'].indexOf(v) !== -1 ? v : null;
}

// Map an ORACLE indicator (type label + value) to a Security Graph entity type.
function _orGraphType(type, value) {
  var v = String(value || '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return 'IP';
  if (type === 'Domain') return 'DOMAIN';
  if (type === 'CVE') return 'VULNERABILITY';
  // Untyped values (actor library): infer a bare domain; CIDRs, hashes, etc. stay indicators
  if (!type && /^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i.test(v)) return 'DOMAIN';
  return 'INDICATOR';
}

// Resolve an actor from a name, alias, or IOC tag.
function _orFindActor(label) {
  var q = String(label || '').toLowerCase();
  if (!q) return null;
  return APT_DB.find(function(a) {
    return a.name.toLowerCase() === q || a.aliases.some(function(al) { return al.toLowerCase() === q; });
  }) || null;
}

function _orActorItem(a) {
  return {
    type: 'THREAT_ACTOR', name: a.name,
    data: { aliases: a.aliases.join(', '), nation: a.nation, agency: a.agency || '', motivation: a.motivation, sectors: a.sectors.join(', '), since: a.since, techniques: a.techniques.join(', '), source: 'ORACLE actor library' },
    opts: { tags: ['oracle', 'threat-actor', 'reference'] }
  };
}

function _orCampaignItem(camp) {
  return {
    type: 'CAMPAIGN', name: camp.name,
    data: { actor: camp.actor, status: camp.status, start: camp.start, vector: camp.vector, sectors: camp.sectors.join(', '), regions: camp.regions.join(', '), simulated: true },
    opts: { tags: ['oracle', 'campaign', 'simulated'] }
  };
}

// Sends one item at a time so results line up with inputs; tally accumulates counts.
function _orGraphPush(gb, tally, item) {
  var r = gb.sendToGraph('ORACLE', [item], undefined, true);
  tally.created += r.created; tally.updated += r.updated;
  return r.entities[0] || null;
}

// Wraps the lazy bridge import, button state, and the single summary toast.
function _orSendGraph(btn, label, build) {
  btn.disabled = true;
  import('/js/graph-bridge.js?v=20261028c').then(function(gb) {
    var tally = { created: 0, updated: 0, links: 0 };
    var actorCache = {};
    var ctx = {
      push: function(item) { return _orGraphPush(gb, tally, item); },
      actor: function(a) {
        if (!actorCache[a.id]) actorCache[a.id] = _orGraphPush(gb, tally, _orActorItem(a));
        return actorCache[a.id];
      },
      link: function(from, to, rel) { if (from && to && gb.linkEntities(from.id, to.id, rel)) tally.links++; }
    };
    build(ctx);
    btn.textContent = 'Sent: ' + tally.created + ' new, ' + tally.updated + ' merged';
    gb.showGraphToast('Security Graph: ' + label + ' - ' + tally.created + ' added, ' + tally.updated + ' updated, ' + tally.links + ' links');
  }).catch(function() { btn.textContent = 'Security Graph unavailable'; btn.disabled = false; });
}

function _orSendIOCs(btn, list) {
  _orSendGraph(btn, list.length + ' IOCs', function(g) {
    list.forEach(function(i) {
      var sim = !!_OR_BUILTIN_IOC_IDS[i.id];
      var tags = ['oracle', 'ioc'].concat(sim ? ['simulated'] : []).concat(i.tags || []);
      var ent = g.push({
        type: _orGraphType(i.type, i.value), name: i.value,
        data: { iocType: i.type, confidence: i.confidence, source: i.source, added: i.added, notes: i.notes || '', simulated: sim },
        opts: { tags: tags, severity: _orGraphSev(i.severity) }
      });
      (i.tags || []).forEach(function(t) {
        var a = _orFindActor(t);
        // A CVE is exploited by the actor; every other IOC is attributed to it.
        if (a) { if (ent && ent.type === 'VULNERABILITY') g.link(g.actor(a), ent, 'exploits'); else g.link(ent, g.actor(a), 'attributed_to'); }
      });
    });
  });
}

function _orSendActors(btn, list) {
  _orSendGraph(btn, list.length + ' actors', function(g) {
    list.forEach(function(a) {
      var actorEnt = g.actor(a);
      a.iocs.forEach(function(v) {
        var ent = g.push({
          type: _orGraphType('', v), name: v,
          data: { iocType: 'Actor IOC', actor: a.name, source: 'ORACLE actor library', simulated: true },
          opts: { tags: ['oracle', 'ioc', 'simulated', a.name] }
        });
        g.link(ent, actorEnt, 'attributed_to');
      });
    });
  });
}

function _orSendCampaigns(btn, list) {
  _orSendGraph(btn, list.length + ' campaigns', function(g) {
    list.forEach(function(camp) {
      var campEnt = g.push(_orCampaignItem(camp));
      var a = _orFindActor(camp.actor);
      if (a) g.link(campEnt, g.actor(a), 'attributed_to');
    });
  });
}

// ============================================================================
// MAIN RENDER
// ============================================================================
var _orInterval = null;

export function cleanupOracle() {
  if (_orInterval) { clearInterval(_orInterval); _orInterval = null; }
  if (window._oracleTimers) {
    window._oracleTimers.forEach(function(t) { clearTimeout(t); clearInterval(t); });
    window._oracleTimers = [];
  }
}

export function renderOracle(main) {
  var activeTab = 'dashboard';
  // The user's working IOC list starts empty; it is filled only by Add IOC /
  // Bulk Import. IOC_DB remains a read-only reference used for attribution.
  var iocs = [];
  var feedData = FALLBACK_FEED.slice();
  var feedIsFallback = true;   // true while feedData holds the built-in example rows

  // Load every feed snapshot. Replaces the example rows with real snapshot
  // rows when at least one file loads; otherwise keeps (and labels) the examples.
  function loadFeeds(done) {
    var sources = FEED_SOURCES.filter(function(f) { return f.url; });
    var pending = sources.length;
    var rows = [];
    function finish() {
      if (--pending > 0) return;
      if (rows.length) {
        rows.sort(function(a, b) { return String(b.date).localeCompare(String(a.date)); });
        feedData = rows;
        feedIsFallback = false;
      } else {
        feedData = FALLBACK_FEED.slice();
        feedIsFallback = true;
      }
      if (typeof done === 'function') done();
    }
    sources.forEach(function(f) {
      fetch(f.url).then(function(r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); }).then(function(json) {
        var entries = _orFeedEntries(json);
        f.count = entries.length;
        f.updated = (json && !Array.isArray(json) && json.updated) || null;
        f.status = 'loaded';
        entries.slice(0, 25).forEach(function(e) {
          var row = _orFeedRow(f.id, f.name, e);
          if (row.value) rows.push(row);
        });
        finish();
      }).catch(function() { f.status = 'error'; f.count = null; finish(); });
    });
  }
  var stixBundle = null;
  var selectedStixNode = null;
  var actorSearch = '';
  var actorNationFilter = '';
  var iocSearch = '';
  var iocTypeFilter = '';
  var selectedCampaign = null;
  var reportType = 'executive';
  // New feature state
  var graphActor = APT_DB[0].id;
  var graphMode = 'related';
  var graphSel = null;
  var cmpA = APT_DB[0].id;
  var cmpB = APT_DB[1] ? APT_DB[1].id : APT_DB[0].id;
  var enrichInput = '';
  var enrichDefang = true;
  var enrichResults = null;
  var covTech = null;
  // Operational-mode panels
  var reconActor = APT_DB[0].id;   // SCOUTING: adversary recon target
  var emuActor = APT_DB[0].id;     // OFFENSIVE: emulation-plan subject
  var oracleMode = null;           // active posture (set by the mode switcher)

  // Full tab catalog, tagged with operational modes. A tab with no `modes`
  // array is mode-agnostic (shows in every posture). Actor/technique browsing
  // and the intel graph are scouting/defensive; detection & mitigation views
  // are defensive; recon is scouting-only; emulation is offensive-only.
  var TABS = [
    { id: 'dashboard', label: 'Intel Dashboard', fn: renderDashboard },
    { id: 'recon', label: 'Adversary Recon', fn: renderRecon, modes: ['scouting'] },
    { id: 'iocs', label: 'IOC Manager', fn: renderIOCManager, modes: ['scouting', 'defensive'] },
    { id: 'actors', label: 'Threat Actors', fn: renderActors, modes: ['scouting', 'defensive'] },
    { id: 'campaigns', label: 'Campaign Tracker', fn: renderCampaigns, modes: ['scouting', 'defensive'] },
    { id: 'graph', label: 'Actor Graph', fn: renderGraph, modes: ['scouting', 'defensive'] },
    { id: 'compare', label: 'Actor Compare', fn: renderCompare, modes: ['scouting', 'defensive'] },
    { id: 'feeds', label: 'Feed Aggregator', fn: renderFeeds, modes: ['scouting', 'defensive'] },
    { id: 'stix', label: 'STIX Viewer', fn: renderSTIX, modes: ['scouting', 'defensive'] },
    { id: 'enrich', label: 'IOC Enrichment', fn: renderEnrich, modes: ['defensive'] },
    { id: 'coverage', label: 'ATT&CK Coverage', fn: renderCoverage, modes: ['defensive'] },
    { id: 'emulation', label: 'Adversary Emulation', fn: renderEmulation, modes: ['offensive'] },
    { id: 'reports', label: 'Reports', fn: renderReports }
  ];
  var visibleTabs = TABS.slice();

  function render() {
    main.innerHTML =
      '<style>' +
      '.or-wrap{font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;position:relative}' +
      '.or-header{display:flex;align-items:center;gap:16px;padding:16px 24px;border-bottom:2px solid var(--acc,#3b82f6)}' +
      '.or-title{font-size:1.5rem;font-weight:800;letter-spacing:.06em;color:var(--acc,#3b82f6);margin:0}' +
      '.or-sub{color:var(--mut,#888);font-size:.72rem;letter-spacing:.04em;text-transform:uppercase}' +
      '.or-dot{width:8px;height:8px;border-radius:50%;background:#22c55e;box-shadow:0 0 8px #22c55e;animation:or-pulse 2s ease-in-out infinite}' +
      '@keyframes or-pulse{0%,100%{opacity:1}50%{opacity:.4}}' +
      '.or-tabs{display:flex;gap:2px;overflow-x:auto;padding:10px 0 0;scrollbar-width:none}' +
      '.or-tabs::-webkit-scrollbar{display:none}' +
      '.or-tab{background:transparent;border:none;border-bottom:2px solid transparent;color:var(--mut,#888);padding:8px 16px;font-size:.72rem;font-weight:600;letter-spacing:.03em;text-transform:uppercase;cursor:pointer;transition:all .2s;font-family:inherit;white-space:nowrap;flex-shrink:0}' +
      '.or-tab:hover{color:var(--txt,#eee);background:rgba(59,130,246,.05)}' +
      '.or-tab.on{color:var(--acc,#3b82f6);border-bottom-color:var(--acc,#3b82f6)}' +
      '.or-content{margin-top:12px}' +
      '.or-panel{background:var(--card,#1a1f2e);border:1px solid var(--line,#333);border-radius:8px;overflow:hidden;margin-bottom:12px}' +
      '.or-panel-h{padding:10px 14px;border-bottom:1px solid var(--line,#333);background:rgba(0,0,0,.1);font-size:.7rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:var(--mut,#888);display:flex;align-items:center;justify-content:space-between;gap:8px}' +
      '.or-panel-b{padding:14px}' +
      '.or-grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px}' +
      '.or-grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px}' +
      '.or-grid4{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:10px}' +
      '.or-stat{background:var(--card,#1a1f2e);border:1px solid var(--line,#333);border-radius:8px;padding:14px 16px}' +
      '.or-stat-v{font-size:1.6rem;font-weight:800;font-variant-numeric:tabular-nums}' +
      '.or-stat-l{font-size:.65rem;color:var(--mut,#888);letter-spacing:.04em;text-transform:uppercase;margin-top:4px}' +
      '.or-btn{background:transparent;border:1px solid var(--acc,#3b82f6);color:var(--acc,#3b82f6);padding:6px 14px;font-size:.72rem;font-weight:600;letter-spacing:.03em;text-transform:uppercase;border-radius:6px;cursor:pointer;font-family:inherit;transition:all .15s}' +
      '.or-btn:hover{background:var(--acc,#3b82f6);color:#fff}' +
      '.or-btn.fill{background:var(--acc,#3b82f6);color:#fff;border-color:var(--acc,#3b82f6)}' +
      '.or-btn.fill:hover{filter:brightness(1.1)}' +
      '.or-btn.ghost{border-color:var(--line,#333);color:var(--mut,#888)}' +
      '.or-btn.ghost:hover{border-color:var(--txt,#eee);color:var(--txt,#eee);background:rgba(255,255,255,.05)}' +
      '.or-btn.sm{padding:4px 10px;font-size:.65rem}' +
      '.or-inp{background:var(--card,#1a1f2e);color:var(--txt,#eee);border:1px solid var(--line,#333);padding:7px 10px;border-radius:6px;font-size:.78rem;font-family:inherit;width:100%;box-sizing:border-box}' +
      '.or-inp:focus{border-color:var(--acc,#3b82f6);outline:none}' +
      '.or-sel{background:var(--card,#1a1f2e);color:var(--txt,#eee);border:1px solid var(--line,#333);padding:7px 10px;border-radius:6px;font-size:.78rem;font-family:inherit}' +
      '.or-sel:focus{border-color:var(--acc,#3b82f6);outline:none}' +
      '.or-textarea{background:var(--card,#1a1f2e);color:var(--txt,#eee);border:1px solid var(--line,#333);padding:8px 10px;border-radius:6px;font-size:.78rem;font-family:var(--font-mono,monospace);width:100%;box-sizing:border-box;resize:vertical;min-height:120px}' +
      '.or-textarea:focus{border-color:var(--acc,#3b82f6);outline:none}' +
      '.or-tbl{width:100%;border-collapse:collapse;font-size:.76rem}' +
      '.or-tbl th{padding:8px 10px;text-align:left;color:var(--mut,#888);border-bottom:2px solid var(--line,#333);font-weight:700;letter-spacing:.03em;text-transform:uppercase;font-size:.65rem}' +
      '.or-tbl td{padding:7px 10px;border-bottom:1px solid var(--line,#333)}' +
      '.or-tbl tr:hover{background:rgba(59,130,246,.03)}' +
      '.or-badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:.62rem;font-weight:700;letter-spacing:.03em;text-transform:uppercase;white-space:nowrap}' +
      '.or-chip{display:inline-flex;align-items:center;gap:4px;padding:3px 8px;border-radius:4px;font-size:.64rem;font-weight:600;border:1px solid var(--line,#333);cursor:pointer;transition:all .15s}' +
      '.or-chip:hover{border-color:var(--acc,#3b82f6)}' +
      '.or-chip.on{background:var(--acc,#3b82f6);color:#fff;border-color:var(--acc,#3b82f6)}' +
      '.or-card{background:var(--card,#1a1f2e);border:1px solid var(--line,#333);border-radius:8px;padding:14px;transition:border-color .2s;cursor:pointer}' +
      '.or-card:hover{border-color:var(--acc,#3b82f6)}' +
      '.or-card-title{font-weight:700;font-size:.88rem;margin-bottom:4px}' +
      '.or-card-sub{font-size:.72rem;color:var(--mut,#888)}' +
      '.or-feed-item{padding:8px 0;border-bottom:1px solid var(--line,#333);font-size:.75rem;display:flex;gap:10px;align-items:center}' +
      '.or-feed-time{color:var(--mut,#888);white-space:nowrap;font-size:.65rem;min-width:60px}' +
      '.or-timeline-item{padding:8px 0 8px 18px;border-left:2px solid var(--line,#333);font-size:.74rem;position:relative}' +
      '.or-timeline-item::before{content:"";position:absolute;left:-5px;top:12px;width:8px;height:8px;border-radius:50%;background:var(--acc,#3b82f6)}' +
      '.or-diamond{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:12px 0}' +
      '.or-diamond-node{background:var(--card,#1a1f2e);border:1px solid var(--line,#333);border-radius:8px;padding:12px}' +
      '.or-diamond-label{font-size:.65rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--acc,#3b82f6);margin-bottom:6px}' +
      '.or-diamond-text{font-size:.74rem;color:var(--txt,#eee);line-height:1.5}' +
      '.or-killchain{display:flex;gap:2px;margin:12px 0;flex-wrap:wrap}' +
      '.or-kc-step{padding:6px 12px;border-radius:4px;font-size:.65rem;font-weight:600;text-transform:uppercase;letter-spacing:.02em}' +
      '.or-kc-active{background:rgba(59,130,246,.15);color:var(--acc,#3b82f6);border:1px solid rgba(59,130,246,.3)}' +
      '.or-kc-inactive{background:rgba(100,116,139,.1);color:var(--mut,#888);border:1px solid var(--line,#333)}' +
      '.or-phase-bar{display:flex;height:24px;margin:8px 0;border-radius:4px;overflow:hidden;background:var(--line,#333);position:relative}' +
      '.or-phase-seg{position:absolute;height:100%;border-radius:3px;font-size:.55rem;display:flex;align-items:center;justify-content:center;font-weight:600;color:#fff;text-transform:uppercase;overflow:hidden;white-space:nowrap;padding:0 4px}' +
      '.or-stix-graph{position:relative;width:100%;height:400px;border:1px solid var(--line,#333);border-radius:8px;overflow:hidden;background:rgba(0,0,0,.1)}' +
      '.or-stix-node{position:absolute;padding:6px 10px;border:2px solid;border-radius:6px;font-size:.65rem;font-weight:600;cursor:grab;user-select:none;text-align:center;min-width:80px;z-index:2;transition:box-shadow .15s}' +
      '.or-stix-node:hover{box-shadow:0 0 12px rgba(59,130,246,.3)}' +
      '.or-stix-node.selected{box-shadow:0 0 0 2px var(--acc,#3b82f6)}' +
      '.or-map{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:12px 0}' +
      '.or-map-region{background:var(--card,#1a1f2e);border:1px solid var(--line,#333);border-radius:8px;padding:10px;text-align:center}' +
      '.or-map-region-name{font-size:.65rem;font-weight:600;text-transform:uppercase;letter-spacing:.03em;color:var(--mut,#888);margin-bottom:4px}' +
      '.or-map-region-count{font-size:1.2rem;font-weight:800;font-variant-numeric:tabular-nums}' +
      '.or-actions{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}' +
      '.or-search-row{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap;align-items:center}' +
      '.or-report-preview{background:var(--card,#1a1f2e);border:1px solid var(--line,#333);border-radius:8px;padding:20px;font-size:.8rem;line-height:1.7}' +
      '.or-report-preview h2{font-size:1.1rem;margin:16px 0 8px;color:var(--acc,#3b82f6)}' +
      '.or-report-preview h3{font-size:.9rem;margin:12px 0 6px}' +
      '.or-report-preview ul{margin:4px 0;padding-left:18px}' +
      '.or-report-preview li{margin:3px 0}' +
      '.or-corr{border:2px solid var(--acc,#3b82f6);background:rgba(59,130,246,.08)}' +
      '.or-graph-wrap{position:relative;width:100%;min-height:540px;border:1px solid var(--line,#333);border-radius:8px;background:rgba(0,0,0,.14);overflow:hidden}' +
      '.or-graph-node{cursor:pointer}' +
      '.or-graph-node text{pointer-events:none}' +
      '.or-graph-node.sel > *:first-child{filter:drop-shadow(0 0 6px var(--acc,#3b82f6))}' +
      '.or-graph-detail{margin-top:10px;padding:10px 12px;border:1px solid var(--line,#333);border-radius:6px;background:rgba(0,0,0,.12);font-size:.76rem;color:var(--txt,#eee);line-height:1.5;min-height:22px}' +
      '.or-legend{display:flex;gap:12px;flex-wrap:wrap;font-size:.6rem;text-transform:none;letter-spacing:0;font-weight:600}' +
      '.or-legend span{display:inline-flex;align-items:center;gap:5px;color:var(--mut,#888)}' +
      '.or-legend i{width:10px;height:10px;display:inline-block;flex-shrink:0}' +
      '.or-cmp-cols{display:grid;grid-template-columns:1fr 1fr;gap:10px}' +
      '.or-cmp-col{background:var(--card,#1a1f2e);border:1px solid var(--line,#333);border-radius:8px;padding:12px}' +
      '.or-score{font-size:2.4rem;font-weight:800;font-variant-numeric:tabular-nums;line-height:1}' +
      '.or-cov-row{display:flex;align-items:center;gap:10px;padding:6px 4px;cursor:pointer;border-bottom:1px solid var(--line,#333)}' +
      '.or-cov-row:hover{background:rgba(59,130,246,.04)}' +
      '.or-cov-row.on{background:rgba(59,130,246,.09)}' +
      '.or-cov-track{flex:1;height:14px;background:rgba(100,116,139,.14);border-radius:3px;overflow:hidden}' +
      '.or-cov-bar{height:100%;border-radius:3px;background:var(--acc,#3b82f6);min-width:2px}' +
      '.or-enrich-tbl td{vertical-align:top}' +
      '@media(max-width:768px){.or-grid2,.or-grid3,.or-grid4,.or-map,.or-diamond,.or-cmp-cols{grid-template-columns:1fr}.or-tabs{gap:0}}' +
      '</style>' +
      '<div class="or-wrap">' +
        '<div class="or-header">' +
          '<h1 class="or-title">ORACLE</h1>' +
          '<div class="or-dot"></div>' +
          '<span class="or-sub">Omniscient Reconnaissance, Analysis, Campaign &amp; Lookup Engine</span>' +
          '<span style="flex:1"></span>' +
          '<div id="or-modebar"></div>' +
          '<span class="or-sub" style="font-variant-numeric:tabular-nums">' + esc(iocs.length) + ' IOCs | ' + esc(APT_DB.length) + ' Actors | ' + esc(CAMPAIGN_DB.length) + ' Campaigns</span>' +
        '</div>' +
        '<div class="or-sub" id="or-modenote" style="padding:8px 0 0;text-transform:none;letter-spacing:.02em"></div>' +
        '<div class="or-tabs"></div>' +
        '<div class="or-content" id="or-content"></div>' +
      '</div>';

    var tabsEl = main.querySelector('.or-tabs');
    tabsEl.onclick = function(e) {
      var b = e.target.closest('.or-tab');
      if (b) { activeTab = b.dataset.t; paintTabs(); paintContent(); }
    };

    // Operational-mode switcher: filters the tab bar to the active posture and
    // retints the tool via [data-tool-mode]. Persists the last mode per tool.
    // onChange fires on mount and on every switch — it drives the visible tabs.
    mountModeSwitcher({
      toolId: 'oracle',
      tabs: TABS,
      mount: main.querySelector('#or-modebar'),
      host: main.querySelector('.or-wrap'),
      note: main.querySelector('#or-modenote'),
      onChange: function(mode, tabs) {
        oracleMode = mode;
        visibleTabs = tabs;
        if (!visibleTabs.some(function(t) { return t.id === activeTab; })) {
          activeTab = visibleTabs.length ? visibleTabs[0].id : 'dashboard';
        }
        paintTabs();
        paintContent();
      }
    });
  }

  // Fill the tab bar from the mode-filtered tab list, marking the active tab.
  function paintTabs() {
    var tabsEl = main.querySelector('.or-tabs');
    if (!tabsEl) return;
    tabsEl.innerHTML = visibleTabs.map(function(t) {
      return '<button class="or-tab' + (activeTab === t.id ? ' on' : '') + '" data-t="' + esc(t.id) + '">' + esc(t.label) + '</button>';
    }).join('');
  }

  // Dispatch the active tab to its panel renderer.
  function paintContent() {
    var content = main.querySelector('#or-content');
    if (!content) return;
    var t = visibleTabs.find(function(x) { return x.id === activeTab; }) ||
            TABS.find(function(x) { return x.id === activeTab; });
    (t && typeof t.fn === 'function' ? t.fn : renderDashboard)(content);
  }

  // ========== TAB 1: INTEL DASHBOARD ==========
  function renderDashboard(c) {
    var critIOCs = iocs.filter(function(i) { return i.severity === 'Critical'; }).length;
    // Reference campaigns whose actor matches a tag on one of the user's IOCs.
    var iocActors = {};
    iocs.forEach(function(i) { (i.tags || []).forEach(function(t) { var a = _orFindActor(t); if (a) iocActors[a.name.toLowerCase()] = 1; }); });
    var linkedCampaigns = CAMPAIGN_DB.filter(function(cp) { var a = _orFindActor(cp.actor); return !!(a && iocActors[a.name.toLowerCase()]); }).length;
    var timeline = _genTimeline();
    var regions = {};
    APT_DB.forEach(function(a) {
      var r = a.nation; regions[r] = (regions[r] || 0) + 1;
    });

    c.innerHTML =
      (iocs.length ? '' : '<div class="or-panel"><div class="or-panel-b" style="text-align:center;color:var(--mut,#888);font-size:.78rem;padding:22px">' +
        '<div style="margin-bottom:10px">No indicators yet. Add or import IOCs to populate your intel dashboard.</div>' +
        '<button class="or-btn fill" data-or-goto="iocs">Add or import IOCs</button>' +
      '</div></div>') +
      '<div class="or-grid4" style="margin-bottom:14px">' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#22c55e">' + linkedCampaigns + '</div><div class="or-stat-l">Campaigns Linked to Your IOCs</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#3b82f6">' + APT_DB.length + '</div><div class="or-stat-l">Tracked Actors</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#8b5cf6">' + iocs.length + '</div><div class="or-stat-l">Total IOCs</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#ff1744">' + critIOCs + '</div><div class="or-stat-l">Critical Indicators</div></div>' +
      '</div>' +

      '<div class="or-grid2">' +
        '<div class="or-panel">' +
          '<div class="or-panel-h">Geographic Threat Distribution</div>' +
          '<div class="or-panel-b">' +
            '<div class="or-map">' +
              Object.entries(regions).sort(function(a,b) { return b[1]-a[1]; }).slice(0,8).map(function(r) {
                return '<div class="or-map-region"><div class="or-map-region-name">' + esc(r[0]) + ' [' + _orNationFlag(r[0]) + ']</div><div class="or-map-region-count" style="color:' + (r[1] > 5 ? '#ff1744' : r[1] > 3 ? '#ff9100' : '#3b82f6') + '">' + r[1] + '</div></div>';
              }).join('') +
            '</div>' +
          '</div>' +
        '</div>' +
        '<div class="or-panel">' +
          '<div class="or-panel-h">Recent IOCs</div>' +
          '<div class="or-panel-b">' +
            (iocs.length ? '' : '<div style="text-align:center;color:var(--mut,#888);font-size:.74rem;padding:16px">No indicators yet</div>') +
            iocs.slice(0, 10).map(function(i) {
              return '<div class="or-feed-item">' +
                '<span class="or-badge" style="background:' + _orSevBg(i.severity) + ';color:' + _orSevColor(i.severity) + '">' + esc(i.severity) + '</span>' +
                '<span class="or-badge" style="background:rgba(59,130,246,.1);color:' + _orTypeColor(i.type) + '">' + esc(i.type) + '</span>' +
                '<span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:var(--font-mono,monospace);font-size:.72rem">' + esc(i.value) + '</span>' +
                '<span class="or-feed-time">' + _orTimeAgo(i.added) + '</span>' +
              '</div>';
            }).join('') +
          '</div>' +
        '</div>' +
      '</div>' +

      '<div class="or-panel">' +
        '<div class="or-panel-h">Activity Timeline</div>' +
        '<div class="or-panel-b">' +
          '<div>' +
            (timeline.length ? '' : '<div style="text-align:center;color:var(--mut,#888);font-size:.74rem;padding:16px">No activity yet. Indicators you add and feed snapshots you load appear here.</div>') +
            timeline.map(function(ev) {
              return '<div class="or-timeline-item"><span class="or-feed-time">' + esc(ev.time) + '</span> ' + esc(ev.text) + '</div>';
            }).join('') +
          '</div>' +
        '</div>' +
      '</div>';
    c.querySelectorAll('[data-or-goto]').forEach(function(b) {
      b.onclick = function() { activeTab = b.dataset.orGoto; paintTabs(); paintContent(); };
    });
  }

  function _genTimeline() {
    var events = [];
    iocs.slice(0, 8).forEach(function(i) { events.push({ time: _orTimeAgo(i.added), text: 'New ' + i.type + ' IOC added: ' + i.value.substring(0, 30) + (i.value.length > 30 ? '...' : '') }); });
    FEED_SOURCES.forEach(function(f) {
      if (f.status === 'loaded' && f.updated) events.push({ time: _orTimeAgo(f.updated), text: 'Feed snapshot: ' + f.name + ' (' + f.count + ' entries)' });
    });
    return events.slice(0, 20);
  }

  // ========== TAB 2: IOC MANAGER ==========
  function renderIOCManager(c) {
    var filtered = iocs.filter(function(i) {
      if (iocTypeFilter && i.type !== iocTypeFilter) return false;
      if (iocSearch) {
        var q = iocSearch.toLowerCase();
        return i.value.toLowerCase().indexOf(q) !== -1 || (i.tags || []).some(function(t) { return t.toLowerCase().indexOf(q) !== -1; }) || (i.notes || '').toLowerCase().indexOf(q) !== -1;
      }
      return true;
    });

    c.innerHTML =
      '<div class="or-panel">' +
        '<div class="or-panel-h">Add IOC<span style="flex:1"></span><button class="or-btn sm" id="or-bulk-toggle">Bulk Import</button></div>' +
        '<div class="or-panel-b">' +
          '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end">' +
            '<div style="flex:0 0 120px"><label style="font-size:.65rem;color:var(--mut)">Type</label><select class="or-sel" id="or-ioc-type" style="width:100%"><option>IP</option><option>Domain</option><option>Hash-MD5</option><option>Hash-SHA256</option><option>URL</option><option>Email</option><option>CVE</option></select></div>' +
            '<div style="flex:1;min-width:200px"><label style="font-size:.65rem;color:var(--mut)">Value</label><input class="or-inp" id="or-ioc-value" placeholder="Enter indicator value"></div>' +
            '<div style="flex:0 0 100px"><label style="font-size:.65rem;color:var(--mut)">Severity</label><select class="or-sel" id="or-ioc-sev" style="width:100%"><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select></div>' +
            '<div style="flex:0 0 80px"><label style="font-size:.65rem;color:var(--mut)">Confidence</label><input class="or-inp" id="or-ioc-conf" type="number" value="80" min="0" max="100"></div>' +
            '<div style="flex:0 0 120px"><label style="font-size:.65rem;color:var(--mut)">Tags (comma)</label><input class="or-inp" id="or-ioc-tags" placeholder="APT28, C2"></div>' +
            '<div style="flex:0 0 100px"><label style="font-size:.65rem;color:var(--mut)">Source</label><input class="or-inp" id="or-ioc-src" placeholder="CISA"></div>' +
            '<button class="or-btn fill" id="or-ioc-add" style="flex:none;height:34px">Add IOC</button>' +
          '</div>' +
          '<div id="or-bulk-area" style="display:none;margin-top:10px">' +
            '<textarea class="or-textarea" id="or-bulk-csv" placeholder="Paste CSV: type,value,severity,tags (one per line)&#10;IP,185.86.148.27,Critical,APT28&#10;Domain,evil.com,High,Phishing"></textarea>' +
            '<div style="display:flex;gap:8px;margin-top:8px"><button class="or-btn fill sm" id="or-bulk-import">Import CSV</button></div>' +
          '</div>' +
        '</div>' +
      '</div>' +

      '<div class="or-search-row">' +
        '<input class="or-inp" style="flex:1;max-width:300px" placeholder="Search IOCs..." id="or-ioc-search" value="' + esc(iocSearch) + '">' +
        '<div style="display:flex;gap:4px;flex-wrap:wrap">' +
          ['', 'IP', 'Domain', 'Hash-MD5', 'Hash-SHA256', 'URL', 'Email', 'CVE'].map(function(t) {
            return '<span class="or-chip' + (iocTypeFilter === t ? ' on' : '') + '" data-type="' + t + '">' + (t || 'All') + '</span>';
          }).join('') +
        '</div>' +
        '<span style="flex:1"></span>' +
        '<button class="or-btn sm" id="or-export-json">Export JSON</button>' +
        '<button class="or-btn sm" id="or-export-csv">Export CSV</button>' +
        '<button class="or-btn sm fill" id="or-ioc-graph"' + (filtered.length ? '' : ' disabled') + '>Send ' + filtered.length + ' IOCs to Security Graph</button>' +
      '</div>' +

      '<div class="or-panel">' +
        '<div class="or-panel-h">IOC Database <span style="font-weight:400;color:var(--txt)">' + filtered.length + ' indicators</span></div>' +
        '<div style="overflow-x:auto">' +
          (iocs.length ? '' : '<div style="text-align:center;color:var(--mut,#888);font-size:.78rem;padding:22px">' +
            '<div style="margin-bottom:10px">No indicators yet. Add or import IOCs.</div>' +
            '<button class="or-btn fill sm" id="or-empty-add">Add IOC</button> <button class="or-btn sm" id="or-empty-bulk">Bulk Import</button>' +
          '</div>') +
          '<table class="or-tbl"' + (iocs.length ? '' : ' style="display:none"') + '><thead><tr><th>Type</th><th>Value</th><th>Severity</th><th>Conf</th><th>Tags</th><th>Source</th><th>Added</th><th>Actions</th></tr></thead><tbody>' +
          filtered.slice(0, 50).map(function(i) {
            return '<tr>' +
              '<td><span class="or-badge" style="background:rgba(59,130,246,.1);color:' + _orTypeColor(i.type) + '">' + esc(i.type) + '</span></td>' +
              '<td style="font-family:var(--font-mono,monospace);font-size:.72rem;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(i.value) + '</td>' +
              '<td><span class="or-badge" style="background:' + _orSevBg(i.severity) + ';color:' + _orSevColor(i.severity) + '">' + esc(i.severity) + '</span></td>' +
              '<td style="font-variant-numeric:tabular-nums">' + i.confidence + '%</td>' +
              '<td>' + (i.tags || []).map(function(t) { return '<span class="or-badge" style="background:rgba(100,116,139,.15);color:var(--mut)">' + esc(t) + '</span>'; }).join(' ') + '</td>' +
              '<td>' + esc(i.source) + '</td>' +
              '<td style="white-space:nowrap">' + _orFmtDate(i.added) + '</td>' +
              '<td><button class="or-btn sm ghost" data-del="' + i.id + '">Remove</button></td>' +
            '</tr>';
          }).join('') +
          '</tbody></table>' +
        '</div>' +
      '</div>';

    // Wire events
    c.querySelector('#or-bulk-toggle').onclick = function() {
      var a = c.querySelector('#or-bulk-area');
      a.style.display = a.style.display === 'none' ? 'block' : 'none';
    };
    var emptyAdd = c.querySelector('#or-empty-add');
    if (emptyAdd) emptyAdd.onclick = function() { c.querySelector('#or-ioc-value').focus(); };
    var emptyBulk = c.querySelector('#or-empty-bulk');
    if (emptyBulk) emptyBulk.onclick = function() { c.querySelector('#or-bulk-area').style.display = 'block'; c.querySelector('#or-bulk-csv').focus(); };
    c.querySelector('#or-ioc-add').onclick = function() {
      var type = c.querySelector('#or-ioc-type').value;
      var value = c.querySelector('#or-ioc-value').value.trim();
      if (!value) return;
      iocs.unshift({ id: Date.now(), type: type, value: value, severity: c.querySelector('#or-ioc-sev').value, confidence: parseInt(c.querySelector('#or-ioc-conf').value) || 80, tags: (c.querySelector('#or-ioc-tags').value || '').split(',').map(function(s){return s.trim();}).filter(Boolean), source: c.querySelector('#or-ioc-src').value || 'Manual', added: new Date().toISOString().slice(0,10), notes: '' });
      render();
    };
    c.querySelector('#or-bulk-import').onclick = function() {
      var csv = c.querySelector('#or-bulk-csv').value.trim();
      if (!csv) return;
      csv.split('\n').forEach(function(line) {
        var p = line.split(',').map(function(s){return s.trim();});
        if (p.length >= 2) {
          iocs.unshift({ id: Date.now() + Math.random(), type: p[0] || 'IP', value: p[1], severity: p[2] || 'Medium', confidence: 70, tags: p[3] ? p[3].split(';') : [], source: 'CSV Import', added: new Date().toISOString().slice(0,10), notes: '' });
        }
      });
      render();
    };
    c.querySelector('#or-ioc-search').oninput = function(e) { iocSearch = e.target.value; renderIOCManager(c); };
    c.querySelectorAll('.or-chip[data-type]').forEach(function(ch) {
      ch.onclick = function() { iocTypeFilter = ch.dataset.type; renderIOCManager(c); };
    });
    c.querySelector('#or-export-json').onclick = function() {
      var blob = new Blob([JSON.stringify(filtered, null, 2)], { type: 'application/json' });
      var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'oracle-iocs.json'; a.click();
    };
    c.querySelector('#or-export-csv').onclick = function() {
      var csv = 'Type,Value,Severity,Confidence,Tags,Source,Added\n' + filtered.map(function(i) {
        return [i.type, i.value, i.severity, i.confidence, (i.tags || []).join(';'), i.source, i.added].map(csvCell).join(',');
      }).join('\n');
      var blob = new Blob([csv], { type: 'text/csv' });
      var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'oracle-iocs.csv'; a.click();
    };
    c.querySelector('#or-ioc-graph').onclick = function(e) { _orSendIOCs(e.currentTarget, filtered); };
    c.querySelectorAll('[data-del]').forEach(function(btn) {
      btn.onclick = function() { iocs = iocs.filter(function(i) { return String(i.id) !== btn.dataset.del; }); renderIOCManager(c); };
    });
  }

  // ========== TAB 3: THREAT ACTORS ==========
  function renderActors(c) {
    var nations = []; APT_DB.forEach(function(a) { if (nations.indexOf(a.nation) === -1) nations.push(a.nation); });
    var filtered = APT_DB.filter(function(a) {
      if (actorNationFilter && a.nation !== actorNationFilter) return false;
      if (actorSearch) {
        var q = actorSearch.toLowerCase();
        return a.name.toLowerCase().indexOf(q) !== -1 || a.aliases.some(function(al) { return al.toLowerCase().indexOf(q) !== -1; }) || a.nation.toLowerCase().indexOf(q) !== -1;
      }
      return true;
    });

    c.innerHTML =
      '<div class="or-search-row">' +
        '<input class="or-inp" style="flex:1;max-width:300px" placeholder="Search actors..." id="or-actor-search" value="' + esc(actorSearch) + '">' +
        '<select class="or-sel" id="or-actor-nation"><option value="">All Nations</option>' + nations.map(function(n) { return '<option' + (actorNationFilter === n ? ' selected' : '') + '>' + esc(n) + '</option>'; }).join('') + '</select>' +
        '<span style="flex:1"></span>' +
        '<span class="or-sub">' + filtered.length + ' actors</span>' +
        '<button class="or-btn sm fill" id="or-actor-graph"' + (filtered.length ? '' : ' disabled') + '>Send ' + filtered.length + ' actors to Security Graph</button>' +
      '</div>' +

      '<div class="or-grid3">' +
      filtered.map(function(a) {
        var actorIOCs = iocs.filter(function(i) { return (i.tags || []).some(function(t) { return t.toLowerCase() === a.name.toLowerCase() || a.aliases.some(function(al) { return al.toLowerCase() === t.toLowerCase(); }); }); }).length;
        return '<div class="or-card" data-actor="' + a.id + '">' +
          '<div style="display:flex;align-items:center;gap:8px;margin-bottom:8px">' +
            '<span class="or-badge" style="background:rgba(59,130,246,.1);color:#3b82f6">[' + _orNationFlag(a.nation) + ']</span>' +
            '<span class="or-card-title">' + esc(a.name) + '</span>' +
          '</div>' +
          '<div class="or-card-sub">' + esc(a.aliases.slice(0, 3).join(', ')) + '</div>' +
          '<div style="display:flex;gap:4px;flex-wrap:wrap;margin:8px 0">' +
            '<span class="or-badge" style="background:rgba(139,92,246,.1);color:#8b5cf6">' + esc(a.motivation) + '</span>' +
            '<span class="or-badge" style="background:rgba(34,197,94,.1);color:#22c55e">Since ' + a.since + '</span>' +
          '</div>' +
          '<div style="font-size:.68rem;color:var(--mut);margin-top:6px">Sectors: ' + esc(a.sectors.slice(0,3).join(', ')) + '</div>' +
          '<div style="display:flex;gap:8px;margin-top:8px">' +
            '<span style="font-size:.65rem;color:var(--mut)">' + a.techniques.length + ' TTPs</span>' +
            '<span style="font-size:.65rem;color:var(--mut)">' + a.campaigns.length + ' Campaigns</span>' +
            '<span style="font-size:.65rem;color:var(--mut)">' + actorIOCs + ' IOCs</span>' +
          '</div>' +
        '</div>';
      }).join('') +
      '</div>';

    c.querySelector('#or-actor-search').oninput = function(e) { actorSearch = e.target.value; renderActors(c); };
    c.querySelector('#or-actor-nation').onchange = function(e) { actorNationFilter = e.target.value; renderActors(c); };
    c.querySelector('#or-actor-graph').onclick = function(e) { _orSendActors(e.currentTarget, filtered); };
    c.querySelectorAll('.or-card[data-actor]').forEach(function(card) {
      card.onclick = function() {
        var a = APT_DB.find(function(x) { return x.id === card.dataset.actor; });
        if (!a) return;
        var modal = document.createElement('div');
        modal.style.cssText = 'position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;padding:20px';
        modal.onclick = function(e) { if (e.target === modal) modal.remove(); };
        modal.innerHTML =
          '<div style="background:var(--card,#1a1f2e);border:1px solid var(--line,#333);border-radius:10px;padding:20px;max-width:680px;width:100%;max-height:80vh;overflow-y:auto">' +
            '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px">' +
              '<h2 style="margin:0;font-size:1.1rem">' + esc(a.name) + '</h2>' +
              '<button class="or-btn sm ghost" id="or-close-modal">Close</button>' +
            '</div>' +
            '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px">' +
              '<span class="or-badge" style="background:rgba(59,130,246,.1);color:#3b82f6">' + esc(a.nation) + '</span>' +
              '<span class="or-badge" style="background:rgba(139,92,246,.1);color:#8b5cf6">' + esc(a.motivation) + '</span>' +
              '<span class="or-badge" style="background:rgba(34,197,94,.1);color:#22c55e">Active since ' + a.since + '</span>' +
            '</div>' +
            '<p style="font-size:.78rem;color:var(--mut);margin:4px 0"><strong>Aliases:</strong> ' + esc(a.aliases.join(', ')) + '</p>' +
            (a.agency ? '<p style="font-size:.78rem;color:var(--mut);margin:4px 0"><strong>Attribution:</strong> ' + esc(a.agency) + '</p>' : '') +
            '<p style="font-size:.78rem;color:var(--mut);margin:4px 0"><strong>Target sectors:</strong> ' + esc(a.sectors.join(', ')) + '</p>' +
            '<p style="font-size:.78rem;color:var(--mut);margin:4px 0"><strong>Known campaigns:</strong> ' + esc(a.campaigns.join(', ')) + '</p>' +
            '<div style="margin-top:10px"><strong style="font-size:.72rem">MITRE ATT&amp;CK Techniques:</strong></div>' +
            '<div style="display:flex;gap:4px;flex-wrap:wrap;margin:6px 0">' +
              a.techniques.map(function(t) { return '<span class="or-badge" style="background:rgba(249,115,22,.12);color:#f97316">' + esc(t) + '</span>'; }).join('') +
            '</div>' +
            '<div style="margin-top:10px"><strong style="font-size:.72rem">Associated IOCs:</strong></div>' +
            '<div style="display:flex;gap:4px;flex-wrap:wrap;margin:6px 0">' +
              a.iocs.map(function(i) { return '<span style="font-family:var(--font-mono,monospace);font-size:.68rem;background:rgba(100,116,139,.15);padding:2px 6px;border-radius:4px">' + esc(i) + '</span>'; }).join('') +
            '</div>' +
          '</div>';
        document.body.appendChild(modal);
        modal.querySelector('#or-close-modal').onclick = function() { modal.remove(); };
      };
    });
  }

  // ========== TAB 4: CAMPAIGN TRACKER ==========
  function renderCampaigns(c) {
    var phaseColors = ['#3b82f6', '#8b5cf6', '#06b6d4', '#22c55e', '#f97316', '#ef4444', '#ec4899'];
    var FULL_KC = ['Reconnaissance', 'Weaponization', 'Delivery', 'Exploitation', 'Installation', 'C2', 'Actions on Objectives'];

    c.innerHTML =
      '<div class="or-search-row">' +
        '<span class="or-sub">' + CAMPAIGN_DB.length + ' reference campaigns (public reporting, not your environment)</span>' +
        '<span style="flex:1"></span>' +
        '<button class="or-btn sm fill" id="or-camp-graph" title="Built-in campaign data is tagged simulated">Send ' + CAMPAIGN_DB.length + ' campaigns to Security Graph</button>' +
      '</div>' +
      '<div class="or-grid2" style="margin-bottom:12px">' +
      CAMPAIGN_DB.map(function(camp) {
        return '<div class="or-card' + (selectedCampaign === camp.id ? ' or-corr' : '') + '" data-camp="' + camp.id + '">' +
          '<div style="display:flex;justify-content:space-between;align-items:center">' +
            '<span class="or-card-title">' + esc(camp.name) + '</span>' +
            '<span class="or-badge" style="background:' + (camp.status === 'Active' ? 'rgba(34,197,94,.12);color:#22c55e' : camp.status === 'Dormant' ? 'rgba(255,214,0,.12);color:#ffd600' : 'rgba(100,116,139,.12);color:var(--mut)') + '">' + esc(camp.status) + '</span>' +
          '</div>' +
          '<div class="or-card-sub" style="margin:4px 0">' + esc(camp.actor) + ' | ' + esc(camp.vector) + '</div>' +
          '<div style="display:flex;gap:4px;flex-wrap:wrap;margin:6px 0">' +
            camp.sectors.map(function(s) { return '<span class="or-badge" style="background:rgba(59,130,246,.08);color:var(--mut);font-size:.58rem">' + esc(s) + '</span>'; }).join('') +
          '</div>' +
          '<div style="font-size:.65rem;color:var(--mut)">Regions: ' + esc(camp.regions.join(', ')) + ' | IOCs: ' + camp.iocCount + '</div>' +
        '</div>';
      }).join('') +
      '</div>';

    if (selectedCampaign) {
      var camp = CAMPAIGN_DB.find(function(c) { return c.id === selectedCampaign; });
      if (camp) {
        c.innerHTML +=
          '<div class="or-panel">' +
            '<div class="or-panel-h">' + esc(camp.name) + ' — Detail View<span style="flex:1"></span><button class="or-btn sm ghost" id="or-close-camp">Close</button></div>' +
            '<div class="or-panel-b">' +
              '<h3 style="font-size:.85rem;margin:0 0 10px">Diamond Model</h3>' +
              '<div class="or-diamond">' +
                '<div class="or-diamond-node"><div class="or-diamond-label" style="color:#ef4444">Adversary</div><div class="or-diamond-text">' + esc(camp.diamond.adversary) + '</div></div>' +
                '<div class="or-diamond-node"><div class="or-diamond-label" style="color:#06b6d4">Infrastructure</div><div class="or-diamond-text">' + esc(camp.diamond.infrastructure) + '</div></div>' +
                '<div class="or-diamond-node"><div class="or-diamond-label" style="color:#f97316">Capability</div><div class="or-diamond-text">' + esc(camp.diamond.capability) + '</div></div>' +
                '<div class="or-diamond-node"><div class="or-diamond-label" style="color:#8b5cf6">Victim</div><div class="or-diamond-text">' + esc(camp.diamond.victim) + '</div></div>' +
              '</div>' +
              '<h3 style="font-size:.85rem;margin:16px 0 10px">Kill Chain Coverage</h3>' +
              '<div class="or-killchain">' +
                FULL_KC.map(function(step) {
                  var active = camp.killChain.indexOf(step) !== -1;
                  return '<span class="or-kc-step ' + (active ? 'or-kc-active' : 'or-kc-inactive') + '">' + esc(step) + '</span>';
                }).join('') +
              '</div>' +
              '<h3 style="font-size:.85rem;margin:16px 0 10px">Campaign Phases</h3>' +
              '<div style="position:relative;height:' + (camp.phases.length * 28 + 10) + 'px">' +
                camp.phases.map(function(p, idx) {
                  return '<div class="or-phase-seg" style="left:' + p.start + '%;width:' + (p.end - p.start) + '%;top:' + (idx * 28) + 'px;background:' + phaseColors[idx % phaseColors.length] + '">' + esc(p.name) + '</div>';
                }).join('') +
              '</div>' +
            '</div>' +
          '</div>';
        var cb = c.querySelector('#or-close-camp');
        if (cb) cb.onclick = function() { selectedCampaign = null; renderCampaigns(c); };
      }
    }

    c.querySelector('#or-camp-graph').onclick = function(e) { _orSendCampaigns(e.currentTarget, CAMPAIGN_DB); };
    c.querySelectorAll('.or-card[data-camp]').forEach(function(card) {
      card.onclick = function() { selectedCampaign = card.dataset.camp; renderCampaigns(c); };
    });
  }

  // ========== TAB 5: STIX VIEWER ==========
  function renderSTIX(c) {
    c.innerHTML =
      '<div class="or-panel">' +
        '<div class="or-panel-h">STIX 2.1 Bundle Viewer<span style="flex:1"></span><button class="or-btn sm fill" id="or-stix-sample">Load Sample Bundle</button></div>' +
        '<div class="or-panel-b">' +
          '<textarea class="or-textarea" id="or-stix-input" placeholder="Paste a STIX 2.1 JSON bundle here..." style="min-height:100px">' + (stixBundle ? esc(JSON.stringify(stixBundle, null, 2)) : '') + '</textarea>' +
          '<div style="display:flex;gap:8px;margin-top:8px"><button class="or-btn fill" id="or-stix-parse">Parse Bundle</button></div>' +
        '</div>' +
      '</div>';

    if (stixBundle && stixBundle.objects) {
      var objs = stixBundle.objects.filter(function(o) { return o.type !== 'relationship'; });
      var rels = stixBundle.objects.filter(function(o) { return o.type === 'relationship'; });

      var stixColors = { 'threat-actor': '#ef4444', 'malware': '#a855f7', 'indicator': '#3b82f6', 'attack-pattern': '#f97316', 'campaign': '#22c55e', 'infrastructure': '#06b6d4' };

      c.innerHTML +=
        '<div class="or-grid2">' +
          '<div class="or-panel">' +
            '<div class="or-panel-h">Objects (' + objs.length + ')</div>' +
            '<div class="or-panel-b" style="max-height:400px;overflow-y:auto">' +
              objs.map(function(o) {
                var color = stixColors[o.type] || '#94a3b8';
                return '<div class="or-card" data-stix-id="' + esc(o.id) + '" style="margin-bottom:6px;border-left:3px solid ' + color + '">' +
                  '<div style="display:flex;gap:6px;align-items:center">' +
                    '<span class="or-badge" style="background:' + color + '22;color:' + color + '">' + esc(o.type) + '</span>' +
                    '<span class="or-card-title" style="font-size:.8rem">' + esc(o.name || o.id) + '</span>' +
                  '</div>' +
                  (o.description ? '<div class="or-card-sub" style="margin-top:4px">' + esc(o.description.substring(0, 100)) + '</div>' : '') +
                '</div>';
              }).join('') +
            '</div>' +
          '</div>' +
          '<div class="or-panel">' +
            '<div class="or-panel-h">Relationships (' + rels.length + ')</div>' +
            '<div class="or-panel-b" style="max-height:400px;overflow-y:auto">' +
              rels.map(function(r) {
                var src = stixBundle.objects.find(function(o) { return o.id === r.source_ref; });
                var tgt = stixBundle.objects.find(function(o) { return o.id === r.target_ref; });
                return '<div class="or-feed-item">' +
                  '<span style="font-size:.72rem;font-weight:600">' + esc(src ? src.name || src.id : r.source_ref) + '</span>' +
                  '<span class="or-badge" style="background:rgba(59,130,246,.1);color:#3b82f6">' + esc(r.relationship_type) + '</span>' +
                  '<span style="font-size:.72rem;font-weight:600">' + esc(tgt ? tgt.name || tgt.id : r.target_ref) + '</span>' +
                '</div>';
              }).join('') +
            '</div>' +
          '</div>' +
        '</div>';

      // Relationship graph
      c.innerHTML +=
        '<div class="or-panel">' +
          '<div class="or-panel-h">Relationship Graph</div>' +
          '<div class="or-panel-b">' +
            '<div class="or-stix-graph" id="or-stix-graph"></div>' +
          '</div>' +
        '</div>';

      if (selectedStixNode) {
        var node = stixBundle.objects.find(function(o) { return o.id === selectedStixNode; });
        if (node) {
          c.innerHTML +=
            '<div class="or-panel">' +
              '<div class="or-panel-h">Object Inspector: ' + esc(node.name || node.id) + '<span style="flex:1"></span><button class="or-btn sm ghost" id="or-close-inspector">Close</button></div>' +
              '<div class="or-panel-b"><pre style="font-size:.72rem;line-height:1.5;white-space:pre-wrap;word-break:break-all;margin:0">' + esc(JSON.stringify(node, null, 2)) + '</pre></div>' +
            '</div>';
          var ci = c.querySelector('#or-close-inspector');
          if (ci) ci.onclick = function() { selectedStixNode = null; renderSTIX(c); };
        }
      }
      // Draw the graph last: the innerHTML += above re-parses the container and
      // would drop the graph nodes' click/drag handlers.
      _renderStixGraph(c.querySelector('#or-stix-graph'), objs, rels, stixColors);
    }

    c.querySelector('#or-stix-sample').onclick = function() {
      stixBundle = SAMPLE_STIX; selectedStixNode = null; renderSTIX(c);
    };
    c.querySelector('#or-stix-parse').onclick = function() {
      try {
        stixBundle = JSON.parse(c.querySelector('#or-stix-input').value);
        selectedStixNode = null;
        renderSTIX(c);
      } catch (e) { window.showToast('Invalid JSON: ' + e.message, 'error'); }
    };
  }

  function _renderStixGraph(container, objs, rels, colors) {
    if (!container) return;
    var w = container.offsetWidth || 600, h = 400;
    var nodes = objs.map(function(o, i) {
      var angle = (i / objs.length) * 2 * Math.PI;
      var rx = (w / 2 - 80) * 0.8, ry = (h / 2 - 40) * 0.8;
      return { id: o.id, name: o.name || o.type, type: o.type, x: w/2 + rx * Math.cos(angle), y: h/2 + ry * Math.sin(angle) };
    });
    var nodeMap = {}; nodes.forEach(function(n) { nodeMap[n.id] = n; });

    var svg = '<svg width="' + w + '" height="' + h + '" style="position:absolute;top:0;left:0">';
    rels.forEach(function(r) {
      var s = nodeMap[r.source_ref], t = nodeMap[r.target_ref];
      if (s && t) {
        svg += '<line x1="' + s.x + '" y1="' + s.y + '" x2="' + t.x + '" y2="' + t.y + '" stroke="var(--line,#333)" stroke-width="1" stroke-dasharray="4,3"/>';
        var mx = (s.x + t.x) / 2, my = (s.y + t.y) / 2;
        svg += '<text x="' + mx + '" y="' + (my - 4) + '" text-anchor="middle" font-size="9" fill="var(--mut,#888)">' + esc(r.relationship_type) + '</text>';
      }
    });
    svg += '</svg>';

    container.innerHTML = svg + nodes.map(function(n) {
      var color = colors[n.type] || '#94a3b8';
      return '<div class="or-stix-node' + (selectedStixNode === n.id ? ' selected' : '') + '" data-node="' + esc(n.id) + '" style="left:' + (n.x - 50) + 'px;top:' + (n.y - 16) + 'px;border-color:' + color + ';background:' + color + '18;color:' + color + '">' + esc(n.name) + '</div>';
    }).join('');

    var dragNode = null, dragOff = {x:0,y:0}, dragStart = {x:0,y:0}, dragMoved = false;
    container.querySelectorAll('.or-stix-node').forEach(function(el) {
      el.onmousedown = function(e) {
        dragNode = el;
        dragOff.x = e.clientX - el.offsetLeft;
        dragOff.y = e.clientY - el.offsetTop;
        dragStart.x = e.clientX; dragStart.y = e.clientY; dragMoved = false;
        el.style.cursor = 'grabbing';
        e.preventDefault();
      };
      el.onclick = function() {
        // A drag ends in a click too; only a real click (no movement) selects.
        if (!dragMoved) {
          selectedStixNode = el.dataset.node;
          renderSTIX(main.querySelector('#or-content'));
        }
      };
    });
    document.onmousemove = function(e) {
      if (!dragNode) return;
      if (Math.abs(e.clientX - dragStart.x) > 4 || Math.abs(e.clientY - dragStart.y) > 4) dragMoved = true;
      dragNode.style.left = (e.clientX - dragOff.x) + 'px';
      dragNode.style.top = (e.clientY - dragOff.y) + 'px';
    };
    document.onmouseup = function() {
      if (dragNode) dragNode.style.cursor = 'grab';
      dragNode = null;
    };
  }

  // ========== TAB 6: FEED AGGREGATOR ==========
  function renderFeeds(c) {
    c.innerHTML =
      '<div class="or-grid4" style="margin-bottom:12px">' +
        FEED_SOURCES.map(function(f) {
          return '<div class="or-stat">' +
            '<div style="display:flex;align-items:center;gap:6px;margin-bottom:6px">' +
              '<span style="width:6px;height:6px;border-radius:50%;background:' + (f.status === 'loaded' ? '#22c55e' : f.status === 'error' ? '#ef4444' : '#6b7280') + ';flex-shrink:0"></span>' +
              '<span style="font-size:.72rem;font-weight:700">' + esc(f.name) + '</span>' +
            '</div>' +
            '<div class="or-stat-v" style="color:#3b82f6;font-size:1.2rem">' + (f.count != null ? f.count : '--') + '</div>' +
            '<div class="or-stat-l">' + esc(f.desc) + '</div>' +
            '<div style="font-size:.6rem;color:var(--mut);margin-top:4px">' +
              (f.status === 'loaded' ? 'Snapshot' + (f.updated ? ', updated ' + esc(String(f.updated).slice(0, 10)) + ' (' + _orTimeAgo(f.updated) + ').' : '') + feedWarn(f.updated) :
               f.status === 'error' ? 'Snapshot unavailable' :
               f.status === 'not-connected' ? 'Not connected' : 'Loading...') +
            '</div>' +
          '</div>';
        }).join('') +
      '</div>' +

      '<div class="or-actions">' +
        '<button class="or-btn fill" id="or-refresh-feeds">Refresh Feeds</button>' +
        '<button class="or-btn ghost" id="or-correlate-feeds">Auto-Correlate with IOC Manager</button>' +
      '</div>' +

      '<div class="or-panel">' +
        '<div class="or-panel-h">Combined Feed (' + feedData.length + ' entries)' +
          (feedIsFallback
            ? ' <span class="or-badge" style="background:rgba(245,158,11,.15);color:#f59e0b">Example data - feed snapshots not loaded</span>'
            : ' <span class="or-badge" style="background:rgba(59,130,246,.12);color:#3b82f6">From saved feed snapshots</span>') +
        '</div>' +
        '<div style="overflow-x:auto">' +
          '<table class="or-tbl"><thead><tr><th>Date</th><th>Source</th><th>Type</th><th>Value</th><th>Severity</th><th>Details</th></tr></thead><tbody>' +
          feedData.map(function(f) {
            var matched = iocs.some(function(i) { return i.value === f.value || i.value.indexOf(f.value) !== -1; });
            return '<tr' + (matched ? ' class="or-corr"' : '') + '>' +
              '<td style="white-space:nowrap">' + esc(f.date) + '</td>' +
              '<td>' + esc(f.feed) + '</td>' +
              '<td><span class="or-badge" style="background:rgba(59,130,246,.1);color:' + _orTypeColor(f.type) + '">' + esc(f.type) + '</span></td>' +
              '<td style="font-family:var(--font-mono,monospace);font-size:.72rem;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(f.value) + '</td>' +
              '<td><span class="or-badge" style="background:' + _orSevBg(f.severity) + ';color:' + _orSevColor(f.severity) + '">' + esc(f.severity) + '</span></td>' +
              '<td style="font-size:.72rem">' + esc(f.details) + (matched ? ' <span class="or-badge" style="background:rgba(59,130,246,.15);color:#3b82f6">IOC MATCH</span>' : '') + '</td>' +
            '</tr>';
          }).join('') +
          '</tbody></table>' +
        '</div>' +
      '</div>';

    c.querySelector('#or-refresh-feeds').onclick = function() {
      this.disabled = true;
      this.textContent = 'Loading...';
      loadFeeds(function() { if (c.isConnected) renderFeeds(c); });
    };
    c.querySelector('#or-correlate-feeds').onclick = function() { renderFeeds(c); };
  }

  // ========== TAB 7: REPORTS ==========
  function renderReports(c) {
    var critIOCs = iocs.filter(function(i) { return i.severity === 'Critical'; });
    var highIOCs = iocs.filter(function(i) { return i.severity === 'High'; });
    var activeCampaigns = CAMPAIGN_DB.filter(function(c) { return c.status === 'Active'; });
    var now = new Date().toISOString().slice(0, 10);

    c.innerHTML =
      '<div class="or-panel">' +
        '<div class="or-panel-h">Report Generator</div>' +
        '<div class="or-panel-b">' +
          '<div style="display:flex;gap:8px;margin-bottom:14px">' +
            [['executive', 'Executive Brief'], ['technical', 'Technical Analysis'], ['ioc-report', 'IOC Report'], ['campaign-report', 'Campaign Report']].map(function(t) {
              return '<button class="or-btn' + (reportType === t[0] ? ' fill' : ' ghost') + '" data-rtype="' + t[0] + '">' + t[1] + '</button>';
            }).join('') +
          '</div>' +
        '</div>' +
      '</div>' +

      '<div class="or-report-preview" id="or-report-body">' + _generateReport(reportType, critIOCs, highIOCs, activeCampaigns, now) + '</div>' +

      '<div style="display:flex;gap:8px;margin-top:12px">' +
        '<button class="or-btn fill" id="or-export-report">Export as JSON</button>' +
      '</div>';

    c.querySelectorAll('[data-rtype]').forEach(function(b) {
      b.onclick = function() { reportType = b.dataset.rtype; renderReports(c); };
    });
    c.querySelector('#or-export-report').onclick = function() {
      var report = { type: reportType, generated: now, platform: 'Darknode ORACLE', content: c.querySelector('#or-report-body').innerText };
      var blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'oracle-report-' + reportType + '.json'; a.click();
    };
  }

  function _generateReport(type, critIOCs, highIOCs, activeCampaigns, now) {
    if (type === 'executive') {
      return '<h2>Threat Intelligence Executive Brief</h2>' +
        '<p><strong>Generated:</strong> ' + now + ' | <strong>Classification:</strong> TLP:AMBER | <strong>Platform:</strong> Darknode ORACLE</p>' +
        '<h3>Threat Landscape Summary</h3>' +
        '<p>ORACLE is tracking <strong>' + APT_DB.length + ' threat actor groups</strong> across ' + Object.keys(APT_DB.reduce(function(m,a){m[a.nation]=1;return m;},{})).length + ' nation-states, with <strong>' + activeCampaigns.length + ' reference campaigns</strong> marked active in public reporting. Your IOC list contains <strong>' + iocs.length + ' indicators</strong>, of which ' + critIOCs.length + ' are classified as Critical severity.</p>' +
        '<h3>Top Risks</h3>' +
        '<ul>' +
          '<li><strong>Critical Infrastructure Pre-positioning:</strong> Volt Typhoon and Salt Typhoon continue targeting US telecom and energy sectors with living-off-the-land techniques that evade traditional detection.</li>' +
          '<li><strong>Ransomware-as-a-Service:</strong> ALPHV/BlackCat, LockBit, and Cl0p remain the most active RaaS operations, with healthcare and government as primary targets.</li>' +
          '<li><strong>Supply Chain Compromise:</strong> APT29 and Winnti/APT41 maintain persistent access to software build pipelines, affecting downstream customers globally.</li>' +
        '</ul>' +
        '<h3>Key Recommendations</h3>' +
        '<ul>' +
          '<li>Implement zero-trust architecture with mandatory MFA across all privileged accounts</li>' +
          '<li>Deploy behavioral analytics to detect LOTL techniques (PowerShell, WMI, ntdsutil abuse)</li>' +
          '<li>Validate software supply chain integrity with SBOM analysis and code signing verification</li>' +
          '<li>Conduct tabletop exercises simulating ransomware scenarios with executive participation</li>' +
          '<li>Review and harden network edge devices (VPN concentrators, firewalls, load balancers)</li>' +
        '</ul>';
    }

    if (type === 'technical') {
      return '<h2>Technical Threat Analysis Report</h2>' +
        '<p><strong>Generated:</strong> ' + now + ' | <strong>Platform:</strong> Darknode ORACLE</p>' +
        '<h3>IOC Analysis</h3>' +
        '<p>Total indicators tracked: ' + iocs.length + ' across ' + ['IP', 'Domain', 'Hash-MD5', 'Hash-SHA256', 'URL', 'Email', 'CVE'].map(function(t) { return t + ': ' + iocs.filter(function(i){return i.type===t;}).length; }).join(', ') + '</p>' +
        '<h3>Critical IOCs Requiring Immediate Action</h3>' +
        '<ul>' + critIOCs.slice(0, 10).map(function(i) { return '<li><strong>' + esc(i.type) + ':</strong> ' + esc(i.value) + ' (' + esc((i.tags||[]).join(', ')) + ') — ' + esc(i.notes) + '</li>'; }).join('') + '</ul>' +
        '<h3>MITRE ATT&amp;CK Mapping</h3>' +
        '<p>Most observed techniques across tracked actors:</p>' +
        '<ul>' +
          '<li>T1566 - Phishing (18 actors)</li><li>T1059 - Command and Scripting Interpreter (22 actors)</li><li>T1071 - Application Layer Protocol (14 actors)</li><li>T1027 - Obfuscated Files (13 actors)</li><li>T1078 - Valid Accounts (8 actors)</li><li>T1195 - Supply Chain Compromise (6 actors)</li><li>T1486 - Data Encrypted for Impact (8 actors)</li>' +
        '</ul>' +
        '<h3>Detection Signatures</h3>' +
        '<p>Recommended Sigma rules for high-priority threats:</p>' +
        '<ul><li>Sigma: proc_creation_win_powershell_download_cradle (APT29 LOTL)</li><li>Sigma: net_connection_win_unusual_outbound_ports (C2 beaconing)</li><li>Sigma: file_event_win_ransomware_extensions (LockBit/ALPHV)</li></ul>';
    }

    if (type === 'ioc-report') {
      return '<h2>Indicator of Compromise Report</h2>' +
        '<p><strong>Generated:</strong> ' + now + ' | <strong>Total IOCs:</strong> ' + iocs.length + '</p>' +
        (iocs.length ? '' : '<p>No indicators yet. Add or import IOCs in the IOC Manager to build this report.</p>') +
        '<h3>Distribution by Type</h3>' +
        '<ul>' + ['IP', 'Domain', 'Hash-MD5', 'Hash-SHA256', 'URL', 'Email', 'CVE'].map(function(t) { var n = iocs.filter(function(i){return i.type===t;}).length; return '<li>' + t + ': ' + n + ' indicators</li>'; }).join('') + '</ul>' +
        '<h3>Distribution by Severity</h3>' +
        '<ul>' + ['Critical', 'High', 'Medium', 'Low'].map(function(s) { var n = iocs.filter(function(i){return i.severity===s;}).length; return '<li>' + s + ': ' + n + ' indicators</li>'; }).join('') + '</ul>' +
        '<h3>Top Sources</h3>' +
        '<ul>' + Object.entries(iocs.reduce(function(m,i){m[i.source]=(m[i.source]||0)+1;return m;},{})).sort(function(a,b){return b[1]-a[1];}).slice(0,8).map(function(e){return '<li>' + esc(e[0]) + ': ' + e[1] + ' IOCs</li>';}).join('') + '</ul>' +
        '<h3>Recent Critical IOCs</h3>' +
        '<ul>' + critIOCs.slice(0, 15).map(function(i) { return '<li>[' + esc(i.type) + '] ' + esc(i.value) + ' — ' + esc(i.notes) + ' (Source: ' + esc(i.source) + ')</li>'; }).join('') + '</ul>';
    }

    return '<h2>Campaign Intelligence Report</h2>' +
      '<p><strong>Generated:</strong> ' + now + ' | <strong>Active Reference Campaigns:</strong> ' + activeCampaigns.length + ' (public reporting)</p>' +
      '<h3>Active Campaign Summary</h3>' +
      activeCampaigns.map(function(camp) {
        return '<h3>' + esc(camp.name) + ' (' + esc(camp.actor) + ')</h3>' +
          '<ul>' +
            '<li><strong>Status:</strong> ' + esc(camp.status) + '</li>' +
            '<li><strong>Attack Vector:</strong> ' + esc(camp.vector) + '</li>' +
            '<li><strong>Target Sectors:</strong> ' + esc(camp.sectors.join(', ')) + '</li>' +
            '<li><strong>Target Regions:</strong> ' + esc(camp.regions.join(', ')) + '</li>' +
            '<li><strong>Associated IOCs:</strong> ' + camp.iocCount + '</li>' +
          '</ul>';
      }).join('');
  }

  // ========== TAB: ACTOR GRAPH ==========
  function _orNodeShape(type, x, y, color, big) {
    var s = big ? 20 : 12;
    if (type === 'technique') return '<polygon points="' + x + ',' + (y - s) + ' ' + (x + s) + ',' + y + ' ' + x + ',' + (y + s) + ' ' + (x - s) + ',' + y + '" fill="' + color + '22" stroke="' + color + '" stroke-width="2"/>';
    if (type === 'campaign') return '<polygon points="' + x + ',' + (y - s) + ' ' + (x + s) + ',' + (y + s * 0.9) + ' ' + (x - s) + ',' + (y + s * 0.9) + '" fill="' + color + '22" stroke="' + color + '" stroke-width="2"/>';
    if (type === 'sector') return '<rect x="' + (x - s) + '" y="' + (y - s) + '" width="' + (2 * s) + '" height="' + (2 * s) + '" rx="2" fill="' + color + '22" stroke="' + color + '" stroke-width="2"/>';
    if (type === 'ioc') { var p = []; for (var k = 0; k < 6; k++) { var g = Math.PI / 180 * (60 * k - 30); p.push((x + s * Math.cos(g)).toFixed(1) + ',' + (y + s * Math.sin(g)).toFixed(1)); } return '<polygon points="' + p.join(' ') + '" fill="' + color + '22" stroke="' + color + '" stroke-width="2"/>'; }
    return '<circle cx="' + x + '" cy="' + y + '" r="' + s + '" fill="' + color + '22" stroke="' + color + '" stroke-width="2"/>';
  }
  function _orTrunc(s, n) { s = String(s); return s.length > n ? s.slice(0, n - 1) + '...' : s; }

  function renderGraph(c) {
    var a = APT_DB.find(function(x) { return x.id === graphActor; }) || APT_DB[0];
    var legend = graphMode === 'related'
      ? '<div class="or-legend"><span><i style="background:#0ea5e9;border-radius:50%"></i>Actor</span><span><i style="background:#f97316;transform:rotate(45deg)"></i>Technique</span><span><i style="background:#22c55e;clip-path:polygon(50% 0,100% 100%,0 100%)"></i>Campaign</span><span><i style="background:#8b5cf6"></i>Sector</span><span><i style="background:#3b82f6;clip-path:polygon(25% 0,75% 0,100% 50%,75% 100%,25% 100%,0 50%)"></i>IOC</span></div>'
      : '<div class="or-legend"><span><i style="background:#0ea5e9;border-radius:50%"></i>Selected actor</span><span><i style="background:#ef4444;border-radius:50%"></i>Shares &ge;1 technique</span><span>Edge thickness = shared count</span></div>';
    c.innerHTML =
      '<div class="or-search-row">' +
        '<label class="or-sub">Actor</label>' +
        '<select class="or-sel" id="or-g-actor">' + APT_DB.map(function(x) { return '<option value="' + x.id + '"' + (x.id === graphActor ? ' selected' : '') + '>' + esc(x.name) + '</option>'; }).join('') + '</select>' +
        '<div style="display:flex;gap:4px">' +
          '<span class="or-chip' + (graphMode === 'related' ? ' on' : '') + '" data-gmode="related">Entity Links</span>' +
          '<span class="or-chip' + (graphMode === 'shared' ? ' on' : '') + '" data-gmode="shared">Shared Techniques</span>' +
        '</div>' +
        '<span style="flex:1"></span>' +
        '<span class="or-sub">' + (graphMode === 'related' ? 'Actor to techniques / campaigns / sectors / IOCs' : 'Other actors sharing an ATT&amp;CK technique') + '</span>' +
      '</div>' +
      '<div class="or-panel">' +
        '<div class="or-panel-h">' + esc(a.name) + ' &mdash; ' + (graphMode === 'related' ? 'Relationship Graph' : 'Shared-Technique Graph') + '<span style="flex:1"></span>' + legend + '</div>' +
        '<div class="or-panel-b">' +
          '<div class="or-graph-wrap" id="or-graph-host"></div>' +
          '<div class="or-graph-detail" id="or-graph-detail">' + (graphSel ? graphSel : 'Click a node to inspect it.') + '</div>' +
        '</div>' +
      '</div>';

    c.querySelector('#or-g-actor').onchange = function(e) { graphActor = e.target.value; graphSel = null; renderGraph(c); };
    c.querySelectorAll('[data-gmode]').forEach(function(el) { el.onclick = function() { graphMode = el.dataset.gmode; graphSel = null; renderGraph(c); }; });

    var host = c.querySelector('#or-graph-host');
    if (graphMode === 'related') _orDrawRelated(host, a, c); else _orDrawShared(host, a, c);
  }

  function _orWireGraphNodes(host, c, metas) {
    var detail = c.querySelector('#or-graph-detail');
    host.querySelectorAll('.or-graph-node').forEach(function(el) {
      el.onclick = function() {
        host.querySelectorAll('.or-graph-node.sel').forEach(function(n) { n.classList.remove('sel'); });
        el.classList.add('sel');
        var html = metas[el.getAttribute('data-nid')] || '';
        graphSel = html;
        if (detail) detail.innerHTML = html;
      };
    });
  }

  function _orDrawRelated(host, a, c) {
    var w = host.offsetWidth || 700; if (w < 320) w = 320;
    var h = 540, cx = w / 2, cy = h / 2;
    var usage = {}; APT_DB.forEach(function(x) { x.techniques.forEach(function(t) { usage[t] = (usage[t] || 0) + 1; }); });
    var sectorUse = {}; APT_DB.forEach(function(x) { x.sectors.forEach(function(s) { sectorUse[s] = (sectorUse[s] || 0) + 1; }); });
    var rings = [
      { type: 'technique', color: '#f97316', r: 95, items: a.techniques.map(function(t) { return { label: t, full: t + ' ' + _orTechName(t), detail: '<strong>' + esc(t) + '</strong> ' + esc(_orTechName(t)) + ' &mdash; Tactic: <strong>' + esc(_orTechTactic(t)) + '</strong>. Used by ' + (usage[t] || 1) + ' of ' + APT_DB.length + ' tracked actors.' }; }) },
      { type: 'campaign', color: '#22c55e', r: 160, items: a.campaigns.map(function(t) { return { label: _orTrunc(t, 16), full: t, detail: '<strong>Campaign:</strong> ' + esc(t) + ' &mdash; attributed to ' + esc(a.name) + '.' }; }) },
      { type: 'sector', color: '#8b5cf6', r: 214, items: a.sectors.map(function(t) { return { label: _orTrunc(t, 14), full: t, detail: '<strong>Target sector:</strong> ' + esc(t) + ' &mdash; targeted by ' + (sectorUse[t] || 1) + ' tracked actor(s).' }; }) },
      { type: 'ioc', color: '#3b82f6', r: 260, items: a.iocs.map(function(t) { return { label: _orTrunc(t, 16), full: t, detail: '<strong>IOC:</strong> <span style="font-family:var(--font-mono,monospace)">' + esc(t) + '</span> &mdash; classified as ' + esc(_orClassifyIOC(t)) + '; attributed to ' + esc(a.name) + '.' }; }) }
    ];
    var maxR = 260, rScale = Math.min(1, (Math.min(w, h) / 2 - 34) / maxR);
    var svg = '<svg width="' + w + '" height="' + h + '" style="position:absolute;top:0;left:0">';
    var nodesSvg = '', metas = {};
    rings.forEach(function(ring, ri) {
      var n = ring.items.length, off = ri * 0.55;
      ring.items.forEach(function(it, j) {
        var ang = (j / Math.max(1, n)) * 2 * Math.PI - Math.PI / 2 + off;
        var rr = ring.r * rScale, x = cx + rr * Math.cos(ang), y = cy + rr * Math.sin(ang);
        svg += '<line x1="' + cx + '" y1="' + cy + '" x2="' + x + '" y2="' + y + '" stroke="' + ring.color + '" stroke-opacity="0.3" stroke-width="1"/>';
        var nid = ring.type + '-' + j;
        metas[nid] = it.detail;
        nodesSvg += '<g class="or-graph-node" data-nid="' + nid + '">' + _orNodeShape(ring.type, x, y, ring.color, false) +
          '<text x="' + x + '" y="' + (y + 24) + '" text-anchor="middle" font-size="9" fill="var(--txt,#cbd5e1)">' + esc(it.label) + '</text></g>';
      });
    });
    // center actor node
    metas['actor-center'] = '<strong>' + esc(a.name) + '</strong> (' + esc(a.nation) + ', ' + esc(a.agency || 'n/a') + ') &mdash; ' + a.techniques.length + ' techniques, ' + a.campaigns.length + ' campaigns, ' + a.sectors.length + ' sectors, ' + a.iocs.length + ' IOCs.';
    nodesSvg += '<g class="or-graph-node" data-nid="actor-center">' + _orNodeShape('actor', cx, cy, '#0ea5e9', true) +
      '<text x="' + cx + '" y="' + (cy + 4) + '" text-anchor="middle" font-size="10" font-weight="700" fill="#e2e8f0">' + esc(_orTrunc(a.name, 12)) + '</text></g>';
    svg += nodesSvg + '</svg>';
    host.innerHTML = svg;
    _orWireGraphNodes(host, c, metas);
  }

  function _orDrawShared(host, a, c) {
    var w = host.offsetWidth || 700; if (w < 320) w = 320;
    var h = 540, cx = w / 2, cy = h / 2;
    var others = APT_DB.filter(function(x) { return x.id !== a.id; }).map(function(x) {
      var shared = x.techniques.filter(function(t) { return a.techniques.indexOf(t) !== -1; });
      return { actor: x, shared: shared };
    }).filter(function(o) { return o.shared.length > 0; }).sort(function(p, q) { return q.shared.length - p.shared.length; });

    if (!others.length) { host.innerHTML = '<div style="padding:40px;text-align:center;color:var(--mut,#888);font-size:.8rem">No other tracked actor shares an ATT&amp;CK technique with ' + esc(a.name) + '.</div>'; return; }

    var maxR = Math.min(w, h) / 2 - 50, rr = Math.max(120, maxR);
    var svg = '<svg width="' + w + '" height="' + h + '" style="position:absolute;top:0;left:0">';
    var nodesSvg = '', metas = {};
    others.forEach(function(o, j) {
      var ang = (j / others.length) * 2 * Math.PI - Math.PI / 2;
      var x = cx + rr * Math.cos(ang), y = cy + rr * Math.sin(ang);
      var mx = (cx + x) / 2, my = (cy + y) / 2;
      svg += '<line x1="' + cx + '" y1="' + cy + '" x2="' + x + '" y2="' + y + '" stroke="#ef4444" stroke-opacity="0.35" stroke-width="' + Math.min(6, o.shared.length) + '"/>';
      svg += '<text x="' + mx + '" y="' + (my - 4) + '" text-anchor="middle" font-size="9" fill="var(--mut,#888)">' + o.shared.length + '</text>';
      var nid = 'other-' + j;
      metas[nid] = '<strong>' + esc(o.actor.name) + '</strong> (' + esc(o.actor.nation) + ') shares ' + o.shared.length + ' technique(s) with ' + esc(a.name) + ': ' + o.shared.map(function(t) { return esc(t) + ' ' + esc(_orTechName(t)); }).join(', ') + '.';
      nodesSvg += '<g class="or-graph-node" data-nid="' + nid + '">' + _orNodeShape('actor', x, y, '#ef4444', false) +
        '<text x="' + x + '" y="' + (y + 26) + '" text-anchor="middle" font-size="9" fill="var(--txt,#cbd5e1)">' + esc(_orTrunc(o.actor.name, 14)) + '</text></g>';
    });
    metas['actor-center'] = '<strong>' + esc(a.name) + '</strong> &mdash; ' + a.techniques.length + ' techniques; ' + others.length + ' other actor(s) share at least one.';
    nodesSvg += '<g class="or-graph-node" data-nid="actor-center">' + _orNodeShape('actor', cx, cy, '#0ea5e9', true) +
      '<text x="' + cx + '" y="' + (cy + 4) + '" text-anchor="middle" font-size="10" font-weight="700" fill="#e2e8f0">' + esc(_orTrunc(a.name, 12)) + '</text></g>';
    svg += nodesSvg + '</svg>';
    host.innerHTML = svg;
    _orWireGraphNodes(host, c, metas);
  }

  // ========== TAB: ACTOR COMPARE ==========
  function renderCompare(c) {
    var A = APT_DB.find(function(x) { return x.id === cmpA; }) || APT_DB[0];
    var B = APT_DB.find(function(x) { return x.id === cmpB; }) || APT_DB[0];
    function uniq(arr) { var o = {}; arr.forEach(function(v) { o[v] = 1; }); return Object.keys(o); }
    var sharedT = A.techniques.filter(function(t) { return B.techniques.indexOf(t) !== -1; });
    var unionT = uniq(A.techniques.concat(B.techniques));
    var jaccard = unionT.length ? sharedT.length / unionT.length : 0;
    var sharedSec = A.sectors.filter(function(s) { return B.sectors.indexOf(s) !== -1; });
    var sharedIOC = A.iocs.filter(function(i) { return B.iocs.some(function(j) { return String(i).toLowerCase() === String(j).toLowerCase(); }); });
    var nearIOC = [];
    A.iocs.forEach(function(i) { B.iocs.forEach(function(j) { if (_orSameSlash24(i, j) && String(i).toLowerCase() !== String(j).toLowerCase()) nearIOC.push(i + ' ~ ' + j); }); });
    var pct = Math.round(jaccard * 100);
    var scoreColor = pct >= 50 ? '#ff1744' : pct >= 25 ? '#ff9100' : '#3b82f6';
    var sel = function(id, cur) { return '<select class="or-sel" id="' + id + '" style="min-width:200px">' + APT_DB.map(function(x) { return '<option value="' + x.id + '"' + (x.id === cur ? ' selected' : '') + '>' + esc(x.name) + '</option>'; }).join('') + '</select>'; };
    function techList(actor, highlight) {
      return actor.techniques.map(function(t) {
        var on = highlight.indexOf(t) !== -1;
        return '<span class="or-badge" style="background:' + (on ? 'rgba(255,23,68,.16);color:#ff5b7f' : 'rgba(249,115,22,.12);color:#f97316') + '" title="' + esc(_orTechName(t)) + '">' + esc(t) + (on ? ' *' : '') + '</span>';
      }).join(' ');
    }
    function secList(actor, highlight) {
      return actor.sectors.map(function(s) {
        var on = highlight.indexOf(s) !== -1;
        return '<span class="or-badge" style="background:' + (on ? 'rgba(255,23,68,.16);color:#ff5b7f' : 'rgba(139,92,246,.1);color:#8b5cf6') + '">' + esc(s) + '</span>';
      }).join(' ');
    }
    c.innerHTML =
      '<div class="or-search-row">' + sel('or-cmp-a', cmpA) + '<span class="or-sub">vs</span>' + sel('or-cmp-b', cmpB) + '</div>' +
      '<div class="or-panel"><div class="or-panel-b" style="display:flex;align-items:center;gap:20px;flex-wrap:wrap">' +
        '<div><div class="or-score" style="color:' + scoreColor + '">' + pct + '%</div><div class="or-stat-l">Technique Similarity (Jaccard)</div></div>' +
        '<div style="font-size:.78rem;color:var(--mut)">' + sharedT.length + ' shared / ' + unionT.length + ' combined techniques &bull; ' + sharedSec.length + ' shared sectors &bull; ' + sharedIOC.length + ' shared IOCs &bull; ' + nearIOC.length + ' near IOCs</div>' +
      '</div></div>' +
      '<div class="or-panel"><div class="or-panel-h">Overlap</div><div class="or-panel-b">' +
        '<div style="font-size:.72rem;margin-bottom:6px"><strong style="color:#ff5b7f">Shared techniques (' + sharedT.length + '):</strong> ' + (sharedT.length ? sharedT.map(function(t) { return '<span class="or-badge" style="background:rgba(255,23,68,.16);color:#ff5b7f" title="' + esc(_orTechName(t)) + '">' + esc(t) + ' ' + esc(_orTechName(t)) + '</span>'; }).join(' ') : '<span class="or-sub">none</span>') + '</div>' +
        '<div style="font-size:.72rem;margin-bottom:6px"><strong style="color:#8b5cf6">Shared sectors (' + sharedSec.length + '):</strong> ' + (sharedSec.length ? esc(sharedSec.join(', ')) : '<span class="or-sub">none</span>') + '</div>' +
        '<div style="font-size:.72rem;margin-bottom:6px"><strong style="color:#3b82f6">Shared IOCs (' + sharedIOC.length + '):</strong> ' + (sharedIOC.length ? sharedIOC.map(function(i) { return '<span style="font-family:var(--font-mono,monospace);font-size:.68rem;background:rgba(59,130,246,.12);padding:2px 6px;border-radius:4px">' + esc(i) + '</span>'; }).join(' ') : '<span class="or-sub">none</span>') + '</div>' +
        '<div style="font-size:.72rem"><strong style="color:#ff9100">Near IOCs, same /24 (' + nearIOC.length + '):</strong> ' + (nearIOC.length ? nearIOC.map(function(i) { return '<span style="font-family:var(--font-mono,monospace);font-size:.66rem">' + esc(i) + '</span>'; }).join('; ') : '<span class="or-sub">none</span>') + '</div>' +
      '</div></div>' +
      '<div class="or-cmp-cols">' +
        '<div class="or-cmp-col"><div class="or-card-title">' + esc(A.name) + ' <span class="or-badge" style="background:rgba(59,130,246,.1);color:#3b82f6">[' + _orNationFlag(A.nation) + ']</span></div>' +
          '<div class="or-card-sub" style="margin:4px 0">' + esc(A.motivation) + ' &bull; since ' + A.since + '</div>' +
          '<div style="font-size:.65rem;color:var(--mut);margin-top:6px">Techniques (* = shared)</div><div style="margin:4px 0">' + techList(A, sharedT) + '</div>' +
          '<div style="font-size:.65rem;color:var(--mut);margin-top:6px">Sectors</div><div style="margin:4px 0">' + secList(A, sharedSec) + '</div></div>' +
        '<div class="or-cmp-col"><div class="or-card-title">' + esc(B.name) + ' <span class="or-badge" style="background:rgba(59,130,246,.1);color:#3b82f6">[' + _orNationFlag(B.nation) + ']</span></div>' +
          '<div class="or-card-sub" style="margin:4px 0">' + esc(B.motivation) + ' &bull; since ' + B.since + '</div>' +
          '<div style="font-size:.65rem;color:var(--mut);margin-top:6px">Techniques (* = shared)</div><div style="margin:4px 0">' + techList(B, sharedT) + '</div>' +
          '<div style="font-size:.65rem;color:var(--mut);margin-top:6px">Sectors</div><div style="margin:4px 0">' + secList(B, sharedSec) + '</div></div>' +
      '</div>';
    c.querySelector('#or-cmp-a').onchange = function(e) { cmpA = e.target.value; renderCompare(c); };
    c.querySelector('#or-cmp-b').onchange = function(e) { cmpB = e.target.value; renderCompare(c); };
  }

  // ========== TAB: IOC ENRICHMENT & DEFANG ==========
  function _orRunEnrich(text) {
    var lines = String(text || '').split(/\r?\n/).map(function(l) { return l.trim(); }).filter(Boolean);
    return lines.map(function(raw) {
      var refanged = _orRefang(raw);
      var type = _orClassifyIOC(refanged);
      var attrib = _orAttributeIOC(refanged);
      return { input: raw, refanged: refanged, defanged: _orDefang(refanged), type: type, actors: attrib };
    });
  }
  function renderEnrich(c) {
    var results = enrichResults;
    var typeCounts = {};
    if (results) results.forEach(function(r) { typeCounts[r.type] = (typeCounts[r.type] || 0) + 1; });
    c.innerHTML =
      '<div class="or-panel"><div class="or-panel-h">Paste Indicators (one per line)</div><div class="or-panel-b">' +
        '<textarea class="or-textarea" id="or-enrich-in" placeholder="185.86.148.27&#10;avsvmcloud[.]com&#10;hxxps://evil[.]example[.]com/x&#10;5d2b4e3c7a1f8e9d0b6ca3f2d7e1b894">' + esc(enrichInput) + '</textarea>' +
        '<div class="or-actions" style="margin-top:8px">' +
          '<button class="or-btn fill" id="or-enrich-run">Classify &amp; Enrich</button>' +
          '<label class="or-chip' + (enrichDefang ? ' on' : '') + '" id="or-enrich-defang">Show ' + (enrichDefang ? 'Defanged' : 'Live (Refanged)') + '</label>' +
          '<button class="or-btn ghost sm" id="or-enrich-sample">Load Sample</button>' +
          '<button class="or-btn ghost sm" id="or-enrich-clear">Clear</button>' +
          '<span style="flex:1"></span>' +
          '<button class="or-btn sm" id="or-enrich-json"' + (results && results.length ? '' : ' disabled') + '>Export JSON</button>' +
          '<button class="or-btn sm" id="or-enrich-csv"' + (results && results.length ? '' : ' disabled') + '>Export CSV</button>' +
        '</div>' +
      '</div></div>';

    if (results) {
      var matched = results.filter(function(r) { return r.actors.length; }).length;
      c.innerHTML +=
        '<div class="or-grid4" style="margin-bottom:12px">' +
          '<div class="or-stat"><div class="or-stat-v" style="color:#3b82f6">' + results.length + '</div><div class="or-stat-l">Indicators</div></div>' +
          '<div class="or-stat"><div class="or-stat-v" style="color:#22c55e">' + matched + '</div><div class="or-stat-l">Attributed to Actors</div></div>' +
          '<div class="or-stat"><div class="or-stat-v" style="color:#f97316">' + (typeCounts['Unknown'] || 0) + '</div><div class="or-stat-l">Unknown Type</div></div>' +
          '<div class="or-stat"><div class="or-stat-v" style="color:#8b5cf6">' + Object.keys(typeCounts).length + '</div><div class="or-stat-l">Distinct Types</div></div>' +
        '</div>' +
        '<div class="or-panel"><div class="or-panel-h">Enrichment Results</div><div style="overflow-x:auto">' +
          '<table class="or-tbl or-enrich-tbl"><thead><tr><th>' + (enrichDefang ? 'Defanged' : 'Indicator') + '</th><th>Type</th><th>Attribution</th></tr></thead><tbody>' +
          results.map(function(r) {
            var shown = enrichDefang ? r.defanged : r.refanged;
            var attr = r.actors.length
              ? r.actors.map(function(h) { return '<span class="or-badge" style="background:' + (h.kind === 'exact' ? 'rgba(255,23,68,.14);color:#ff5b7f' : 'rgba(255,145,0,.14);color:#ff9100') + '">' + esc(h.actor) + (h.kind === 'near' ? ' (near)' : '') + '</span>'; }).join(' ')
              : '<span class="or-sub">no known attribution</span>';
            return '<tr>' +
              '<td style="font-family:var(--font-mono,monospace);font-size:.72rem;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(shown) + '</td>' +
              '<td><span class="or-badge" style="background:rgba(59,130,246,.1);color:' + _orTypeColor(r.type.indexOf('Hash') === 0 ? 'Hash-MD5' : r.type === 'IPv4' || r.type === 'CIDR' ? 'IP' : r.type) + '">' + esc(r.type) + '</span></td>' +
              '<td>' + attr + '</td>' +
            '</tr>';
          }).join('') +
          '</tbody></table></div></div>';
    }

    var inEl = c.querySelector('#or-enrich-in');
    inEl.oninput = function(e) { enrichInput = e.target.value; };
    c.querySelector('#or-enrich-run').onclick = function() { enrichInput = inEl.value; enrichResults = _orRunEnrich(enrichInput); renderEnrich(c); };
    c.querySelector('#or-enrich-defang').onclick = function() { enrichInput = inEl.value; enrichDefang = !enrichDefang; renderEnrich(c); };
    c.querySelector('#or-enrich-sample').onclick = function() {
      enrichInput = ['185.86.148.27', '185.86.148.99', 'avsvmcloud[.]com', 'hxxps://update-system32[.]com/patch/critical.exe', '5d2b4e3c7a1f8e9d0b6ca3f2d7e1b894', 'lockbit-leak.onion', 'not-a-known-indicator.test'].join('\n');
      enrichResults = _orRunEnrich(enrichInput); renderEnrich(c);
    };
    c.querySelector('#or-enrich-clear').onclick = function() { enrichInput = ''; enrichResults = null; renderEnrich(c); };
    c.querySelector('#or-enrich-json').onclick = function() {
      if (!enrichResults) return;
      var out = enrichResults.map(function(r) { return { indicator: r.refanged, defanged: r.defanged, type: r.type, attribution: r.actors }; });
      var blob = new Blob([JSON.stringify(out, null, 2)], { type: 'application/json' });
      var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'oracle-enrichment.json'; a.click();
    };
    c.querySelector('#or-enrich-csv').onclick = function() {
      if (!enrichResults) return;
      var csv = 'Indicator,Defanged,Type,Attribution\n' + enrichResults.map(function(r) {
        var attr = r.actors.map(function(h) { return h.actor + (h.kind === 'near' ? ' (near)' : ''); }).join('; ');
        return [r.refanged, r.defanged, r.type, attr].map(csvCell).join(',');
      }).join('\n');
      var blob = new Blob([csv], { type: 'text/csv' });
      var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'oracle-enrichment.csv'; a.click();
    };
  }

  // ========== TAB: ATT&CK COVERAGE ==========
  function renderCoverage(c) {
    var map = {};
    APT_DB.forEach(function(a) { a.techniques.forEach(function(t) { (map[t] = map[t] || []).push(a.name); }); });
    var ranked = Object.keys(map).map(function(t) {
      return { id: t, name: _orTechName(t), tactic: _orTechTactic(t), actors: map[t] };
    }).sort(function(a, b) { return b.actors.length - a.actors.length || a.id.localeCompare(b.id); });
    var maxN = ranked.length ? ranked[0].actors.length : 1;
    var tactics = {};
    ranked.forEach(function(r) { tactics[r.tactic] = (tactics[r.tactic] || 0) + r.actors.length; });
    var tacRank = Object.keys(tactics).map(function(k) { return [k, tactics[k]]; }).sort(function(a, b) { return b[1] - a[1]; });
    var tacMax = tacRank.length ? tacRank[0][1] : 1;

    c.innerHTML =
      '<div class="or-grid4" style="margin-bottom:12px">' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#3b82f6">' + ranked.length + '</div><div class="or-stat-l">Distinct Techniques</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#8b5cf6">' + tacRank.length + '</div><div class="or-stat-l">Tactics Covered</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#f97316">' + (ranked[0] ? ranked[0].id : '-') + '</div><div class="or-stat-l">Most Common (' + (ranked[0] ? ranked[0].actors.length : 0) + ' actors)</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#22c55e">' + APT_DB.length + '</div><div class="or-stat-l">Actors Aggregated</div></div>' +
      '</div>' +
      '<div class="or-grid2">' +
        '<div class="or-panel"><div class="or-panel-h">Technique Frequency (click to drill down)</div><div class="or-panel-b" style="max-height:460px;overflow-y:auto">' +
          ranked.map(function(r) {
            return '<div class="or-cov-row' + (covTech === r.id ? ' on' : '') + '" data-tech="' + r.id + '">' +
              '<span class="or-badge" style="background:rgba(249,115,22,.12);color:#f97316;min-width:56px;text-align:center">' + esc(r.id) + '</span>' +
              '<span style="font-size:.72rem;flex:0 0 40%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(r.name) + '</span>' +
              '<div class="or-cov-track"><div class="or-cov-bar" style="width:' + Math.round(r.actors.length / maxN * 100) + '%"></div></div>' +
              '<span style="font-size:.72rem;font-variant-numeric:tabular-nums;min-width:24px;text-align:right">' + r.actors.length + '</span>' +
            '</div>';
          }).join('') +
        '</div></div>' +
        '<div class="or-panel"><div class="or-panel-h">Per-Tactic Rollup</div><div class="or-panel-b">' +
          tacRank.map(function(t) {
            return '<div class="or-cov-row" style="cursor:default">' +
              '<span style="font-size:.72rem;flex:0 0 42%">' + esc(t[0]) + '</span>' +
              '<div class="or-cov-track"><div class="or-cov-bar" style="width:' + Math.round(t[1] / tacMax * 100) + '%;background:#8b5cf6"></div></div>' +
              '<span style="font-size:.72rem;font-variant-numeric:tabular-nums;min-width:24px;text-align:right">' + t[1] + '</span>' +
            '</div>';
          }).join('') +
        '</div></div>' +
      '</div>';

    if (covTech) {
      var r = ranked.find(function(x) { return x.id === covTech; });
      if (r) {
        c.innerHTML +=
          '<div class="or-panel"><div class="or-panel-h">' + esc(r.id) + ' &mdash; ' + esc(r.name) + ' (' + esc(r.tactic) + ')<span style="flex:1"></span><button class="or-btn sm ghost" id="or-cov-close">Close</button></div>' +
          '<div class="or-panel-b"><div style="font-size:.72rem;color:var(--mut);margin-bottom:8px">' + r.actors.length + ' of ' + APT_DB.length + ' tracked actors use this technique:</div>' +
          '<div style="display:flex;gap:6px;flex-wrap:wrap">' + r.actors.map(function(n) { return '<span class="or-badge" style="background:rgba(59,130,246,.1);color:#3b82f6">' + esc(n) + '</span>'; }).join('') + '</div></div></div>';
        var cb = c.querySelector('#or-cov-close');
        if (cb) cb.onclick = function() { covTech = null; renderCoverage(c); };
      }
    }
    c.querySelectorAll('.or-cov-row[data-tech]').forEach(function(row) {
      row.onclick = function() { covTech = covTech === row.dataset.tech ? null : row.dataset.tech; renderCoverage(c); };
    });
  }

  // ========== TAB (SCOUTING): ADVERSARY RECON / COLLECTION PROFILE ==========
  // "What we know about the adversary" — a collection dossier derived entirely
  // from the actor library + IOC/campaign databases: infrastructure & IOCs,
  // targeted sectors (with cross-actor breadth), known campaigns, and the
  // actor's TTP fingerprint grouped by ATT&CK tactic.
  function renderRecon(c) {
    var a = APT_DB.find(function(x) { return x.id === reconActor; }) || APT_DB[0];
    var names = [a.name].concat(a.aliases || []).map(function(n) { return String(n).toLowerCase(); });

    // Cross-actor sector targeting breadth (how contested each sector is).
    var sectorUse = {};
    APT_DB.forEach(function(x) { x.sectors.forEach(function(s) { sectorUse[s] = (sectorUse[s] || 0) + 1; }); });

    // Enriched infrastructure: IOC-DB records tagged with this actor/aliases.
    var enrichedIocs = IOC_DB.filter(function(i) {
      return (i.tags || []).some(function(t) { return names.indexOf(String(t).toLowerCase()) !== -1; });
    });
    // The actor's own indicators, classified by type.
    var ownIocs = a.iocs.map(function(v) { return { value: v, type: _orClassifyIOC(v) }; });
    var infraTypes = {};
    ownIocs.forEach(function(o) { infraTypes[o.type] = (infraTypes[o.type] || 0) + 1; });

    // Known campaigns attributed to this actor in the campaign tracker.
    var campaigns = CAMPAIGN_DB.filter(function(cp) { return names.indexOf(String(cp.actor).toLowerCase()) !== -1; });

    // TTP fingerprint grouped by tactic, ordered along the kill chain.
    var byTactic = {};
    a.techniques.forEach(function(t) { var tac = _orTechTactic(t); (byTactic[tac] = byTactic[tac] || []).push(t); });
    var tacticGroups = Object.keys(byTactic).sort(function(p, q) { return _orTacticRank(p) - _orTacticRank(q); });

    var sel = '<select class="or-sel" id="or-recon-sel" style="min-width:220px">' +
      APT_DB.map(function(x) { return '<option value="' + x.id + '"' + (x.id === a.id ? ' selected' : '') + '>' + esc(x.name) + '</option>'; }).join('') + '</select>';

    c.innerHTML =
      '<div class="or-search-row">' +
        '<span class="or-sub">Collection target</span>' + sel +
        '<span style="flex:1"></span>' +
        '<button class="or-btn sm" id="or-recon-graph">Send actor to Security Graph</button>' +
      '</div>' +
      '<div class="or-panel" style="border-left:3px solid #f59e0b">' +
        '<div class="or-panel-h" style="color:#f59e0b">Adversary Reconnaissance &mdash; ' + esc(a.name) + '</div>' +
        '<div class="or-panel-b" style="font-size:.78rem;color:var(--mut);line-height:1.6">' +
          'Passive collection profile: everything we know about <strong style="color:var(--txt)">' + esc(a.name) + '</strong> ' +
          '(' + esc(a.aliases.join(', ')) + '). This is the picture built <em>before</em> action &mdash; the adversary\'s ' +
          'infrastructure, victimology and tradecraft, and therefore what to hunt for and harden first.' +
        '</div>' +
      '</div>' +
      '<div class="or-grid4" style="margin-bottom:12px">' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#f59e0b;font-size:1.1rem">' + _orNationFlag(a.nation) + ' ' + esc(a.nation) + '</div><div class="or-stat-l">Attribution &bull; ' + esc(a.agency || 'unknown') + '</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#3b82f6">' + esc(a.since) + '</div><div class="or-stat-l">Active Since &bull; ' + esc(a.motivation) + '</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#f97316">' + a.techniques.length + '</div><div class="or-stat-l">Known Techniques (' + tacticGroups.length + ' tactics)</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#22c55e">' + (ownIocs.length + enrichedIocs.length) + '</div><div class="or-stat-l">Collected Indicators</div></div>' +
      '</div>' +
      '<div class="or-grid2">' +
        // --- Infrastructure & IOCs ---
        '<div class="or-panel"><div class="or-panel-h">Infrastructure &amp; Indicators</div><div class="or-panel-b">' +
          '<div style="font-size:.65rem;color:var(--mut);margin-bottom:6px">ACTOR-LIBRARY INDICATORS (' + ownIocs.length + ')</div>' +
          '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px">' +
            ownIocs.map(function(o) {
              return '<span class="or-badge" title="' + esc(o.type) + '" style="background:rgba(59,130,246,.1);color:' + _orTypeColor(o.type.indexOf('Hash') === 0 ? 'Hash-MD5' : (o.type === 'IPv4' || o.type === 'CIDR') ? 'IP' : o.type) + ';font-family:var(--font-mono,monospace)">' + esc(o.value) + '</span>';
            }).join('') +
          '</div>' +
          (enrichedIocs.length
            ? '<div style="font-size:.65rem;color:var(--mut);margin:4px 0 6px">CORRELATED FEED INDICATORS (' + enrichedIocs.length + ')</div>' +
              '<div style="overflow-x:auto"><table class="or-tbl"><thead><tr><th>Indicator</th><th>Type</th><th>Conf</th><th>Source</th></tr></thead><tbody>' +
              enrichedIocs.map(function(i) {
                return '<tr>' +
                  '<td style="font-family:var(--font-mono,monospace);font-size:.7rem">' + esc(i.value) + '</td>' +
                  '<td><span class="or-badge" style="background:rgba(59,130,246,.1);color:' + _orTypeColor(i.type) + '">' + esc(i.type) + '</span></td>' +
                  '<td style="font-variant-numeric:tabular-nums">' + esc(i.confidence) + '%</td>' +
                  '<td class="or-sub" style="font-size:.66rem">' + esc(i.source) + '</td>' +
                '</tr>';
              }).join('') + '</tbody></table></div>'
            : '<div class="or-sub" style="font-size:.7rem">No correlated feed indicators for this actor.</div>') +
        '</div></div>' +
        // --- Targeted sectors ---
        '<div class="or-panel"><div class="or-panel-h">Targeted Sectors (Victimology)</div><div class="or-panel-b">' +
          a.sectors.map(function(s) {
            var breadth = sectorUse[s] || 1;
            var niche = breadth <= 2;
            return '<div class="or-cov-row" style="cursor:default">' +
              '<span style="font-size:.72rem;flex:0 0 46%">' + esc(s) + '</span>' +
              '<div class="or-cov-track"><div class="or-cov-bar" style="width:' + Math.round(breadth / APT_DB.length * 100) + '%;background:' + (niche ? '#f59e0b' : '#8b5cf6') + '"></div></div>' +
              '<span class="or-sub" style="font-size:.64rem;min-width:96px;text-align:right">' + breadth + '/' + APT_DB.length + ' actors' + (niche ? ' &bull; niche' : '') + '</span>' +
            '</div>';
          }).join('') +
          '<div class="or-sub" style="font-size:.66rem;margin-top:8px">A "niche" sector (few tracked actors) is a stronger attribution signal than a broadly-contested one.</div>' +
        '</div></div>' +
      '</div>' +
      // --- Known campaigns ---
      '<div class="or-panel"><div class="or-panel-h">Known Campaigns (' + campaigns.length + ')</div><div class="or-panel-b">' +
        (campaigns.length
          ? '<div class="or-grid2">' + campaigns.map(function(cp) {
              var sk = cp.status === 'Active' ? '#ff1744' : cp.status === 'Dormant' ? '#ff9100' : '#64748b';
              return '<div class="or-card" style="cursor:default">' +
                '<div class="or-card-title">' + esc(cp.name) + ' <span class="or-badge" style="background:rgba(100,116,139,.15);color:' + sk + '">' + esc(cp.status) + '</span></div>' +
                '<div class="or-card-sub" style="margin-top:4px">' + esc(cp.vector) + '</div>' +
                '<div class="or-card-sub" style="margin-top:4px">Sectors: ' + esc(cp.sectors.join(', ')) + '</div>' +
                '<div class="or-card-sub">Regions: ' + esc(cp.regions.join(', ')) + '</div>' +
              '</div>';
            }).join('') + '</div>'
          : '<div class="or-sub" style="font-size:.72rem">Actor-library campaigns: ' + (a.campaigns.length ? esc(a.campaigns.join(', ')) : 'none catalogued') + '. No structured campaign records in the tracker.</div>') +
      '</div></div>' +
      // --- TTP fingerprint ---
      '<div class="or-panel"><div class="or-panel-h">TTP Fingerprint (kill-chain ordered)</div><div class="or-panel-b">' +
        tacticGroups.map(function(tac) {
          return '<div style="margin-bottom:10px">' +
            '<div style="font-size:.66rem;font-weight:700;text-transform:uppercase;letter-spacing:.03em;color:#f97316;margin-bottom:4px">' + esc(tac) + '</div>' +
            '<div style="display:flex;gap:6px;flex-wrap:wrap">' +
            byTactic[tac].map(function(t) {
              return '<span class="or-badge" title="' + esc(_orTechName(t)) + '" style="background:rgba(249,115,22,.12);color:#f97316">' + esc(t) + ' ' + esc(_orTechName(t)) + '</span>';
            }).join('') +
            '</div></div>';
        }).join('') +
      '</div></div>';

    c.querySelector('#or-recon-sel').onchange = function(e) { reconActor = e.target.value; renderRecon(c); };
    c.querySelector('#or-recon-graph').onclick = function(e) { _orSendActors(e.currentTarget, [a]); };
  }

  // ========== TAB (OFFENSIVE): SIMULATED ADVERSARY EMULATION PLAN ==========
  // A PLANNING artifact in the spirit of MITRE ATT&CK Evaluations / Caldera
  // adversary emulation: take an APT's known technique IDs, map them to tactics
  // / kill-chain phases, sequence them, and note for each phase which blue-side
  // detection a purple team would validate. SIMULATION ONLY — no live attack,
  // no exploit code, no network activity; it produces a plan over existing TTP
  // data so defenders can exercise their controls.
  function renderEmulation(c) {
    var a = APT_DB.find(function(x) { return x.id === emuActor; }) || APT_DB[0];
    var names = [a.name].concat(a.aliases || []).map(function(n) { return String(n).toLowerCase(); });
    var refCampaigns = CAMPAIGN_DB.filter(function(cp) { return names.indexOf(String(cp.actor).toLowerCase()) !== -1; });

    // Order the actor's techniques along the ATT&CK kill chain, then group into
    // ordered phases by tactic.
    var ordered = a.techniques.slice().map(function(t) {
      return { id: t, name: _orTechName(t), tactic: _orTechTactic(t) };
    }).sort(function(p, q) { return _orTacticRank(p.tactic) - _orTacticRank(q.tactic) || p.id.localeCompare(q.id); });

    var phases = [], idx = {};
    ordered.forEach(function(s) {
      if (idx[s.tactic] == null) { idx[s.tactic] = phases.length; phases.push({ tactic: s.tactic, steps: [] }); }
      phases[idx[s.tactic]].steps.push(s);
    });

    var sel = '<select class="or-sel" id="or-emu-sel" style="min-width:220px">' +
      APT_DB.map(function(x) { return '<option value="' + x.id + '"' + (x.id === a.id ? ' selected' : '') + '>' + esc(x.name) + '</option>'; }).join('') + '</select>';

    var step = 0;
    var planHtml = phases.map(function(ph, pi) {
      var validates = OR_TACTIC_VALIDATES[ph.tactic] || OR_TACTIC_VALIDATES['Unknown'];
      var rows = ph.steps.map(function(s) {
        step++;
        return '<div class="or-cov-row" style="cursor:default;align-items:flex-start">' +
          '<span class="or-badge" style="background:rgba(220,38,38,.14);color:#ff6b6b;min-width:34px;text-align:center">' + step + '</span>' +
          '<span class="or-badge" style="background:rgba(249,115,22,.12);color:#f97316;min-width:60px;text-align:center">' + esc(s.id) + '</span>' +
          '<span style="font-size:.74rem;flex:1">' + esc(s.name) + '</span>' +
        '</div>';
      }).join('');
      return '<div class="or-panel" style="margin-bottom:10px">' +
        '<div class="or-panel-h">Phase ' + (pi + 1) + ' &bull; ' + esc(ph.tactic) + '<span style="flex:1"></span><span class="or-badge" style="background:rgba(100,116,139,.15);color:var(--mut)">' + ph.steps.length + ' technique' + (ph.steps.length !== 1 ? 's' : '') + '</span></div>' +
        '<div class="or-panel-b">' + rows +
          '<div style="margin-top:8px;padding:8px 10px;border-radius:6px;background:rgba(59,130,246,.06);border:1px solid var(--line,#333)">' +
            '<span style="font-size:.62rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:#3b82f6">Validates &mdash;</span> ' +
            '<span style="font-size:.72rem;color:var(--txt,#eee)">' + esc(validates) + '</span>' +
          '</div>' +
        '</div></div>';
    }).join('');

    c.innerHTML =
      '<div class="or-search-row">' +
        '<span class="or-sub">Emulate adversary</span>' + sel +
      '</div>' +
      '<div class="or-panel" style="border-left:3px solid #dc2626">' +
        '<div class="or-panel-h" style="color:#ff6b6b">Adversary Emulation Plan &mdash; ' + esc(a.name) + '</div>' +
        '<div class="or-panel-b" style="font-size:.78rem;color:var(--mut);line-height:1.6">' +
          '<strong style="color:#ff6b6b">SIMULATION / PLANNING ONLY.</strong> This is an adversary-emulation plan for ' +
          '<strong style="color:var(--txt)">defensive testing</strong> &mdash; a purple-team script that sequences ' +
          esc(a.name) + '\'s known ATT&amp;CK techniques into kill-chain phases so your blue team can verify each ' +
          'detection fires. It is a plan derived from catalogued TTP data: <strong style="color:var(--txt)">no live ' +
          'attack, no exploit code, and no network activity</strong> is performed.' +
        '</div>' +
      '</div>' +
      '<div class="or-grid4" style="margin-bottom:12px">' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#ff6b6b">' + ordered.length + '</div><div class="or-stat-l">Techniques in Plan</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#8b5cf6">' + phases.length + '</div><div class="or-stat-l">Kill-Chain Phases</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#f97316">' + (phases[0] ? esc(phases[0].tactic) : '-') + '</div><div class="or-stat-l">Entry Tactic</div></div>' +
        '<div class="or-stat"><div class="or-stat-v" style="color:#22c55e">' + (phases.length ? esc(phases[phases.length - 1].tactic) : '-') + '</div><div class="or-stat-l">Objective Tactic</div></div>' +
      '</div>' +
      // Kill-chain phase strip
      '<div class="or-killchain">' +
        phases.map(function(ph, pi) { return '<span class="or-kc-step or-kc-active">' + (pi + 1) + '. ' + esc(ph.tactic) + '</span>'; }).join('') +
      '</div>' +
      // Ordered emulation plan
      '<div style="margin-top:8px">' + (planHtml || '<div class="or-sub" style="font-size:.72rem">No mappable techniques for this actor.</div>') + '</div>' +
      // Reference scenarios
      '<div class="or-panel"><div class="or-panel-h">Reference Scenarios (real campaigns to model the exercise on)</div><div class="or-panel-b">' +
        (refCampaigns.length
          ? refCampaigns.map(function(cp) {
              return '<div class="or-timeline-item"><strong>' + esc(cp.name) + '</strong> &mdash; ' + esc(cp.vector) + ' <span class="or-sub">(' + esc(cp.status) + ')</span></div>';
            }).join('')
          : '<div class="or-sub" style="font-size:.72rem">Actor-library campaigns to model the exercise on: ' + (a.campaigns.length ? esc(a.campaigns.join(', ')) : 'none catalogued') + '.</div>') +
        '<div class="or-sub" style="font-size:.66rem;margin-top:8px">Run each phase in a controlled range, confirm the "Validates" detection triggers, and record gaps. This exercises blue-side controls only.</div>' +
      '</div></div>';

    c.querySelector('#or-emu-sel').onchange = function(e) { emuActor = e.target.value; renderEmulation(c); };
  }

  // Initial render
  render();

  // Load the saved feed snapshots on startup; repaint the active tab once they arrive.
  loadFeeds(function() {
    if ((activeTab === 'feeds' || activeTab === 'dashboard') && main.querySelector('#or-content')) paintContent();
  });
}
