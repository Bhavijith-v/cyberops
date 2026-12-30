// Visual guides for each interview day (index = day number − 1).
import type { Fig } from '@/components/interview-figs';

export const FIGS: Fig[][] = [
  // 1 fundamentals
  [
    { t: 'tri', title: 'The CIA triad', corners: ['Confid-\nentiality', 'Integrity', 'Avail-\nability'], center: 'Protect\nthe asset', notes: ['encryption · MFA · access control', 'hashing · signatures', 'backups · redundancy'] },
    { t: 'stack', title: 'Defence in depth — layers', rows: [['Policies & people', 'training, procedures, awareness'], ['Physical', 'locks, badges, CCTV'], ['Perimeter', 'firewall, WAF, DDoS protection'], ['Network', 'segmentation, IDS/IPS, NAC'], ['Host', 'EDR, patching, hardening'], ['Application', 'secure code, authN/authZ'], ['Data', 'encryption, DLP, backups']] },
  ],
  // 2 networking
  [
    { t: 'stack', title: 'OSI model — 7 layers', rows: [['7 Application', 'HTTP · DNS · SMTP · SSH'], ['6 Presentation', 'TLS encryption · encoding'], ['5 Session', 'sessions · RPC'], ['4 Transport', 'TCP · UDP · ports'], ['3 Network', 'IP · ICMP · routers'], ['2 Data link', 'MAC · ARP · switches · VLAN'], ['1 Physical', 'cables · radio · hubs']] },
    { t: 'seq', title: 'TCP three-way handshake', actors: ['Client', 'Server'], msgs: [[0, 1, 'SYN (seq=x)'], [1, 0, 'SYN-ACK (seq=y, ack=x+1)'], [0, 1, 'ACK (ack=y+1)'], [0, 1, 'Data …']] },
  ],
  // 3 network security
  [
    { t: 'flow', title: 'DMZ network design', steps: ['Internet', 'Edge\nfirewall', 'DMZ\nweb · mail · DNS', 'Internal\nfirewall', 'Internal LAN\nusers', 'Database\n(no direct access)'] },
    { t: 'seq', title: 'ARP spoofing → man-in-the-middle', actors: ['Victim', 'Attacker', 'Gateway'], msgs: [[1, 0, 'I am the gateway (fake ARP)'], [1, 2, 'I am the victim (fake ARP)'], [0, 1, 'Traffic goes to attacker'], [1, 2, 'Forwarded (read/changed)']] },
  ],
  // 4 web OWASP
  [
    { t: 'flow', title: 'How SQL injection works', steps: ["Attacker types\n' OR 1=1 --", 'App glues input\ninto SQL', 'DB runs\nchanged query', 'Login bypass /\ndata dumped', 'Fix: prepared\nstatements', 'Least-priv\nDB user'] },
    { t: 'seq', title: 'Stored XSS', actors: ['Attacker', 'Website', 'Victim'], msgs: [[0, 1, 'Posts <script> comment'], [2, 1, 'Opens the page'], [1, 2, 'Page includes script'], [2, 0, 'Cookie / data sent']] },
    { t: 'seq', title: 'SSRF to cloud metadata', actors: ['Attacker', 'Web server', 'Metadata\n169.254.169.254'], msgs: [[0, 1, 'url=http://169.254…'], [1, 2, 'Server fetches it'], [2, 1, 'Temporary IAM keys'], [1, 0, 'Keys returned']] },
  ],
  // 5 sessions & browser
  [
    { t: 'seq', title: 'CSRF attack', actors: ['Victim\nbrowser', 'evil.com', 'bank.com'], msgs: [[0, 2, 'Logs in (gets cookie)'], [0, 1, 'Visits evil page'], [1, 0, 'Hidden auto-submit form'], [0, 2, 'Transfer + cookie sent!']] },
    { t: 'seq', title: 'OAuth 2.0 code flow + PKCE', actors: ['App', 'User', 'Auth server'], msgs: [[0, 2, 'Redirect + code_challenge'], [1, 2, 'Logs in & approves'], [2, 0, 'Authorisation code'], [0, 2, 'Code + code_verifier'], [2, 0, 'Access token']] },
  ],
  // 6 crypto
  [
    { t: 'seq', title: 'TLS 1.3 handshake (simplified)', actors: ['Client', 'Server'], msgs: [[0, 1, 'ClientHello + key share'], [1, 0, 'ServerHello + key share'], [1, 0, 'Certificate + signature'], [0, 1, 'Finished'], [0, 1, 'Encrypted data (AES-GCM)']] },
    { t: 'stack', title: 'Encoding vs encryption vs hashing', rows: [['Encoding', 'Base64 — reversible by anyone, NOT security'], ['Symmetric', 'AES — one shared key, fast'], ['Asymmetric', 'RSA/ECC — public + private key'], ['Hashing', 'SHA-256 — one-way, fixed length'], ['Password hash', 'Argon2/bcrypt — salted + slow'], ['MAC/Signature', 'HMAC (shared key) / RSA-ECDSA (private key)']] },
  ],
  // 7 Linux
  [
    { t: 'perm', title: 'Reading Linux permissions' },
    { t: 'flow', title: 'Linux privilege-escalation checklist', steps: ['sudo -l', 'SUID files\nfind -perm -4000', 'Cron jobs\n& scripts', 'Capabilities\ngetcap -r /', 'Creds in files\n& history', 'Kernel\nexploits'] },
  ],
  // 8 Windows
  [
    { t: 'seq', title: 'NTLM challenge–response', actors: ['Client', 'Server', 'Domain\ncontroller'], msgs: [[0, 1, 'NEGOTIATE'], [1, 0, 'CHALLENGE (nonce)'], [0, 1, 'RESPONSE (hash-based)'], [1, 2, 'Verify response'], [2, 1, 'OK / denied']] },
    { t: 'stack', title: 'Key Windows event IDs', rows: [['4624 / 4625', 'logon success / failure'], ['4672', 'admin (special) privileges logon'], ['4688', 'process created'], ['4720 / 4732', 'user created / added to group'], ['4769', 'Kerberos service ticket'], ['7045', 'service installed'], ['1102', 'security log cleared ⚠️']] },
  ],
  // 9 AD
  [
    { t: 'seq', title: 'Kerberos authentication', actors: ['User', 'KDC (DC)', 'Service'], msgs: [[0, 1, 'AS-REQ (pre-auth)'], [1, 0, 'AS-REP: TGT (krbtgt key)'], [0, 1, 'TGS-REQ + TGT'], [1, 0, 'TGS-REP: service ticket'], [0, 2, 'AP-REQ: ticket']] },
    { t: 'flow', title: 'Typical AD attack path', steps: ['LLMNR poison\n(Responder)', 'Crack hash →\nuser account', 'BloodHound\nmapping', 'Kerberoast\nservice acct', 'Local admin →\ndump LSASS', 'DCSync →\nDomain Admin'] },
  ],
  // 10 pentest
  [
    { t: 'flow', title: 'Penetration test phases', steps: ['Scope &\nrules', 'Recon\n(OSINT)', 'Scanning &\nenumeration', 'Exploitation', 'Post-exploit\nprivesc · pivot', 'Report &\nretest'] },
    { t: 'stack', title: 'CVSS severity bands', rows: [['None', '0.0'], ['Low', '0.1 – 3.9'], ['Medium', '4.0 – 6.9'], ['High', '7.0 – 8.9'], ['Critical', '9.0 – 10.0']], colors: ['#94a3b8', '#22c55e', '#facc15', '#f59e0b', '#f87171'] },
  ],
  // 11 SOC
  [
    { t: 'pyr', title: 'SOC funnel — from logs to incidents', levels: ['Raw logs (millions/day)', 'Events after parsing', 'Correlated alerts', 'Triaged true positives', 'Incidents'], down: true },
    { t: 'flow', title: 'Cyber Kill Chain', steps: ['Recon', 'Weaponise', 'Deliver', 'Exploit', 'Install', 'C2', 'Actions on\nobjectives'] },
  ],
  // 12 IR
  [
    { t: 'cycle', title: 'NIST incident response life cycle', steps: ['Prepare', 'Detect &\nanalyse', 'Contain', 'Eradicate', 'Recover', 'Lessons\nlearned'], center: 'Incident\nresponse' },
    { t: 'stack', title: 'Order of volatility (collect top first)', rows: [['1 CPU / cache', 'registers — gone in ns'], ['2 Memory', 'processes, keys, connections'], ['3 Network state', 'ARP, routing, open sockets'], ['4 Temp files', 'swap, /tmp'], ['5 Disk', 'full image + hash'], ['6 Logs & backups', 'remote logs, archives']] },
  ],
  // 13 malware
  [
    { t: 'pyr', title: 'Pyramid of Pain (hardest to change at top)', levels: ['TTPs', 'Tools', 'Network/host\nartifacts', 'Domain names', 'IP addresses', 'Hash values'], side: ['Pain', 'attacker pain'] },
    { t: 'stack', title: 'Malware types', rows: [['Virus', 'attaches to files, needs user'], ['Worm', 'self-spreads over network'], ['Trojan', 'pretends to be legit'], ['Ransomware', 'encrypts + extorts'], ['Rootkit', 'hides deep in the OS'], ['RAT / botnet', 'remote control via C2']] },
  ],
  // 14 cloud
  [
    { t: 'stack', title: 'Shared responsibility (IaaS)', rows: [['Data', 'CUSTOMER — always'], ['Identity & access', 'CUSTOMER — always'], ['Applications', 'CUSTOMER'], ['OS & patches', 'CUSTOMER (IaaS)'], ['Network config', 'CUSTOMER — security groups'], ['Hypervisor', 'PROVIDER'], ['Hardware & DC', 'PROVIDER']], colors: ['#38bdf8', '#38bdf8', '#38bdf8', '#38bdf8', '#38bdf8', '#f59e0b', '#f59e0b'] },
    { t: 'flow', title: 'Leaked cloud key — response', steps: ['Revoke &\nrotate key', 'Check\nCloudTrail', 'Find created\nresources', 'Clean git\nhistory', 'Secret\nscanning', 'Use roles /\nOIDC'] },
  ],
  // 15 identity
  [
    { t: 'tri', title: 'MFA factors — use two different ones', corners: ['Know', 'Have', 'Are'], center: 'MFA', notes: ['password · PIN', 'phone · key · passkey', 'fingerprint · face'] },
    { t: 'stack', title: 'MFA strength (weak → strong)', rows: [['SMS / voice', 'SIM swap, interception'], ['Email code', 'only as safe as the mailbox'], ['TOTP app', 'phishable, but no SIM risk'], ['Push + number', 'resists MFA fatigue'], ['FIDO2 / passkey', 'phishing-resistant ✅']], colors: ['#f87171', '#f59e0b', '#facc15', '#38bdf8', '#22c55e'] },
  ],
  // 16 API & appsec
  [
    { t: 'stack', title: 'STRIDE threat model', rows: [['S Spoofing', 'fake identity → authentication'], ['T Tampering', 'change data → integrity'], ['R Repudiation', 'deny action → logging'], ['I Info disclosure', 'leak data → confidentiality'], ['D Denial of service', 'take down → availability'], ['E Elevation', 'gain rights → authorisation']] },
    { t: 'cycle', title: 'DevSecOps loop', steps: ['Plan\nthreat model', 'Code\nSAST', 'Build\nSCA', 'Test\nDAST', 'Deploy\nIaC scan', 'Monitor\nlogs'], center: 'Shift\nleft' },
  ],
  // 17 wireless & mobile
  [
    { t: 'seq', title: 'Evil twin attack', actors: ['Victim', 'Evil twin AP', 'Real AP'], msgs: [[1, 0, 'Deauth from real AP'], [0, 1, 'Joins "CoffeeWiFi"'], [1, 0, 'Fake login portal'], [0, 1, 'Credentials stolen']] },
    { t: 'stack', title: 'Wi-Fi security generations', rows: [['WEP', 'broken — never use'], ['WPA', 'TKIP — deprecated'], ['WPA2-PSK', 'handshake crackable offline'], ['WPA2-Enterprise', '802.1X + RADIUS'], ['WPA3', 'SAE — no offline cracking']], colors: ['#f87171', '#f59e0b', '#facc15', '#38bdf8', '#22c55e'] },
  ],
  // 18 GRC
  [
    { t: 'matrix', title: 'Risk matrix — likelihood × impact' },
    { t: 'flow', title: 'Risk management process', steps: ['Identify\nassets', 'Find threats\n& vulns', 'Assess\nrisk', 'Treat\nrisk', 'Monitor &\nreview', 'Report'] },
  ],
  // 19 scenarios
  [
    { t: 'flow', title: 'Alert triage flow', steps: ['Alert', 'Validate\n(true/false?)', 'Scope\n(who/what)', 'Contain', 'Eradicate &\nrecover', 'Document &\nlessons'] },
    { t: 'stack', title: 'Vulnerability prioritisation', rows: [['1 Known exploited', 'CISA KEV → fix in days'], ['2 Internet-facing', 'exposed assets first'], ['3 High EPSS', 'likely to be exploited'], ['4 Crown jewels', 'critical business assets'], ['5 CVSS', 'severity as tie-breaker']] },
  ],
  // 20 behavioural
  [
    { t: 'flow', title: 'STAR answer method', steps: ['S — Situation\ncontext', 'T — Task\nyour goal', 'A — Action\nwhat YOU did', 'R — Result\nnumbers + lesson'] },
    { t: 'flow', title: 'Example career path', steps: ['Fundamentals\nSecurity+', 'Labs\nTHM · HTB', 'SOC analyst /\njunior pentest', 'eJPT → OSCP\nor BTL1', 'Specialise\ncloud · AD · IR', 'Senior /\nlead'] },
  ],
];
