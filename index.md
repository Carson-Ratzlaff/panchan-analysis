---
title: "Panchan Worm: Honeypot Investigation"
description: "How six IPs used a weak root password to upload an SSH worm to my honeypot."
image: /images/preview.png
---
[← Back to home](/)

# Panchan Worm Investigation
# Panchan Worm Investigation
**File:** `94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00`  
**Location:** `/srv/cowrie/var/lib/cowrie/downloads/`

# Hunt Plan
## 1. Search for Manual Attacker via Cowrie Logs in Kibana for Commands and Interactive Sessions
Commands run (6,741 results):
```
event.dataset : "honeypot.sshtelnet.logs" and eventid : "cowrie.command.input"
```
Sessions that created an interactive terminal (70 results):
```
event.dataset : "honeypot.sshtelnet.logs" and eventid : "cowrie.client.size"
```

![Kibana results for commands run](images/commands.png){: width="500"}

![Kibana results for interactive terminal sessions](images/terminal-sessions.png){: width="500"}

**Found:** 6,741 commands. The 62 terminal sessions I exported came from 12 IPs and all had the same terminal size (`240 24`), so probably one automated tool.

## 2. Investigated IP Associated with Interactive Terminal
```
src_ip : "195.178.110[.]228" and eventid : "cowrie.command.input"
```
**Found:** scripted `check_` commands milliseconds apart. No sign of a person, so I moved on to malware.

![Scripted check commands from one IP](images/scripted-commands.png)

## 3. Investigated Files Uploaded via Cowrie
```bash
sudo sh -c 'cd /srv/cowrie/var/lib/cowrie/downloads && file *'
```
**Found:** 44 ELF files, most of them cut-off uploads. `94f2e4d8` matches the published hash of the complete Panchan worm ([analysis](https://cybersecurity.acidripp.com/en/research/malware-analysis/panchan-ssh-worm-cut-at-10-mib/), [sandbox run](https://any.run/report/94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00/88507f05-5a04-4ff5-b65e-892f2593d713)).

![File types of the uploaded files](images/file-types.png)

# Panchan Worm Analysis
## Summary
Between Nov 6 and Nov 28, 2026, six IP addresses logged in to my honeypot over SSH as `root:ubuntu`, uploaded the same file as `sshd`, and tried to run it. The timing shows this was automated. The file is Panchan, a Linux worm that spreads over SSH and is known for mining cryptocurrency.

In a public sandbox run, it set itself to start at boot and contacted 6,935 hosts. Mining was not observed in the sandbox. This attack matters because it needed no software vulnerability: one weak root password is enough to turn a server into another machine spreading the worm.

## Associated IPs and Sessions
Find which IP addresses uploaded the file in Kibana:
```
shasum : "94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00"
```

![Kibana search showing the seven uploads](images/uploads.png)

All dates are 2026 and all times are UTC.

| IP Address      | Location              | Session        | Login           | Upload          | VirusTotal |
| --------------- | --------------------- | -------------- | --------------- | --------------- | ---------- |
| 193.95.2[.]203    | Tunisia               | `2c5c8228aedb` | Nov 6 18:30:41  | Nov 6 18:33:04  | 12/92      |
| 144.225.8[.]54    | North Kansas City, US | `042bf6eb1af7` | Nov 15 12:37:30 | Nov 15 12:39:34 | 6/92       |
| 173.249.63[.]116  | Lauterbourg, France   | `ee58bd4c98cc` | Nov 16 07:03:18 | Nov 16 07:04:49 | 8/92       |
| 4.4.66[.]82       | Phoenix, US           | `94271d719dc1` | Nov 21 05:05:39 | Nov 21 05:06:25 | 6/92       |
| 169.58.231[.]6    | Lauterbourg, France   | `33f154507b58` | Nov 22 00:47:13 | Nov 22 00:48:42 | 11/92      |
| 213.215.209[.]101 | Rome, Italy           | `a7e1a1c64bf8` | Nov 24 04:43:25 | Nov 24 04:45:04 | 11/92      |
| 4.4.66[.]82       | Phoenix, US           | `93d74bd00345` | Nov 28 19:01:53 | Nov 28 19:02:45 | 6/92       |

## Attack Sequence(s)
- Note: File was uploaded 7 times by 6 IPs between Nov 6 and Nov 28, 2026, all via SFTP as a file named `sshd`
- All seven logins used `root:ubuntu`
- Times below are Kibana `@timestamp` in Mountain Time (UTC-7). The table above is in UTC, so some dates are a day later

---
### 193.95.2[.]203
**Number of interactions:** 1 session, 1 upload  
**Initial Access:**
- Port: 2222
- Time: Nov 6, 2026 @ 11:30:41.250
- Username: root
- Password: ubuntu
- Session: `2c5c8228aedb`

**File Upload Time:** Nov 6, 2026 @ 11:33:04.637  
**Other:**
- Ran the following command at 11:33:04.961
- Disconnected at 11:33:05.063 (144 seconds total)
```
CMD: chmod +x ./.1366174049901264267/sshd;nohup ./.1366174049901264267/sshd <51 IP addresses> &
```
Full list is under "Full Commands with IP Lists".

**Notes:** Attacker logged in via `root:ubuntu`, uploaded the file as `sshd`, made it executable, and tried to start it in the background from a hidden folder. The command passed 51 IP addresses to the file, possibly peers to contact as part of a botnet.

**Automated or manual:** Automated
- Command ran 0.32 seconds after the upload finished

---
### 144.225.8[.]54
**Number of interactions:** 1 session, 1 upload  
**Initial Access:**
- Port: 2222
- Time: Nov 15, 2026 @ 05:37:30.187
- Username: root
- Password: ubuntu
- Session: `042bf6eb1af7`

**File Upload Time:** Nov 15, 2026 @ 05:39:34.108  
**Other:**
- Ran the following command at 05:39:34.422
- Disconnected at 05:39:34.519 (124 seconds total)
```
CMD: chmod +x ./.892754711784008962/sshd;nohup ./.892754711784008962/sshd  &
```
**Notes:** Attacker logged in via `root:ubuntu`, uploaded the file as `sshd`, made it executable, and tried to start it in the background from a hidden folder. No IP addresses were passed.

**Automated or manual:** Automated
- Command ran 0.31 seconds after the upload finished

---
### 173.249.63[.]116
**Number of interactions:** 1 session, 1 upload  
**Initial Access:**
- Port: 2222
- Time: Nov 16, 2026 @ 00:03:18.479
- Username: root
- Password: ubuntu
- Session: `ee58bd4c98cc`

**File Upload Time:** Nov 16, 2026 @ 00:04:49.928  
**Other:**
- Ran the following command at 00:04:50.244
- Disconnected at 00:04:50.344 (92 seconds total)
```
CMD: chmod +x ./.1246712538841575341/sshd;nohup ./.1246712538841575341/sshd <51 IP addresses> &
```
Full list is under "Full Commands with IP Lists".

**Notes:** Attacker logged in via `root:ubuntu`, uploaded the file as `sshd`, made it executable, and tried to start it in the background from a hidden folder. The command passed 51 IP addresses to the file, possibly peers to contact as part of a botnet.

**Automated or manual:** Automated
- Command ran 0.32 seconds after the upload finished

---
### 4.4.66[.]82
**Number of interactions:** 2 sessions, 2 uploads

#### Session 1: Nov 20, 2026
**Initial Access:**
- Port: 2222
- Time: Nov 20, 2026 @ 22:05:39.647
- Username: root
- Password: ubuntu
- Session: `94271d719dc1`

**File Upload Time:** Nov 20, 2026 @ 22:06:25.918  
**Other:**
- Ran the following command at 22:06:26.086
- Disconnected at 22:06:26.137 (46 seconds total)
```
CMD: chmod +x ./.793894598711118094/sshd;nohup ./.793894598711118094/sshd  &
```

#### Session 2: Nov 28, 2026
**Initial Access:**
- Port: 2222
- Time: Nov 28, 2026 @ 12:01:53.858
- Username: root
- Password: ubuntu
- Session: `93d74bd00345`

**File Upload Time:** Nov 28, 2026 @ 12:02:45.107  
**Other:**
- Ran the following command at 12:02:45.293
- Disconnected at 12:02:45.350 (51 seconds total)
```
CMD: chmod +x ./.7995635999221967290/sshd;nohup ./.7995635999221967290/sshd 4.4.66[.]82 &
```
**Notes:** In both sessions, attacker logged in via `root:ubuntu`, uploaded the file as `sshd`, made it executable, and tried to start it in the background from a hidden folder. The second command also passed the attacker's own IP to the file, possibly as a peer to contact as part of a botnet.

**Automated or manual:** Automated
- Command ran 0.17 and 0.19 seconds after the upload finished

---
### 169.58.231[.]6
**Number of interactions:** 1 session, 1 upload  
**Initial Access:**
- Port: 2222
- Time: Nov 21, 2026 @ 17:47:13.324
- Username: root
- Password: ubuntu
- Session: `33f154507b58`

**File Upload Time:** Nov 21, 2026 @ 17:48:42.552  
**Other:**
- Ran the following command at 17:48:42.856
- Disconnected at 17:48:42.952 (90 seconds total)
```
CMD: chmod +x ./.3430288587720141587/sshd;nohup ./.3430288587720141587/sshd <51 IP addresses> &
```
Full list is under "Full Commands with IP Lists".

**Notes:** Attacker logged in via `root:ubuntu`, uploaded the file as `sshd`, made it executable, and tried to start it in the background from a hidden folder. The command passed 51 IP addresses, including its own and `173.249.63[.]116`, which uploaded the same file on Nov 16. This supports the list being infected peers.

**Automated or manual:** Automated
- Command ran 0.30 seconds after the upload finished

---
### 213.215.209[.]101
**Number of interactions:** 1 session, 1 upload  
**Initial Access:**
- Port: 2222
- Time: Nov 23, 2026 @ 21:43:25.875
- Username: root
- Password: ubuntu
- Session: `a7e1a1c64bf8`

**File Upload Time:** Nov 23, 2026 @ 21:45:04.144  
**Other:**
- Ran the following command at 21:45:04.465
- Disconnected at 21:45:04.567 (99 seconds total)
```
CMD: chmod +x ./.5392800035580694580/sshd;nohup ./.5392800035580694580/sshd  &
```
**Notes:** Attacker logged in via `root:ubuntu`, uploaded the file as `sshd`, made it executable, and tried to start it in the background from a hidden folder. No IP addresses were passed.

**Automated or manual:** Automated
- Command ran 0.32 seconds after the upload finished

---
## Full Commands with IP Lists
**193.95.2[.]203, Nov 6, 2026**
```
CMD: chmod +x ./.1366174049901264267/sshd;nohup ./.1366174049901264267/sshd 143.246.209[.]68 158.51.96[.]38 13.239.124[.]66 46.101.196[.]16 116.162.182[.]2 160.191.51[.]249 103.161.16[.]196 41.111.172[.]25 180.163.67[.]45 205.185.126[.]219 58.252.59[.]219 167.233.24[.]81 117.156.168[.]201 222.170.175[.]95 101.36.228[.]201 36.137.75[.]115 120.48.7[.]234 101.96.196[.]4 203.189.196[.]168 180.129.222[.]47 15.235.193[.]26 0.0.0[.]0 180.163.67[.]42 118.122.147[.]195 111.45.29[.]88 101.79.167[.]183 96.125.137[.]54 183.214.118[.]105 27.0.135[.]12 138.99.79[.]29 71.136.95[.]195 154.211.13[.]102 177.74.153[.]10 157.15.124[.]139 202.107.164[.]66 45.234.176[.]26 45.55.30[.]94 223.243.162[.]130 180.101.149[.]231 159.203.108[.]2 202.107.164[.]87 49.115.217[.]143 103.186.97[.]118 80.221.46[.]82 171.244.63[.]98 5.189.147[.]187 217.77.12[.]187 179.61.154[.]253 161.129.211[.]63 144.126.143[.]156 49.115.217[.]99 &
```
**173.249.63[.]116, Nov 16, 2026**
```
CMD: chmod +x ./.1246712538841575341/sshd;nohup ./.1246712538841575341/sshd 27.0.135[.]12 156.226.177[.]18 15.188.232[.]107 118.145.66[.]151 159.223.166[.]251 160.30.136[.]87 47.120.72[.]48 3.19.142[.]5 218.95.39[.]2 101.71.76[.]124 147.93.153[.]188 46.101.196[.]16 154.211.13[.]102 101.200.120[.]33 101.36.228[.]201 92.251.4[.]103 65.0.179[.]140 195.62.49[.]226 35.73.241[.]104 120.48.7[.]234 171.237.176[.]65 112.28.209[.]199 117.236.124[.]165 65.108.205[.]26 51.15.19[.]10 177.196.185[.]242 13.211.146[.]74 45.146.88[.]50 5.189.152[.]102 171.244.63[.]98 138.197.163[.]192 171.233.29[.]205 115.191.21[.]73 152.250.2[.]91 217.216.186[.]17 154.6.119[.]175 121.228.250[.]70 174.138.21[.]30 5.78.220[.]46 103.161.16[.]196 111.39.174[.]175 72.109.15[.]152 98.93.209[.]123 3.137.165[.]118 50.19.17[.]226 173.249.32[.]40 192.6.161[.]156 149.5.247[.]157 185.243.216[.]102 180.163.65[.]24 157.228.138[.]114 &
```
**169.58.231[.]6, Nov 21, 2026**
```
CMD: chmod +x ./.3430288587720141587/sshd;nohup ./.3430288587720141587/sshd 218.51.197[.]186 180.163.67[.]45 179.61.154[.]138 13.205.40[.]177 160.250.133[.]76 54.253.205[.]92 116.162.182[.]2 44.218.113[.]6 3.137.165[.]118 101.36.228[.]201 47.251.91[.]128 101.36.114[.]181 83.147.235[.]99 173.249.63[.]116 49.115.217[.]143 159.203.108[.]2 202.107.164[.]87 43.226.53[.]45 103.161.16[.]196 45.234.176[.]26 169.58.231[.]6 218.98.97[.]7 45.147.76[.]155 121.228.250[.]70 192.236.222[.]156 103.115.56[.]179 123.180.188[.]162 114.218.57[.]21 160.191.89[.]7 13.53.193[.]69 128.14.232[.]142 180.163.67[.]42 8.217.239[.]169 152.254.200[.]140 202.107.164[.]66 161.129.211[.]63 202.104.14[.]68 15.235.193[.]26 111.39.174[.]175 161.129.211[.]56 13.57.6[.]98 202.107.164[.]75 124.232.165[.]174 160.187.174[.]22 46.101.196[.]16 49.72.111[.]25 39.175.51[.]58 96.125.137[.]54 101.91.114[.]194 45.171.124[.]39 51.15.19[.]10 &
```

## Static Analysis

| Check           | Result                                                                                                                                                                                                  |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SHA-256         | `94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00`                                                                                                                                      |
| Size            | 28.90 MB                                                                                                                                                                                                |
| File type       | ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=300bf5c7e304c732122f0b0fa290bda984441bd6, for GNU/Linux 3.2.0, stripped |
| VirusTotal      | 39/54 security vendors flagged this file as malicious                                                                                                                                                   |
| Notable strings | `pan-chan's mining island hi!`                                                                                                                                                                          |

### YARA Scan
Installed YARA, then downloaded the pre-built YARA Forge Core rules and Akamai's Panchan rule.
```bash
# Install package
sudo apt update && sudo apt install -y yara unzip

# Download rules
mkdir -p ~/yara && cd ~/yara
curl -L -o core.zip https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip
unzip core.zip
curl -L -o akamai_panchan.yar https://raw.githubusercontent.com/akamai/akamai-security-research/main/malware/panchan/panchan.yar

# Run scan
F=/srv/cowrie/var/lib/cowrie/downloads/94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00
sudo yara packages/core/yara-rules-core.yar $F
sudo yara akamai_panchan.yar $F
```
**Result:** Neither the YARA Forge Core rules nor Akamai's 2022 Panchan rule matched this file.

## Dynamic Analysis (Sandbox)
**Sandbox:** [Triage public sandbox run](https://tria.ge/260929-rptqxattfs/behavioral1) (Ubuntu 18.04, submitted by another user)
- 5 DNS requests, with two going to discord.com
- **T1046 (Network Service Discovery):** Contacted 6,935 remote hosts, including outbound SSH connections to 60+ machines. This is consistent with a worm looking for new servers to infect.
- **T1102 (Web Service):** Contacted discord.com, likely to report a new infection. Akamai documented Panchan doing this through a Discord webhook.
- **T1543.002 (Systemd Service):** Established persistence by creating `systemd-worker.service`.
- **T1497 (Virtualization/Sandbox Evasion):** Checked the loaded kernel modules, possibly to detect a virtual machine or sandbox.
- **Mining:** Not observed in this run. The link to cryptocurrency mining comes from published research.

### Commands Run by the Malware
**PID 1471: Malware starts**
```bash
/tmp/94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00
```
**PID 1484: Force-stops any process listening on port 1919**
```bash
sh -c "kill -9 $(lsof -t -i:1919 -sTCP:LISTEN)"
```
**PID 1488: Force-stops any process listening on port 22 (normally SSH)**
```bash
sh -c "kill -9 $(lsof -t -i:22 -sTCP:LISTEN)"
```
**PID 1495: Sets the malware's service to start at boot**
```bash
sh -c "service systemd-worker enable || systemctl enable systemd-worker.service"
```
> The report shows these commands ran, but not whether the `kill` commands stopped anything.

## Research on the Malware Family
1. Two uncommon behaviors link this attack to the Panchan worm: the use of port 1919 and the newly created, fake `systemd-worker` service. I ran a Google search for `"systemd-worker" 1919 malware` and found this [BleepingComputer article](https://www.bleepingcomputer.com/news/security/new-peer-to-peer-botnet-infects-linux-servers-with-cryptominers/) from June 15, 2022.
2. The article describes Panchan as a peer-to-peer botnet that targets Linux servers to mine cryptocurrency. It spreads like a worm, using dictionary attacks and stolen SSH keys to move laterally.
    - It is written in Go and contacts a Discord webhook after infecting a machine.
    - The miners are fileless. They are decoded from base64 and run in memory.
    - Akamai could not trace the mining transactions because they are not on a public blockchain.

Full report: [Akamai's Panchan analysis](https://www.akamai.com/blog/security-research/new-p2p-botnet-panchan)

## Mitigation
- Disable SSH password authentication and root login.
- Use SSH keys protected with a passphrase, since Panchan steals and reuses keys.
- Require MFA and limit SSH access to an allow list.
- Use strong, unique passwords anywhere passwords are still needed.

## Detection
- **File integrity/EDR:** Alert on the creation of `/bin/systemd-worker` or `/lib/systemd/system/systemd-worker.service`.
- **SSH:** Monitor for unusual inbound or outbound SSH activity on standard and non-standard ports.
- **Port 1919:** Monitor for connections or listening processes on TCP 1919, which Panchan uses for peer communication.
- **Resources:** Monitor for unusual CPU or other VM resource usage.

## References
- [ACIDRIPP: Panchan analysis](https://cybersecurity.acidripp.com/en/research/malware-analysis/panchan-ssh-worm-cut-at-10-mib/)
- [Akamai: Panchan analysis](https://www.akamai.com/blog/security-research/new-p2p-botnet-panchan)
- [BleepingComputer: New peer-to-peer botnet infects Linux servers with cryptominers](https://www.bleepingcomputer.com/news/security/new-peer-to-peer-botnet-infects-linux-servers-with-cryptominers/)
- [Triage: sandbox run](https://tria.ge/260929-rptqxattfs/behavioral1)
- [ANY.RUN: sandbox run](https://any.run/report/94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00/88507f05-5a04-4ff5-b65e-892f2593d713)
- VirusTotal: IP reports for [193.95.2[.]203](https://www.virustotal.com/gui/ip-address/193.95.2.203), [144.225.8[.]54](https://www.virustotal.com/gui/ip-address/144.225.8.54), [173.249.63[.]116](https://www.virustotal.com/gui/ip-address/173.249.63.116), [4.4.66[.]82](https://www.virustotal.com/gui/ip-address/4.4.66.82), [169.58.231[.]6](https://www.virustotal.com/gui/ip-address/169.58.231.6), [213.215.209[.]101](https://www.virustotal.com/gui/ip-address/213.215.209.101)
- [VirusTotal: File report](https://www.virustotal.com/gui/file/94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00) 
- [YARA Forge: Core rules](https://github.com/YARAHQ/yara-forge/releases)
- [Akamai: Panchan YARA rule](https://github.com/akamai/akamai-security-research/blob/main/malware/panchan/panchan.yar)
