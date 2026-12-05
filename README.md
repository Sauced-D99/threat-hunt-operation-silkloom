# Threat Hunt Report: Operation SILKLOOM

| Field | Detail |
|---|---|
| **Analyst** | Darius Fields |
| **Platform** | Microsoft Sentinel / Log Analytics (KQL) |
| **Workspace** | `LAW-HuntPractice` |
| **Hunt window** | 22 Oct 2026 21:00 UTC → 23 Oct 2026 04:00 UTC (baseline telemetry 18–25 Oct) |

> **Note:** Flag answers are withheld (`________`) while the hunt is live. The methodology and queries show how each answer was reached.

---

## Table of Contents
1. [Executive Summary](#1-executive-summary)
2. [Scope & Environment](#2-scope--environment)
3. [Hunting Notes (Data Quirks)](#3-hunting-notes-data-quirks)
4. [Attack Timeline](#4-attack-timeline)
5. [Findings by Section](#5-findings-by-section)
6. [MITRE ATT&CK Mapping](#6-mitre-attck-mapping)
7. [Indicators of Compromise](#7-indicators-of-compromise)
8. [Noise Ruled Out](#8-noise-ruled-out)
9. [Visibility Gaps](#9-visibility-gaps)
10. [Recommendations](#10-recommendations)
11. [Lessons Learned](#11-lessons-learned)

---

## 1. Executive Summary

Larkfield Consulting runs Flowise (an AI-agent builder) on `lk-flow01`, which sits behind nginx, and PostgreSQL on `lk-pg01`. On the night of 22 October 2026, an external attacker took over a Flowise account through a password-reset flaw. They then used a second Flowise vulnerability to get code execution and a reverse shell.

From there, the attacker:
- escalated to root through an over-permissive sudo rule
- stole the Flowise credential store, the database credentials and the Azure Storage account key
- set up persistence with an SSH key and a cron job
- moved laterally to the database server and deployed implants that tunnelled through `lk-flow01`
- exfiltrated the client project records and 55 client documents from the `caldermoordocs` storage account

The storage downloads went straight from the attacker's machine to Azure using the stolen account key, so neither host's telemetry recorded them. Nothing was contained before handoff, and implants were still beaconing on 25 October.

**Impact:** full compromise of both hosts, theft of client data and credentials, and continued attacker access to cloud storage until the keys are rotated.

---

## 2. Scope & Environment

| Item | Detail |
|---|---|
| Hosts | `lk-flow01` (10.8.0.10, Flowise behind nginx), `lk-pg01` (10.8.0.20, PostgreSQL) |
| Cloud | Azure Storage account `caldermoordocs` |
| Tables | `LarkfieldSysmonProcess_CL`, `LarkfieldSysmonNetwork_CL`, `LarkfieldSysmonFile_CL`, `LarkfieldSyslog_CL`, `LarkfieldFlowise_CL`, `LarkfieldPostgres_CL`, `LarkfieldStorageBlob_CL`, `LarkfieldSecurityAlert_CL`, `LarkfieldSecurityIncident_CL`, `LarkfieldHeartbeat_CL`, `LarkfieldAzureActivity_CL`, `LarkfieldSigninLogs_CL`, `LarkfieldFileIntegrity_CL`, `LarkfieldAlertEvidence_CL` |
| Detection rules | PW-LARK analytics rules (untriaged at handoff) |

---

## 3. Hunting Notes (Data Quirks)

These quirks shaped how the queries were written:

- **`OriginalTime` is event time, and `TimeGenerated` is ingestion time.** Every query has `where TimeGenerated > ago(365d)` so that ingestion time doesn't hide data, plus an `OriginalTime` filter for the actual hunt window.
- **The Sysmon and syslog collector strips `;`.** Command separators are missing, and `>` and `&` appear as `&gt;` and `&amp;`. The Postgres and storage logs keep `;`.
- **`ParentImage = "-"`** means Sysmon lost the parent. Use `ParentProcessId` and look it up instead.
- **nginx writes a request to the log when it *finishes*.** A request that hangs (such as one that spawns a shell) is logged with the time it ended.
- **In Postgres, only the `connection received` line carries the client host.** Match the session's other lines to it by `Pid`.
- **`CallerIpAddress` in the storage logs includes the source port.** Use `split(CallerIpAddress, ":")[0]`.

---

## 4. Attack Timeline

All times are UTC. Fill in the blanks once answers can be published.

| Time | Host | Event |
|---|---|---|
| 22 Oct 21:17 | both | Administrative sessions via Azure tooling by `________` (benign) |
| 22 Oct 22:00 | lk-flow01 | Recon: `GET /` from the attacker IP (curl) |
| 22 Oct `TBD` | lk-flow01 | Password reset → account takeover (`________`) |
| 22 Oct 22:50 | lk-flow01 | Chatflow definitions downloaded (`GET /api/v1/chatflows`) |
| 22 Oct 22:52:39 | lk-flow01 | CustomMCP exploit → reverse shell to C2 |
| 22 Oct 22:52:44 | lk-flow01 | Shell upgraded to a PTY via a Python one-liner |
| 22 Oct 22:58 | lk-flow01 | Flowise process environment dumped |
| 22 Oct `TBD` | lk-flow01 | Privilege escalation to root |
| 22 Oct 23:09 | lk-flow01 → lk-pg01 | Flowise credential store read from the database |
| 23 Oct `TBD` | lk-flow01 | Second reverse shell |
| 23 Oct 01:23 | lk-flow01 | Attacker SSH logins with a planted key |
| 23 Oct 01:24 | lk-flow01 → lk-pg01 | Reporting role authenticates for the first time |
| 23 Oct 01:26 | lk-flow01 | Implant uploaded over SSH |
| 23 Oct 01:28 | lk-flow01 | Implant starts beaconing to C2 |
| 23 Oct 01:33 | lk-flow01 | `client_projects` table dumped to disk |
| 23 Oct 01:35 | lk-flow01 → lk-pg01 | Lateral movement over SSH |
| 23 Oct `TBD` | lk-pg01 | First implant launched on the database host |
| 23 Oct 01:56 | lk-flow01 | Storage credential file read as root |
| 23 Oct 01:57–01:58 | Azure | Client documents downloaded directly with the storage account key |
| 23 Oct 02:12 | lk-flow01 | Long-running implant instance started |
| 23 Oct 02:14–02:25 | lk-pg01 | Further implants deployed |
| 23 Oct 02:30 | lk-pg01 | Shell history wiped |
| 25 Oct ~02:48 | lk-flow01 | Reboot. Persistence tries to relaunch the implant |
| 25 Oct | lk-pg01 | Implant keeps running from a deleted file and queries IMDS |

---

## 5. Findings by Section

Each finding lists the question, the method, the KQL used and the answer. Screenshots will be added under `images/` (placeholders are commented out in the source).

### Section 1: Triage

#### S1-Q1: Pre-incident alerts
**Question:** Which identity started the administrative sessions on both hosts at 21:17?
**Method:** Pulled the six alerts from 21:24 to 21:32, then looked for Azure control-plane activity against both VMs just before them.
```kql
LarkfieldAzureActivity_CL
| where TimeGenerated > ago(365d)
| where OriginalTime between (datetime(2026-10-22 21:10) .. datetime(2026-10-22 21:20))
| order by OriginalTime asc
```
**Answer:** `________`
<!-- ![S1-Q1](images/s1-q1.png) -->

#### S1-Q2: Log deletion verdict
**Question:** PW-LARK-0009 fired at 00:24 on lk-pg01. Verdict, and which script deleted the file?
**Method:** Traced the `rm` process back through its parents. Baselined the same script across 18–25 Oct to show it runs nightly.
```kql
LarkfieldSysmonProcess_CL
| where TimeGenerated > ago(365d)
| where OriginalTime between (datetime(2026-10-23 00:06) .. datetime(2026-10-23 00:09))
| where Computer has "lk-pg01" and EventID == 1
| project OriginalTime, User, ParentImage, Image, CommandLine, ProcessId, ParentProcessId
| order by OriginalTime asc
```
**Answer:** `________`
**Note:** The alert fired at 00:24, but the deletion ran at 00:07. The gap is the scheduled rule's lag.

#### S1-Q3: SSH key alert
**Question:** Which program actually wrote into `.ssh` at 02:14:01?
```kql
LarkfieldSysmonFile_CL
| where TimeGenerated > ago(365d)
| where OriginalTime between (datetime(2026-10-23 02:14:00) .. datetime(2026-10-23 02:14:03))
| where Computer has "lk-pg01"
| project OriginalTime, EventID, User, Image, TargetFilename, ProcessId
```
**Answer:** `________`
**Note:** The file written was `known_hosts`, not `authorized_keys`, so the alert overstated what happened.

---

### Section 2: Initial Access & Execution

#### S2-Q1: Successful reset source
**Question:** Which of the 11 external addresses actually took over an account?
```kql
LarkfieldSyslog_CL
| where TimeGenerated > ago(365d)
| where SyslogMessage startswith "nginx:"
| where SyslogMessage has_any ("forgot-password", "reset-password", "customMCP", "custommcp")
| parse SyslogMessage with "nginx: " ClientIP " " * "\"" Method " " Url " " * "\" " Status " " *
| summarize Hits = count(), Statuses = make_set(Status), Routes = make_set(Url),
            First = min(OriginalTime), Last = max(OriginalTime) by ClientIP
| order by First asc
```
**Answer:** `________`

#### S2-Q2: Account takeover CVE
**Question:** Which CVE covers the forgot-password → reset-password → login sequence that happens within one second?
**Method:** Matched the behaviour to the public Flowise advisories: forgot-password returns the reset token directly in the response.
**Answer:** `________`

#### S2-Q3: Exploit response code
**Question:** What status did nginx record for the request that started the first shell?
```kql
LarkfieldSyslog_CL
| where TimeGenerated > ago(365d)
| where SyslogMessage startswith "nginx:"
| where OriginalTime between (datetime(2026-10-22 22:50:00) .. datetime(2026-10-22 23:00:00))
| project OriginalTime, SyslogMessage
| order by OriginalTime asc
```
**Answer:** `________`
**Note:** nginx logged the request about 10 seconds after the shell started, because the request hung until the client gave up.

#### S2-Q4: Code execution CVE
**Question:** Which CustomMCP CVE fits, given that unauthenticated callers got 401?
**Method:** One CVE depends on Flowise running with no authentication. That route returned 401 to every caller without a session, so the attacker had to take over an account first, which points to the CVE that works with a valid session.
**Answer:** `________`

---

### Section 3: Post-Exploitation on lk-flow01

#### S3-Q1: Second callback
```kql
LarkfieldSysmonNetwork_CL
| where TimeGenerated > ago(365d)
| where OriginalTime between (datetime(2026-10-22 22:50) .. datetime(2026-10-23 04:00))
| where DestinationIp == "193.29.13.179"
| project OriginalTime, Computer, User, Image, ProcessId, DestinationPort
| order by OriginalTime asc
```
**Answer:** `________`

#### S3-Q2: Upgrade payload
**Question:** Which binary does the compressed Python payload execute? (Decoded without running it.)
```kql
LarkfieldSysmonProcess_CL
| where TimeGenerated > ago(365d)
| where Computer has "lk-flow01" and ProcessId == 514030
| extend b64 = extract(@"b64decode\([""']([A-Za-z0-9+/=]+)", 1, CommandLine)
| extend Decoded = zlib_decompress_from_base64_string(b64)
| project ShellVar = extract(@"(SHELL\s*=\s*[^\s]+)", 1, Decoded), Decoded
```
**Answer:** `________`

#### S3-Q3: Environment dump
```kql
LarkfieldSysmonProcess_CL
| where TimeGenerated > ago(365d)
| where OriginalTime between (datetime(2026-10-22 22:52) .. datetime(2026-10-23 04:00))
| where EventID == 1
| where CommandLine has "environ"
| project OriginalTime, Computer, User, Image, CommandLine, ProcessId, ParentProcessId
```
**Answer:** PID `________`, program `________`

---

### Section 4: Privilege Escalation & Credential Access

#### S4-Q1: Privilege escalation
```kql
LarkfieldSyslog_CL
| where TimeGenerated > ago(365d)
| where OriginalTime between (datetime(2026-10-22 22:52) .. datetime(2026-10-23 04:00))
| where Computer has "lk-flow01" and ProcessName has "sudo"
| project OriginalTime, SyslogMessage
| order by OriginalTime asc
```
**Answer:** `________`

#### S4-Q2: Missing library
**Question:** sudo refused `NODE_PATH`. What did the attacker search for before the script worked?
```kql
LarkfieldSysmonProcess_CL
| where TimeGenerated > ago(365d)
| where OriginalTime between (datetime(2026-10-22 23:06:49) .. datetime(2026-10-22 23:09:10))
| where Computer has "lk-flow01" and EventID == 1 and User == "lkadmin"
| project OriginalTime, Image, CommandLine
| order by OriginalTime asc
```
**Answer:** `________`

#### S4-Q3: Credential store query
```kql
LarkfieldPostgres_CL
| where TimeGenerated > ago(365d)
| where OriginalTime between (datetime(2026-10-22 23:08:50) .. datetime(2026-10-22 23:10:00))
| where tostring(pack_all()) has "credential"
| project OriginalTime, DbUser, DbName, Pid, Message
```
**Answer:** `________`

#### S4-Q4: Storage credential file
**Answer:** `________` (found in the sudo log for S4-Q1)

---

### Section 5: Persistence & Lateral Movement

#### S5-Q1: Attacker SSH key
```kql
LarkfieldSyslog_CL
| where TimeGenerated > ago(365d)
| where ProcessName has "sshd" and SyslogMessage has "Accepted publickey"
| parse SyslogMessage with "Accepted publickey for " SshUser " from " SrcIp " port " * "SHA256:" Fingerprint
| summarize Logins = count(), First = min(OriginalTime), Last = max(OriginalTime),
            Users = make_set(SshUser), IPs = make_set(SrcIp) by Computer, Fingerprint
| order by First asc
```
**Answer:** `________`

#### S5-Q2: Implant delivery
```kql
LarkfieldSysmonFile_CL
| where TimeGenerated > ago(365d)
| where Computer has "lk-flow01" and TargetFilename has "flowise-healthcheck"
| project OriginalTime, EventID, User, Image, TargetFilename, ProcessId
```
**Answer:** `________`

#### S5-Q3: Database host account
**Answer:** `________` (from the sshd `Accepted ...` lines on lk-pg01)

---

### Section 6: Command & Control

#### S6-Q1: Implant process
```kql
LarkfieldSysmonNetwork_CL
| where TimeGenerated > ago(365d)
| where Computer has "lk-flow01" and Image has "flowise-healthcheck"
| summarize Connections = count(), First = min(OriginalTime), Last = max(OriginalTime),
            Ports = make_set(DestinationPort) by ProcessId
| order by Connections desc
```
**Answer:** `________`

#### S6-Q2: Beacon interval
```kql
LarkfieldSysmonNetwork_CL
| where TimeGenerated > ago(365d)
| where Computer has "lk-flow01" and ProcessId == <PID from S6-Q1>
| where DestinationIp == "193.29.13.179" and DestinationPort == 4443
| summarize Conns = count(), First = min(OriginalTime), Last = max(OriginalTime)
| extend AvgInterval = round(todouble(datetime_diff('second', Last, First)) / (Conns - 1), 2)
```
**Answer:** `________`

#### S6-Q3: Internal pivot
```kql
LarkfieldSysmonNetwork_CL
| where TimeGenerated > ago(365d)
| where Computer has "lk-pg01" and Image has "/tmp/"
| summarize Conns = count(), First = min(OriginalTime) by Image, ProcessId, DestinationIp, DestinationPort
```
**Answer:** `________`

#### S6-Q4: First launch on lk-pg01
**Method:** Ignored the Defender alert time (the scan ran a day later) and the lower-PID clue, and checked process start events instead.
```kql
LarkfieldSysmonProcess_CL
| where TimeGenerated > ago(365d)
| where Computer has "lk-pg01" and EventID == 1
| where Image has "/tmp/" or CommandLine has_any ("PGWORKER", "pg-maintenance")
| project OriginalTime, User, ParentImage, Image, CommandLine, ProcessId
| order by OriginalTime asc
```
**Answer:** `________`

#### S6-Q5: Reboot survival
```kql
LarkfieldSyslog_CL
| where TimeGenerated > ago(365d)
| where OriginalTime between (datetime(2026-10-25 02:45) .. datetime(2026-10-25 03:15))
| where Computer has "lk-flow01" and ProcessName has "CRON"
| project OriginalTime, SyslogMessage
```
**Answer:** `________`

---

### Section 7: Collection & Exfiltration

#### S7-Q1: Client table dump file
```kql
LarkfieldSysmonProcess_CL
| where TimeGenerated > ago(365d)
| where Computer has "lk-flow01" and EventID == 1
| where CommandLine has_any ("client_projects", "pg_dump", "COPY")
| project OriginalTime, User, ParentImage, CommandLine
| order by OriginalTime asc
```
**Answer:** `________`
**Note:** Cross-checked against the Postgres log to see which attempt actually read the table.

#### S7-Q2: Reporting role first success
```kql
LarkfieldPostgres_CL
| where TimeGenerated > ago(365d)
| where Message has "app_reader" or DbUser == "app_reader"
| project OriginalTime, DbUser, DbName, Pid, Level, Message
| order by OriginalTime asc
```
**Answer:** `________`

#### S7-Q3: Blob download count
```kql
LarkfieldStorageBlob_CL
| where TimeGenerated > ago(365d)
| where UserAgentHeader !has "azure-logic-apps"
| extend Ip = tostring(split(CallerIpAddress, ":")[0])
| summarize Requests = count(), First = min(OriginalTime) by Ip, AuthenticationType, UserAgentHeader
| order by First asc
```
**Answer:** `________`

#### S7-Q4: Signing key and blast radius
```kql
LarkfieldStorageBlob_CL
| where TimeGenerated > ago(365d)
| extend KeyUsed = extract(@"^(key[12])", 1, AuthenticationHash)
| summarize Requests = count() by UserAgentHeader, AuthenticationType, KeyUsed
```
**Answer:** `________`

---

### Section 8: Dead Ends, Detection Review & Attribution

#### S8-Q1: Dead end: document fetcher
**Answer:** `________`

#### S8-Q2: Key to first use
```kql
let readTime = toscalar(LarkfieldSysmonProcess_CL
    | where TimeGenerated > ago(365d)
    | where Computer has "lk-flow01" and User == "root" and CommandLine has "caldermoor.env"
    | summarize min(OriginalTime));
let firstUse = toscalar(LarkfieldStorageBlob_CL
    | where TimeGenerated > ago(365d)
    | where AuthenticationType == "AccountKey"
    | summarize min(OriginalTime));
print Seconds = datetime_diff('second', firstUse, readTime)
```
**Answer:** `________`

#### S8-Q3: Rule misattribution
**Method:** Expanded each PW-LARK-0001 alert's process entity and resolved the real parent by `ParentProcessId`.
**Answer:** `________`

#### S8-Q4: History wipe
**Answer:** `________`

#### S8-Q5: Human or agent
**Method:** Searched lk-pg01 command lines for bracketed-paste markers (`ESC[200~`), which only show up when a person pastes into a terminal.
```kql
LarkfieldSysmonProcess_CL
| where TimeGenerated > ago(365d)
| where Computer has "lk-pg01" and EventID == 1
| where CommandLine has "[200~" or CommandLine has "[201~"
| project OriginalTime, User, Image, CommandLine
| order by OriginalTime asc
```
**Answer:** `________`

---

## 6. MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
|---|---|---|---|
| Reconnaissance | Active Scanning | T1595 | `GET /` checks with curl before the attack |
| Initial Access | Exploit Public-Facing Application | T1190 | Flowise password-reset flaw (S2-Q2) |
| Execution | Command and Scripting Interpreter: Unix Shell | T1059.004 | mkfifo + nc reverse shell |
| Execution | Command and Scripting Interpreter: Python | T1059.006 | PTY upgrade one-liner |
| Credential Access | Unsecured Credentials | T1552 | `/proc/<pid>/environ`, `.env` file |
| Credential Access | Credentials from Password Stores | T1555 | Flowise `credential` table |
| Privilege Escalation | Abuse Elevation Control: Sudo | T1548.003 | NOPASSWD `sudo node` |
| Persistence | Account Manipulation: SSH Authorized Keys | T1098.004 | Attacker key for lkadmin |
| Persistence | Scheduled Task/Job: Cron | T1053.003 | `@reboot` crontab entry |
| Lateral Movement | Remote Services: SSH | T1021.004 | lk-flow01 → lk-pg01 |
| Command & Control | Application Layer Protocol | T1071 | Beacon to the C2 on port 4443 |
| Command & Control | Proxy: Internal Proxy | T1090.001 | lk-pg01 implants relay through 10.8.0.10:1234 |
| Command & Control | Ingress Tool Transfer | T1105 | Implants uploaded over SFTP/scp |
| Collection | Data from Information Repositories | T1213 | `client_projects` dump |
| Exfiltration | Transfer Data to Cloud Account / Data from Cloud Storage | T1530 | 55 blobs downloaded with the account key |
| Defense Evasion | Indicator Removal: Clear Command History | T1070.003 | `.bash_history` emptied |
| Defense Evasion | Masquerading | T1036 | Implants named `flowise-healthcheck`, `.pg-maintenance` |
| Discovery | System Information Discovery | T1082 | `uname`, `which`, `id` enumeration |

---

## 7. Indicators of Compromise

| Type | Value | Notes |
|---|---|---|
| IP | `________` | Account takeover, SSH logins, storage downloads |
| IP | `193.29.13.179` | Reverse shells (9001) and C2 (4443) |
| File | `/tmp/flowise-healthcheck` | Implant/relay on lk-flow01 |
| File | `/tmp/.pg-maintenance`, `/tmp/PGWORKER`, `/tmp/PGWORKER2` | Implants on lk-pg01 |
| File | `/tmp/decrypt.js` | Credential decryption script |
| File | `/tmp/.pg_cache.sql`, `/tmp/.pg_cache.csv` | Client table dump attempts |
| SSH key | `________` | Attacker key used for lkadmin |
| Accounts | `lkadmin`, `deploy`, `app_reader`, `flowise_app`, `flowise_admin` | Compromised or misused |
| User agent | `python-requests/2.34.2` | Exploit automation |
| User agent | `azsdk-python-storage-blob/... (kali)` | Storage downloads |

---

## 8. Noise Ruled Out

| Activity | Why it's benign |
|---|---|
| 21:17 admin sessions | Azure tooling by a known admin identity, before any external access |
| sysstat `sa2` deleting files under `/var/log/sysstat` | Runs nightly at 00:07, every day from 18 to 25 Oct |
| Azure Guest Configuration (`gc_worker`, `login.defs` greps, `udevadm`) | Repeats on both hosts all week |
| lkadmin hourly `find /var/log ... -exec touch` | Part of the cron baseline |
| Document fetcher (`curl` → `caldermoordocs`) | Runs daily from 18 Oct, SAS authentication, body discarded |
| Logic Apps reporting workflow | Daily SAS reads from the Azure Logic Apps IP ranges |
| Internet scanners hitting reset/CustomMCP routes | Only ever got 401/499/500 |

---

## 9. Visibility Gaps

- **Storage exfiltration was invisible from the hosts.** The attacker used the stolen account key from their own machine, so only the storage account logs recorded it.
- **No telemetry recorded the crontab change.** File integrity monitoring didn't cover `/var/spool/cron/crontabs/`.
- **Lost parent processes** (`ParentImage = -`) let a real Flowise-spawned shell get past PW-LARK-0001.
- **A deleted implant kept running.** Removing the files on 25 Oct didn't stop the process, which kept beaconing and queried the Azure metadata service.
- **Shell history was wiped,** so what the attacker typed on lk-pg01 can only be reconstructed from Sysmon.

---

## 10. Recommendations

**Immediate containment**
1. Isolate lk-flow01 and lk-pg01. Capture memory, then kill every implant process, including any still running from deleted files.
2. Issue new SAS tokens signed with **key2** to the fetcher and the Logic App, **then regenerate key1**, then key2.
3. Rotate all database credentials (`flowise_app`, `flowise_admin`, `app_reader`) and every secret held in Flowise's credential store.
4. Remove the attacker's SSH key, the `@reboot` crontab entry and the lkadmin → deploy key trust.
5. Block the attacker IPs at the perimeter.

**Hardening**
1. Upgrade Flowise to the patched release for both CVEs (S2-Q2, S2-Q4).
2. Remove the `NOPASSWD: /usr/bin/node` sudo rule.
3. Move the storage credentials out of `/opt/larkfield/caldermoor.env`, use managed identities, and disable shared-key access.
4. Give the fetcher and reporting workflow separate SAS tokens, or move them to identity-based access.
5. Restrict SSH between hosts, and require passphrases or a bastion for admin keys.

**Detection engineering**
1. PW-LARK-0001: match the parent's full path (`/usr/bin/node` running `flowise start`) instead of the name "flowise", and resolve lost parents by PID.
2. PW-LARK-0009: allowlist `sysstat sa2` and extend coverage to home-directory history files.
3. New: an alert on any `AccountKey` storage request from outside the estate.
4. New: an alert on bracketed-paste markers or `command-not-found` with escape sequences.
5. Add file integrity monitoring for crontabs and `authorized_keys`.

---

## 11. Lessons Learned

- Filter on the right timestamp. Ingestion time can silently hide the evidence.
- Know where each log writes its timestamp. nginx logs a request when it *ends*, so a hung exploit request appears late.
- Alert names can mislead. Checking the real parent PID showed two of three "AI agent" alerts were the implant.
- Baselining against the whole week is how you tell a dead end from an attack.
- Some of the most damaging activity, the cloud exfiltration, never touched the hosts. You have to hunt in the cloud logs too.

---

*Built in a training environment (Operation SILKLOOM). All hosts, accounts and data are fictional.*
