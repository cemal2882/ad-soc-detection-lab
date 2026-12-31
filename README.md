# Active Directory Attack Detection Lab (Wazuh + LLM)

A home SOC lab built on **Hyper-V** to practise *detecting* common Active Directory
attacks with the **Wazuh** SIEM, and to summarise the alerts with a **local LLM**
(Ollama) so that no log data leaves the machine.

Everything was built and attacked in an **isolated lab** (`testlab.local`) using
test accounts only.

## Architecture

| Host | Role | OS | IP |
|------|------|----|----|
| DC01 | Domain Controller, DNS | Windows Server 2022 | 192.168.10.10 |
| CLIENT01 | Domain-joined workstation | Windows 11 | 192.168.10.20 |
| WAZUH01 | Wazuh manager / indexer / dashboard | Ubuntu 24.04 | 192.168.10.30 |

Network: a Hyper-V **Internal** switch (`LabNet`) with NAT, so the lab is isolated
from the home network but can still reach the internet through the host.

## Detections at a glance

| Attack | Event ID | Wazuh rule | MITRE |
|--------|----------|-----------|-------|
| Password spraying | 4625 | 60204 (built-in correlation) | T1110 |
| Kerberoasting | 4769 (RC4 / 0x17) | **100100 (custom rule I wrote)** | T1558.003 |
| Domain Admins abuse | 4728 | 60159 (built-in) | T1484 |

> The Kerberoasting rule is the highlight: the default ruleset is too noisy for 4769,
> so I wrote a custom rule that only fires on **RC4 service-ticket requests**.
> See [`rules/local_rules.xml`](rules/local_rules.xml).

## Repository

- `attacks/` — the three attack scripts (PowerShell) used to generate the alerts
- `rules/local_rules.xml` — custom Wazuh detection rule for Kerberoasting
- `scripts/soc_llm.py` — pulls alerts from the Wazuh indexer and writes incident-report drafts with a local LLM
- `reports/soc_incident_reports.md` — sample LLM output (reviewed before use)
- `screenshots/` — the full build-and-detect walkthrough below

---


## 1. Lab infrastructure (Hyper-V)

<img src="screenshots/01-hyperv-check.png" width="820">

*Checking that Hyper-V is enabled and that no existing NAT range conflicts.*

<img src="screenshots/02-labnet-switch.png" width="820">

*Creating the **LabNet** internal virtual switch.*

<img src="screenshots/03-gateway-ip.png" width="820">

*Setting the gateway IP (192.168.10.1) on the LabNet adapter.*

<img src="screenshots/04-labnat.png" width="820">

*Creating NAT — the laptop acts as a router/modem so the VMs can reach the internet.*

<img src="screenshots/05-dc01-vm-summary.png" width="820">

*DC01 virtual machine summary (Gen 2, LabNet, Windows Server 2022).*

<img src="screenshots/06-dc01-checkpoints.png" width="820">

*Disabling automatic checkpoints to avoid filling the disk.*

<img src="screenshots/07-dc01-memory.png" width="820">

*Dynamic Memory: starts at 2 GB, range 1–4 GB.*

<img src="screenshots/08-dc01-processor.png" width="820">

*2 virtual processors assigned to DC01.*

<img src="screenshots/09-dc01-server-manager.png" width="820">

*First boot — Server Manager on DC01.*

<img src="screenshots/10-dc01-rename.png" width="820">

*Renaming the server to DC01 before promotion.*


## 2. Domain controller — Active Directory

<img src="screenshots/11-dc01-static-ip.png" width="820">

*Static IP on DC01 (192.168.10.10); DNS points to itself.*

<img src="screenshots/12-dc01-internet-test.png" width="820">

*Internet works through NAT (TCP test to 1.1.1.1:443 succeeded).*

<img src="screenshots/13-adds-role.png" width="820">

*Installing the Active Directory Domain Services role.*

<img src="screenshots/14-adds-script.png" width="820">

*The same install shown as a PowerShell script (Install-ADDSForest).*

<img src="screenshots/15-domain-ready.png" width="820">

*Domain is up: testlab.local, 2016 functional level, DC01 is a Global Catalog.*

<img src="screenshots/16-dns-forwarder.png" width="820">

*DNS forwarder added — DC01 can resolve internet names (google.com).*

<img src="screenshots/17-activate-windows.png" width="820">

*Activating the Windows Server evaluation with slmgr /ato.*

<img src="screenshots/18-no-local-sam.png" width="820">

*On a DC, lusrmgr.msc is blocked — there is no local SAM; accounts live in NTDS.dit.*

<img src="screenshots/19-checkpoint-ready.png" width="820">

*Clean checkpoint saved (DC01-READY).*


## 3. Joining the Windows 11 client

<img src="screenshots/20-client01-tpm.png" width="820">

*CLIENT01: TPM enabled (required for Windows 11).*

<img src="screenshots/21-client01-edition.png" width="820">

*Edition check — Windows 11 Enterprise Evaluation (can join a domain).*

<img src="screenshots/22-client01-static-ip.png" width="820">

*Static IP on CLIENT01 (192.168.10.20); DNS = DC01.*

<img src="screenshots/23-client01-dns-test.png" width="820">

*Checking DNS for testlab.local and reaching the DC on port 389 (LDAP).*

<img src="screenshots/24-client01-domain-join.png" width="820">

*Joining CLIENT01 to the testlab.local domain.*

<img src="screenshots/25-client01-whoami.png" width="820">

*Join complete — whoami shows the domain account on CLIENT01.*

<img src="screenshots/26-client01-adcomputer.png" width="820">

*AD confirms CLIENT01 as a domain computer object.*


## 4. OUs, users and audit policy

<img src="screenshots/27-ou-create.png" width="820">

*Creating the Lab OU structure (Users / Admins / Workstations).*

<img src="screenshots/28-ou-tree.png" width="820">

*The Lab OU in Active Directory Users and Computers.*

<img src="screenshots/29-users-created.png" width="820">

*Users and a separate admin account created (passwords taken securely with Read-Host).*

<img src="screenshots/30-audit-gpo.png" width="820">

*Creating the Lab-Audit-Policy GPO, linked to the Domain Controllers OU.*

<img src="screenshots/31-audit-advanced.png" width="820">

*Enabling Advanced Audit Policy (Kerberos auth / service tickets / group management).*

<img src="screenshots/32-audit-verify.png" width="820">

*Verifying the audit settings with gpupdate and auditpol.*


## 5. Wazuh SIEM

<img src="screenshots/33-wazuh-secureboot.png" width="820">

*WAZUH01 Secure Boot template set to Microsoft UEFI CA (needed for Ubuntu).*

<img src="screenshots/34-ubuntu-keyboard.png" width="820">

*Ubuntu Server install — keyboard layout.*

<img src="screenshots/35-wazuh-network.png" width="820">

*Static IP for WAZUH01 (192.168.10.30), gateway .1, DNS .10.*

<img src="screenshots/36-wazuh-ssh.png" width="820">

*SSH into WAZUH01 from the laptop.*

<img src="screenshots/37-wazuh-disk.png" width="820">

*Extending the disk so Wazuh has room for logs.*

<img src="screenshots/38-wazuh-installer.png" width="820">

*Downloading the Wazuh all-in-one install script.*

<img src="screenshots/39-wazuh-login.png" width="820">

*Wazuh install finished — the dashboard login page.*

<img src="screenshots/40-wazuh-home.png" width="820">

*Wazuh dashboard — no agents registered yet.*

<img src="screenshots/41-wazuh-deploy-agent.png" width="820">

*Deploy new agent — Windows package, server address 192.168.10.30.*

<img src="screenshots/42-wazuh-agent-commands.png" width="820">

*The install / enrol commands generated for the agent.*

<img src="screenshots/43-agent-service.png" width="820">

*Installed the Wazuh agent on DC01 and started the service (Running).*

<img src="screenshots/44-agent-active.png" width="820">

*DC01 agent is **active** — logs are flowing into Wazuh.*


## 6. Attack 1 — Password Spraying (T1110)

<img src="screenshots/45-spray-attack.png" width="820">

***Password spraying:** one password tried against all accounts (all failed).*

<img src="screenshots/46-spray-wazuh.png" width="820">

*Wazuh caught it — 8 authentication failures.*

<img src="screenshots/47-spray-mitre.png" width="430">

*Correlation rule 60204, level 10, mapped to MITRE **T1110 (Brute Force)**.*

<img src="screenshots/48-spray-events.png" width="820">

*The 8 attempts: one correlation alert (60204) plus the single failures (60122).*


## 7. Attack 2 — Kerberoasting (custom detection rule, T1558.003)

<img src="screenshots/49-kerb-request.png" width="820">

***Kerberoasting:** requesting a service ticket for the svc-sql SPN.*

<img src="screenshots/50-kerb-klist.png" width="820">

*klist: the svc-sql ticket (#1) uses RC4 while normal tickets use AES — the Kerberoasting signature.*

<img src="screenshots/51-kerb-hash.png" width="820">

*The encrypted ticket blob — hard to crack unless the service password is weak.*

<img src="screenshots/52-kerb-custom-rule.png" width="820">

*My custom rule (100100) added to local_rules.xml, then the manager restarted.*

<img src="screenshots/53-kerb-detected.png" width="820">

*My custom rule fired: **Kerberoasting suspected**, level 12 (groups: attack, kerberoasting).*

<img src="screenshots/54-kerb-event.png" width="820">

*The detection event — rule.id 100100, level 12, MITRE T1558.003.*


## 8. Attack 3 — Domain Admins abuse (T1484)

<img src="screenshots/55-da-add.png" width="820">

*Adding user **cemal** to Domain Admins to simulate privilege escalation.*

<img src="screenshots/56-da-wazuh.png" width="820">

*Wazuh caught the Domain Admins change (event 4728).*

<img src="screenshots/57-da-event.png" width="820">

*Built-in rule 60159 **Domain Admins Group Changed**, level 12.*


## 9. LLM-assisted incident reports

<img src="screenshots/58-llm-run.png" width="820">

*Running the LLM script — it found the three attack alerts.*

<img src="screenshots/59-llm-report.png" width="820">

*LLM-generated incident reports (reviewed by the analyst before use).*


---

## What I learned / defensive notes

- **Password spraying** is caught by correlating many failed logons from one source in a short window — a single failure is normal, the *pattern* is the alert.
- **Kerberoasting** cannot be stopped at the ticket request, so detection focuses on anomalous **RC4** service-ticket requests. Defence: use **gMSA**, long random service-account passwords, and disable RC4.
- **Privileged group changes** (Domain Admins) are rare and critical, so the built-in rule already fires at level 12 — the right response is to verify and remove unauthorised members.
- The **LLM** only writes the prose of each report; the critical fields (severity, MITRE ID, accounts) are written directly from the alert, and every draft is reviewed by a human before use.
