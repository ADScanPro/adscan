<div align="center">

<img width="740" height="198" alt="ADscan - Active Directory Pentesting Tool for Linux, macOS and Windows" src="https://github.com/user-attachments/assets/4902f205-d9bc-453e-b2ac-8c7d7fa2f329" />

# ADscan - Active Directory Pentesting Tool for Linux, macOS and Windows

[![PyPI version](https://img.shields.io/pypi/v/adscan.svg)](https://pypi.org/project/adscan/)
[![downloads](https://static.pepy.tech/badge/adscan)](https://pepy.tech/projects/adscan)
[![GitHub stars](https://img.shields.io/github/stars/ADScanPro/adscan?logo=github)](https://github.com/ADscanPro/adscan/stargazers)
[![License: BSL 1.1](https://img.shields.io/badge/license-BSL%201.1-blue.svg)](https://github.com/ADscanPro/adscan/blob/main/LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](https://github.com/ADscanPro/adscan)
[![Selected for the Black Hat Asia 2027 Arsenal](https://img.shields.io/badge/Selected%20for-Black%20Hat%20Asia%202027%20Arsenal-000000.svg)](https://blackhat.com/asia/arsenal/schedule/)

**Free Active Directory pentesting CLI for pentesters, red teamers and security consultants. Recon, Kerberoasting, ADCS and DCSync in one terminal, with the attack path to Domain Admin mapped as you go.**

**[Quick start](#quick-start)** | **[Docs](https://adscanpro.com/go/gh-docs)** | **[HTB Forest walkthrough](https://adscanpro.com/go/gh-forest)** | [Sample client report](https://adscanpro.com/go/gh-sample) | [Free first PRO assessment for firms](https://adscanpro.com/go/gh-pro) | [Discord](https://discord.com/invite/fXBR3P8H74)

</div>

ADscan covers <!-- adscan:figure technique_count -->109<!-- /adscan:figure --> Active Directory attack techniques in a single workflow, from unauthenticated recon to AS-REP roasting, ADCS/ESC exploitation, credential harvesting and native attack-path analysis. It is free and source-available under the Business Source License 1.1.

```bash
pipx install adscan   # Linux or macOS, with Docker running
adscan install        # pulls the runtime image, needs 15 GB free
adscan start          # then type start_unauth
```

On Windows there is nothing to install. Download the Windows zip or `adscan.exe` from the [latest release](https://github.com/ADScanPro/adscan/releases/latest) and run it, no Docker and no Python needed. The [Quick Start](#quick-start) below has the details.

[![asciicast](https://asciinema.org/a/734180.svg)](https://asciinema.org/a/734180?autoplay=1)

_A real run with no cuts. ADscan takes **HTB Forest** from zero access to Domain Admin in about 3 minutes._

---

## Table of Contents

- [Quick Start](#quick-start)
- [ADscan vs Alternatives](#adscan-vs-alternatives)
- [Kerberoasting, ADCS and AD Attack Coverage](#kerberoasting-adcs-and-ad-attack-coverage)
- [Common Pentest Workflows](#common-pentest-workflows)
- [Usage Examples](#usage-examples)
- [Want the Full Client Report?](#want-the-full-client-report)
- [Requirements](#requirements)
- [FAQ](#faq)
- [Developer Setup](#developer-setup)
- [Contributing](#contributing)
- [Author](#author)
- [License](#license)

---

## Quick Start

**On Linux or macOS**, ADscan runs inside Docker, so you need **Docker Engine installed and running**, and about **12 GB of free disk** for the runtime image (the installer requires 15 GB free before it will pull).

```bash
docker version   # if this fails, install Docker first
pipx install adscan
adscan install
adscan start
```

**On Windows** there is no Docker and no Python to install. The [latest GitHub release](https://github.com/ADScanPro/adscan/releases/latest) has a zip of the build as a folder (recommended) and the same build as a single `adscan.exe`. Unblock the download once with `Unblock-File` in PowerShell, extract the zip and run `adscan\adscan.exe`. The build carries its own runtime, its tools and the rockyou password list, so it works on a hardened, locked-down host with no internet access. That is the usual assumed-breach scope, where your only foothold is a domain-joined Windows box. The larger audit password list is a separate download that ADscan fetches on first use, or that you prepare ahead with `adscan wordlists install`. Every Windows file carries a GitHub build provenance attestation, which `gh attestation verify adscan.exe --repo ADScanPro/adscan` checks.

> The [installation guide](https://adscanpro.com/go/gh-install) has Docker install steps for each distribution and the full Windows walkthrough.

Once inside the shell, start an unauthenticated recon:

```
(ADscan) > start_unauth
```

This discovers domain controllers, SMB exposure, null sessions, and roastable accounts without credentials. From there, run `start_auth` with a domain user to enumerate LDAP, run graph collection, and build the attack graph.

### One command instead of the shell (PRO)

`adscan ci` runs the whole pipeline non-interactively: preflight, recon, enumeration, exploitation, reporting, no prompts. Same engine, no shell. It is a **PRO** capability, because automation and unattended runs are what you pay for. The free ADscan Community edition gives you the full interactive `adscan start` shell on every platform.

```bash
# Authenticated scan of a domain, under the Audit built-in policy
adscan ci auth --policy audit --interface eth0 \
  --domain corp.local --dc-ip 10.0.0.1 -u alice -p 'S3cr3t!'

# Unauthenticated sweep of a lab
adscan ci unauth --policy lab_ctf --interface eth0 --dc-ip 10.0.0.1
```

The `auth`/`unauth` positional and `--policy` are required. The scan policy decides what runs and the scan pace: `lab_ctf`, `audit`, `production_sensitive`, or one you saved (`adscan policy list`, `adscan policy create`). `--pacing` and `--pace-profile` are optional; without them the run uses the policy's own pace. `adscan ci --help` lists the rest.

`adscan ci` makes every decision the interactive shell would ask you about, so it's built for pipelines, lab automation, and unattended engagement runs. For client work where you want to review each decision, the interactive `adscan start` shell (free on ADscan Community) is the supported path.

---

## ADscan vs Alternatives

Most AD pentesters use 5-8 separate tools. ADscan replaces the chain:

| | ADscan | NetExec/CrackMapExec | Certipy | Impacket | BloodHound CE |
|---|---|---|---|---|---|
| **Platform** | Linux/Win | Linux/Win | Linux | Linux | Linux/Win |
| **AD enumeration** | Full | Partial | No | Partial | No |
| **Kerberoasting** | Yes | Yes | No | Yes | No |
| **AD CS <!-- adscan:figure adcs_esc_span -->ESC1–ESC17<!-- /adscan:figure -->** | Yes (<!-- adscan:figure adcs_esc_executed_count -->13<!-- /adscan:figure --> executable per policy, <!-- adscan:figure adcs_esc_detected_only_count -->4<!-- /adscan:figure --> detected) | No | Yes (manual) | No | No |
| **Attack paths** | Native graph | No | No | No | Yes |
| **DCSync** | Yes | Yes | No | Yes | No |
| **Single workflow** | Yes | No | No | No | No |
| **Compliance reports** | PRO tier | No | No | No | No |

ADscan is not a replacement for every tool in every scenario. It is the fastest path from credentials to a documented attack chain in a single terminal session.

---

## Kerberoasting, ADCS and AD Attack Coverage

ADscan covers <!-- adscan:figure technique_count -->109<!-- /adscan:figure --> Active Directory attack techniques across the kill chain, <!-- adscan:figure supported_technique_count -->70<!-- /adscan:figure --> of them executed end to end. The [full technique coverage table](COVERAGE.md) lists every one, generated from the product catalog and mapped to MITRE ATT&CK.

<table>
<tr>
<td width="50%">

### ADscan Community (Free, Source Available)

**Everything a pentester could do manually, without the toolchain:**
- Two interactive shell modes in ADscan Community. Automatic answers routine prompts like which accounts to crack with defaults, and semi-automatic pauses at decision points. Both confirm executing each attack-path step.
- DNS, LDAP, SMB, Kerberos enumeration
- AS-REP Roasting and Kerberoasting
- Password spraying
- Native graph collection and attack-path analysis
- Multi-domain trust enumeration, within your scan scope
- Credential harvesting (SAM, LSA, DCSync)
- ADCS detection and template enumeration, plus AD CS execution of <!-- adscan:figure adcs_esc_executed -->ESC1–ESC9, ESC11, ESC13–ESC15<!-- /adscan:figure --> from attack paths, within the scan policy. You confirm each attack-path step. (<!-- adscan:figure adcs_esc_detected_only -->ESC10, ESC12, ESC16–ESC17<!-- /adscan:figure --> detected and mapped.)
- GPP passwords and CVE enumeration
- Exposure report in HTML and PDF, with a posture score, findings mapped to MITRE ATT&CK and attack paths showing each step's status
- Export to TXT/JSON
- Workspace and evidence management

</td>
<td width="50%">

### PRO

**What takes days manually, automated:**
- Unattended execution of attack chains from an unauthenticated foothold to Domain Admin with adscan ci. It runs the steps your scan policy enables.
- Client deliverable kit in PDF: security assessment report, hardening playbook and control coverage report with compliance mapping
- Priority enterprise support

[Full comparison](https://adscanpro.com/go/gh-compare) | [Free first PRO assessment for firms](https://adscanpro.com/go/gh-pro-table)

</td>
</tr>
</table>

---

## Common Pentest Workflows

- **CTF and lab practice:** reproduce HTB Forest, Active, and Cicada attack chains from the docs.
- **Unauthenticated AD recon:** discover domains, DNS, SMB exposure, null sessions, users, and roastable accounts.
- **Authenticated enumeration:** collect LDAP, SMB, Kerberos, ADCS, attack-graph data, and credential exposure.
- **Privilege escalation:** execute Kerberoasting, AS-REP Roasting, DCSync, GPP password, ADCS, and local credential workflows.
- **Evidence handling:** keep workspaces isolated and export findings to TXT/JSON for reports.

---

## Usage Examples

**Unauthenticated recon:**

```bash
adscan start
# Inside the ADscan shell:
start_unauth
```

Discovers domain controllers, DNS, SMB null sessions, and roastable accounts without credentials.

**Authenticated scan with graph collection:**

```bash
# Inside the ADscan shell (after start_auth):
start_auth
```

Collects LDAP data, builds the attack graph, and identifies Kerberoasting targets, ADCS misconfigurations, and privilege escalation paths.

More walkthroughs:

- [HTB Forest walkthrough](https://adscanpro.com/go/gh-lab-forest)
- [HTB Active walkthrough](https://adscanpro.com/go/gh-lab-active)
- [HTB Cicada walkthrough](https://adscanpro.com/go/gh-lab-cicada)

---

## Want the Full Client Report?

<a href="https://adscanpro.com/go/gh-report">
  <img src="assets/report-hero.png" alt="ADscan PRO client report: cover, AD exposure score with severity breakdown, and per-framework compliance mapping generated as a PDF" width="880">
</a>

The pages above come from the PRO client reports for a sample lab engagement. Across those reports, executives and sysadmins get a posture score, attack-path analysis and per-framework compliance mapping. Both can act on them.

ADscan Community writes an exposure report in HTML and PDF with your findings, their MITRE ATT&CK mapping and your attack paths. **ADscan PRO** adds the client deliverable kit, with compliance mapping and step-by-step remediation:

- **Security Assessment Report:** the risk narrative, attack chains, and posture score a CISO and board can act on
- **AD Hardening Playbook:** a runbook for each finding, with the affected objects, the commands and how to confirm the fix
- **AD Control Coverage Report:** your findings mapped to <!-- adscan:figure framework_list -->ENS, NIS2, ISO 27001, DORA, PCI DSS and CIS Benchmark<!-- /adscan:figure --> for the auditor

Your first PRO assessment is free for a consultancy with a dated client engagement. [Request it here](https://adscanpro.com/go/gh-pro-report)

---

## Requirements

| | |
|---|---|
| **OS** | Linux (Debian/Ubuntu/Kali/Parrot) or macOS with Docker Desktop; or Windows via the native build (no Docker, no Python) |
| **Docker** | Required on Linux/macOS (Docker Engine; Compose is no longer needed). Not used by the Windows bundle |
| **Disk** | Linux/macOS: 15 GB free before install, runtime image roughly 12 GB unpacked. On Windows, about 1 GB for the unpacked build, plus about 1 GB for the audit password list |
| **Privileges** | Linux/macOS: `docker` group or `sudo`. Windows: runs as a normal domain user, no local admin required |
| **Network** | Internet to pull the image or download the bundle, plus the target network |

---

## FAQ

### Does ADscan work without a Windows machine?

Yes. On Linux (or macOS) ADscan runs entirely inside Docker. No Windows VM, no RDP, no agent installation required. It connects to your target AD environment over the network using standard protocols (LDAP, SMB, Kerberos).

### Does ADscan run natively on Windows?

Yes. The latest GitHub release has a self-contained Windows build, as a folder zip or as a single `adscan.exe`. It needs no Docker, no Python install and no local admin. It carries its own runtime, its tools and the rockyou password list, so it works on a hardened, locked-down host, which is the usual assumed-breach scope where your only foothold is a domain-joined Windows box. The audit password list of about 94 million entries is a separate download, checked against a checksum pinned in the build. ADscan fetches it on first use, and on a host with no internet access you import a copy with `adscan wordlists install --from`. The same engine runs on both platforms; only the packaging differs. On Windows without a GPU, password cracking falls back to CPU automatically, and the port scan runs in-process (no Npcap driver needed).

### Is ADscan safe to run in production Active Directory environments?

What ADscan does in the domain depends on the scan policy you choose and edit.

<!-- adscan:block policy_comparison -->

| | Production-sensitive | Audit | Lab / CTF |
|---|---|---|---|
| Changes in your directory | None | 21 attack steps<br>21 roll back automatically when possible | 47 attack steps<br>21 roll back automatically when possible, 18 roll back with the cleanup account, 4 need a manual cleanup step and 4 cannot be undone |
| Steps that need a cleanup account | None | 18 attack steps<br>Run only with a cleanup account able to undo their change | Run without one<br>What no account can undo is listed for your team |
| Password attempts | None | 20 attack steps and 1 vulnerability check<br>Limited by a lockout guard | 20 attack steps and 1 vulnerability check<br>Limited by a lockout guard |
| Makes other systems authenticate to the scanner | No | 4 attack steps and 6 vulnerability checks | 8 attack steps and 6 vulnerability checks |
| Pace | Polite | Normal | Fast |
| Who decides each attack step | An operator approves each step | Automatic<br>Attack steps are confirmed one by one in an interactive scan | Automatic<br>Attack steps are confirmed one by one in an interactive scan |

<!-- /adscan:block -->

The shell preselects Audit for real environments, and policy use switches policies. Audit reverts its changes, sprays passwords below lockout thresholds, and leaves off steps needing manual cleanup or lacking revert. Production-sensitive changes nothing in the directory, though it reads credentials via targeted DCSync, LAPS and gMSA passwords, plus Kerberoasting and AS-REP roasting tickets. Lab / CTF is for labs. Turn off any family or check with policy exclude, except directory collection and port scans. The ADscan Community shell asks before executing each attack-path step, while adscan ci in PRO executes only policy-enabled steps. ADscan checks Zerologon, noPac and PrintNightmare without exploiting them, and never resets passwords on krbtgt, computer, managed service or Entra ID sync accounts. For revertible changes, it undoes each and re-reads the object to verify; unconfirmed reverts are reported as pending manual cleanup with the object and command, never as done. Reports state which policy ran. Run only with written authorization, and check the [scan policy guide](https://adscanpro.com/go/gh-policies) for details.

### How is ADscan different from BloodHound?

BloodHound is a graph analysis tool that requires separate data collection (SharpHound or AzureHound). ADscan collects data, builds the attack graph, and executes the attack chain from one terminal. ADscan Community includes its own graph collection. PRO adds unattended runs with adscan ci that execute only the attack steps the scan policy enables, plus the client deliverables.

### Is ADscan open source?

No. ADscan is free and source-available under the [Business Source License 1.1](LICENSE), which is not an OSI-approved open-source license. You can read, modify and redistribute the code, and use it at no cost on your own pentests, paid client work included. What the license rules out is offering ADscan to third parties as a hosted or embedded product that competes with the paid version. Each version converts to Apache 2.0 on its Change Date, 2029-02-01.

---

## Developer Setup

```bash
uv sync --extra dev
uv run adscan --help
uv run adscan version
```

Quality checks:

```bash
uv run ruff check adscan_core adscan_launcher adscan_internal
uv run pytest -m unit
```

---

## Contributing

Bug reports, lab reproductions, command-output samples, and focused pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the PR workflow and required checks.

Enterprise support: [hello@adscan.eu](mailto:hello@adscan.eu)

---

## Author

Built by Yeray Martin Dominguez, a working AD pentester. I share a new Active Directory attack technique most weeks. Follow along on [LinkedIn](https://linkedin.com/in/yeray-martín-domínguez-324a64223) or [X](https://x.com/yeraymd44).

---

## License

Source available under the [Business Source License 1.1](LICENSE).

- Use freely for pentesting (personal or paid engagements)
- Read, modify, and redistribute the source code
- Cannot create a competing commercial product
- Converts to Apache 2.0 on 2029-02-01

---

<div align="center">

(c) 2024-2026 Yeray Martin Dominguez | [ADscan](https://adscanpro.com/go/gh-site)

</div>
