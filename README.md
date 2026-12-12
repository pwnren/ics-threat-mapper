# ICS Threat Mapper v3.1

**Open-Source OT/ICS Cybersecurity Assessment & Engineering Intelligence Platform**

![Status](https://img.shields.io/badge/Status-Experimental%20Alpha-orange)
![Development](https://img.shields.io/badge/Development-Active-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![Architecture](https://img.shields.io/badge/Architecture-Offline%20First-lightgrey)

> [!WARNING]
> **Experimental — Work in Progress**
>
> Intended for research, education, lab testing, evaluation, and community feedback.
>

## Active Development & Future Roadmap

> [!IMPORTANT]
> **The next major version (v4.x) of ICS Threat Mapper is currently under private development.**
>
> The public v3.1 release remains available for research, education, and evaluation. If you are an OT/ICS cybersecurity professional, industrial network engineer, automation specialist, or researcher interested in accessing the private development version, collaborating, or providing feedback, please reach out to [me directly on LinkedIn](https://www.linkedin.com/in/tomrenslow).

The next generation of ICS Threat Mapper is being developed as an offline-first OT/ICS cybersecurity assessment and engineering intelligence platform, with an emphasis on evidence-based analysis, industrial vendor intelligence, data privacy, and analyst-controlled decisions.

| Development Area | Planned Capabilities |
|---|---|
| Local AI & RAG | Optional Ollama and LM Studio integration, local document retrieval, cited answers, evidence validation, and analyst review |
| Industrial Knowledge Base | Import and analyze equipment manuals, vendor hardening guides, security advisories, and authorized reference documents; advanced PDF and table extraction with offline OCR |
| Industrial Vendor Intelligence | Expanded vendor-specific asset recognition and security assessment rules for Rockwell Automation, Siemens, Schneider Electric, Honeywell, GE Vernova, ABB, and others |
| Vulnerability Intelligence | Offline CVE verification, model and firmware applicability, vendor CSAF advisories, CISA KEV, FIRST EPSS, and NIST NVD correlation |
| Threat Mapping & Detection | Expanded evidence-based MITRE ATT&CK for ICS and D3FEND correlation, detection coverage, and remediation guidance |
| Industrial Protocols | Expanded CIP, EtherNet/IP, Modbus, OPC UA, DNP3, PROFINET, S7, BACnet, EtherCAT, and IEC 61850 coverage |
| Security Assessments | Expanded passive configuration analysis, Purdue Model segmentation, zones and conduits, and future standards-aligned assessment workflows (NIST SP 800-82 and IEC 62443) |
| Security & Data Protection | Signed knowledge and vendor rule packs, auditability, credential redaction, and improved local data protection |
| Integrations & Reporting | Exploratory REST API and MCP support, expanded assessment reporting, and remediation planning |

Development remains focused on **offline-first operation, optional local AI, passive assessment, and human validation**. These capabilities are at different stages of development and validation; they are not necessarily available in the public v3.1 release. The private version is experimental and is not intended for production use. No release date has been announced.

## Overview

ICS Threat Mapper is an independent, offline cybersecurity assessment platform designed for operational technology (OT), industrial control systems (ICS), and critical infrastructure environments.

The platform combines industrial network architecture, segmentation assessment, evidence based MITRE ATT&CK® for ICS mapping, vulnerability intelligence, and remediation planning within a local assessment workspace.

![Project Overview](https://raw.githubusercontent.com/pwnren/ics-threat-mapper/main/screenshots/dashboard.PNG)

## Current Features

| Category | Capabilities |
|---|---|
| Industrial Architecture | Asset inventory, Purdue Model, network topology, zones and flows |
| Network Security | Passive segmentation and limited Cisco, Arista and Palo Alto configuration assessments |
| Threat Mapping | MITRE ATT&CK for ICS, evidence mapping and analyst review |
| Threat Intelligence | MITRE ATT&CK, D3FEND, CISA KEV, EPSS, NVD and CSAF imports |
| Security Assessment | Control assessments, detection coverage, risk and remediation tracking |
| Reporting | Excel, HTML, CSV, JSON and ATT&CK Navigator exports |
| Demonstrations | Synthetic industrial facility projects |

## Design Principles

- Offline and locally hosted
- Passive, evidence-based assessments
- Analyst controlled decision making
- No mandatory cloud services or subscriptions
- No active scanning or industrial device commands
- Data privacy and local ownership

## Quick Start

1. [Download ICS Threat Mapper](https://github.com/pwnren/ics-threat-mapper/archive/refs/heads/main.zip).
2. Extract the ZIP and keep all files together.
3. Install [Python 3.11 or newer](https://www.python.org/downloads/).
4. On Windows, run `Launch-ICS-Threat-Mapper.bat`.
5. Alternatively, execute:

```bash
python3 ics_mapper.py
```

The application opens in your local browser. No additional Python packages are required for core functionality.

Optional encrypted backups:

```bash
python -m pip install cryptography
```

To explore the application, open **Assessment Workspace → Load Demo Project**.

Save your project before switching workspaces or exiting.

## Screenshots

<details>
<summary><b>Industrial Network Architecture</b></summary>

![Industrial Network Diagram](https://raw.githubusercontent.com/pwnren/ics-threat-mapper/main/screenshots/network%20diagram.PNG)

</details>

<details>
<summary><b>Threat Mapping & Analyst Review</b></summary>

![Threat Mapping and Review](https://raw.githubusercontent.com/pwnren/ics-threat-mapper/main/screenshots/review.PNG)

</details>

<details>
<summary><b>Purdue Model Visualization</b></summary>

![Purdue Model](https://raw.githubusercontent.com/pwnren/ics-threat-mapper/main/screenshots/purdue.PNG)

</details>

<details>
<summary><b>Detection Coverage</b></summary>

![Detection Coverage](https://raw.githubusercontent.com/pwnren/ics-threat-mapper/main/screenshots/detectioncov.PNG)

</details>

<details>
<summary><b>Industrial Assessment Reporting</b></summary>

![Assessment Reporting](https://raw.githubusercontent.com/pwnren/ics-threat-mapper/main/screenshots/demo.PNG)

</details>

<details>
<summary><b>MITRE ATT&CK for ICS Threat Matrix</b></summary>

![ICS Threat Matrix](https://raw.githubusercontent.com/pwnren/ics-threat-mapper/main/screenshots/icsmatrix.PNG)

</details>

## Resources & Test Datasets

The optional [Resource Downloader](https://github.com/pwnren/ics-threat-mapper/blob/main/tools/Download-ICS-Threat-Mapper-Resources.ps1) provides access to synthetic industrial projects, sample configurations, public reference documents, and threat intelligence datasets.

Review downloaded files, licensing, and compatibility before use. Not all resources are supported by v3.1. Windows execution validation of the downloader remains pending.

External intelligence sources:

- [MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/)
- [MITRE ATT&CK STIX](https://github.com/mitre-attack/attack-stix-data)
- [MITRE D3FEND](https://d3fend.mitre.org/)
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS](https://www.first.org/epss/)
- [NIST NVD](https://nvd.nist.gov/)

## Security & Limitations

- Use only on a trusted workstation or isolated virtual machine.
- Do not expose the application as a shared or remote service.
- Local databases and plaintext exports are unencrypted.
- Use synthetic or appropriately sanitized assessment data.
- Assessment results do not establish compliance, live network reachability, or the absence of vulnerabilities.

## Community Feedback

Feedback and contributions from OT/ICS cybersecurity professionals, industrial network engineers, automation specialists, and security researchers are encouraged.

- [Report a Bug](https://github.com/pwnren/ics-threat-mapper/issues/new)
- [Request a Feature](https://github.com/pwnren/ics-threat-mapper/issues/new)
- [View Existing Issues](https://github.com/pwnren/ics-threat-mapper/issues)

Do not disclose sensitive infrastructure information, credentials, or exploitable vulnerabilities in public issues.

## License & Attribution

Application code is licensed under the [MIT License](LICENSE).

This project uses MITRE ATT&CK® for ICS for industrial cybersecurity threat mapping and analysis.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation.

This independent project is not affiliated with, sponsored by, or endorsed by MITRE.

MITRE materials remain subject to the [MITRE License](LICENSE-MITRE.txt) and applicable disclaimers. Retain required notices with redistributed data.

Additional information:

- [Third-Party Notices](THIRD-PARTY-NOTICES.md)
- [MITRE Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)
- [Software Bill of Materials](SBOM.cdx.json)
- [SHA-256 Checksums](SHA256SUMS.txt)

The SBOM and checksums describe the original packaged release.

---

**Built for offline, evidence driven industrial cybersecurity assessments.**
