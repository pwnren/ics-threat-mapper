
# ICS Threat Mapper v3.1

**Open-Source OT/ICS Cybersecurity Assessment & Engineering Intelligence Platform**

![Status](https://img.shields.io/badge/Status-Experimental%20Alpha-orange)
![Development](https://img.shields.io/badge/Development-Active-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![Architecture](https://img.shields.io/badge/Architecture-Offline%20First-lightgrey)

> [!WARNING]
> **Experimental - Work in Progress**
>
> ICS Threat Mapper is an independent, open source OT/ICS cybersecurity research and development project.
>
> This release is intended for research, education, demonstration, laboratory testing, evaluation, and community feedback.
>
> Features may be incomplete, experimental, or subject to change. All assessment results require independent validation by a qualified practitioner.
>

## Overview

ICS Threat Mapper is an offline first cybersecurity assessment utility designed for operational technology (OT), industrial control systems (ICS), and critical infrastructure environments.

The platform combines industrial network architecture assessments, Purdue Model visualization, segmentation analysis, configuration security checks, vulnerability intelligence, evidence-based MITRE ATT&CK® for ICS mapping, detection coverage, and remediation planning within a local assessment workspace.

Designed to complement existing enterprise OT cybersecurity solutions without requiring continuous monitoring, active scanning, mandatory cloud services, or commercial subscriptions.

All assessments are passive and analyst driven.

Not affiliated with or endorsed by MITRE. Intended for use on a trusted local workstation, not as a shared service or production monitoring application.

![Project Overview](screenshots/dashboard.PNG)

## Development Status

| Component | Status |
|---|---|
| Public version | v3.1 — Experimental Alpha |
| Next major version | Under active development |
| Production readiness | Not production-ready |
| Community feedback | Welcome |
| Architecture | Offline-first |
| Assessment methodology | Passive and analyst-driven |

The public repository represents an early functional implementation of the project. Future releases are being developed and evaluated before public distribution.

## Quick Start

1. Extract the ZIP and keep all files together.
2. Install Python 3.11+ (no pip packages needed for core use).
3. Windows: double-click `Launch-ICS-Threat-Mapper.bat` or run the `.ps1`, subject to your organization's policy.
4. Any OS: run `python3 ics_mapper.py`.
5. Your browser opens a local loopback address. Keep the terminal open; Ctrl+C stops the application.

Optional encrypted backups:

```bash
python -m pip install cryptography
```

**Air-gapped environments:** Prepare a trusted Python installation and any required dependencies offline. Verify software publishers and SHA-256 hashes before transferring files.


## Optional Resources & Test Datasets

[View the resource downloader](tools/Download-ICS-Threat-Mapper-Resources.ps1) or use the **Download raw file** control on that page. Save the script locally and review it before running it. Windows PowerShell 5.1 or PowerShell 7 is required.

The downloader collects public fictional facility projects (steel mill, water treatment, electric substation), asset and event CSVs, Cisco and Arista configuration examples, Rockwell L5X controller/component exports, MITRE ATT&CK STIX bundles, CISA KEV/CSAF data, CVE records and NIST SP 800-82 Rev. 3. It records source URLs, file sizes, SHA-256 hashes and download status, and writes an import guide.

From the directory containing the downloaded script:

```powershell
# Basic public samples and reference datasets
.\Download-ICS-Threat-Mapper-Resources.ps1

# Optional larger collections and full CVE baseline
.\Download-ICS-Threat-Mapper-Resources.ps1 -IncludeCollections -IncludeCveBaseline

# Optional local models for later application versions
.\Download-ICS-Threat-Mapper-Resources.ps1 -IncludeCveBaseline -Models Standard

# Comprehensive optional resources
.\Download-ICS-Threat-Mapper-Resources.ps1 -IncludeCollections -IncludeCveBaseline -Models Advanced
```

Default destination: `$HOME\Downloads\ICS-Threat-Mapper-Resources`. Use `-Destination` to choose another directory, `-ApplicationPath` to copy selected samples from an existing local checkout, and `-Overwrite` to replace previously downloaded files. Existing valid-looking files are skipped by default; a failed item is recorded in `download-manifest.csv`. See `IMPORT-GUIDE.txt` for the import paths.

| Resource profile | Approximate free-space allowance |
|---|---:|
| Basic public resources | 1 GB |
| Full CVE baseline and standard local models | 15–25 GB |
| Full collections and advanced local models | 50+ GB |

These are planning allowances, not measured download sizes. Model pulls are optional, require an installed and running local [Ollama](https://ollama.com/download) service, and store files in its model directory rather than the download folder. They are not required for public v3.1.

**Version compatibility:** Public v3.1 supports demo project JSON, asset CSV, log CSV, limited network configuration checks and supported threat intelligence imports. Native L5X engineering analysis, dedicated offline CVE mirror ingestion, document indexing and local model workflows are intended for later releases. Not every downloaded file is directly importable in v3.1. Check format and size limits before importing.

**Safe use:** Download on a trusted internet-connected staging workstation, inspect files and licensing, and then transfer approved resources to an isolated offline lab. Do not execute sample PLC logic, deploy network configurations, run downloaded repository scripts or connect to production devices. Sanitize public configuration samples. The downloader does not install software, extract archives, execute sample content or import files automatically. Source branches may change; local hashes and basic format checks do not authenticate publishers. Retain third-party licenses and notices, including MITRE terms. Review the manifest and all failures before use.

The downloader is an optional repository utility; Windows execution validation is pending. The existing release checksum and SBOM files describe the original packaged release and are not regenerated by this documentation-only utility addition.

## Workflow

1. Paste or import text, or load the synthetic example, and map evidence.
2. Review each mapping, confirm or reject it, and add notes.
3. Export CSV, a Navigator layer (rejected entries omitted), or a reloadable review JSON.

For a quick demonstration, go to **Assessment workspace**, select a fictional facility, and click **Load Demo Project**.

Save it under a name to create the local SQLite database. Save explicitly before switching projects or exiting.

### Threat Mapping & Analyst Review

![Threat Mapping and Review](screenshots/review.PNG)

## Current Features

- **Assessment:** Asset inventory, Purdue placement, topology, flows, zone policies, passive segmentation and limited configuration checks (Cisco/Arista/Palo Alto set format), detection coverage, control assessment, findings, risk calculator, and remediation tracker.
- **Evidence:** CSV, JSON-lines, and plain-text imports, evidence register with SHA-256, and literal custom mapping rules.
- **Threat Intelligence:** Separate Enterprise and ICS STIX libraries, D3FEND browser, and KEV/EPSS/NVD/CSAF imports.
- **Reporting:** 18-sheet Excel, printable HTML (use Print to PDF), JSON backup and restore, project comparison, and optional AES-256-GCM encrypted backups (12+ character passphrase, not recoverable).

All assessment inputs are passive. No active scans or device commands are performed.

Mappings, topology, and flows are analyst-declared records, not automated discovery or proof of network reachability.

### Industrial Network Diagram

![Industrial Network Diagram](screenshots/network%20diagram.PNG)

<details>
<summary><b>Purdue Model</b></summary>

![Purdue Model](screenshots/purdue.PNG)

</details>

<details>
<summary><b>Detection Coverage</b></summary>

![Detection Coverage](screenshots/detectioncov.PNG)

</details>

<details>
<summary><b>Industrial Assessment Reporting</b></summary>

![Assessment Reporting](screenshots/demo.PNG)

</details>

## Knowledge Base

The embedded ICS catalog (78 techniques, 26 sub-techniques, 12 tactics) covers titles, IDs, and tactics only.

For full descriptions, use **Refresh STIX data** or import an official bundle.

Under **Assessment workspace → Reports & knowledge → Knowledge base updates**, import or download:

- [MITRE ATT&CK STIX](https://github.com/mitre-attack/attack-stix-data)
- [D3FEND JSON-LD](https://d3fend.mitre.org/resources/ontology/) (not inferred mapping CSV)
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS](https://www.first.org/epss/data)
- [NVD API](https://nvd.nist.gov/developers/vulnerabilities)

Imports are capped at 80 MB and are structurally checked, not cryptographically verified. Verify sources and licenses independently.

Enterprise and D3FEND data are empty until imported.

<details>
<summary><b>ICS Threat Matrix</b></summary>

![ICS Threat Matrix](screenshots/icsmatrix.PNG)

</details>

## Security Notes

- The server binds to a random loopback port but is **not multi-user authenticated**. Other local processes or users may be able to obtain the session token.
- Use only on a dedicated, trusted workstation or isolated VM, never on shared jump hosts, terminal servers, or reverse-proxied listeners.
- Projects, databases, migration backups, and plaintext exports are **unencrypted**. Keep them in an access-controlled, account-private folder and never publish them.
- Feed downloads allow only approved HTTPS hosts and ignore system proxy settings. Use local imports behind a proxy.
- Use synthetic or appropriately sanitized data during testing.
- Never submit confidential industrial configurations, credentials, proprietary engineering files, or sensitive infrastructure information to public GitHub issues.

## Future Roadmap

The following capabilities represent planned or exploratory development and are not necessarily implemented in the current public release.

Development priorities, implementation details, and release timelines are subject to change.

### Local AI & Engineering Intelligence

- Optional local AI through Ollama and LM Studio
- Retrieval-augmented generation (RAG)
- Document indexing and vendor-specific knowledge bases
- Evidence-based configuration analysis
- Specialized analyst workflows
- Deterministic validation, source citations, and analyst approval

### Industrial Vendor & Protocol Intelligence

- Rockwell Automation
- Allen-Bradley and FactoryTalk
- Siemens
- Schneider Electric
- Honeywell
- GE Vernova
- ABB
- Additional industrial vendors

Expanded protocol coverage:

- EtherNet/IP and CIP
- Modbus
- OPC UA
- DNP3
- PROFINET
- Siemens S7
- BACnet
- EtherCAT
- IEC 61850

Additional development objectives:

- Vendor-specific hardening assessments
- Industrial asset templates
- Engineering configuration analysis
- Hardware, firmware, and protocol vulnerability correlation

### Vulnerability & Threat Intelligence

- Offline CVE database and optional online verification
- Expanded KEV, EPSS, CSAF, and vendor advisory integration
- Product and firmware vulnerability matching
- Enhanced MITRE ATT&CK for ICS and D3FEND correlation
- Evidence provenance and source validation

### API & MCP Integrations

- Optional REST API
- Model Context Protocol (MCP) support
- Public intelligence and authorized enterprise integrations
- Restricted, read-only access with evidence provenance

### Security Assessment & Data Protection

- Expanded multi-vendor configuration and segmentation analysis
- Evaluation of offline network reachability analysis integrations
- Enhanced detection coverage and remediation reporting
- Multi-site assessment management
- Improved data protection
- Signed knowledge packs
- Enhanced audit logging

## Design Principles

- Offline-first architecture
- Passive assessment methodology
- Analyst-controlled decision-making
- Evidence-based findings
- Deterministic validation where practical
- Transparent limitations
- Data privacy and local ownership
- No mandatory cloud services
- No active interaction with industrial control devices during assessments

## Community Feedback & Contributions

Community feedback is encouraged, particularly from professionals working in:

- OT/ICS cybersecurity
- Industrial networking
- Process control and automation
- Critical infrastructure protection
- Security engineering
- Threat intelligence
- Industrial incident response

Feedback is especially welcome regarding:

- Industrial vendor and protocol coverage
- Configuration parsing and assessment accuracy
- Threat-mapping accuracy
- Industrial network segmentation
- Security architecture
- Software vulnerabilities
- Usability and reporting
- Synthetic test datasets

Please use GitHub Issues for general feedback, feature requests, and non-sensitive bug reports.

[Submit feedback or request a feature](https://github.com/pwnren/ics-threat-mapper/issues)

Do not disclose sensitive infrastructure information or exploitable software vulnerabilities in public issues.

## Limitations

This project is an analyst review aid. It is not a compliance certification, production monitoring platform, or validation of live industrial systems.

Automated mappings and assessment findings require independent validation.

Capabilities not fully implemented in the current public release include:

- Comprehensive multi-vendor configuration parsing
- Advanced event correlation
- CPE and version applicability matching
- Native PDF generation
- Complete audit trails
- Database encryption
- Automated IEC 62443 and NIST assessments

Syslog timestamps without a year or timezone require explicit inputs. Do not use unverified timestamps for incident chronology.

The absence of a finding does not establish that a system is secure.

## Attribution & Disclaimer

This project uses MITRE ATT&CK® for ICS for industrial cybersecurity threat mapping and analysis.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation.

This independent project is not affiliated with, sponsored by, or endorsed by The MITRE Corporation.

Application code is under the [MIT License](LICENSE).

MITRE material is excluded from that license and remains subject to [MITRE's license and disclaimers](LICENSE-MITRE.txt).

See [Third-Party Notices](THIRD-PARTY-NOTICES.md).

Retain the MITRE notice and license with any copies of MITRE data, including exports.

See `SBOM.cdx.json` and `SHA256SUMS.txt` for the source inventory and file hashes.

### References

- [ATT&CK for ICS Matrix](https://attack.mitre.org/matrices/ics/)
- [MITRE Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)
- [MITRE STIX Data License](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt)
- [Navigator Layer Format](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md)
