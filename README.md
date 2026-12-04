# ICS Threat Mapper v3.1

**Open-Source OT/ICS Cybersecurity Assessment & Engineering Intelligence Platform**

ICS Threat Mapper is an offline first cybersecurity
assessment utility designed for operational technology (OT),
industrial control systems (ICS), and critical infrastructure
environments.

The platform combines industrial network architecture assessments,
Purdue Model visualization, segmentation analysis, configuration
security checks, vulnerability intelligence, evidence based MITRE
ATT&CK® for ICS mapping, detection coverage, and remediation planning
within a local assessment workspace.

Designed to complement existing enterprise OT cybersecurity
solutions without requiring continuous monitoring, active scanning,
mandatory cloud services, or commercial subscriptions.

All assessments are passive and analyst driven.

Not affiliated with or endorsed by MITRE. Intended for use on a
trusted local workstation, not as a shared service or production
monitoring application.

![Project Overview](screenshots/dashboard.PNG)

## Quick start

1. Extract the ZIP and keep all files together.
2. Install Python 3.11+ (no pip packages needed for core use).
3. Windows: double click `Launch-ICS-Threat-Mapper.bat` (or run the `.ps1`, subject to your org's policy). Any OS: `python3 ics_mapper.py`.
4. Your browser opens a local loopback address. Keep the terminal open; Ctrl+C stops the app.

Optional encrypted backups: `python -m pip install cryptography`.

**Air gapped** Use the official Python embeddable ZIP (verify publisher and SHA-256), and install `cryptography` from pre downloaded wheels into a normal offline Python install if you need encryption.

## Workflow

1. Paste or import text (or load the synthetic example) and map evidence.
2. Review each mapping: confirm or reject it, and add notes.
3. Export CSV, a Navigator layer (rejected entries omitted), or a reloadable review JSON.

For a quick demo, go to **Assessment workspace**, pick a fictional facility, and click **Load Demo Project**. Save it under a name to create the local SQLite database. Save explicitly before switching projects or exiting.

### Threat Mapping & Analyst Review

![Threat Mapping and Review](screenshots/review.PNG)

## Features

- **Assessment:** asset inventory, Purdue placement, topology, flows, zone policies, passive segmentation and limited config checks (Cisco/Arista/Palo Alto set format), detection coverage, control assessment, findings, risk calculator, remediation tracker.
- **Evidence:** CSV/JSON-lines/plain text import, evidence register with SHA-256, literal custom mapping rules.
- **Threat intel:** separate Enterprise and ICS STIX libraries, D3FEND browser, KEV/EPSS/NVD/CSAF imports.
- **Reporting:** 18-sheet Excel, printable HTML (use Print to PDF), JSON backup/restore, project comparison, optional AES-256-GCM encrypted backups (12+ character passphrase, not recoverable).

All input is passive: no active scans or device commands. Mappings, topology and flows are analyst-declared records, not discovery or proof of reachability.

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

## Knowledge base

The embedded ICS catalog (78 techniques, 26 sub-techniques, 12 tactics) covers titles, IDs and tactics only. For full descriptions, use **Refresh STIX data** or import an official bundle. Under **Assessment workspace → Reports & knowledge → Knowledge base updates**, import or download:

- [MITRE ATT&CK STIX](https://github.com/mitre-attack/attack-stix-data)
- [D3FEND JSON-LD](https://d3fend.mitre.org/resources/ontology/) (not inferred mapping CSV)
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS](https://www.first.org/epss/data)
- [NVD API](https://nvd.nist.gov/developers/vulnerabilities)

Imports are capped at 80 MB and are structurally checked, not cryptographically verified. Verify sources and licenses yourself. Enterprise and D3FEND data are empty until imported.

<details>
<summary><b>ICS Threat Matrix</b></summary>

![ICS Threat Matrix](screenshots/icsmatrix.PNG)

## Security notes

- The server binds to a random loopback port, but it is **not multi user authenticated**. Any local process or user could obtain the session token.
- Use only on a dedicated trusted workstation or isolated VM, never on shared jump hosts, terminal servers, or reverse proxied listeners.
- Projects, databases, migration backups and plaintext exports are **unencrypted**. Keep them in an access-controlled, account-private folder and never publish them.
- Feed downloads allow only approved HTTPS hosts and ignore system proxy settings (use local import behind a proxy).

## Future Roadmap

Future development will focus on expanding vendor specific intelligence, industrial protocol coverage, and evidence based threat mapping.

### Local AI & Engineering Intelligence
- Optional local AI through Ollama and LM Studio
- RAG, document indexing, and vendor-specific knowledge bases
- Evidence-based configuration analysis and specialized analyst roles
- Deterministic validation, source citations, and analyst approval

### Industrial Vendor & Protocol Intelligence
- Rockwell Automation, Allen-Bradley, FactoryTalk, Siemens,
  Schneider Electric, Honeywell, GE Vernova, ABB, and others
- Expanded EtherNet/IP, CIP, Modbus, OPC UA, DNP3, PROFINET,
  S7, BACnet, EtherCAT, and IEC 61850 coverage
- Vendor-specific hardening assessments and asset templates
- Hardware, firmware, and protocol vulnerability correlation

### Vulnerability & Threat Intelligence
- Offline CVE database and optional live verification
- Expanded KEV, EPSS, CSAF, and vendor advisory integration
- Product and firmware vulnerability matching
- Enhanced MITRE ATT&CK for ICS and D3FEND correlation

### API & MCP Integrations
- Optional REST API and Model Context Protocol (MCP) support
- Public intelligence and authorized enterprise integrations
- Restricted, read only access with evidence provenance

### Security Assessment & Data Protection
- Expanded multi vendor configuration and segmentation analysis
- Offline network reachability modeling
- Enhanced detection coverage and remediation reporting
- Multi site assessment management
- Improved data protection, signed knowledge packs, and audit logging

## Limitations

This is an analyst review aid. It is not a compliance certification and does not validate live systems. Automated mappings require independent validation. Not implemented: full vendor parsing, advanced event correlation, CPE/version applicability matching, native PDF, complete audit trails, database encryption, and automated IEC 62443/NIST assessment. Syslog timestamps without year or timezone need explicit inputs, so don't use unverified timestamps for incident chronology.

## Attribution & disclaimer

This project uses MITRE ATT&CK® for ICS for industrial cybersecurity threat mapping and analysis.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. This independent project is not affiliated with, sponsored by, or endorsed by The MITRE Corporation.

Application code is under the [MIT License](LICENSE). MITRE material is excluded from that license and remains subject to [MITRE's license and disclaimers](LICENSE-MITRE.txt). See [third-party notices](THIRD-PARTY-NOTICES.md). Retain the MITRE notice and license with any copies of MITRE data, including exports.

See `SBOM.cdx.json` and `SHA256SUMS.txt` for the source inventory and file hashes.

### References

- [ATT&CK for ICS matrix](https://attack.mitre.org/matrices/ics/)
- [MITRE Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)
- [MITRE STIX data license](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt)
- [Navigator layer format](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md)
