# ICS Threat Mapper v3.1

Independent local defensive-security utility for evidence-to-technique mapping in industrial control systems. Not endorsed by MITRE.

## Run on Windows

1. Extract the ZIP into a folder. Keep all files together.
2. Install Python 3.11+ if needed. No pip packages are required for core operation. Optional encrypted backups require `python -m pip install cryptography`.
3. Double-click `Launch-ICS-Threat-Mapper.bat`, or right-click `Launch-ICS-Threat-Mapper.ps1` and choose Run with PowerShell (subject to your organization's policy).
4. The default browser opens a local loopback address. If it does not, copy the address printed in the terminal. Keep the terminal open while using the app; Ctrl+C stops it.

Linux/macOS/Windows terminal: `python3 ics_mapper.py` (or `python ics_mapper.py` on Windows).

## Assessment workspace

Select **Assessment workspace** in the top navigation, select one of the three fictional facilities, then click **Load Demo Project**. You can also import the individual JSON files from `samples/demo-projects/` with **Import project JSON**. Each demo has distinct project overview metrics, asset inventories, evidence sources, confirmed/candidate mappings, findings and remediation statuses; see [demo totals](samples/README.md#project-overview-totals). Save it under a name to create the local SQLite database. Projects preserve mapping reviews and workspace records, not unsaved mapper text. Use Evidence register to capture text deliberately. Projects are plaintext in `workspace.sqlite3` alongside the application; use an authorized, access-controlled folder and never publish this database. Save explicitly before switching projects or exiting. The revision check prevents overwriting a newer saved revision. Project JSON import creates a new unsaved project; HTML reporting includes notes and excerpts. Use the browser's Print to PDF feature for PDF output. Under **Reports / exports**, choose **Export Excel (.xlsx)** for a native workbook with 18 worksheets, including summary, technique mappings, Purdue levels, every project register, and MITRE license. Excel uses the current workspace (including unsaved changes); it omits captured raw evidence text but includes notes, log messages and excerpts. Long cells are truncated with a marker; full JSON preserves the text. No dependencies for Excel export. All user-entered cells are literal text, not formulas. Purdue level 3 is labeled Enterprise (site operations) as a local customization; examples are illustrative, not mandatory assignments.

Implemented preview modules: dashboard, asset inventory with VLAN/VRF/subnet, Purdue placement, declared topology edges, communication flows, zone policies, passive segmentation checks, limited Cisco/Arista/Palo Alto set-format configuration checks, protocol reference, CSV/JSON-lines/plain-text event import, evidence register with text SHA-256, detection coverage records and heatmap, defensive control assessment, vulnerability register, literal custom mapping rules, findings, custom risk calculator and remediation tracker. All input is passive; there are no active scans or device commands.

## v3.0 merged features (v2.2 + v2.4 + v2.5 + v2.7 + v3.0)

- **Network architecture:** expanded asset records, bulk CSV import/template, drag or arrow-key repositioning within Purdue level bands, SVG/PNG diagram exports, directional zone policy matrix and recorded-flow shortest paths. Diagram positions persist on project save. These are declared records, not network discovery or proof of reachability.
- **Threat intelligence:** separate Enterprise and ICS STIX library, tactic matrices, direct relationship browsing for groups, campaigns, software, assets, mitigations and detection strategies, and project references. Enterprise evidence mapping uses explicit IDs and exact multiword technique names only; candidates require independent review. Confirmed Enterprise references can be exported to a Navigator layer. Asset-to-technique associations are analyst-entered. The D3FEND JSON-LD ontology browser exposes source objects, not inferred or automated cross-framework relationships.
- **Vulnerability intelligence:** explicit KEV/EPSS feed downloads and offline KEV JSON, EPSS CSV or CSV.gz, and NVD API 2.0 JSON imports. Exact CVE enrichment joins local snapshots; KEV manufacturer/model keyword matches are suggestions, not version checks. A missing CVE means absent from the imported snapshot only. EPSS is probability, not severity. NVD imports replace the previous snapshot; paginated results are not a complete catalog. CVSS/firmware applicability and vendor advisories require review.
- **Reporting:** full 18-sheet Excel, printable HTML/PDF via browser, custom section selection, counts-only HTML, JSON backup/restore, project duplication, and project comparison. Unselected custom Excel sheets remain empty. Comparison treats modified records as removed plus added, not an improvement score. Summary-only mode does not anonymize the user-entered report title.
- **Data protection:** optional authenticated encrypted backup files using AES-256-GCM and scrypt, with a passphrase of at least 12 characters. Keep passphrases securely; lost passphrases cannot be recovered. Live databases, plaintext exports and imported datasets remain unencrypted. Global search excludes raw evidence text. No mandatory cloud, telemetry, or active device connectivity.

## Knowledge base setup

The embedded ICS titles/IDs/tactics catalog works immediately. In **Assessment workspace → Reports & knowledge → Knowledge base updates**, select a dataset and import a file or explicitly download supported public feeds. The knowledge library is separate from the original ICS mapper; use the original mapper's STIX refresh/import to enrich its descriptions. The new update center stores dataset metadata and hashes in `intelligence.sqlite3`; it is not a signed-data verification system. Public feeds are not bundled. Enterprise and ICS STIX imports must match the selected domain. Source links:

- [MITRE ATT&CK STIX](https://github.com/mitre-attack/attack-stix-data)
- [D3FEND JSON-LD ontology](https://d3fend.mitre.org/resources/ontology/) — import the JSON-LD file, not inferred mapping CSV. Review upstream license before redistributing.
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS](https://www.first.org/epss/data) — daily compressed CSV.
- [NVD API](https://nvd.nist.gov/developers/vulnerabilities) — local API 2.0 response JSON, not a complete feed unless all required records are present.

Local imports accept up to 80 MB (including expanded gzip content). Verify source authenticity and licenses yourself; imported datasets replace the selected prior dataset only after successful parsing. Enterprise and D3FEND are empty until imported. IEC 62443/NIST assessments remain manual reference-based records. Full vendor parsing, advanced event correlation, inferred D3FEND crosswalks, CPE/version applicability matching, native PDF generation, complete audit trails, database encryption and automated compliance assessment are not implemented. This is a single-user localhost preview, not a shared service or production-certified application.

## Upgrade from v2.1–v3.0 Preview

Close the old application, back up `workspace.sqlite3` and any `ics-attack.json` cache, then copy them into the extracted v3.1 folder. Existing saved projects and JSON backups are loaded with empty new registers. Do not publish either SQLite database or cached/private exports. Test with the synthetic project before importing any authorized operational data.

## Workflow

- Paste or import text, optionally load the synthetic example, and map evidence.
- Use the interactive matrix to inspect all tactics and select techniques or sub-techniques manually.
- Review, confirm or reject each mapping, adding supporting notes.
- Export CSV, a Navigator layer, or a reloadable review JSON. Navigator omits rejected entries. The saved review contains evidence and notes, not the original full input text.
- For full descriptions, platforms and linked mitigation/detection strategy data, click Refresh STIX data, or download the official ICS STIX bundle separately and import it. The app caches the file locally. The embedded snapshot has 78 parent techniques and 26 children across 12 tactics; it is a titles/IDs/tactics-only snapshot, not a full STIX bundle. Refresh requires Internet access and may be restricted by corporate policy. Imported datasets are structurally checked, not cryptographically authenticated.

## CLI retained

```sh
python ics_mapper.py sample.txt --layer out.json
python ics_mapper.py sample.txt --refresh --fuzzy --top 20
python ics_mapper.py --port 8765 --no-browser
```

The console's `--top` limits printed results only. All candidates above threshold are exported to Navigator. Fuzzy description matching is disabled by default and requires full STIX data.

## Method and limitations

Explicit IDs (6 points), OT rules (4), and multiword technique names (3) contribute once per signal category per technique; contextual negation/maintenance cues reduce these weights. Optional cosine similarity of TF-IDF vectors contributes up to 3 points. Scores are match strength, not probability, risk, detection coverage, or severity. Simple negation handling is imperfect and legitimate maintenance can match. Manual review is required. No packet scanning, device connectivity, external AI services, or execution of evidence occurs. The local server uses loopback and a per-session request token. Treat exports as sensitive; browser session mappings disappear on reload unless saved. The tool does not establish regulatory compliance or detection efficacy. The workspace uses explicit local project saves.

The offline snapshot only resolves the verified older ID T0855; full STIX imports use published revoked-by relationships. The application does not infer controls if MITRE data lacks them. Fuzzy matches are suggestions and may be noisy.

## Legal, attribution & disclaimer

This project uses MITRE ATT&CK® for ICS for industrial cybersecurity threat mapping and analysis.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation. This independent project is not affiliated with, sponsored by, or endorsed by The MITRE Corporation.

The application code is offered under the [MIT License](LICENSE). MITRE material is excluded from that license and remains subject to [MITRE's license and disclaimers](LICENSE-MITRE.txt). See [third-party notices](THIRD-PARTY-NOTICES.md). Retain the MITRE notice and license with copies of MITRE data, including redistributed exports, and verify the applicable upstream terms when refreshing data.

Automated mappings require independent analyst validation and do not guarantee threat detection or complete defensive coverage.

### References

- [MITRE ATT&CK for ICS matrix](https://attack.mitre.org/matrices/ics/)
- [ICS techniques](https://attack.mitre.org/techniques/ics/)
- [MITRE Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)
- [MITRE Legal & Branding](https://attack.mitre.org/resources/legal-and-branding/)
- [MITRE STIX data repository](https://github.com/mitre-attack/attack-stix-data)
- [Official STIX license](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt)
- [Navigator layer format](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md)

## Validation and delivery status

See [pre-change audit](docs/BASELINE-AUDIT.md) and [delivery checklist](docs/DELIVERY-STATUS.md) for all 53 requested items. This is a partial implementation, not a complete P0/P1/P2 certification. Run `python -m unittest discover -v` and `node --check app.js` / `node --check workspace.js`. The optional browser and public-feed tests are disabled by default. Direct browser navigation was blocked by the build environment (ERR_BLOCKED_BY_ADMINISTRATOR); the live KEV fetch failed DNS resolution. Local HTTP and deterministic fixtures passed. The source contains optional browser tests for the demo, project save, lint, hostile SVG text, SVG/PNG downloads, this application's Navigator import/export, and a fixture-backed feed refresh. Run them on an approved test workstation with Playwright and Chromium installed:

```powershell
python -m pip install playwright
python -m playwright install chromium
$env:ICS_BROWSER_TEST='1'
python -m unittest test_browser.BrowserTests -v
$env:ICS_TEST_LIVE='1'
python -m unittest test_browser.LiveFeed -v
```

The live test contacts only the public KEV source; it does not upload project data. The actual MITRE Navigator application has not been exercised. The local import validates a subset of the 4.5 layer format and treats annotations as unvalidated candidates. No production data were used. The 15-case synthetic regression corpus is deliberately small; its precision/recall is not a field accuracy claim. CI configuration is included but not executed on GitHub here.

## Hardened local operation (3.1)

- Use Python 3.11 or newer. For air-gapped Windows, download the official Python embeddable ZIP on an authorized connected workstation, verify the publisher and SHA-256, extract it in a local directory, and run `python.exe path\to\ics_mapper.py`. Core functionality needs no pip. Optional encryption can be installed into a normal offline Python installation using approved wheels (including dependencies) acquired with `python -m pip download --only-binary=:all: -d wheels cryptography` for the matching Python/architecture, then `python -m pip install --no-index --find-links wheels cryptography`. The embeddable distribution does not support normal pip installation.
- Server binds to random loopback port by default. Exact Host/Origin and session header are required for POST; no CORS. CSP disallows inline scripts, frames and objects; inline CSS is permitted for the existing UI. The browser receives the session token via a same-origin script, not a URL. The app is **not** multi-user authenticated: any other local process/user with access to the loopback server could obtain the token. Do not use on shared jump hosts, terminal servers, or exposed/reverse-proxied listeners. Run on a dedicated trusted workstation or isolated VM.
- New local DB/cache writes use private POSIX modes where supported, and existing files are tightened. On Windows, place the app in an account-private directory protected by NTFS ACLs (not a shared folder). Browser downloads use browser/OS permissions; protect or encrypt sensitive exports. CLI file paths are explicitly selected by the local operator, not by HTTP requests. No ZIP ingestion is supported; gzip feed expansion is capped.
- SQLite enables WAL, foreign keys and busy timeout, checks integrity on first connection per process, and makes a pre-migration SQLite backup before updating `user_version`. Back up both databases and the ICS cache with the app stopped before upgrading. Do not copy only a live WAL database. Migration backup files are unencrypted.
- Public feed refreshes allow only approved HTTPS hosts, including redirect checks, enforce certificate validation, cap compressed/expanded data, and preserve existing data on parse/import failure. SHA-256 is displayed for out-of-band comparison; a hash is not a signature. Direct downloads do not use system proxy settings; use local import where a proxy is required.
- Custom rules are literal phrases only, not regex. Text/line sizes are bounded; mapping via the HTTP server runs in a subprocess with a 15-second report-level kill deadline. This is not an individual per-regex timeout. The CLI retains its direct mapping behavior.
- Syslog timestamps without year or timezone require explicit inputs. Unqualified non-syslog timestamps may retain the source string with blank UTC. IANA timezone support depends on installed system data; a numeric UTC offset works without it. Original message/normalized fields are retained. Do not use unverified timestamps for incident chronology.

## New assessment and evidence modules

- Project lint; zone/conduit SL-T and SL-A register and gap review; site/cell identity fields and duplicate IP checks; point-in-time snapshots and local save/snapshot audit history; recorded allowed-flow paths avoiding the documented DMZ, control-to-enterprise paths and crown-jewel paths; adjustable KEV/EPSS prioritization; narrow ACL hygiene and sanitized baseline drift. All are analyst review tools, not routing simulations or formal IEC 62443 assessments.
- Evidence category, context cues, exact matched spans and score breakdown; custom literal rule metadata with proximity, suppression, and protocol constraints. Automated confidence is never High on the basis of a single report. Imported Navigator annotations are unvalidated. Legacy technique IDs remain visible as historical records when the current catalog lacks them. The embedded v20-series catalog is a title/tactic snapshot; its exact patch release is not pinned. ATT&CK's v20 release and 20.1 update are described at https://attack.mitre.org/resources/updates/ and https://attack.mitre.org/resources/changelog.
- Detection coverage can record a detection strategy, analytic and implementation stage. Child validation counts do not promote parent coverage. CSAF local JSON import supports one advisory snapshot at a time (no automated product applicability). NVD, KEV, EPSS, D3FEND and CSAF source notices are available in the update center.
- Excel and printable HTML reports include export-time provenance: tool/rule version, analyst (optional), canonical index hash, custom-rule hash, and available feed versions/hashes. Historical mappings can have different sources. Mapping-time index and rule fingerprints are retained for newly mapped reports. Per-register CSV, existing JSON backups and all other exports do not yet include complete provenance. Summary-only HTML omits record contents and analyst identity but not the entered title; it is not a complete anonymizer. Audit history is append-only through the app, not tamper-proof against local DB access.

See `SBOM.cdx.json` and `SHA256SUMS.txt` for the distributed source inventory and file hashes. The SBOM lists bundled code/data and the optional encryption dependency; it is not a full inventory of the user's Python environment. The app is provided as-is, is not a compliance certification, and does not validate live systems.

### Interface refinement

Asset inventory column headings stay on one line in a keyboard-focusable horizontally scrollable table. Purdue placement and the network diagram display only Levels 0–5 (including 3.5). Assets without an assigned level remain in the project and are flagged for assignment, but are not drawn in a separate Unknown band. Existing Excel reporting and coverage records are unchanged.
