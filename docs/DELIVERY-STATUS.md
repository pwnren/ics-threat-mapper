# v3.1 — delivery checklist

This delivery implements a substantial first hardening/assessment increment. It does **not** satisfy all 53 requested requirements. Status: **Done** = implemented at the described scope, **Existing** = already in baseline, **Partial** = some work completed but requirement not met in full, **Open** = future work, **N/A** = input mechanism does not exist. See BASELINE-AUDIT.md for the pre-edit audit. Tests are synthetic; this is not a production security certification.

| # | Status | Delivered / outstanding |
|---|---|---|
|1|Done|Loopback, exact Host/Origin, header token, no query token/CORS. HTTP tests.|
|2|Partial|External scripts, CSP, escaped status/URL; existing escaped templates and DOM SVG retained. Full taint audit and browser XSS/export verification remain. Inline CSS permitted, not inline JS.|
|3|Partial|Literal-only rules, line and text limits, save checks, killable HTTP report-level subprocess. No user regex, so nested-regex validation N/A; individual match deadlines not implemented.|
|4|Partial|Request body/framing caps, socket timeout, generic unexpected errors, parameterized SQL. No total request deadline/concurrency limiter.|
|5|Partial|HTTP paths allowlisted, symlink checks for DB/cache/sidecars, atomic CLI export; CLI paths operator-selected and browser downloads use OS paths. No archive imports; gzip cap. No complete OS race-resistant path sandbox.|
|6|Existing / tested|CSV prefixes, XLSX inline strings and control/length protection, static sheet names; added XML/long-cell tests.|
|7|Existing / tightened|scrypt, random salt and nonce, constant version AAD, uniform decryption error including invalid format. No new backup format.|
|8|Partial|HTTPS/TLS redirect allowlist, caps, transactional swaps, displayed hashes. Live network test blocked; whole-feed JSON still materialized.|
|9|Partial|Private POSIX DB/cache modes, default random port, shared-host risk documented. Windows ACLs/browser download permissions remain operator responsibility.|
|10|Done / scoped|Existing quoted launchers without bypass; updated Python requirement; SBOM and hashes for distributed files. No signed release or full installed-environment SBOM.|
|11|Partial|WAL/FK/busy timeout/initial integrity checks and Connection.backup for migration. Logical project duplication/JSON backup retained; full live SQLite backup UI not added.|
|12|Done|user_version=1 and pre-migration DB backup; old project test.|
|13|Partial|Feed replacement transaction, batch inserts, staged browser asset imports. Large feed input not fully streamed.|
|14|Partial|Year/timezone syslog normalization, UTC and original message/fields; text-file BOM/UTF-16/CP1252 fallback. No byte-exact raw line for structured CSV/JSON or all formats.|
|15|Partial|IPv4/IPv6 asset normalization, MAC/hostname normalization, lint. Other fields and all parsers not fully normalized.|
|16|Done|Python 3.11+ guard and air-gapped setup guidance.|
|17|Existing / tested|Optimistic revision checks.|
|18|Partial|Mentioned/observed/inferred, reporting cues and score reduction. Heuristic, not semantic/context-complete.|
|19|Open|Existing normalized log fields only; no dedicated structured-first mapping for all named formats.|
|20|Partial|Literal required/optional/exclude/proximity/protocol/suppression; protocol-scoped Modbus writes require logged write FC. Built-in unstructured rules retain heuristic behavior.|
|21|Partial|No automatic High; overlapping signals not independent. No verified cross-source signal engine.|
|22|Existing / partial|Declared observed flows compared to policies; no event-to-flow correlation.|
|23|Partial|Rule IDs and custom suppression; no per-rule precision review statistics or noisy-rule dashboard.|
|24|Partial|15 synthetic labeled cases, precision/recall printed in tests/CI, spans and score breakdown. Not independently labeled real-world corpus.|
|25|Done / scoped|v20-series 12/78/26 title snapshot labeled in UI/exports; exact patch not pinned; official STIX import retained.|
|26|Partial|Historical IDs retained, T0807/T0853 suggested review of T1701; child coverage validated counts. No complete automatic custom-rule/project migration.|
|27|Partial|Active filters retained; historical mappings preserved in review. Imported dataset history not retained across replacements.|
|28|Partial|Existing strategy/analytic import, new coverage tracking fields; no automatic coverage linking from full STIX relationships.|
|29|Open|Existing ontology browser/manual control records only; no automated D3FEND suggestions.|
|30|Partial|Local Navigator 4.5 import/export subset and tests. No official Navigator end-to-end, pinned full JSON schema or Enterprise→ICS chain engine.|
|31|Partial|Candidate wording, CSAF local import with product tree/status, CVE joins. Single advisory snapshot, no full CSAF schema or firmware matching.|
|32|Done|Lint page with required checks and findings integration.|
|33|Done / scoped|Analyst-entered zone/conduit SL-T/SL-A and gap/evidence view; no formal IEC certification.|
|34|Partial|Cisco exact duplicate, broad permit, narrow terminal-rule shadow candidate; Palo Alto explicit any allow/logging. No full ACL/NAT/object semantics, unused/hit counts or automatic zone comparison.|
|35|Partial|Site/cell/VRF/IP duplicate checks and retention, display names unique for existing flow references. No normalized relational identity key migration.|
|36|Done / scoped|Saved revision snapshots, diff counts by register; modifications count as remove/add. No field-level snapshot UI.|
|37|Partial|Recorded graph bypass, control-to-enterprise, crown-jewel and multi-zone host indicators. No actual route/firewall reachability, interface-based identity or exhaustive analysis.|
|38|Done / scoped|Adjustable model, inputs, KEV/EPSS unknown handling, safety flag; no standard risk claim.|
|39|Open|Existing log import only; no discovery-specific parsers/PCAP summary.|
|40|Partial|Existing limited configuration checks, added baseline drift and ACL checks; full AAA/SNMP/trunk semantics open.|
|41|Open|Existing lifecycle/safety/backup fields; no process/consequence modeling or maintenance/SIS module.|
|42|Open|Synthetic demo only; no public-incident scenario packs.|
|43|Open|No generated detection-rule exports.|
|44|Open|Existing exports retained; new SBOM is distribution metadata, not SBOM/VEX importer. No STIX/draw.io/Mermaid/interactive HTML exporter.|
|45|Partial|Snapshot/audit DB indexes added; project JSON storage and diagram positions unchanged; no FTS5.|
|46|Open|Existing diagram functionality retained; no LOD/filter scalability overhaul.|
|47|Open / existing|Existing demo, dashboard and workflow; new lint, no full guided workflow/review shortcuts/undo/accessibility overhaul.|
|48|Partial|Mapping UI, CSV/XLSX/Navigator annotations and candidate asset labels updated; not every export/path covered.|
|49|Open|Legacy CLI and synthetic demo retained; no new headless CLI modes, signed packs, read-only or merge.|
|50|Partial|Excel/printable HTML export-time provenance and mapping-time index/rule hashes; not complete on every export, analyst identity is self-entered.|
|51|Partial|Append-only app-level save/snapshot audit records; no comprehensive review history or tamper-proof hash chain.|
|52|Partial|Scope and provenance in Excel/HTML, existing counts-only HTML; no comprehensive redaction or report-wide deterministic scoring validation.|
|53|Partial|Existing MITRE license retained, source terms reviewed, source metadata/attribution, SBOM/no-warranty added. Imported datasets are not redistributed; user must retain their full applicable licenses. No legal certification.|

## Verification

- Run `python -m unittest discover -v`. Optional Playwright browser workflow and explicit live KEV test are disabled by default. The main suite covers old behavior and the new implemented areas, not every open requirement.
- Browser: attempted direct Chromium and sandbox bridge; both blocked by administrator policy before navigation. Browser E2E code is supplied for authorized local verification. SVG/PNG, native UI Navigator import, and browser feed refresh remain unverified end-to-end. The Navigator format subset round-trip passes at Python level; official Navigator was not tested.
- Live KEV: DNS failure in this environment; no live feed validation. Synthetic STIX, KEV, EPSS, NVD, CSAF and D3FEND imports tested locally.
- CI config included, not executed on GitHub. No actual commits were pushed to a remote repository. The optional Git bundle retains local, reviewable commits.
- No actual production data, live network probing or active control commands were used.
