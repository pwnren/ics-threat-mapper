# Pre-change audit — v3.0 Preview Updated
Inspected Python modules, embedded catalog, main HTML/JS, workspace JS, launchers, licenses, README and existing tests before implementation. “Confirmed” means a missing feature or gap, not necessarily an exploitable vulnerability; “Already done” can include an explicitly described limitation. No source changes preceded this audit.

| # | Baseline status | Evidence / gap |
|---|---|---|
|1|Confirmed|127.0.0.1, exact Host and custom token already present; Origin absent.|
|2|Confirmed|Inline combined script; escaped templates mostly, but no CSP and imported IDs interpolated into URL. Reports escape via esc; SVG requires separate inspection.|
|3|Not applicable / partial|Custom rules literal only, not regex. Built-in regex and text limits exist; no line limit or worker.|
|4|Confirmed|Body cap and parameterized SQL present; no socket timeout, returns arbitrary exception messages.|
|5|Not applicable / partial|HTTP uses fixed file names, in-memory imports/exports; no ZIP imports; gzip cap exists. CLI accepts explicit paths; local DB/cache symlink handling missing.|
|6|Already done|csvCell protects formula prefixes and whitespace; XLSX uses inline strings, XML escaping, control and UTF-16 length handling; fixed worksheet names. Needs additional tests.|
|7|Already done / partial|scrypt, random salt/nonce, constant version AAD, AES-GCM; format rejection has distinct error.|
|8|Confirmed|HTTPS fixed URL and caps, SQLite transactional feed swap and SHA-256 displayed; redirects not constrained; no explicit total deadline.|
|9|Confirmed|Random port default; no permission hardening/shared-host warning.|
|10|Confirmed|Launchers quote paths and avoid policy bypass; no checksums/SBOM.|
|11|Confirmed|Connection per operation and timeout; missing WAL/FK/integrity check/DB backup. Project duplication is logical copy.|
|12|Confirmed|No user_version or migration backup.|
|13|Confirmed|Feed swap transactional; materializes all rows, not streaming. Project save transactional; browser imports stage arrays.|
|14|Confirmed|parse_events retains source timestamps, no timezone/year normalization or encoding fallback.|
|15|Confirmed|ipaddress in assess only; asset import no normalization, MAC/hostname raw.|
|16|Confirmed|3.9 documented; no offline install guidance.|
|17|Already done|project_save BEGIN IMMEDIATE + revision comparison; existing test.|
|18|Confirmed|Simple negation/maintenance cues; no evidence category or robust context.|
|19|Confirmed|parse_events extracts fields but mapper uses text; no structured mapping engine.|
|20|Confirmed|Custom rules literal phrase, technique and notes only.|
|21|Confirmed|Scores by signal, no independence threshold/confidence classification.|
|22|Already done / partial|assess compares observed allowed flows with zone policy; no event-to-flow correlation.|
|23|Confirmed|No rule-specific review statistics.|
|24|Confirmed|Three basic mapper tests; no labeled corpus, spans or score breakdown.|
|25|Confirmed|Catalog counts match stated 104, includes T1701; version empty. Verify against official source before claiming version.|
|26|Confirmed|Children and legacy T0855 crosswalk only; no full migration or heatmap rollup.|
|27|Confirmed|Active filtering implemented, old IDs discarded except revocation map; no history.|
|28|Confirmed|Detection strategies and analytics import/browse; no implementation tracking.|
|29|Confirmed|D3FEND node import/browse only.|
|30|Confirmed|Separate Enterprise mapping and export, no chain links or pinned schema tests.|
|31|Confirmed|Keyword candidate disclaimer present; asset field says affected, no CSAF.|
|32|Confirmed|assess flags missing zone/level, unknown endpoints; no combined lint screen, duplicate IP or owner/policy checks.|
|33|Confirmed|No SL-T/SL-A fields.|
|34|Confirmed|Basic config regex checks, no rule semantics.|
|35|Confirmed|Name-based references and duplicate-name skipping; no site-aware identity.|
|36|Confirmed|Project comparison exists, no point-in-time snapshots.|
|37|Confirmed|Direct business-to-control check and recorded paths; no multihop bypass, dual homing, crown jewels.|
|38|Confirmed|Fixed weighted risk model exists; no adjustable inputs/KEV/EPSS.|
|39|Confirmed|Generic CSV and JSON events, no discovery import modules.|
|40|Confirmed|Basic SNMP RW, Telnet, HTTP, trunk checks; no baseline drift or full AAA checks.|
|41|Confirmed|Lifecycle, safety and backup fields only; no process relationships.|
|42|Confirmed|Synthetic demo only.|
|43|Confirmed|No rule export.|
|44|Confirmed|CSV/JSON/Navigator/HTML/SVG/PNG exports; no SBOM/VEX import, STIX or Mermaid export.|
|45|Confirmed|Intelligence index exists; JSON project storage and client global search; diagram positions on asset.|
|46|Confirmed|Diagram draggable by level; no large-network filters or LOD.|
|47|Confirmed|Dashboard, workflow text and confirmations present; no complete guided/review UX.|
|48|Confirmed|Candidate text in mapper, not consistent unvalidated label.|
|49|Confirmed|Legacy mapper CLI only, public-safe demo; no read-only, signed packs or merge.|
|50|Confirmed|Some dataset metadata exists but report provenance incomplete.|
|51|Confirmed|No audit trail.|
|52|Confirmed|Summary-only HTML and limitations present; no general redaction or complete provenance.|
|53|Confirmed|MITRE license retained, independent disclaimer; other feed attribution and SBOM incomplete.|
