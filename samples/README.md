# Synthetic examples

- Select one of three demo projects from Assessment workspace > Dashboard > Load Demo Project, or use Import project JSON with a file from `demo-projects/`.
- Paste `events.csv` into Timeline / log import > Import logs, choosing CSV.
- Paste `config-example.txt` into Segmentation / configuration, selecting Cisco IOS / IOS-XE.
- The example IP addresses are documentation ranges. All observations are fictional.

- `assets-example.csv`: synthetic asset inventory for CSV import. Documentation-only addresses.

## Importable demo projects

- `demo-projects/steel-mill.json`: steel mill, EtherNet/IP, controller change and IT/OT boundary review.
- `demo-projects/water-treatment.json`: water treatment, Modbus TCP, unexpected egress and telemetry review.
- `demo-projects/electric-substation.json`: electric substation, DNP3, remote access and controller restart review.

All observations, assets, analyst decisions and remediation tasks are fictional. Addresses are RFC 5737 documentation ranges, and vulnerability records are explicitly non-CVE placeholders. Select a demo or import its JSON, then save under a distinct name to persist it. No knowledge-feed refresh or network/device access is required.

### Project overview totals

| Demo | Assets | Total mappings | Confirmed | Validated coverage | Evidence records | Findings | Remediation total | Open remediation | Flows |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Steel mill | 20 | 7 | 4 | 4 | 6 | 6 | 7 | 5 | 20 |
| Water treatment | 17 | 6 | 3 | 3 | 5 | 5 | 5 | 3 | 17 |
| Electric substation | 14 | 5 | 2 | 2 | 4 | 4 | 4 | 2 | 14 |

Each demo has separate source records, incident timelines, mappings, asset identifiers, findings and remediation statuses. All status values, including confirmed mappings, validated coverage and completed remediation, are simulated training examples. The overview counts records, not actual detection performance. Loading a demo replaces the current unsaved workspace; saved projects are not overwritten automatically.
