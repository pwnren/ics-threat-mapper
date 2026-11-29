# Third-party notices

## MITRE ATT&CK® for ICS

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation.
ICS Threat Mapper is independent and is not affiliated with, sponsored by, or endorsed by The MITRE Corporation.

The MIT license for the application code does not apply to MITRE's data, technique names, identifiers, tactic placements, descriptions, or other MITRE material. See [LICENSE-MITRE.txt](LICENSE-MITRE.txt) for the applicable MITRE license and disclaimers.

The included snapshot is derived from the [ICS matrix](https://attack.mitre.org/matrices/ics/) and [ICS techniques](https://attack.mitre.org/techniques/ics/), dated November 28, 2026. The optional full STIX data is sourced from the [official repository](https://github.com/mitre-attack/attack-stix-data).

- [Official dataset license](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt)
- [Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)
- [Legal & Branding](https://attack.mitre.org/resources/legal-and-branding/)

Retain the MITRE copyright notice and applicable license with any redistributed MITRE material, including exported reports containing MITRE data. Verify the current upstream license when updating the dataset.

## Optional knowledge sources (not distributed in this ZIP)

ATT&CK Enterprise and ICS STIX are imported by the user under their applicable source terms. D3FEND ontology, CISA KEV, FIRST EPSS and NVD are separate sources; consult their terms and preserve their provenance and notices. The app's MIT license does not relicense imported material.


### Source-specific notices

- MITRE D3FEND terms: https://d3fend.mitre.org/tou/. The public license requires retention of the copyright designation and license when copying D3FEND material. Its site also identifies third-party materials (ATT&CK, ATLAS and SPARTA). No ontology is bundled here; retain the original source notice/license and any applicable third-party terms with user-imported material and any copies. Do not treat this notice as a substitute for the upstream license.
- FIRST EPSS / Empirical Security: https://www.first.org/epss/ and https://www.first.org/epss/faq.html. Attribute the data and retain the model version/date. EPSS is not a severity or risk score.
- CISA KEV / ICS advisories: https://www.cisa.gov/known-exploited-vulnerabilities-catalog and https://www.cisa.gov/news-events/ics-advisories. Retain source, publisher, dates and any advisory-specific notices. Imported CSAF records are candidate applicability information.
- NIST National Vulnerability Database: https://nvd.nist.gov/developers/terms-of-use. This product uses NVD API data but is not endorsed or certified by the NVD. Imported CVE/advisory content may have separate notices.
- Protocol and vendor names are used descriptively; no vendor sponsorship or certification is implied. This software is offered as-is, without warranty; it is not a compliance certification.
- Optional `cryptography` is not bundled. Its upstream project supplies its own license (Apache-2.0 or BSD-3-Clause); check the installed version and dependencies before redistributing an offline wheel set.
