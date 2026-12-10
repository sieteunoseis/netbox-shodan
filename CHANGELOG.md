# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-10

### Added
- Internet Exposure report: ports, software, hostnames and CVEs for every address Shodan sees in configured prefixes and public IPAM addresses, linked to the owning NetBox IP / VM / device; addresses not in NetBox are flagged.
- Changes since the previous scan (new/gone hosts, ports, CVEs).
- Scan scope from `PLUGINS_CONFIG` prefixes and/or NetBox prefixes and IP addresses tagged `internet-exposed` (configurable `tag`).
- Reverse DNS (PTR) for each exposed address via the NetBox server's resolver, cached for a day.
- "Add" button on addresses not in NetBox: opens a prefilled IP address form (mask, VRF and tenant from the parent prefix, PTR as DNS name, ports in the description).
- Compact CVE cell: KEV / high / total counts, top 3, rest collapsed.
- Shodan tab on public IP address pages with live lookup.
- InternetDB (free) and Shodan API bulk host lookups (membership keys); CVE detail from CVEDB (CVSS, EPSS, KEV).
- Scheduled scan system job, Scan now button, and `manage.py shodan_scan`.
