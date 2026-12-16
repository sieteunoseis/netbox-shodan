# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-16

### Fixed
- Background scans were killed after RQ's default 300-second job timeout. Scan jobs now get `job_timeout` (default 7200 seconds, configurable).

## [0.2.0] - 2026-12-10

### Added
- Domains tab: hostnames for configured `domains` from Certificate Transparency (crt.sh, Cert Spotter), resolved through public DNS-over-HTTPS, grouped as in your ranges / hosted elsewhere (provider from CNAME) / public DNS to private IP / no public DNS.
- Certificate names that resolve into your ranges are added to the scan and shown on host rows; they prefill the DNS name on "Add".
- Settings `domains`, `certspotter_api_key`, `ct_refresh_hours`; `shodan_scan --domains-only` and `--refresh-ct`.
- "No worker" state on the scan button when the instance has no RQ worker, instead of queuing a job that never runs.

### Changed
- Tagged or configured prefixes larger than `max_hosts` no longer fail the scan: they mark your ranges without being swept.
- Hosts and Domains are tabs in one card.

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
