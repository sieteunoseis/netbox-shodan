# NetBox Shodan Plugin

See your public address space the way the internet does. This NetBox plugin checks your public IPs against [Shodan](https://www.shodan.io) and shows open ports, detected software and CVEs next to the NetBox objects that own them.

- **Internet Exposure report**: every address Shodan sees in your configured prefixes and public IPAM addresses, with the NetBox IP / VM / device it belongs to. Addresses **not in NetBox** are flagged.
- **Changes since the previous scan**: newly visible hosts, new or closed ports, new or gone CVEs.
- **Shodan tab on IP addresses** (public IPs only): ports, software, hostnames and CVEs, with a live lookup button.
- **CVE detail** from [CVEDB](https://cvedb.shodan.io): CVSS, EPSS and CISA Known Exploited Vulnerabilities (KEV).
- **Read-only**: never changes NetBox objects. No database tables (results live in the NetBox cache), so no migrations.

## Data sources

| Source | Key | Cost | Used for |
|--------|-----|------|----------|
| [InternetDB](https://internetdb.shodan.io) | none | free, rate limited | default per-IP lookup |
| [Shodan API](https://developer.shodan.io/api) | membership or higher | host lookups use no query credits | bulk lookups (`/shodan/host/ip1,ip2,...`, 100 per call) and richer software/version data |
| [CVEDB](https://cvedb.shodan.io) | none | free | CVE detail |

Free ("oss") API keys cannot do host lookups; the plugin detects that and uses InternetDB.

CVEs are inferred by Shodan from software versions in banners. Treat them as leads to verify, not confirmed vulnerabilities.

## Requirements

- NetBox 4.7.6 or later
- A NetBox worker (`manage.py rqworker`) for the scheduled scan and the **Scan now** button

## Installation

```bash
pip install netbox-shodan
```

```python
# configuration.py
PLUGINS = ["netbox_shodan"]

PLUGINS_CONFIG = {
    "netbox_shodan": {
        "api_key": "",                    # optional Shodan API key (membership plan)
        "prefixes": ["203.0.113.0/24"],   # every address in these is checked
        "tag": "internet-exposed",        # ...plus NetBox prefixes/IPs with this tag
        "include_ipam_public": True,      # also check every public IP in IPAM
        "scan_interval": 1440,            # minutes; 0 = manual only
    },
}
```

Choose what to scan either way, or both: list prefixes in `PLUGINS_CONFIG`, or create the `internet-exposed` tag in NetBox and add it to prefixes or IP addresses. The scan covers the union.

Restart NetBox and the worker. The report is under **Plugins → Internet Exposure** (`/plugins/shodan/`).

### All settings

| Setting | Default | Description |
|---------|---------|-------------|
| `api_key` | `""` | Shodan API key; used only if it can do host lookups |
| `prefixes` | `[]` | Prefixes to sweep address by address (finds exposures missing from NetBox) |
| `tag` | `internet-exposed` | Also sweep every NetBox prefix, and check every NetBox IP address, with this tag slug. The plugin never creates the tag. `""` disables |
| `include_ipam_public` | `True` | Also check every globally routable IP in IPAM |
| `max_hosts` | `4096` | Refuse a scan larger than this |
| `scan_interval` | `1440` | Background scan interval in minutes, `0` for manual only. Set `0` on a second instance that shares the database |
| `internetdb_delay` | `1.2` | Seconds between InternetDB calls |
| `timeout` | `15` | HTTP timeout in seconds |
| `cve_cache_timeout` | `604800` | Seconds to cache CVE detail |
| `high_cvss` | `7.0` | CVSS at or above this counts as high |
| `tab_weight` | `9009` | Position of the Shodan tab on IP address pages |
| `top_level_menu` | `False` | Own sidebar menu instead of the shared Plugins menu |

### Running a scan by hand

```bash
python manage.py shodan_scan
```

A /24 takes about 5 minutes on InternetDB. If InternetDB rate-limits the sweep, the scan stops and the previous full snapshot is kept, so a partial scan never reports hosts as gone.

## Support

If you find this plugin helpful, consider supporting development:

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-yellow?style=flat&logo=buy-me-a-coffee)](https://buymeacoffee.com/automatebldrs)

## License

Apache 2.0
