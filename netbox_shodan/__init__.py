"""
NetBox Shodan Plugin

The internet's view of your public address space: open ports, software and CVEs
reported by Shodan (free InternetDB, or the Shodan API with a membership key),
with CVE severity from CVEDB. Discovers hostnames for your domains from Certificate Transparency logs.
Read-only: never writes to NetBox objects.
"""

from netbox.plugins import PluginConfig

__version__ = "0.2.1"


class ShodanConfig(PluginConfig):
    """Plugin configuration for NetBox Shodan integration."""

    name = "netbox_shodan"
    verbose_name = "Shodan"
    description = "Open ports, software and CVEs Shodan sees on your public IPs"
    version = __version__
    author = "Jeremy Worden"
    author_email = "jeremy.worden@gmail.com"
    base_url = "shodan"
    min_version = "4.7.6"
    max_version = "5.99"
    required_settings = []
    default_settings = {
        "top_level_menu": False,
        "tab_weight": 9009,
        # Shodan API key. Only used when it has membership (host lookups); free "oss" keys fall back to InternetDB.
        "api_key": "",
        # Every address in these prefixes is checked, so exposures missing from NetBox show up too.
        "prefixes": [],
        # ...and every address in NetBox prefixes, plus every NetBox IP address, carrying this tag (slug).
        # The plugin never creates the tag; add it in NetBox to opt prefixes/IPs in. "" disables.
        # A prefix bigger than max_hosts (e.g. a /16) is not swept: it marks the range as yours, so addresses
        # found inside it through IPAM or certificate names are checked.
        "tag": "internet-exposed",
        # Domains to discover hostnames for from Certificate Transparency logs (crt.sh / Cert Spotter), resolved
        # through public DNS-over-HTTPS. Names landing in your ranges are scanned too.
        "domains": [],
        # Optional SSLMate Cert Spotter API key (the free tier without one allows only a few pages an hour).
        "certspotter_api_key": "",
        # Pull certificate names at most this often; DNS is re-resolved on every scan.
        "ct_refresh_hours": 20,
        # Also check every public (globally routable) IP address recorded in NetBox IPAM.
        "include_ipam_public": True,
        # Refuse to sweep more than this many addresses in one scan.
        "max_hosts": 4096,
        # Background scan interval in minutes (0 = manual only). Set 0 on a second instance sharing the database.
        "scan_interval": 1440,
        # Seconds a background scan may run before the worker kills it (RQ's own default is 300).
        "job_timeout": 7200,
        # Seconds between InternetDB calls (it rate-limits bursts with HTTP 429).
        "internetdb_delay": 1.2,
        "timeout": 15,
        # How long CVE details from CVEDB are cached (seconds).
        "cve_cache_timeout": 7 * 86400,
        # CVSS at or above this counts as "high" on the report.
        "high_cvss": 7.0,
    }

    def ready(self):
        super().ready()
        from . import jobs  # noqa: F401


config = ShodanConfig
