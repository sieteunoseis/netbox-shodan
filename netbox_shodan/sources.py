"""Shodan data sources. Pure Python (no Django) so it can be unit tested.

- InternetDB (https://internetdb.shodan.io): free, no key, one IP per call, rate limited.
- Shodan API (https://api.shodan.io): needs a membership key; host lookups accept many
  comma-separated IPs in one call and do not spend query credits.
- CVEDB (https://cvedb.shodan.io): free CVE detail (CVSS, EPSS, CISA KEV).
"""

import logging
import time
from dataclasses import asdict, dataclass, field

import requests

logger = logging.getLogger(__name__)

INTERNETDB_URL = "https://internetdb.shodan.io"
SHODAN_URL = "https://api.shodan.io"
CVEDB_URL = "https://cvedb.shodan.io"
USER_AGENT = "netbox-shodan"
SHODAN_BATCH = 100


@dataclass
class HostResult:
    ip: str
    ports: list = field(default_factory=list)
    cpes: list = field(default_factory=list)
    hostnames: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    vulns: list = field(default_factory=list)
    products: list = field(default_factory=list)  # "IIS 10.0 :443" style strings (Shodan API only)
    last_update: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


class RateLimited(Exception):
    pass


def _session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    return s


def internetdb_host(ip: str, session=None, timeout: int = 15, retries: int = 4, backoff: float = 5.0):
    """One InternetDB lookup. Returns HostResult, or None when Shodan has nothing for the IP."""
    session = session or _session()
    for attempt in range(retries + 1):
        resp = session.get(f"{INTERNETDB_URL}/{ip}", timeout=timeout)
        if resp.status_code == 429:
            if attempt == retries:
                raise RateLimited(f"InternetDB rate limit for {ip}")
            time.sleep(backoff * (attempt + 1))
            continue
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        if not data.get("ports") and not data.get("vulns"):
            return None
        return HostResult(
            ip=data.get("ip", ip),
            ports=sorted(data.get("ports") or []),
            cpes=data.get("cpes") or [],
            hostnames=data.get("hostnames") or [],
            tags=data.get("tags") or [],
            vulns=sorted(data.get("vulns") or []),
        )
    return None


def shodan_has_membership(api_key: str, session=None, timeout: int = 15) -> bool:
    """True when the key can do host lookups (free 'oss' keys cannot)."""
    if not api_key:
        return False
    session = session or _session()
    try:
        resp = session.get(f"{SHODAN_URL}/api-info", params={"key": api_key}, timeout=timeout)
        resp.raise_for_status()
        info = resp.json()
    except requests.RequestException as exc:
        logger.warning("Shodan api-info failed: %s", exc)
        return False
    return info.get("plan") not in (None, "", "oss") or bool(info.get("unlocked"))


def _from_shodan_host(data: dict) -> HostResult:
    products, cpes = [], set()
    for banner in data.get("data") or []:
        name = " ".join(x for x in (banner.get("product"), banner.get("version")) if x)
        if name:
            products.append(f"{name} :{banner.get('port')}")
        cpes.update(banner.get("cpe23") or banner.get("cpe") or [])
    vulns = data.get("vulns") or []
    if isinstance(vulns, dict):
        vulns = list(vulns)
    return HostResult(
        ip=data.get("ip_str", ""),
        ports=sorted(data.get("ports") or []),
        cpes=sorted(cpes),
        hostnames=data.get("hostnames") or [],
        tags=data.get("tags") or [],
        vulns=sorted(vulns),
        products=sorted(set(products)),
        last_update=data.get("last_update", ""),
    )


def shodan_hosts(ips: list, api_key: str, session=None, timeout: int = 30) -> dict:
    """Bulk host lookup: /shodan/host/ip1,ip2,... in batches. Returns {ip: HostResult}."""
    session = session or _session()
    found = {}
    for i in range(0, len(ips), SHODAN_BATCH):
        batch = ips[i : i + SHODAN_BATCH]
        resp = session.get(
            f"{SHODAN_URL}/shodan/host/{','.join(batch)}", params={"key": api_key, "minify": "false"}, timeout=timeout
        )
        if resp.status_code == 404:
            continue  # none of the batch is known
        if resp.status_code == 429:
            raise RateLimited("Shodan API rate limit")
        resp.raise_for_status()
        data = resp.json()
        for host in data if isinstance(data, list) else [data]:
            if isinstance(host, dict) and host.get("ip_str"):
                found[host["ip_str"]] = _from_shodan_host(host)
    return found


def cvedb_cve(cve_id: str, session=None, timeout: int = 15):
    """CVE detail from CVEDB, trimmed to what the report shows. None if unknown."""
    session = session or _session()
    resp = session.get(f"{CVEDB_URL}/cve/{cve_id}", timeout=timeout)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    d = resp.json()
    return {
        "id": d.get("cve_id", cve_id),
        "summary": (d.get("summary") or "")[:500],
        "cvss": d.get("cvss"),
        "epss": d.get("epss"),
        "kev": bool(d.get("kev")),
        "published": (d.get("published_time") or "")[:10],
    }
