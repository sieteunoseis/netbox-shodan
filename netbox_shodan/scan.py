"""Build the target list, run a scan, keep the latest and previous snapshot in the Django cache.

No database tables: snapshots live in the cache (Redis) with no expiry, so dev and prod
sharing one database never fight over migrations.
"""

import ipaddress
import logging
import socket
import time
from concurrent.futures import ThreadPoolExecutor, wait

from django.conf import settings
from django.core.cache import cache
from django.utils import timezone

from .diff import diff_hosts
from .sources import (
    RateLimited,
    _session,
    cvedb_cve,
    internetdb_host,
    shodan_has_membership,
    shodan_hosts,
)
from .targets import expand

logger = logging.getLogger(__name__)

PLUGIN = "netbox_shodan"
SNAPSHOT_KEY = f"{PLUGIN}:snapshot"
PREVIOUS_KEY = f"{PLUGIN}:previous"
HOST_KEY = f"{PLUGIN}:host:"
CVE_KEY = f"{PLUGIN}:cve:"
PTR_KEY = f"{PLUGIN}:ptr:"
HOST_TIMEOUT = 86400


def plugin_settings() -> dict:
    from . import ShodanConfig

    merged = dict(ShodanConfig.default_settings)
    merged.update(settings.PLUGINS_CONFIG.get(PLUGIN, {}))
    return merged


def _is_public(ip) -> bool:
    return ip.is_global and not ip.is_multicast


def netbox_index() -> dict:
    """{host_ip_str: [IPAddress, ...]} for every public IPv4/IPv6 address in NetBox IPAM."""
    from ipam.models import IPAddress

    index = {}
    for obj in IPAddress.objects.only("id", "address", "dns_name", "description", "status").prefetch_related(
        "assigned_object"
    ):
        host = obj.address.ip
        if _is_public(ipaddress.ip_address(str(host))):
            index.setdefault(str(host), []).append(obj)
    return index


def netbox_matches(ips) -> dict:
    """{host_ip_str: [IPAddress, ...]} for just these addresses (one query, for page views)."""
    from django.db.models import Q
    from ipam.models import IPAddress

    ips = list(ips)
    if not ips:
        return {}
    q = Q()
    for ip in ips:
        q |= Q(address__net_host=ip)
    index = {}
    for obj in IPAddress.objects.filter(q).prefetch_related("assigned_object"):
        index.setdefault(str(obj.address.ip), []).append(obj)
    return index


def tagged(conf: dict) -> dict:
    """NetBox prefixes and IP addresses carrying the configured tag (slug)."""
    from ipam.models import IPAddress, Prefix

    slug = conf.get("tag")
    if not slug:
        return {"prefixes": [], "addresses": []}
    return {
        "prefixes": [str(p.prefix) for p in Prefix.objects.filter(tags__slug=slug).only("prefix")],
        "addresses": [str(a.address.ip) for a in IPAddress.objects.filter(tags__slug=slug).only("address")],
    }


def scope(conf: dict) -> dict:
    """What a scan covers: config prefixes, tagged prefixes/IPs, and (optionally) public IPAM addresses."""
    tag = tagged(conf)
    config_prefixes = [str(p) for p in conf.get("prefixes") or []]
    return {
        "config_prefixes": config_prefixes,
        "tag": conf.get("tag") or "",
        "tagged_prefixes": [p for p in tag["prefixes"] if p not in config_prefixes],
        "tagged_addresses": tag["addresses"],
        "include_ipam_public": bool(conf.get("include_ipam_public")),
    }


def targets(conf: dict, index: dict, sc: dict | None = None) -> list:
    """Addresses to check: hosts in config + tagged prefixes, tagged IPs, plus public IPAM addresses."""
    sc = sc or scope(conf)
    addresses = list(sc["tagged_addresses"])
    if sc["include_ipam_public"]:
        addresses += list(index)
    return expand(sc["config_prefixes"] + sc["tagged_prefixes"], addresses, conf["max_hosts"])


def run_scan(log=None) -> dict:
    """Look up every target, store the snapshot, return a summary for the job log."""
    log = log or logger
    conf = plugin_settings()
    index = netbox_index()
    sc = scope(conf)
    ips = targets(conf, index, sc)
    session = _session()
    started = timezone.now()
    use_api = shodan_has_membership(conf.get("api_key"), session=session)
    source = "shodan" if use_api else "internetdb"
    log.info(f"Checking {len(ips)} addresses via {source}")

    hosts, errors, rate_limited = {}, [], False
    if use_api:
        for ip, result in shodan_hosts(ips, conf["api_key"], session=session, timeout=conf["timeout"]).items():
            hosts[ip] = result.as_dict()
    else:
        for n, ip in enumerate(ips, 1):
            try:
                result = internetdb_host(ip, session=session, timeout=conf["timeout"])
            except RateLimited as exc:
                errors.append(str(exc))
                rate_limited = True
                log.warning(f"{exc}; stopping early at {n}/{len(ips)}")
                break
            except Exception as exc:  # network errors: note and keep going
                errors.append(f"{ip}: {exc}")
                result = None
            if result:
                hosts[ip] = result.as_dict()
            if n % 50 == 0:
                log.info(f"{n}/{len(ips)} checked, {len(hosts)} exposed")
            time.sleep(conf["internetdb_delay"])

    # A rate-limited sweep is partial: keep the last full snapshot rather than report everything as "gone".
    complete = not rate_limited
    old = cache.get(SNAPSHOT_KEY)
    snapshot = {
        "started": started.isoformat(),
        "finished": timezone.now().isoformat(),
        "source": source,
        "checked": len(ips),
        "complete": complete,
        "scope": sc,
        "hosts": hosts,
        "errors": errors[:50],
        "changes": diff_hosts(old["hosts"], hosts) if old and complete else [],
    }
    if complete:
        if old:
            cache.set(PREVIOUS_KEY, old, None)
        cache.set(SNAPSHOT_KEY, snapshot, None)
        prefetch_cves({v for h in hosts.values() for v in h.get("vulns", [])}, conf, session)
    else:
        log.warning("Scan incomplete; previous snapshot kept")
    summary = {k: snapshot[k] for k in ("started", "finished", "source", "checked", "complete", "errors")}
    summary.update(exposed=len(hosts), changes=snapshot["changes"])
    log.info(f"Done: {len(hosts)} exposed of {len(ips)}, {len(snapshot['changes'])} changes")
    return summary


def latest_snapshot():
    return cache.get(SNAPSHOT_KEY)


def lookup_one(ip: str, force: bool = False):
    """Live lookup for one address (IP tab), cached for a day. Returns host dict or None."""
    key = HOST_KEY + ip
    if not force:
        hit = cache.get(key)
        if hit is not None:
            return hit or None
    conf = plugin_settings()
    session = _session()
    if shodan_has_membership(conf.get("api_key"), session=session):
        result = shodan_hosts([ip], conf["api_key"], session=session, timeout=conf["timeout"]).get(ip)
    else:
        result = internetdb_host(ip, session=session, timeout=conf["timeout"], retries=1)
    value = result.as_dict() if result else {}
    cache.set(key, value, HOST_TIMEOUT)
    return value or None


def prefetch_cves(cve_ids, conf=None, session=None) -> None:
    conf = conf or plugin_settings()
    session = session or _session()
    missing = [c for c in sorted(cve_ids) if cache.get(CVE_KEY + c) is None]
    for cve_id in missing:
        try:
            cache.set(CVE_KEY + cve_id, cvedb_cve(cve_id, session=session) or {}, conf["cve_cache_timeout"])
        except Exception as exc:
            logger.warning("CVEDB lookup failed for %s: %s", cve_id, exc)
        time.sleep(0.2)


def cve_details(cve_ids) -> list:
    """Cached CVE details, highest CVSS first. Unknown/unfetched CVEs get just an id."""
    keys = [CVE_KEY + c for c in cve_ids]
    cached = cache.get_many(keys)
    rows = [cached.get(CVE_KEY + c) or {"id": c} for c in cve_ids]
    return sorted(rows, key=lambda r: (not r.get("kev"), -(r.get("cvss") or 0), r["id"]))


def _ptr(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""


def reverse_dns(ips, timeout: float = 3.0) -> dict:
    """PTR names for ips via the NetBox host's resolver, cached a day. Unanswered lookups come back ''."""
    ips = list(ips)
    cached = cache.get_many([PTR_KEY + ip for ip in ips])
    out = {ip: cached[PTR_KEY + ip] for ip in ips if PTR_KEY + ip in cached}
    missing = [ip for ip in ips if ip not in out]
    if missing:
        pool = ThreadPoolExecutor(max_workers=min(16, len(missing)))
        futures = {pool.submit(_ptr, ip): ip for ip in missing}
        done, _ = wait(futures, timeout=timeout)
        pool.shutdown(wait=False, cancel_futures=True)
        for fut in done:
            ip = futures[fut]
            out[ip] = fut.result()
            cache.set(PTR_KEY + ip, out[ip], HOST_TIMEOUT)
        for ip in missing:
            if ip not in out:  # resolver too slow: don't retry on every page load
                out[ip] = ""
                cache.set(PTR_KEY + ip, "", 3600)
    return out
