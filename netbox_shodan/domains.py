"""Names the internet knows for your domains, from Certificate Transparency logs, resolved through public DNS.

This is how Shodan and other scanners find hostnames: every publicly trusted certificate is logged, so its names
are public. Pure Python (no Django) so it can be unit tested.
"""

import ipaddress
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests

from .sources import USER_AGENT

logger = logging.getLogger(__name__)

CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CRTSH_URL = "https://crt.sh/json"
DOH_URLS = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")

# CNAME / reverse hints for well-known third-party hosting. Shown as the "where" of a name we don't own.
PROVIDERS = {
    "cloudflare": "Cloudflare",
    "fastly": "Fastly",
    "cloudfront.net": "AWS CloudFront",
    "amazonaws.com": "AWS",
    "elb.amazonaws.com": "AWS ELB",
    "azurewebsites.net": "Azure App Service",
    "azureedge.net": "Azure CDN",
    "azurefd.net": "Azure Front Door",
    "trafficmanager.net": "Azure Traffic Manager",
    "cloudapp.azure.com": "Azure",
    "akamai": "Akamai",
    "edgekey.net": "Akamai",
    "edgesuite.net": "Akamai",
    "googleusercontent.com": "Google Cloud",
    "ghs.googlehosted.com": "Google",
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "salesforce": "Salesforce",
    "force.com": "Salesforce",
    "qualtrics.com": "Qualtrics",
    "zendesk.com": "Zendesk",
    "servicenow": "ServiceNow",
    "service-now.com": "ServiceNow",
    "wpengine.com": "WP Engine",
    "pantheon": "Pantheon",
    "acquia": "Acquia",
    "hubspot": "HubSpot",
    "office.com": "Microsoft 365",
    "outlook.com": "Microsoft 365",
}


class CTRateLimited(Exception):
    """A Certificate Transparency source refused with 429 or a quota error."""


def _in_domain(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _clean(names, domain: str):
    """Lower-case names inside domain, split into (hostnames, wildcard bases)."""
    hosts, wild = set(), set()
    for raw in names:
        name = raw.strip().lower().rstrip(".")
        if not name or not _in_domain(name.lstrip("*."), domain):
            continue
        if name.startswith("*."):
            wild.add(name)
        else:
            hosts.add(name)
    return hosts, wild


def certspotter_names(domain: str, session=None, api_key: str = "", timeout: int = 60, max_pages: int = 200):
    """Names on unexpired certificates for domain and its subdomains, from SSLMate Cert Spotter.

    Returns (hosts, wildcards, complete). Without a key the free quota allows only a few pages an hour, so a
    rate-limited run returns what it got with complete=False.
    """
    session = session or requests.Session()
    headers = {"User-Agent": USER_AGENT}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    now = datetime.now(timezone.utc).isoformat()
    hosts, wild, after = set(), set(), None
    for _ in range(max_pages):
        params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        if after:
            params["after"] = after
        resp = session.get(CERTSPOTTER_URL, params=params, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            if not hosts and not wild:
                raise CTRateLimited(f"Cert Spotter rate limit for {domain}")
            return hosts, wild, False
        resp.raise_for_status()
        page = resp.json()
        if not page:
            return hosts, wild, True
        for cert in page:
            if (cert.get("not_after") or "9999") < now[:19]:
                continue
            h, w = _clean(cert.get("dns_names", []), domain)
            hosts |= h
            wild |= w
        after = page[-1]["id"]
    return hosts, wild, False


def crtsh_names(domain: str, session=None, timeout: int = 120):
    """Names on unexpired certificates from crt.sh (one big request; slow and often 429/502). (hosts, wildcards)."""
    session = session or requests.Session()
    resp = session.get(
        CRTSH_URL,
        params={"q": domain, "exclude": "expired"},
        headers={"User-Agent": USER_AGENT},
        timeout=timeout,
    )
    if resp.status_code == 429:
        raise CTRateLimited(f"crt.sh rate limit for {domain}")
    resp.raise_for_status()
    names = []
    for cert in resp.json():
        names += (cert.get("name_value") or "").split("\n")
    return _clean(names, domain)


def ct_names(domain: str, session=None, certspotter_key: str = ""):
    """Best-effort CT pull: Cert Spotter first when keyed (complete pages), else crt.sh, falling back to the other.

    Returns (hosts, wildcards, source, complete). Raises CTRateLimited / RequestException when both fail.
    """
    session = session or requests.Session()
    order = ("certspotter", "crtsh") if certspotter_key else ("crtsh", "certspotter")
    errors = []
    for source in order:
        try:
            if source == "crtsh":
                hosts, wild = crtsh_names(domain, session=session)
                return hosts, wild, source, True
            hosts, wild, complete = certspotter_names(domain, session=session, api_key=certspotter_key)
            return hosts, wild, source, complete
        except (CTRateLimited, requests.RequestException, ValueError) as exc:
            logger.warning("CT source %s failed for %s: %s", source, domain, exc)
            errors.append(f"{source}: {exc}")
    raise CTRateLimited("; ".join(errors))


def doh_resolve(name: str, session=None, timeout: int = 10) -> dict:
    """Resolve A and AAAA through public DNS-over-HTTPS (the internet's view, not the internal resolver).

    Returns {"status": "ok"|"nxdomain"|"noanswer"|"error", "ips": [...], "cnames": [...]}.
    """
    session = session or requests.Session()
    ips, cnames, status = [], [], "error"
    for rtype in ("A", "AAAA"):
        for url in DOH_URLS:
            try:
                resp = session.get(
                    url,
                    params={"name": name, "type": rtype},
                    headers={"accept": "application/dns-json", "User-Agent": USER_AGENT},
                    timeout=timeout,
                )
                resp.raise_for_status()
                data = resp.json()
            except (requests.RequestException, ValueError):
                continue
            if data.get("Status") == 3:
                return {"status": "nxdomain", "ips": [], "cnames": []}
            for ans in data.get("Answer", []):
                value = ans.get("data", "").rstrip(".").lower()
                if ans.get("type") in (1, 28):
                    ips.append(value)
                elif ans.get("type") == 5 and value not in cnames:
                    cnames.append(value)
            status = "ok"
            break
    if status == "ok" and not ips:
        status = "noanswer"
    return {"status": status, "ips": sorted(set(ips)), "cnames": cnames}


def resolve_all(names, session=None, workers: int = 8, delay: float = 0.0) -> dict:
    """{name: doh_resolve(name)} with a small thread pool."""
    session = session or requests.Session()

    def one(name):
        if delay:
            time.sleep(delay)
        return name, doh_resolve(name, session=session)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return dict(pool.map(one, sorted(names)))


def provider(cnames) -> str:
    for cname in cnames:
        for hint, label in PROVIDERS.items():
            if hint in cname:
                return label
    return ""


def classify(resolved: dict, ranges) -> list:
    """One row per name: kind "ours" (a public IP inside ranges), "external" (public IPs elsewhere),
    "private" (resolves publicly, but only to private space) or "unresolved".
    """
    nets = [ipaddress.ip_network(str(r), strict=False) for r in ranges]
    rows = []
    for name, res in sorted(resolved.items()):
        ips = [ipaddress.ip_address(i) for i in res.get("ips", [])]
        public = [i for i in ips if i.is_global]
        ours = [str(i) for i in public if any(i in n for n in nets if n.version == i.version)]
        if ours:
            kind = "ours"
        elif public:
            kind = "external"
        elif ips:
            kind = "private"
        else:
            kind = "unresolved"
        rows.append(
            {
                "name": name,
                "kind": kind,
                "ips": [str(i) for i in ips],
                "ours": ours,
                "cnames": res.get("cnames", []),
                "provider": provider(res.get("cnames", [])),
                "status": res.get("status", "error"),
            }
        )
    return rows
