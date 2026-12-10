"""Exposure report, scan-now button, and the Shodan tab on IP addresses."""

import ipaddress
from datetime import datetime, timedelta
from urllib.parse import urlencode

import netaddr
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views import View
from extras.models import Tag
from ipam.models import IPAddress, Prefix
from netbox.views import generic
from utilities.views import ViewTab, register_model_view

from .scan import (
    cve_details,
    domain_addresses,
    latest_domains,
    latest_snapshot,
    lookup_one,
    netbox_matches,
    plugin_settings,
    prefetch_cves,
    reverse_dns,
    scope,
)

TAB_WEIGHT = settings.PLUGINS_CONFIG.get("netbox_shodan", {}).get("tab_weight", 9009)
CVE_PREVIEW = 3
PROVIDER_HINTS = ("zayo.com", "comcast", "lumen", "centurylink", "in-addr")


def _owner(ip_obj):
    assigned = ip_obj.assigned_object
    parent = getattr(assigned, "virtual_machine", None) or getattr(assigned, "device", None)
    return parent


def _hostnames(names):
    """Drop the ISP's reverse-DNS names; they add noise, not information."""
    return [n for n in names if not any(h in n.lower() for h in PROVIDER_HINTS)]


def _products(host):
    if host.get("products"):
        return host["products"]
    out = []
    for cpe in host.get("cpes", []):
        parts = cpe.replace("cpe:/", "").replace("cpe:2.3:", "").split(":")
        if len(parts) >= 3:
            out.append(" ".join(p for p in parts[2:4] if p and p != "*").replace("_", " "))
    return out


def _parent_prefix(ip, prefixes):
    """Most specific NetBox prefix holding ip, from a preloaded list."""
    addr = netaddr.IPAddress(ip)
    best = None
    for p in prefixes:
        if addr in p.prefix and (best is None or p.prefix.prefixlen > best.prefix.prefixlen):
            best = p
    return best


def _add_url(ip, host, dns_name, parent):
    """Prefilled NetBox 'add IP address' form for an address Shodan found but IPAM lacks."""
    ports = ", ".join(str(p) for p in host.get("ports", []))
    params = {
        "address": f"{ip}/{parent.prefix.prefixlen if parent else 32}",
        "status": "active",
        "description": f"Found by Shodan: ports {ports}"[:200],
        "return_url": reverse("plugins:netbox_shodan:exposure"),
    }
    if dns_name:
        params["dns_name"] = dns_name
    if parent and parent.vrf_id:
        params["vrf"] = parent.vrf_id
    if parent and parent.tenant_id:
        params["tenant"] = parent.tenant_id
    return reverse("ipam:ipaddress_add") + "?" + urlencode(params)


def _host_row(ip, host, matches, high, ptr="", cert_names=()):
    cves = cve_details(host.get("vulns", []))
    names = _hostnames(host.get("hostnames", []))
    cert_names = sorted(set(cert_names))
    return {
        "ip": ip,
        "host": host,
        "ptr": ptr,
        "matches": [{"ip": m, "owner": _owner(m)} for m in matches],
        "cert_names": cert_names,
        "hostnames": [n for n in names if n != ptr and n not in cert_names],
        "isp_names": [n for n in host.get("hostnames", []) if n not in names],
        "products": _products(host),
        "cves": cves,
        "cves_top": cves[:CVE_PREVIEW],
        "cves_rest": cves[CVE_PREVIEW:],
        "kev": sum(1 for c in cves if c.get("kev")),
        "high": sum(1 for c in cves if (c.get("cvss") or 0) >= high),
    }


def _domain_view(domains, snap, index):
    """Per configured domain: counts plus rows grouped for the Domains tab."""
    if not domains:
        return []
    hosts = (snap or {}).get("hosts", {})
    checked = set((snap or {}).get("checked_ips", []))
    out = []
    for name, entry in domains.get("domains", {}).items():
        groups = {"ours": [], "external": [], "private": [], "unresolved": []}
        for row in entry.get("rows", []):
            row = dict(row)
            if row["kind"] == "ours":
                row["addresses"] = [
                    {
                        "ip": ip,
                        "ports": hosts.get(ip, {}).get("ports", []),
                        "vulns": len(hosts.get(ip, {}).get("vulns", [])),
                        "scanned": ip in checked,
                        "netbox": index.get(ip, [None])[0],
                    }
                    for ip in row["ours"]
                ]
                row["exposed"] = any(a["ports"] for a in row["addresses"])
            groups[row["kind"]].append(row)
        groups["ours"].sort(key=lambda r: (not r["exposed"], r["name"]))
        groups["external"].sort(key=lambda r: (r["provider"] or "~", r["name"]))
        out.append(
            {
                "domain": name,
                "entry": entry,
                "groups": groups,
                "total": len(entry.get("rows", [])),
            }
        )
    return out


def _worker_running() -> bool:
    """True when an RQ worker listens on the queue jobs go to (a second instance sharing the DB may have none)."""
    try:
        from django_rq import get_queue
        from rq import Worker

        return Worker.count(queue=get_queue("default")) > 0  # NetBox queues jobs without an object on "default"
    except Exception:
        return True  # can't tell: don't block the button


def _job_state():
    from core.choices import JobStatusChoices
    from core.models import Job

    from .jobs import ShodanScanJob

    jobs = Job.objects.filter(name=ShodanScanJob.name, object_id__isnull=True)
    pending = jobs.filter(status__in=(JobStatusChoices.STATUS_PENDING, JobStatusChoices.STATUS_RUNNING)).first()
    last = jobs.exclude(status=JobStatusChoices.STATUS_SCHEDULED).order_by("-created").first()
    nxt = jobs.filter(status=JobStatusChoices.STATUS_SCHEDULED).order_by("scheduled").first()
    return {"pending": pending, "last": last, "next": nxt}


class ExposureView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = "ipam.view_ipaddress"
    template_name = "netbox_shodan/exposure.html"

    def get(self, request):
        conf = plugin_settings()
        snap = latest_snapshot()
        domains = latest_domains()
        cert_ips = domain_addresses(domains)
        index = netbox_matches(set(snap["hosts"] if snap else []) | set(cert_ips))
        rows, changes, stale = [], [], False
        if snap:
            ptrs = reverse_dns(snap["hosts"].keys())
            rows = [
                _host_row(ip, h, index.get(ip, []), conf["high_cvss"], ptrs.get(ip, ""), cert_ips.get(ip, []))
                for ip, h in snap["hosts"].items()
            ]
            if request.user.has_perm("ipam.add_ipaddress"):
                unknown = [r for r in rows if not r["matches"]]
                prefixes = []
                if unknown:
                    q = Prefix.objects.none()
                    for r in unknown:
                        q = q | Prefix.objects.filter(prefix__net_contains_or_equals=r["ip"])
                    prefixes = list(q.distinct().only("id", "prefix", "vrf_id", "tenant_id"))
                for r in unknown:
                    dns_name = r["ptr"] or (r["cert_names"][0] if r["cert_names"] else "")
                    r["add_url"] = _add_url(r["ip"], r["host"], dns_name, _parent_prefix(r["ip"], prefixes))
            rows.sort(key=lambda r: (-r["kev"], -r["high"], ipaddress.ip_address(r["ip"])))
            changes = snap.get("changes", [])
            finished = datetime.fromisoformat(snap["finished"])
            stale = timezone.now() - finished > timedelta(minutes=max(conf["scan_interval"], 1440) * 2)
        context = {
            "snap": snap,
            "rows": rows,
            "changes": changes,
            "stale": stale,
            "unknown": sum(1 for r in rows if not r["matches"]),
            "conf": conf,
            "scope": scope(conf),
            "tag_obj": Tag.objects.filter(slug=conf["tag"]).first() if conf.get("tag") else None,
            "job": _job_state(),
            "can_scan": request.user.has_perm("ipam.change_ipaddress"),
            "worker": _worker_running(),
            "domains": _domain_view(domains, snap, index),
            "tab": request.GET.get("tab", "hosts"),
        }
        return render(request, self.template_name, context)


class ScanNowView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = "ipam.change_ipaddress"

    def post(self, request):
        from .jobs import ShodanScanJob

        state = _job_state()
        if not _worker_running():
            messages.error(
                request,
                "No NetBox worker is running on this instance, so a queued scan would never start. "
                "Run 'manage.py shodan_scan' instead.",
            )
        elif state["pending"]:
            messages.info(request, "A Shodan scan is already queued or running.")
        else:
            ShodanScanJob.enqueue(user=request.user)
            messages.success(request, "Shodan scan queued. It runs on the NetBox worker; results appear here.")
        return redirect("plugins:netbox_shodan:exposure")


def _is_public(address) -> bool:
    ip = ipaddress.ip_address(str(address.address.ip))
    return ip.is_global and not ip.is_multicast


def _ip_badge(address):
    snap = latest_snapshot()
    if not snap or not _is_public(address):
        return None
    host = snap["hosts"].get(str(address.address.ip))
    return len(host.get("ports", [])) if host else None


@register_model_view(IPAddress, name="shodan", path="shodan")
class IPAddressShodanView(generic.ObjectView):
    queryset = IPAddress.objects.all()
    template_name = "netbox_shodan/ip_tab.html"
    tab = ViewTab(
        label="Shodan",
        weight=TAB_WEIGHT,
        permission="ipam.view_ipaddress",
        badge=_ip_badge,
        visible=_is_public,
        hide_if_empty=False,
    )

    def get(self, request, pk):
        address = self.get_object(pk=pk)
        ip = str(address.address.ip)
        snap = latest_snapshot()
        error, host, source = None, None, "scan"
        if snap and ip in snap["hosts"] and not request.GET.get("live"):
            host = snap["hosts"][ip]
        else:
            source = "live"
            try:
                host = lookup_one(ip, force=bool(request.GET.get("live")))
            except Exception as exc:
                error = str(exc)
        row = None
        if host:
            prefetch_cves(host.get("vulns", []))
            ptr = reverse_dns([ip]).get(ip, "")
            row = _host_row(ip, host, [address], plugin_settings()["high_cvss"], ptr)
        return render(
            request,
            self.template_name,
            {
                "object": address,
                "tab": self.tab,
                "ip": ip,
                "row": row,
                "error": error,
                "source": source,
                "snap": snap,
            },
        )
