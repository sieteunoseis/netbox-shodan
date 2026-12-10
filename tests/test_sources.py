import pytest

from netbox_shodan import sources


class Resp:
    def __init__(self, status, data=None):
        self.status_code, self._data = status, data

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


class Session:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def get(self, url, **kw):
        self.calls.append((url, kw))
        return self.responses.pop(0)


def test_internetdb_found():
    s = Session(
        Resp(
            200,
            {
                "ip": "1.2.3.4",
                "ports": [443, 80],
                "cpes": ["cpe:/a:x"],
                "hostnames": [],
                "tags": [],
                "vulns": ["CVE-9"],
            },
        )
    )
    r = sources.internetdb_host("1.2.3.4", session=s)
    assert r.ports == [80, 443] and r.vulns == ["CVE-9"]


def test_internetdb_not_found():
    assert (
        sources.internetdb_host("1.2.3.4", session=Session(Resp(404, {"detail": "No information available"}))) is None
    )


def test_internetdb_retries_then_raises(monkeypatch):
    monkeypatch.setattr(sources.time, "sleep", lambda s: None)
    s = Session(Resp(429), Resp(429))
    with pytest.raises(sources.RateLimited):
        sources.internetdb_host("1.2.3.4", session=s, retries=1)


def test_internetdb_recovers_after_429(monkeypatch):
    monkeypatch.setattr(sources.time, "sleep", lambda s: None)
    s = Session(Resp(429), Resp(200, {"ip": "1.2.3.4", "ports": [22], "vulns": []}))
    assert sources.internetdb_host("1.2.3.4", session=s).ports == [22]


def test_membership_oss_key_is_false():
    assert sources.shodan_has_membership("k", session=Session(Resp(200, {"plan": "oss", "unlocked": False}))) is False
    assert sources.shodan_has_membership("k", session=Session(Resp(200, {"plan": "dev", "unlocked": True}))) is True
    assert sources.shodan_has_membership("") is False


def test_shodan_bulk_joins_ips_and_parses():
    host = {
        "ip_str": "1.2.3.4",
        "ports": [443],
        "vulns": ["CVE-1"],
        "data": [
            {"port": 443, "product": "Microsoft IIS httpd", "version": "10.0", "cpe23": ["cpe:2.3:a:microsoft:iis"]}
        ],
    }
    s = Session(Resp(200, [host]))
    got = sources.shodan_hosts(["1.2.3.4", "5.6.7.8"], "k", session=s)
    assert s.calls[0][0].endswith("/shodan/host/1.2.3.4,5.6.7.8")
    assert got["1.2.3.4"].products == ["Microsoft IIS httpd 10.0 :443"]


def test_cvedb_trims():
    s = Session(
        Resp(
            200,
            {
                "cve_id": "CVE-1",
                "summary": "x" * 900,
                "cvss": 9.8,
                "epss": 0.9,
                "kev": True,
                "published_time": "2017-03-27T02:59:00",
            },
        )
    )
    c = sources.cvedb_cve("CVE-1", session=s)
    assert c["kev"] and c["published"] == "2017-03-27" and len(c["summary"]) == 500
