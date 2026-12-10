import requests

from netbox_shodan import domains
from netbox_shodan.targets import split_prefixes


class Resp:
    def __init__(self, status, data=None):
        self.status_code, self._data = status, data

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(self.status_code)


class Session:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def get(self, url, **kw):
        self.calls.append((url, kw))
        return self.responses.pop(0)


def test_clean_keeps_domain_names_and_splits_wildcards():
    hosts, wild = domains._clean(
        ["WWW.Example.org", "*.example.org", "a.b.example.org.", "example.org", "notexample.org", "x.other.com"],
        "example.org",
    )
    assert hosts == {"www.example.org", "a.b.example.org", "example.org"}
    assert wild == {"*.example.org"}


def test_certspotter_pages_until_empty_and_skips_expired():
    page1 = [
        {"id": "1", "not_after": "2999-01-01T00:00:00Z", "dns_names": ["a.example.org"]},
        {"id": "2", "not_after": "2000-01-01T00:00:00Z", "dns_names": ["old.example.org"]},
    ]
    s = Session(Resp(200, page1), Resp(200, []))
    hosts, wild, complete = domains.certspotter_names("example.org", session=s)
    assert hosts == {"a.example.org"} and complete
    assert s.calls[1][1]["params"]["after"] == "2"


def test_certspotter_quota_mid_pull_is_partial():
    page1 = [{"id": "1", "not_after": "2999-01-01T00:00:00Z", "dns_names": ["a.example.org"]}]
    s = Session(Resp(200, page1), Resp(429, {}))
    hosts, _, complete = domains.certspotter_names("example.org", session=s)
    assert hosts == {"a.example.org"} and not complete


def test_ct_names_falls_back_to_certspotter_when_crtsh_limited():
    page1 = [{"id": "1", "not_after": "2999-01-01T00:00:00Z", "dns_names": ["a.example.org"]}]
    s = Session(Resp(429), Resp(200, page1), Resp(200, []))
    hosts, _, source, complete = domains.ct_names("example.org", session=s)
    assert source == "certspotter" and hosts == {"a.example.org"} and complete


def test_doh_nxdomain_and_answers():
    s = Session(Resp(200, {"Status": 3}))
    assert domains.doh_resolve("gone.example.org", session=s)["status"] == "nxdomain"
    a = {"Status": 0, "Answer": [{"type": 5, "data": "edge.cdn.cloudflare.net."}, {"type": 1, "data": "203.0.113.5"}]}
    s = Session(Resp(200, a), Resp(200, {"Status": 0}))
    res = domains.doh_resolve("www.example.org", session=s)
    assert res == {"status": "ok", "ips": ["203.0.113.5"], "cnames": ["edge.cdn.cloudflare.net"]}


def test_classify_and_provider():
    resolved = {
        "mine.example.org": {"status": "ok", "ips": ["8.8.8.8"], "cnames": []},
        "cdn.example.org": {"status": "ok", "ips": ["1.1.1.1"], "cnames": ["x.cloudfront.net"]},
        "leak.example.org": {"status": "ok", "ips": ["10.1.2.3"], "cnames": []},
        "gone.example.org": {"status": "nxdomain", "ips": [], "cnames": []},
    }
    rows = {r["name"]: r for r in domains.classify(resolved, ["8.8.8.0/24"])}
    assert rows["mine.example.org"]["kind"] == "ours" and rows["mine.example.org"]["ours"] == ["8.8.8.8"]
    assert rows["cdn.example.org"]["kind"] == "external" and rows["cdn.example.org"]["provider"] == "AWS CloudFront"
    assert rows["leak.example.org"]["kind"] == "private"
    assert rows["gone.example.org"]["kind"] == "unresolved"


def test_split_prefixes_keeps_big_ones_as_ranges_only():
    sweep, ranges = split_prefixes(["198.51.100.0/24", "10.0.0.0/8"], max_hosts=4096)
    assert sweep == ["198.51.100.0/24"]
    assert ranges == ["198.51.100.0/24", "10.0.0.0/8"]
