from netbox_shodan.diff import diff_hosts


def test_new_and_gone_hosts():
    old = {"1.1.1.1": {"ports": [443]}}
    new = {"2.2.2.2": {"ports": [80]}}
    kinds = {(c["ip"], c["kind"]) for c in diff_hosts(old, new)}
    assert kinds == {("1.1.1.1", "gone_host"), ("2.2.2.2", "new_host")}


def test_port_and_vuln_changes():
    old = {"1.1.1.1": {"ports": [443, 8443], "vulns": ["CVE-1"]}}
    new = {"1.1.1.1": {"ports": [443, 22], "vulns": ["CVE-2"]}}
    got = {c["kind"]: c["items"] for c in diff_hosts(old, new)}
    assert got == {"new_ports": [22], "closed_ports": [8443], "new_vulns": ["CVE-2"], "fixed_vulns": ["CVE-1"]}


def test_no_change():
    snap = {"1.1.1.1": {"ports": [443], "vulns": []}}
    assert diff_hosts(snap, snap) == []
