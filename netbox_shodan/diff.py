"""Compare two scan snapshots. Pure Python so it can be unit tested."""


def diff_hosts(previous: dict, current: dict) -> list:
    """List of change dicts between two {ip: host_dict} maps.

    kinds: new_host, gone_host, new_ports, closed_ports, new_vulns, fixed_vulns
    """
    changes = []
    for ip in sorted(set(previous) | set(current)):
        old, new = previous.get(ip), current.get(ip)
        if old is None:
            changes.append({"ip": ip, "kind": "new_host", "items": new.get("ports", [])})
            continue
        if new is None:
            changes.append({"ip": ip, "kind": "gone_host", "items": old.get("ports", [])})
            continue
        for key, up, down in (("ports", "new_ports", "closed_ports"), ("vulns", "new_vulns", "fixed_vulns")):
            before, after = set(old.get(key, [])), set(new.get(key, []))
            if after - before:
                changes.append({"ip": ip, "kind": up, "items": sorted(after - before)})
            if before - after:
                changes.append({"ip": ip, "kind": down, "items": sorted(before - after)})
    return changes
