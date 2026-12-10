"""Expand prefixes and addresses into the list of IPs to check. Pure Python so it can be unit tested."""

import ipaddress


def expand(prefixes, addresses, max_hosts: int) -> list:
    """Every usable host in `prefixes` plus `addresses`, de-duplicated and sorted.

    Raises ValueError rather than sweep more than max_hosts addresses.
    """
    found = set()
    for prefix in prefixes:
        net = ipaddress.ip_network(str(prefix), strict=False)
        if net.num_addresses > max_hosts + 2:
            raise ValueError(f"{net} has more than max_hosts ({max_hosts}) addresses")
        hosts = [net.network_address] if net.num_addresses == 1 else net.hosts()
        found.update(str(ip) for ip in hosts)
    found.update(str(ipaddress.ip_address(str(a))) for a in addresses)
    if len(found) > max_hosts:
        raise ValueError(f"{len(found)} addresses to check exceeds max_hosts ({max_hosts})")
    return sorted(found, key=ipaddress.ip_address)
