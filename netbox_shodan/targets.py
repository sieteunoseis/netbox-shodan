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


def split_prefixes(prefixes, max_hosts: int):
    """(sweep, ranges): prefixes small enough to sweep address by address, and every prefix as an ownership range.

    A prefix bigger than max_hosts (say a /16) is not swept; it still marks the space as yours, so addresses found
    inside it some other way (IPAM, certificate names) are checked.
    """
    sweep, ranges = [], []
    for prefix in prefixes:
        net = ipaddress.ip_network(str(prefix), strict=False)
        ranges.append(str(net))
        if net.num_addresses <= max_hosts + 2:
            sweep.append(str(net))
    return sweep, ranges
