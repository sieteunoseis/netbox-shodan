import pytest

from netbox_shodan.targets import expand


def test_prefix_hosts_and_extra_addresses_deduped_sorted():
    got = expand(["192.0.2.0/30"], ["192.0.2.1", "198.51.100.7"], max_hosts=10)
    assert got == ["192.0.2.1", "192.0.2.2", "198.51.100.7"]


def test_single_host_prefix():
    assert expand(["203.0.113.5/32"], [], max_hosts=10) == ["203.0.113.5"]


def test_overlapping_config_and_tagged_prefixes():
    assert len(expand(["203.0.113.0/24", "203.0.113.0/25"], [], max_hosts=300)) == 254


def test_max_hosts_guard():
    with pytest.raises(ValueError):
        expand(["10.0.0.0/16"], [], max_hosts=4096)
    with pytest.raises(ValueError):
        expand(["203.0.113.0/24"], ["198.51.100.1"], max_hosts=254)
