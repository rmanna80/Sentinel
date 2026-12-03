"""net.neighbors: the local device list read passively from the OS neighbour table."""

from __future__ import annotations

import json
from pathlib import Path

from sentinel_agent.checks.common import neighbors as nb
from sentinel_agent.testing import FixtureContext, linux_host, windows_host

FIXTURES = Path(__file__).parent / "fixtures"


def _fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_linux_reads_ipv4_and_ipv6_neighbours_and_marks_the_gateway():
    out = nb.NetworkNeighbors().run(FixtureContext(linux_host(), _fixture("linux-pi-demo.json")))
    by_ip = {n.ip: n for n in out.neighbors}
    assert set(by_ip) == {"192.168.1.1", "192.168.1.20", "192.168.1.37", "fe80::3e84:6aff:fe11:2233"}  # FAILED dropped
    assert by_ip["192.168.1.1"].is_gateway and not by_ip["192.168.1.20"].is_gateway
    assert by_ip["192.168.1.1"].state == "reachable" and by_ip["192.168.1.1"].interface == "eth0"
    assert out.findings == [] and out.evidence[0].content["devices"] == 3  # the router's two addresses are one device


def test_windows_arp_output_drops_broadcast_and_multicast_rows():
    out = nb.NetworkNeighbors().run(FixtureContext(windows_host(), _fixture("windows-home-demo.json")))
    assert [(n.ip, n.mac, n.is_gateway) for n in out.neighbors] == [
        ("192.168.1.1", "3c:84:6a:11:22:33", True), ("192.168.1.20", "b8:27:eb:aa:bb:cc", False),
        ("192.168.1.52", "f2:3d:90:71:0e:a4", False)]
    assert all(n.interface == "192.168.1.14" for n in out.neighbors)
    assert "IPv6" in out.evidence[0].content["limits"]


def test_arp_parsing_does_not_depend_on_the_display_language():
    german = ("\r\nSchnittstelle: 10.0.0.5 --- 0xb\r\n  Internetadresse       Physische Adresse     Typ\r\n"
              "  10.0.0.1              00-11-22-33-44-55     dynamisch \r\n")
    assert [(n.ip, n.interface) for n in nb.parse_arp_a(german)] == [("10.0.0.1", "10.0.0.5")]


def test_falls_back_to_proc_when_the_ip_tool_is_missing():
    proc = ("IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.1      0x1         0x2         3c:84:6a:11:22:33     *        wlan0\n"
            "192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        wlan0\n")
    out = nb.NetworkNeighbors().run(FixtureContext(linux_host(), {"files": {"/proc/net/arp": proc}}))
    assert [(n.ip, n.interface) for n in out.neighbors] == [("192.168.1.1", "wlan0")]
    assert out.evidence[0].content["source"] == "/proc/net/arp"


def test_hostile_or_broken_output_yields_nothing():
    assert nb.parse_ip_neigh("not json") == [] and nb.parse_ip_neigh('{"a": 1}') == []
    assert nb.parse_ip_neigh(json.dumps([7, {"dst": "x", "lladdr": "zz"}, {"dst": "1.2.3.4", "lladdr": "<script>"}])) == []
    assert nb.parse_default_gateways("[") == set()
    assert nb.normal_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff" and nb.normal_mac("aa:bb") is None
    assert not nb.is_device_address("224.0.0.251", "01:00:5e:00:00:fb")
    assert nb.is_device_address("10.0.1.255", "02:00:00:00:00:01")  # .255 is an ordinary host in a /16
