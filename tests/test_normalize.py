import pytest

from netcheck.normalize import normalize
from netcheck.normalize.cisco_ios import parse_vlan_list, uptime_minutes
from netcheck.normalize.ifnames import short_ifname
from netcheck.normalize.model import ALL_VLANS, Section

from .helpers import mock_state


@pytest.mark.parametrize("name, short", [
    ("GigabitEthernet0/1", "Gi0/1"),
    ("Gi0/1", "Gi0/1"),
    ("gi 0/1", "Gi0/1"),
    ("TenGigabitEthernet1/1/1", "Te1/1/1"),
    ("FastEthernet0/24", "Fa0/24"),
    ("Port-channel10", "Po10"),
    ("Loopback0", "Lo0"),
    ("Vlan30", "Vlan30"),
    ("Ethernet1/1", "Eth1/1"),
    ("port2", "port2"),
    ("", ""),
])
def test_short_ifname(name, short):
    assert short_ifname(name) == short


@pytest.mark.parametrize("raw, expected", [
    (["10", "20", "99"], {10, 20, 99}),
    (["1-3", "10"], {1, 2, 3, 10}),
    (["ALL"], ALL_VLANS),
    (["1-4094"], ALL_VLANS),
    ("none", set()),
    ([], set()),
])
def test_parse_vlan_list(raw, expected):
    assert parse_vlan_list(raw) == frozenset(expected)


def test_uptime_minutes():
    assert uptime_minutes({"uptime_weeks": "1", "uptime_days": "1", "uptime_hours": "1", "uptime_minutes": "5"}) \
        == (8 * 24 + 1) * 60 + 5
    assert uptime_minutes({"uptime": "3 hours, 12 minutes"}) == 192
    assert uptime_minutes({}) is None


def test_switch_state_from_mock():
    s = mock_state("SW-CORE-01", "switch", "pre")
    assert s.info.hostname == "SW-CORE-01" and s.info.model == "WS-C3560CX-8PC-S"
    gi5 = s.interfaces["Gi0/5"]
    assert (gi5.status, gi5.mode, gi5.access_vlan, gi5.description) == ("down", "access", 20, "SPARE")
    gi1 = s.interfaces["Gi0/1"]
    assert gi1.mode == "trunk" and gi1.trunk_vlans == {10, 20, 99} and gi1.native_vlan == 99
    assert s.interfaces["Gi0/8"].status == "admin-down"
    assert s.interfaces["Vlan10"].ip_address == "10.10.10.1"
    assert set(s.vlans) == {1, 10, 20, 99}  # 1002-1005 defaults ignored
    assert s.vlans[10].ports == ("Gi0/3", "Gi0/4", "Gi0/7")
    assert s.stp_roots[10].root_port is None and s.stp_roots[10].root_id == "a0f8.4910.ab00"
    assert ("cdp", "Gi0/7", "ap-lobby-01") in s.neighbors
    assert s.neighbors[("lldp", "Gi0/2", "fw-01")].remote_interface == "port2"
    assert all(e.port != "CPU" for e in s.macs)
    assert s.routes["0.0.0.0/0"].next_hops == ("192.0.2.254",)
    assert {Section.INTERFACES, Section.SWITCHPORT, Section.VLANS, Section.STP, Section.CDP,
            Section.LLDP, Section.MACS, Section.ROUTES, Section.DEVICE} <= s.sections
    assert s.unmodelled == {}


def test_access_switch_downstream_view():
    s = mock_state("SW-ACCESS-03", "switch", "pre")
    assert s.stp_roots[10].root_port == "Gi0/1" and s.stp_roots[10].cost == 4
    assert s.interfaces["Fa0/4"].access_vlan == 20


def test_router_state_from_mock():
    s = mock_state("R1", "router", "pre")
    assert s.interfaces["Gi0/1"].description == "P2P-R2-Gi0/1"  # full text from 'show interfaces description'
    assert s.interfaces["Gi0/3"].status == "admin-down"
    assert s.interfaces["Lo0"].ip_address == "10.255.0.1"
    assert s.routes["10.0.23.0/30"].next_hops == ("10.0.12.2", "10.0.13.2")  # ECMP grouped
    assert s.ospf_neighbors[("10.255.0.3", "Gi0/2")].state == "FULL"
    peer = s.bgp_peers["10.0.12.2"]
    assert (peer.state, peer.prefixes, peer.remote_as) == ("Established", 2, "65002")
    assert list(s.unmodelled) == ["show ip protocols"]  # no template -> text diff
    assert Section.SWITCHPORT not in s.sections


def test_bgp_non_established_state():
    s = normalize("R1", "cisco_ios", {"show ip bgp summary": [
        {"bgp_neighbor": "10.255.0.3", "neighbor_as": "65001", "state_or_prefixes_received": "Idle (Admin)"},
    ]}, {"show ip bgp summary": "x"})
    assert s.bgp_peers["10.255.0.3"].state == "Idle (Admin)" and s.bgp_peers["10.255.0.3"].prefixes is None


def test_parsed_but_unmodelled_command_goes_to_text():
    s = normalize("SW1", "cisco_ios", {"show inventory": [{"name": "1"}]}, {"show inventory": "NAME: 1"})
    assert s.unmodelled == {"show inventory": "NAME: 1"}


def test_command_matching_is_case_and_space_insensitive():
    s = normalize("SW1", "cisco_ios", {"Show  VLAN brief": [{"vlan_id": "10", "vlan_name": "X", "interfaces": []}]},
                  {"Show  VLAN brief": ""})
    assert 10 in s.vlans


IP_PROTOCOLS = """*** IP Routing is NSF aware ***

Routing Protocol is "application"
  Maximum path: 32

Routing Protocol is "eigrp 100"
  Outgoing update filter list for all interfaces is not set
  EIGRP-IPv4 Protocol for AS(100)
    Metric weight K1=1, K2=0, K3=1, K4=0, K5=0
    Router-ID: 10.255.0.1
  Maximum path: 4

Routing Protocol is "ospf 1"
  Router ID 10.255.0.1
  Number of areas in this router is 1. 1 normal 0 stub 0 nssa

Routing Protocol is "bgp 65001"
  IGP synchronization is disabled
"""


def test_routing_processes_from_show_ip_protocols():
    s = normalize("R1", "cisco_ios",
                  {"show ip protocols": None, "show ip bgp summary": [
                      {"router_id": "10.255.0.1", "bgp_neighbor": "10.0.12.2", "neighbor_as": "65002",
                       "state_or_prefixes_received": "2"}]},
                  {"show ip protocols": IP_PROTOCOLS, "show ip bgp summary": "x"})
    procs = s.routing_processes
    assert set(procs) == {"eigrp 100", "ospf 1", "bgp 65001"}  # "application" ignored
    assert procs["eigrp 100"].router_id == "10.255.0.1"
    assert procs["ospf 1"].router_id == "10.255.0.1" and procs["ospf 1"].label == "OSPF 1"
    assert procs["bgp 65001"].router_id == "10.255.0.1"  # from 'show ip bgp summary'
    assert Section.ROUTING in s.sections
    assert "show ip protocols" in s.unmodelled  # still text-diffed for passive interfaces etc.


def test_no_routing_process():
    s = normalize("R1", "cisco_ios", {"show ip protocols": None},
                  {"show ip protocols": "*** IP Routing is NSF aware ***\n"})
    assert s.routing_processes == {} and Section.ROUTING in s.sections
