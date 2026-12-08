"""Rule tests on small hand-built states: one behaviour per test."""

from __future__ import annotations

import copy

import pytest

from netcheck.diff import Severity, compare_states
from netcheck.diff.rules import vlan_ranges
from netcheck.diff.textdiff import text_diff
from netcheck.normalize.model import (
    ALL_VLANS,
    BgpPeer,
    DeviceInfo,
    DeviceState,
    Interface,
    MacEntry,
    Neighbor,
    OspfNeighbor,
    Route,
    Section,
    StpRoot,
    Vlan,
)


def base() -> DeviceState:
    s = DeviceState(device="SW1", platform="cisco_ios", sections=set(Section))
    s.info = DeviceInfo(hostname="SW1", version="15.2(7)E8", serial="FOC1", uptime_minutes=10_000)
    s.interfaces = {
        "Gi0/1": Interface("Gi0/1", status="up", protocol="up", mode="trunk", native_vlan=99,
                           trunk_vlans=frozenset({10, 20, 99}), description="UPLINK"),
        "Gi0/2": Interface("Gi0/2", status="up", protocol="up", mode="access", access_vlan=10, description="PC"),
    }
    s.vlans = {10: Vlan(10, "USERS"), 20: Vlan(20, "IOT"), 99: Vlan(99, "MGMT")}
    s.stp_roots = {10: StpRoot(10, "aaaa.bbbb.cccc", 24586, "Gi0/1", 4)}
    n = Neighbor("cdp", "Gi0/1", "CORE", "Gi1/0/1", "cisco WS-C3850")
    s.neighbors = {n.key: n}
    s.macs = {MacEntry(10, "0000.1111.2222", "Gi0/2"), MacEntry(10, "0000.3333.4444", "Gi0/1")}
    s.routes = {"0.0.0.0/0": Route("0.0.0.0/0", "S", ("192.0.2.254",), 1, 0),
                "10.10.10.0/24": Route("10.10.10.0/24", "C", ("Vlan10",)),
                "10.10.10.1/32": Route("10.10.10.1/32", "L", ("Vlan10",))}
    s.ospf_neighbors = {("10.255.0.2", "Gi0/1"): OspfNeighbor("10.255.0.2", "Gi0/1", "FULL")}
    s.bgp_peers = {"10.0.12.2": BgpPeer("10.0.12.2", "65002", "Established", 5)}
    return s


def changed(mutate) -> list:
    pre = base()
    post = copy.deepcopy(pre)
    mutate(post)
    return compare_states(pre, post)


def only(findings):
    assert len(findings) == 1, [f.message for f in findings]
    return findings[0]


def test_identical_states_have_no_findings():
    assert compare_states(base(), base()) == []


@pytest.mark.parametrize("before, after, severity, text", [
    ("up", "down", Severity.CRITICAL, "Gi0/2 went down (was up)"),
    ("down", "up", Severity.INFO, "Gi0/2 came up (was down)"),
    ("up", "admin-down", Severity.WARNING, "shut down"),
    ("up", "err-disabled", Severity.CRITICAL, "err-disabled"),
])
def test_interface_status(before, after, severity, text):
    def mutate(s):
        s.interfaces["Gi0/2"].status = after

    pre = base()
    pre.interfaces["Gi0/2"].status = before
    post = copy.deepcopy(pre)
    mutate(post)
    f = only(compare_states(pre, post))
    assert f.severity == severity and text in f.message
    assert (f.device, f.object, f.before, f.after, f.expected) == ("SW1", "Gi0/2", before, after, False)


def test_line_protocol_down_on_up_interface():
    f = only(changed(lambda s: setattr(s.interfaces["Gi0/1"], "protocol", "down")))
    assert f.severity == Severity.CRITICAL and "line protocol went down" in f.message


def test_access_to_trunk_mode_change():
    def mutate(s):
        gi2 = s.interfaces["Gi0/2"]
        gi2.mode, gi2.trunk_vlans, gi2.native_vlan = "trunk", frozenset({10, 30}), 10

    f = only(changed(mutate))
    assert f.change == "mode" and f.severity == Severity.WARNING
    assert f.message == "Gi0/2 changed from access in VLAN 10 (USERS) to trunk (allowed VLANs 10,30, native 10)"


def test_access_vlan_change():
    f = only(changed(lambda s: setattr(s.interfaces["Gi0/2"], "access_vlan", 20)))
    assert f.message == "Gi0/2 moved from VLAN 10 (USERS) to VLAN 20 (IOT)"


def test_trunk_vlans_added_is_info_removed_is_warning():
    f = only(changed(lambda s: setattr(s.interfaces["Gi0/1"], "trunk_vlans", frozenset({10, 20, 30, 99}))))
    assert f.severity == Severity.INFO and "added 30" in f.message
    f = only(changed(lambda s: setattr(s.interfaces["Gi0/1"], "trunk_vlans", frozenset({10, 99}))))
    assert f.severity == Severity.WARNING and "removed 20" in f.message


def test_trunk_opened_to_all_vlans():
    findings = changed(lambda s: setattr(s.interfaces["Gi0/1"], "trunk_vlans", ALL_VLANS))
    f = only([x for x in findings if x.category != "security"])
    assert f.message == "Trunk Gi0/1 now allows ALL VLANs (was 10,20,99)" and f.severity == Severity.WARNING
    assert [x.object for x in findings if x.category == "security"] == ["trunk_all_vlans"]


def test_native_vlan_change():
    f = only(changed(lambda s: setattr(s.interfaces["Gi0/1"], "native_vlan", 1)))
    assert f.change == "native_vlan" and "from 99 to 1" in f.message


def test_description_change():
    f = only(changed(lambda s: setattr(s.interfaces["Gi0/2"], "description", "PRINTER")))
    assert f.severity == Severity.INFO and "'PC' to 'PRINTER'" in f.message


def test_interface_added_and_removed():
    def mutate(s):
        s.interfaces["Vlan30"] = Interface("Vlan30", status="up", ip_address="10.10.30.1")
        del s.interfaces["Gi0/2"]

    msgs = {f.change: f for f in changed(mutate)}
    assert "New interface Vlan30" in msgs["added"].message
    assert msgs["removed"].severity == Severity.WARNING


def test_vlan_added_removed_renamed():
    def mutate(s):
        s.vlans[30] = Vlan(30, "GUEST")
        del s.vlans[20]
        s.vlans[99] = Vlan(99, "MANAGEMENT")

    by_change = {f.change: f for f in changed(mutate)}
    assert by_change["added"].message == "VLAN 30 (GUEST) created"
    assert by_change["removed"].message == "VLAN 20 (IOT) deleted"
    assert by_change["renamed"].message == "VLAN 99 renamed from MGMT to MANAGEMENT"


def test_stp_root_bridge_change_is_critical():
    f = only(changed(lambda s: s.stp_roots.__setitem__(10, StpRoot(10, "dddd.eeee.ffff", 32778, "Gi0/1", 19))))
    assert f.severity == Severity.CRITICAL and "STP root bridge for VLAN 10 changed" in f.message


def test_stp_root_port_change():
    f = only(changed(lambda s: s.stp_roots.__setitem__(10, StpRoot(10, "aaaa.bbbb.cccc", 24586, "Gi0/2", 4))))
    assert f.severity == Severity.WARNING and "from Gi0/1 to Gi0/2" in f.message


def test_new_vlan_root_is_not_reported_as_stp_change():
    assert [f.category for f in changed(lambda s: s.stp_roots.__setitem__(30, StpRoot(30, "x")))] == []


def test_neighbor_lost_and_appeared():
    f = only(changed(lambda s: s.neighbors.clear()))
    assert f.severity == Severity.CRITICAL and f.message.startswith("CDP neighbor CORE on Gi0/1 disappeared")

    def add(s):
        n = Neighbor("lldp", "Gi0/2", "AP-1", "eth0")
        s.neighbors[n.key] = n

    f = only(changed(add))
    assert f.severity == Severity.INFO and f.message.startswith("New LLDP neighbor AP-1 on Gi0/2")


def test_mac_lost_on_access_port_is_warning_on_trunk_info():
    f = only(changed(lambda s: s.macs.discard(MacEntry(10, "0000.1111.2222", "Gi0/2"))))
    assert f.severity == Severity.WARNING and "no longer seen on Gi0/2" in f.message
    f = only(changed(lambda s: s.macs.discard(MacEntry(10, "0000.3333.4444", "Gi0/1"))))
    assert f.severity == Severity.INFO and "(trunk)" in f.message


def test_mac_moved():
    def mutate(s):
        s.macs.discard(MacEntry(10, "0000.1111.2222", "Gi0/2"))
        s.macs.add(MacEntry(10, "0000.1111.2222", "Gi0/1"))

    f = only(changed(mutate))
    assert f.change == "moved" and "from Gi0/2 to Gi0/1" in f.message


def test_new_macs_are_not_reported():
    assert changed(lambda s: s.macs.add(MacEntry(10, "0000.9999.9999", "Gi0/2"))) == []


def test_routes_added_removed_and_default_is_critical():
    f = only(changed(lambda s: s.routes.pop("0.0.0.0/0")))
    assert f.severity == Severity.CRITICAL and f.message.startswith("Default route 0.0.0.0/0 removed")
    f = only(changed(lambda s: s.routes.__setitem__("10.50.0.0/16", Route("10.50.0.0/16", "S", ("10.10.10.254",)))))
    assert f.severity == Severity.INFO and f.message == "Route 10.50.0.0/16 added (static via 10.10.10.254)"
    f = only(changed(lambda s: s.routes.pop("10.10.10.0/24")))
    assert f.severity == Severity.WARNING


def test_local_routes_are_ignored():
    assert changed(lambda s: s.routes.pop("10.10.10.1/32")) == []


def test_route_next_hop_and_ecmp_path_loss():
    f = only(changed(lambda s: s.routes.__setitem__("0.0.0.0/0", Route("0.0.0.0/0", "S", ("192.0.2.253",), 1, 0))))
    assert "now via 192.0.2.253 (was via 192.0.2.254)" in f.message

    pre = base()
    pre.routes["10.0.23.0/30"] = Route("10.0.23.0/30", "O", ("10.0.12.2", "10.0.13.2"), 110, 2)
    post = copy.deepcopy(pre)
    post.routes["10.0.23.0/30"] = Route("10.0.23.0/30", "O", ("10.0.12.2",), 110, 2)
    f = only(compare_states(pre, post))
    assert f.message == "Route 10.0.23.0/30 lost path via 10.0.13.2 (still via 10.0.12.2)"


def test_route_protocol_change():
    f = only(changed(lambda s: s.routes.__setitem__("0.0.0.0/0", Route("0.0.0.0/0", "O", ("192.0.2.254",)))))
    assert "now learned via OSPF (was static)" in f.message


def test_ospf_lost_and_state_change():
    f = only(changed(lambda s: s.ospf_neighbors.clear()))
    assert f.severity == Severity.CRITICAL and "OSPF adjacency with 10.255.0.2 on Gi0/1 lost" in f.message
    f = only(changed(lambda s: s.ospf_neighbors.__setitem__(
        ("10.255.0.2", "Gi0/1"), OspfNeighbor("10.255.0.2", "Gi0/1", "INIT"))))
    assert f.severity == Severity.CRITICAL and "from FULL to INIT" in f.message


def test_bgp_peer_down_and_prefix_change():
    f = only(changed(lambda s: s.bgp_peers.__setitem__("10.0.12.2", BgpPeer("10.0.12.2", "65002", "Active"))))
    assert f.severity == Severity.CRITICAL and "went down: Established -> Active" in f.message
    f = only(changed(lambda s: s.bgp_peers.__setitem__("10.0.12.2", BgpPeer("10.0.12.2", "65002", "Established", 0))))
    assert f.severity == Severity.WARNING and "now sends 0 prefixes (was 5)" in f.message


def test_reload_and_version_change():
    def mutate(s):
        s.info.uptime_minutes = 4
        s.info.version = "15.2(7)E9"

    by_change = {f.change: f for f in changed(mutate)}
    assert by_change["reloaded"].severity == Severity.CRITICAL
    assert "Device reloaded during the change" in by_change["reloaded"].message
    assert by_change["version"].message == "Software version changed from 15.2(7)E8 to 15.2(7)E9"


def test_section_missing_in_post_is_not_a_change():
    pre, post = base(), base()
    post.sections.discard(Section.VLANS)
    post.vlans.clear()
    post.failed_commands = {"show vlan brief"}
    pre.collected_commands = {"show vlan brief"}
    f = only(compare_states(pre, post))
    assert f.category == "collection" and "could not be compared" in f.message


def test_field_missing_on_one_side_is_not_a_change():
    f_list = changed(lambda s: setattr(s.interfaces["Gi0/2"], "description", None))
    assert f_list == []


def test_text_diff_finding_for_unmodelled_command():
    pre, post = base(), base()
    pre.unmodelled = {"show ip protocols": "  Passive Interface(s):\n    Loopback0\n  10.0.0.2  110  03:10:44\n"}
    post.unmodelled = {"show ip protocols": "  Passive Interface(s):\n    Gi0/2\n    Loopback0\n  10.0.0.2  110  00:01:02\n"}
    f = only(compare_states(pre, post))
    assert f.category == "text" and "1 line(s) added, 0 removed" in f.message
    assert f.details == ["+     Gi0/2"]


def test_text_diff_masks_timers_but_reports_original_lines():
    assert text_diff("a 03:10:44\nb", "a 00:00:01\nb") == []
    assert text_diff("x\n", "x\ny 03:10:44\n") == ["+ y 03:10:44"]


def test_findings_sorted_by_severity():
    def mutate(s):
        s.interfaces["Gi0/2"].description = "X"
        s.interfaces["Gi0/2"].status = "down"
        s.vlans.pop(20)

    severities = [f.severity for f in changed(mutate)]
    assert severities == sorted(severities, reverse=True)


@pytest.mark.parametrize("vlans, text", [
    ({1, 2, 3, 10}, "1-3,10"), ({10}, "10"), (set(), "none"), (ALL_VLANS, "ALL"), ({5, 7, 8, 9, 20}, "5,7-9,20"),
])
def test_vlan_ranges(vlans, text):
    assert vlan_ranges(frozenset(vlans)) == text


# --- routing processes (show ip protocols) ------------------------------------------

def _with_ospf(s, rid="10.255.0.1"):
    from netcheck.normalize.model import RoutingProcess
    s.routing_processes["ospf 1"] = RoutingProcess("ospf 1", "ospf", "1", rid)


def test_routing_process_added_removed_and_router_id():
    from netcheck.normalize.model import RoutingProcess

    f = only(changed(_with_ospf))
    assert f.severity == Severity.WARNING and f.message == "Routing process OSPF 1 added (router ID 10.255.0.1)"

    pre = base()
    _with_ospf(pre)
    post = copy.deepcopy(pre)
    post.routing_processes.clear()
    assert only(compare_states(pre, post)).message == "Routing process OSPF 1 removed"

    post = copy.deepcopy(pre)
    _with_ospf(post, "10.255.0.9")
    f = only(compare_states(pre, post))
    assert f.change == "router_id" and f.message == "OSPF 1 router ID changed from 10.255.0.1 to 10.255.0.9"

    post = copy.deepcopy(pre)
    post.routing_processes["eigrp 100"] = RoutingProcess("eigrp 100", "eigrp", "100", "10.255.0.1")
    assert only(compare_states(pre, post)).message == "Routing process EIGRP AS 100 added (router ID 10.255.0.1)"


def test_software_version_change_is_warning_not_critical():
    f = only(changed(lambda s: setattr(s.info, "version", "17.9.4")))
    assert f.severity == Severity.WARNING


# --- full-profile volatile commands --------------------------------------------------

SHOW_INTERFACES = """GigabitEthernet0/1 is up, line protocol is up
  Hardware is iGbE, address is 5254.0012.3456 (bia 5254.0012.3456)
  Description: P2P-R2-Gi0/1
  Internet address is 10.0.12.1/30
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
     reliability 255/255, txload 1/255, rxload 1/255
  Full Duplex, Auto Speed, link type is auto, media type is RJ45
  Last input 00:00:01, output 00:00:00, output hang never
  Last clearing of "show interface" counters never
  5 minute input rate {rate} bits/sec, 3 packets/sec
     {pk} packets input, 1234567 bytes, 0 no buffer
     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
"""


def test_show_interfaces_counters_ignored_real_changes_kept():
    pre = SHOW_INTERFACES.format(rate=1000, pk=100)
    post = SHOW_INTERFACES.format(rate=2000, pk=999)
    assert text_diff(pre, post, "show interfaces") == []
    post = post.replace("Full Duplex", "Half Duplex")
    assert text_diff(pre, post, "show interfaces") == [
        "- " + pre.splitlines()[6], "+ " + post.splitlines()[6]]


@pytest.mark.parametrize("command, before, after", [
    ("show access-lists", "    10 permit 192.0.2.0, wildcard bits 0.0.0.255 (12 matches)",
     "    10 permit 192.0.2.0, wildcard bits 0.0.0.255 (9876 matches)"),
    ("show ip arp", "Internet  10.0.12.2              4   5254.0012.0002  ARPA   GigabitEthernet0/1",
     "Internet  10.0.12.2             37   5254.0012.0002  ARPA   GigabitEthernet0/1"),
    ("show ip ospf database", "10.255.0.1      10.255.0.1      1234        0x80000005 0x00ABCD 3",
     "10.255.0.1      10.255.0.1      77          0x80000006 0x00EF01 3"),
    ("show ip bgp", "BGP table version is 8, local router ID is 10.255.0.1",
     "BGP table version is 12, local router ID is 10.255.0.1"),
])
def test_volatile_values_masked_per_command(command, before, after):
    assert text_diff(before, after, command) == []


def test_acl_entry_change_still_detected():
    before = "    10 permit 192.0.2.0, wildcard bits 0.0.0.255 (12 matches)"
    after = "    10 permit 198.51.100.0, wildcard bits 0.0.0.255 (12 matches)"
    assert len(text_diff(before, after, "show access-lists")) == 2
