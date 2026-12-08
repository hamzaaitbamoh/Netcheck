"""Intent: end-state checks and expected/unexpected classification."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from netcheck.diff import ChangeDiff, DeviceDiff, Severity, compare_states
from netcheck.intent import IntentError, IntentStatus, apply_intent, load_intent, parse_item
from netcheck.normalize.model import BgpPeer, Interface, Neighbor, OspfNeighbor, Route, RoutingProcess, Vlan

from .test_rules import base

REPO = Path(__file__).resolve().parent.parent


def make_change(mutate=None) -> ChangeDiff:
    pre = base()
    post = copy.deepcopy(pre)
    if mutate:
        mutate(post)
    device = DeviceDiff(device="SW1", device_type="cisco_ios", role="switch",
                        findings=compare_states(pre, post), pre_state=pre, post_state=post)
    return ChangeDiff(change_id="CHG-1", devices=[device])


def run(items: list[dict], mutate=None):
    from netcheck.intent import Intent

    change = make_change(mutate)
    intent = Intent(items=[parse_item(i, n) for n, i in enumerate(items, 1)])
    results = apply_intent(intent, change)
    return change, results


def one(items, mutate=None):
    change, results = run(items, mutate)
    return change, results[0]


# --- end state ----------------------------------------------------------------------

def test_end_state_holds_without_any_change():
    change, r = one([{"device": "SW1", "interface": "Gi0/1", "status": "up"}])
    assert r.status is IntentStatus.VERIFIED and r.detail == "status=up"
    assert change.findings == []


def test_end_state_mismatch_expected_up_but_down_is_critical():
    change, r = one([{"device": "SW1", "interface": "GigabitEthernet0/2", "status": "up"}],
                    lambda s: setattr(s.interfaces["Gi0/2"], "status", "down"))
    assert r.status is IntentStatus.MISMATCH
    assert r.detail == "expected Gi0/2 status up, but it is down"
    intent_f = [f for f in change.findings if f.category == "intent"][0]
    assert intent_f.severity == Severity.CRITICAL and not intent_f.expected
    assert intent_f.message == "Intent not met: expected Gi0/2 status up, but it is down"
    # the raw "went down" finding is NOT covered by an intent that failed
    assert all(not f.expected for f in change.findings)


def test_end_state_mismatch_on_config_field_is_warning():
    change, r = one([{"device": "SW1", "interface": "Gi0/2", "access_vlan": 20}])
    assert r.status is IntentStatus.MISMATCH and "access vlan 20, but it is 10" in r.detail
    assert [f.severity for f in change.findings] == [Severity.WARNING]


def test_long_form_field_value():
    _, r = one([{"device": "SW1", "interface": "Gi0/1", "field": "status", "value": "up"}])
    assert r.status is IntentStatus.VERIFIED


def test_status_aliases():
    _, r = one([{"device": "SW1", "interface": "Gi0/2", "status": "shutdown"}],
               lambda s: setattr(s.interfaces["Gi0/2"], "status", "admin-down"))
    assert r.status is IntentStatus.VERIFIED


# --- expected changes ---------------------------------------------------------------

def test_planned_mode_change_marks_findings_expected():
    def mutate(s):
        gi2 = s.interfaces["Gi0/2"]
        gi2.mode, gi2.trunk_vlans, gi2.native_vlan = "trunk", frozenset({10, 30}), 10
        gi2.description = "AP-1"

    change, r = one([{"device": "SW1", "interface": "Gi0/2", "mode": "trunk", "trunk_vlans": [10, 30]}], mutate)
    assert r.status is IntentStatus.VERIFIED
    by_change = {f.change: f for f in change.findings}
    assert by_change["mode"].expected and by_change["mode"].intent.startswith("SW1 Gi0/2")
    # a met intent explains every finding about the same interface
    assert by_change["description"].expected


def test_met_intent_explains_new_interface_and_its_connected_route():
    """LAB-0004: 'Lo3 status up' passed but 'New interface Lo3' and its connected route stayed unexpected."""
    def mutate(s):
        s.interfaces["Lo3"] = Interface("Lo3", status="up", protocol="up", ip_address="10.10.10.10")
        s.routes["10.10.10.10/32"] = Route("10.10.10.10/32", "C", ("Lo3",))
        s.interfaces["Gi0/2"].description = "unrelated"

    change, r = one([{"device": "SW1", "interface": "Loopback3", "status": "up"}], mutate)
    assert r.status is IntentStatus.VERIFIED
    expected = {f.message for f in change.findings if f.expected}
    assert expected == {"New interface Lo3 (up, 10.10.10.10)", "Route 10.10.10.10/32 added (connected via Lo3)"}
    assert [f.object for f in change.findings if not f.expected] == ["Gi0/2"]


def test_static_route_via_interface_is_not_a_side_effect():
    def mutate(s):
        s.interfaces["Lo3"] = Interface("Lo3", status="up")
        s.routes["10.99.0.0/16"] = Route("10.99.0.0/16", "S", ("Lo3",))

    change, _ = one([{"device": "SW1", "interface": "Lo3", "status": "up"}], mutate)
    assert not [f for f in change.findings if f.category == "route"][0].expected


def test_mismatch_before_comes_from_pre_snapshot_not_from_the_plan():
    """LAB-0004: Gi0/1 was already down before; Before must say down, not the planned 'up'."""
    pre = base()
    pre.interfaces["Gi0/2"].status = "down"
    post = copy.deepcopy(pre)
    device = DeviceDiff(device="SW1", findings=compare_states(pre, post), pre_state=pre, post_state=post)
    change = ChangeDiff(change_id="CHG-1", devices=[device])
    from netcheck.intent import Intent

    apply_intent(Intent(items=[parse_item({"device": "SW1", "interface": "Gi0/2", "status": "up"}, 1)]), change)
    f = change.findings[0]
    assert (f.planned, f.before, f.after) == ("status=up", "status=down", "status=down")


def test_mismatch_links_related_findings_and_takes_their_severity():
    change, r = one([{"device": "SW1", "interface": "Gi0/2", "status": "up"}],
                    lambda s: setattr(s.interfaces["Gi0/2"], "status", "down"))
    intent_f = next(f for f in change.findings if f.category == "intent")
    assert [f.message for f in intent_f.related] == ["Gi0/2 went down (was up)"]
    assert intent_f.to_dict()["related"] == ["Gi0/2 went down (was up)"]
    assert intent_f.severity == Severity.CRITICAL


def test_wrong_end_state_does_not_mark_change_expected():
    def mutate(s):
        s.interfaces["Gi0/2"].mode = "trunk"
        s.interfaces["Gi0/2"].trunk_vlans = frozenset({10, 20})

    change, r = one([{"device": "SW1", "interface": "Gi0/2", "mode": "trunk", "trunk_vlans": "10,30"}], mutate)
    assert r.status is IntentStatus.MISMATCH
    assert "trunk vlans 10,30, but it is 10,20" in r.detail
    mode = [f for f in change.findings if f.change == "mode"][0]
    assert mode.expected  # mode=trunk itself was right
    assert any(f.category == "intent" for f in change.findings)


def test_trunk_vlans_added():
    change, r = one([{"device": "SW1", "interface": "Gi0/1", "trunk_vlans_added": 30}],
                    lambda s: setattr(s.interfaces["Gi0/1"], "trunk_vlans", frozenset({10, 20, 30, 99})))
    assert r.status is IntentStatus.VERIFIED and change.findings[0].expected


def test_vlan_added_and_renamed():
    change, r = one([{"device": "SW1", "vlan": 30, "change": "added", "name": "GUEST"}],
                    lambda s: s.vlans.__setitem__(30, Vlan(30, "GUESTS")))
    assert r.status is IntentStatus.MISMATCH and "name GUEST, but it is GUESTS" in r.detail
    change, r = one([{"device": "SW1", "vlan": 30, "change": "added", "name": "GUEST"}],
                    lambda s: s.vlans.__setitem__(30, Vlan(30, "GUEST")))
    assert r.status is IntentStatus.VERIFIED and all(f.expected for f in change.findings)


def test_vlan_removed():
    change, r = one([{"device": "SW1", "vlan": 20, "change": "removed"}], lambda s: s.vlans.pop(20))
    assert r.status is IntentStatus.VERIFIED and change.findings[0].expected
    _, r = one([{"device": "SW1", "vlan": 20, "change": "removed"}])
    assert r.status is IntentStatus.MISMATCH and "to be removed, but it is still present" in r.detail


def test_interface_added_missing_is_critical():
    change, r = one([{"device": "SW1", "interface": "Loopback1", "change": "added", "status": "up"}])
    assert r.status is IntentStatus.MISMATCH and r.detail == "expected Lo1 to exist, but it is missing"
    assert change.findings[0].severity == Severity.CRITICAL


def test_route_with_next_hop():
    def mutate(s):
        s.routes["10.50.0.0/16"] = Route("10.50.0.0/16", "S", ("10.10.10.254",))

    change, r = one([{"device": "SW1", "route": "10.50.0.0/16", "change": "added", "via": "10.10.10.254",
                      "protocol": "static"}], mutate)
    assert r.status is IntentStatus.VERIFIED and change.findings[0].expected
    _, r = one([{"device": "SW1", "route": "10.50.0.0/16", "via": "10.10.10.1"}], mutate)
    assert r.status is IntentStatus.MISMATCH


def test_neighbor_appeared_and_lost():
    def add(s):
        n = Neighbor("cdp", "Gi0/2", "AP-1", "Gi0")
        s.neighbors[n.key] = n

    change, r = one([{"device": "SW1", "neighbor": "AP-1", "interface": "Gi0/2", "change": "added"}], add)
    assert r.status is IntentStatus.VERIFIED and change.findings[0].expected
    change, r = one([{"device": "SW1", "neighbor": "CORE", "change": "removed"}], lambda s: s.neighbors.clear())
    assert r.status is IntentStatus.VERIFIED and change.findings[0].expected


def test_ospf_neighbor_must_stay_full():
    change, r = one([{"device": "SW1", "ospf_neighbor": "10.255.0.2", "state": "full"}],
                    lambda s: s.ospf_neighbors.clear())
    assert r.status is IntentStatus.MISMATCH and r.detail.endswith("state FULL, but it is absent")
    assert [f.severity for f in change.findings] == [Severity.CRITICAL, Severity.CRITICAL]


def test_ospf_new_neighbor_expected():
    def add(s):
        s.ospf_neighbors[("10.255.0.9", "Gi0/2")] = OspfNeighbor("10.255.0.9", "Gi0/2", "FULL")

    change, r = one([{"device": "SW1", "ospf_neighbor": "10.255.0.9", "interface": "Gi0/2"}], add)
    assert r.status is IntentStatus.VERIFIED and change.findings[0].expected


def test_bgp_peer_state():
    _, r = one([{"device": "SW1", "bgp_peer": "10.0.12.2"}])
    assert r.status is IntentStatus.VERIFIED
    _, r = one([{"device": "SW1", "bgp_peer": "10.0.12.2"}],
               lambda s: s.bgp_peers.__setitem__("10.0.12.2", BgpPeer("10.0.12.2", "65002", "Idle")))
    assert r.status is IntentStatus.MISMATCH


def test_routing_process_added_with_router_id():
    def add(s):
        s.routing_processes["ospf 1"] = RoutingProcess("ospf 1", "ospf", "1", "10.255.0.1")

    change, r = one([{"device": "SW1", "routing_process": "OSPF  1", "change": "added",
                      "router_id": "10.255.0.1"}], add)
    assert r.status is IntentStatus.VERIFIED and change.findings[0].expected


def test_generic_finding_match_for_reload():
    change, r = one([{"device": "SW1", "finding": "device", "change": "reloaded"}],
                    lambda s: setattr(s.info, "uptime_minutes", 3))
    assert r.status is IntentStatus.VERIFIED and change.findings[0].expected
    change, r = one([{"device": "SW1", "finding": "device", "change": "reloaded"}])
    assert r.status is IntentStatus.NOT_VERIFIED and "no matching change" in r.detail
    assert change.findings[0].severity == Severity.WARNING


# --- not verifiable ---------------------------------------------------------------

def test_unknown_device_and_missing_data():
    change, r = one([{"device": "SW-NOPE", "interface": "Gi0/1", "status": "up"}])
    assert r.status is IntentStatus.NOT_VERIFIED and "no snapshots" in r.detail

    def drop(s):
        from netcheck.normalize.model import Section
        s.sections.discard(Section.SWITCHPORT)

    change, r = one([{"device": "SW1", "interface": "Gi0/2", "mode": "access"}], drop)
    assert r.status is IntentStatus.NOT_VERIFIED and "switchport data was not collected" in r.detail


def test_change_id_mismatch(tmp_path):
    path = tmp_path / "intent.yaml"
    path.write_text("change_id: CHG-9\nexpected:\n  - {device: SW1, interface: Gi0/1, status: up}\n")
    with pytest.raises(IntentError, match="CHG-9"):
        apply_intent(load_intent(path), make_change())


@pytest.mark.parametrize("item, message", [
    ({"interface": "Gi0/1"}, "'device' is required"),
    ({"device": "SW1"}, "exactly one of"),
    ({"device": "SW1", "vlan": 10, "route": "10.0.0.0/8"}, "exactly one of"),
    ({"device": "SW1", "vlan": "ten"}, "vlan must be a number"),
    ({"device": "SW1", "route": "10.0.0.300/8"}, "prefix"),
    ({"device": "SW1", "interface": "Gi0/1", "colour": "red"}, "unknown key"),
    ({"device": "SW1", "interface": "Gi0/1", "change": "modified"}, "added' or 'removed"),
    ({"device": "SW1", "interface": "Gi0/1", "change": "removed", "status": "up"}, "cannot also"),
    ({"device": "SW1", "interface": "Gi0/1", "field": "speed", "value": "1000"}, "'field' must be one of"),
])
def test_invalid_items(item, message):
    with pytest.raises(IntentError, match=message):
        parse_item(item, 1)


def test_example_intent_file_loads():
    intent = load_intent(REPO / "examples" / "intent.yaml")
    assert intent.change_id == "CHG-0042" and len(intent.items) >= 10
    assert intent.items[0].fields == {"name": "WIFI-GUEST"}
