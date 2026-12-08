"""NX-OS and FortiGate: normalization from realistic output, and the demo change."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from netcheck import cli
from netcheck.diff import compare_change
from netcheck.intent import apply_intent, load_intent
from netcheck.normalize.model import Section
from netcheck.parsers import parse

from .conftest import EXAMPLE_INVENTORY, MOCK_DIR, REPO
from .helpers import mock_state


def test_nxos_state():
    s = mock_state("LEAF-01", "switch", "post", "cisco_nxos")
    assert (s.info.hostname, s.info.version, s.info.model) == ("LEAF-01", "9.3(12)", "C9300v")
    assert s.info.uptime_minutes == (12 * 24 + 3) * 60 + 47
    eth10 = s.interfaces["Eth1/10"]
    assert (eth10.status, eth10.mode, eth10.access_vlan, eth10.description) == ("up", "access", 40, "BACKUP-SRV-01")
    assert s.interfaces["Eth1/1"].trunk_vlans == {10, 20, 40}
    assert s.interfaces["Eth1/6"].status == "admin-down"
    assert s.interfaces["Eth1/5"].description is None  # "--" is no description
    assert s.interfaces["Vlan40"].ip_address == "10.20.40.1" and s.interfaces["Vlan40"].protocol == "up"
    assert s.routes["10.20.40.0/24"].protocol == "C" and s.routes["10.20.40.0/24"].next_hops == ("Vlan40",)
    assert s.routes["0.0.0.0/0"].protocol == "S" and s.routes["0.0.0.0/0"].next_hops == ("10.20.0.1",)
    assert s.routes["10.255.10.1/32"].protocol == "C"  # direct wins over local
    assert ("cdp", "Eth1/1", "spine-01") in s.neighbors
    assert s.neighbors[("lldp", "Eth1/1", "spine-01")].remote_interface == "Eth1/11"
    assert all(not m.port.startswith("sup") for m in s.macs) and len(s.macs) == 4
    assert s.stp_roots[10].root_port == "Eth1/1"
    assert "vlan 40" in s.config and Section.CONFIG in s.sections


def test_fortinet_state():
    s = mock_state("FW-01", "firewall", "post", "fortinet")
    assert (s.info.hostname, s.info.model, s.info.version, s.info.serial) == (
        "FW-01", "FortiGate-60F", "7.2.8", "FGT60FTK2209ZZZZ")
    assert s.interfaces["dmz"].status == "up" and s.interfaces["dmz"].ip_address == "10.40.0.1"
    assert s.interfaces["wan2"].ip_address is None
    assert s.routes["0.0.0.0/0"].protocol == "S" and s.routes["0.0.0.0/0"].next_hops == ("198.51.100.1",)
    assert s.routes["10.40.0.0/24"].next_hops == ("dmz",)
    assert "firewall policy > 12" in s.config
    assert "set allowaccess ping https ssh http telnet" in s.config["system interface > wan1"]
    assert s.unmodelled == {}  # 'show' is the config, not a text diff


def test_fortios7_routing_legend_workaround():
    raw = (MOCK_DIR / "FW-01" / "pre" / "get_router_info_routing_table_all.txt").read_text()
    assert "V - BGP VPNv4" in raw  # the real-world line is still in the saved output
    assert parse("fortinet", "get router info routing-table all", raw).parser.value == "textfsm"


@pytest.fixture(scope="module")
def change(tmp_path_factory):
    out = tmp_path_factory.mktemp("vendors") / "snapshots"
    runner = CliRunner()
    for phase in ("pre", "post"):
        result = runner.invoke(cli.app, [phase, "-c", "CHG-0042", "-i", str(EXAMPLE_INVENTORY),
                                         "--mock", str(MOCK_DIR), "-o", str(out)])
        assert result.exit_code == 0, result.output
    diff = compare_change(out, "CHG-0042")
    apply_intent(load_intent(REPO / "examples" / "intent.yaml"), diff)
    return diff


def findings(change, device):
    return [f for d in change.devices if d.device == device for f in d.findings]


def test_nxos_planned_change_fully_expected(change):
    leaf = [f for f in findings(change, "LEAF-01") if f.category != "security"]
    assert leaf and all(f.expected for f in leaf), [f.message for f in leaf if not f.expected]
    # ...but the planned work introduced a risk, and a met intent does not hide it
    new = [f for f in findings(change, "LEAF-01") if f.category == "security" and f.change == "introduced"]
    assert [f.message for f in new] == ["BPDU Guard missing on access ports: Eth1/10 (new in this change)"]
    assert not new[0].expected
    assert any(f.object == "global: vlan" for f in leaf)  # 'vlan 1,10,20' -> '...,40' claimed by VLAN 40


def test_fortigate_unplanned_admin_access_is_unexpected(change):
    fw = findings(change, "FW-01")
    sec = {f.object: f for f in fw if f.category == "security"}
    assert sec["forti_telnet"].change == "introduced" and sec["forti_telnet"].severity.name == "CRITICAL"
    unexpected = [f for f in fw if not f.expected]
    assert [f.object for f in unexpected if f.category == "config"] == ["system interface > wan1"]
    assert any(f.object == "firewall policy > 12" and f.expected for f in fw)
