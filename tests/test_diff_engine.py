"""End-to-end diff on the shipped mock data (the demo scenario)."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from netcheck import cli
from netcheck.diff import Severity, compare_change
from netcheck.diff.findings import Finding

from .conftest import EXAMPLE_INVENTORY, MOCK_DIR

runner = CliRunner()


@pytest.fixture
def snapshots(tmp_path):
    out = tmp_path / "snapshots"
    for phase in ("pre", "post"):
        result = runner.invoke(cli.app, [phase, "-c", "CHG-0042", "-i", str(EXAMPLE_INVENTORY),
                                         "--mock", str(MOCK_DIR), "-o", str(out)])
        assert result.exit_code == 0, result.output
    return out


def messages(diff, device):
    return {f.message: f for d in diff.devices if d.device == device for f in d.findings}


def test_demo_switch_findings(snapshots):
    diff = compare_change(snapshots, "CHG-0042")
    core = messages(diff, "SW-CORE-01")
    assert core["Gi0/7 went down (was up)"].severity == Severity.CRITICAL
    assert any(m.startswith("CDP neighbor AP-LOBBY-01 on Gi0/7 disappeared") for m in core)
    assert "Gi0/5 changed from access in VLAN 20 (IOT) to trunk (allowed VLANs 10,30, native 10)" in core
    assert "VLAN 30 (WIFI-GUEST) created" in core
    assert "Trunk Gi0/1 allowed VLANs added 30 (now 10,20,30,99)" in core
    assert "Route 10.10.30.0/24 added (connected via Vlan30)" in core
    assert any("no longer seen on Gi0/7" in m for m in core)


def test_demo_unchanged_device_has_no_findings(snapshots):
    diff = compare_change(snapshots, "CHG-0042")
    found = messages(diff, "SW-ACCESS-03").values()
    # only pre-existing posture issues, no change
    assert found and all(f.category == "security" and f.change == "existing" for f in found)


def test_demo_router_findings(snapshots):
    diff = compare_change(snapshots, "CHG-0042")
    r1 = messages(diff, "R1")
    assert r1["OSPF adjacency with 10.255.0.3 on Gi0/2 lost (was FULL)"].severity == Severity.CRITICAL
    assert "Route 10.30.0.0/24 now via 10.0.12.2 (was via 10.0.13.2), metric 2 -> 3" in r1
    assert "Gi0/3 description set to 'RESERVED-CUSTOMER-B'" in r1
    text = next(f for f in r1.values() if f.category == "text")
    assert "+     GigabitEthernet0/2" in text.details  # the passive-interface mistake is visible
    # BGP counters/uptimes changed but nothing meaningful did: no BGP finding.
    assert not any(f.category == "bgp" for f in r1.values())


def test_missing_post_and_failed_post(snapshots, tmp_path):
    import shutil

    shutil.rmtree(snapshots / "CHG-0042" / "R1" / "post")
    meta_path = snapshots / "CHG-0042" / "SW-CORE-01" / "post" / "metadata.json"
    meta = json.loads(meta_path.read_text())
    meta.update(status="failed", error="SW-CORE-01: cannot reach 192.0.2.10 over SSH")
    meta_path.write_text(json.dumps(meta))

    diff = compare_change(snapshots, "CHG-0042")
    r1 = [d for d in diff.devices if d.device == "R1"][0].findings
    assert r1[0].change == "missing_post"
    core = [d for d in diff.devices if d.device == "SW-CORE-01"][0].findings
    assert core[0].change == "post_failed" and core[0].severity == Severity.CRITICAL


def test_diff_cli_saves_json_and_fail_on(snapshots):
    result = runner.invoke(cli.app, ["diff", "-c", "CHG-0042", "-o", str(snapshots)])
    assert result.exit_code == 0, result.output
    assert "OSPF adjacency with 10.255.0.3" in result.output
    assert "No changes detected" in result.output
    data = json.loads((snapshots / "CHG-0042" / "diff.json").read_text())
    findings = [Finding.from_dict(f) for d in data["devices"] for f in d["findings"]]
    assert any(f.severity == Severity.CRITICAL for f in findings)
    assert data["devices"][0]["pre"]["mode"] in {"ssh", "console"}

    assert runner.invoke(cli.app, ["diff", "-c", "CHG-0042", "-o", str(snapshots), "--fail-on", "critical"]).exit_code == 3


def test_diff_cli_min_severity_and_details(snapshots):
    result = runner.invoke(cli.app, ["diff", "-c", "CHG-0042", "-o", str(snapshots), "-s", "critical", "--details"])
    assert result.exit_code == 0
    assert "VLAN 30 (WIFI-GUEST) created" not in result.output
    assert "Gi0/7 went down" in result.output


@pytest.mark.parametrize("args, message", [
    (["diff", "-c", "CHG-NOPE"], "No snapshots"),
    (["diff", "-c", "CHG-0042", "-s", "loud"], "--min-severity"),
])
def test_diff_cli_errors(args, message, snapshots):
    result = runner.invoke(cli.app, [*args, "-o", str(snapshots)])
    assert result.exit_code == 2 and message in result.output
