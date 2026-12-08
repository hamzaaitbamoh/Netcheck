from __future__ import annotations

import json
import re

import pytest
from typer.testing import CliRunner

from netcheck import cli
from netcheck.diff import compare_change
from netcheck.intent import apply_intent, load_intent
from netcheck.report import build_context, render_report

from .conftest import EXAMPLE_INVENTORY, MOCK_DIR, REPO

runner = CliRunner()
INTENT = REPO / "examples" / "intent.yaml"


@pytest.fixture
def snapshots(tmp_path):
    out = tmp_path / "snapshots"
    for phase in ("pre", "post"):
        result = runner.invoke(cli.app, [phase, "-c", "CHG-0042", "-i", str(EXAMPLE_INVENTORY),
                                         "--mock", str(MOCK_DIR), "-o", str(out)])
        assert result.exit_code == 0, result.output
    return out


def test_demo_intent_results(snapshots):
    change = compare_change(snapshots, "CHG-0042")
    results = apply_intent(load_intent(INTENT), change)
    failed = {r.item.label: r.detail for r in results if r.status.value != "verified"}
    assert failed == {
        "SW-CORE-01 Gi0/7: status=up": "expected Gi0/7 status up, but it is down",
        "R1 OSPF neighbor 10.255.0.3: state=FULL": "expected OSPF neighbor 10.255.0.3 state FULL, but it is absent",
    }
    unexpected = {f.message for f in change.unexpected}
    assert "VLAN 30 (WIFI-GUEST) created" not in unexpected
    assert "Gi0/7 went down (was up)" in unexpected
    assert "OSPF adjacency with 10.255.0.3 on Gi0/2 lost (was FULL)" in unexpected


def test_report_context_verdict(snapshots):
    change = compare_change(snapshots, "CHG-0042")
    apply_intent(load_intent(INTENT), change)
    ctx = build_context(change)
    assert ctx["verdict"][0] == "critical"
    assert dict(ctx["tiles"])["Intent checks passed"] == "22/24"
    assert ctx["title"].startswith("Guest Wi-Fi VLAN 30")


def test_report_html_is_self_contained_and_escaped(snapshots):
    change = compare_change(snapshots, "CHG-0042")
    apply_intent(load_intent(INTENT), change)
    change.devices[0].findings[0].message += " <script>alert(1)</script>"
    html = render_report(change)
    assert "<script>alert" not in html and "&lt;script&gt;" in html
    assert not re.search(r'(src|href)="(https?:)?//', html)  # no external assets
    assert "4 unexpected critical change(s) need review" in html
    assert "Demo data" in html  # mock snapshots are disclosed
    assert "COM3 @ 9600 baud" in html and "console" in html  # connection mode shown


def test_report_without_intent(snapshots):
    html = render_report(compare_change(snapshots, "CHG-0042"))
    assert "No intent file was given" in html


def test_report_cli(snapshots, tmp_path):
    out = tmp_path / "r.html"
    result = runner.invoke(cli.app, ["report", "-c", "CHG-0042", "-o", str(snapshots), "--intent", str(INTENT),
                                     "--out", str(out), "--title", "Client X - CHG-0042"])
    assert result.exit_code == 0, result.output
    assert "4 unexpected critical" in result.output
    assert "Client X - CHG-0042" in out.read_text(encoding="utf-8")
    data = json.loads((snapshots / "CHG-0042" / "diff.json").read_text())
    assert len(data["intent"]["results"]) == 24


def test_diff_cli_with_intent_fail_on_counts_only_unexpected(snapshots, tmp_path):
    ok_intent = tmp_path / "ok.yaml"
    ok_intent.write_text(
        "expected:\n"
        "  - {device: SW-CORE-01, interface: Gi0/1, status: up}\n", encoding="utf-8")
    result = runner.invoke(cli.app, ["diff", "-c", "CHG-0042", "-o", str(snapshots), "--intent", str(INTENT),
                                     "--fail-on", "critical"])
    assert result.exit_code == 3
    assert "UNEXPECTED CRITICAL" in result.output and "Intent: 22/24 verified" in result.output


def test_bad_intent_file_exits_2(snapshots, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("expected:\n  - {device: SW1}\n", encoding="utf-8")
    result = runner.invoke(cli.app, ["report", "-c", "CHG-0042", "-o", str(snapshots), "--intent", str(bad)])
    assert result.exit_code == 2 and "exactly one of" in result.output


def test_report_merges_intent_mismatch_with_observed_finding(snapshots):
    change = compare_change(snapshots, "CHG-0042")
    apply_intent(load_intent(INTENT), change)
    ctx = build_context(change)
    top = [r.finding.message for r in ctx["unexpected"]]
    assert "Intent not met: expected Gi0/7 status up, but it is down" in top
    assert "Gi0/7 went down (was up)" not in top  # nested under the mismatch, not its own row
    assert "OSPF adjacency with 10.255.0.3 on Gi0/2 lost (was FULL)" not in top
    html = render_report(change)
    assert html.count("Gi0/7 went down (was up)") == 1 and "Observed:" in html
    # diff.json keeps both
    data = [f.to_dict() for f in change.findings]
    assert any(d["message"] == "Gi0/7 went down (was up)" for d in data)
    mismatch = next(d for d in data if d["message"].startswith("Intent not met: expected Gi0/7"))
    assert (mismatch["planned"], mismatch["before"], mismatch["after"]) == ("status=up", "status=up", "status=down")
