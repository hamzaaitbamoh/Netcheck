from __future__ import annotations

import json
from pathlib import Path

import pytest

from netcheck.commands import load_commands
from netcheck.connection.mock import MockSession, connect_mock
from netcheck.errors import CommandFailed, ConnectionFailed, SnapshotExistsError
from netcheck.models import ConnectionMode, Phase
from netcheck.parsers import Parser, is_cli_error, parse
from netcheck.snapshot import (
    Status,
    check_not_existing,
    load_command,
    load_metadata,
    phase_dir,
    take_snapshot,
    validate_change_id,
)

from .conftest import MOCK_DIR, REPO

COMMANDS = load_commands(REPO / "commands.yaml")["cisco_ios"]["switch"]["quick"]


def mock_opener(phase: Phase):
    return lambda device: connect_mock(device, MOCK_DIR, phase)


def test_snapshot_saves_raw_parsed_and_metadata(tmp_path, ssh_device):
    snap = take_snapshot(ssh_device, COMMANDS, Phase.PRE, "CHG-1", tmp_path, mock_opener(Phase.PRE), mocked=True)
    assert snap.status == Status.OK
    assert snap.ok_count == len(COMMANDS)

    folder = phase_dir(tmp_path, "CHG-1", "SW-CORE-01", Phase.PRE)
    raw, doc = load_command(folder, "show_vlan_brief")
    assert "USERS" in raw
    assert doc["parser"] == "textfsm"
    assert {v["vlan_id"] for v in doc["parsed"]} >= {"1", "10", "20", "99"}

    meta = load_metadata(folder)
    assert meta.mode == "ssh" and meta.mocked and meta.phase == "pre"
    assert meta.device_type == "cisco_ios" and meta.target == "192.0.2.10"
    assert meta.netcheck_version and meta.started_at.endswith("+00:00")


def test_pre_and_post_differ_for_changed_device(tmp_path, ssh_device):
    for phase in Phase:
        take_snapshot(ssh_device, COMMANDS, phase, "CHG-1", tmp_path, mock_opener(phase))
    _, pre = load_command(phase_dir(tmp_path, "CHG-1", "SW-CORE-01", Phase.PRE), "show_vlan_brief")
    _, post = load_command(phase_dir(tmp_path, "CHG-1", "SW-CORE-01", Phase.POST), "show_vlan_brief")
    assert "30" not in {v["vlan_id"] for v in pre["parsed"]}
    assert "30" in {v["vlan_id"] for v in post["parsed"]}


def test_console_device_mode_recorded(tmp_path, console_device):
    snap = take_snapshot(console_device, COMMANDS, Phase.PRE, "CHG-1", tmp_path, mock_opener(Phase.PRE))
    assert snap.mode == ConnectionMode.CONSOLE.value
    assert snap.target == "COM3 @ 9600 baud"


def test_connection_failure_is_recorded_not_raised(tmp_path, ssh_device):
    def boom(device):
        raise ConnectionFailed("SW-CORE-01: cannot reach 192.0.2.10 over SSH")

    snap = take_snapshot(ssh_device, COMMANDS, Phase.PRE, "CHG-1", tmp_path, boom)
    assert snap.status == Status.FAILED and "cannot reach" in snap.error
    assert load_metadata(phase_dir(tmp_path, "CHG-1", "SW-CORE-01", Phase.PRE)).status == "failed"


def test_unexpected_exception_is_contained(tmp_path, ssh_device):
    def boom(device):
        raise RuntimeError("kaboom")

    snap = take_snapshot(ssh_device, COMMANDS, Phase.PRE, "CHG-1", tmp_path, boom)
    assert snap.status == Status.FAILED and "RuntimeError" in snap.error


class FlakySession(MockSession):
    def run(self, command: str) -> str:
        if command == "show ip route":
            raise CommandFailed("'show ip route' timed out")
        if command == "show lldp neighbors detail":
            return "                  ^\n% Invalid input detected at '^' marker.\n"
        return super().run(command)


def test_failed_and_rejected_commands_make_partial(tmp_path, ssh_device):
    opener = lambda d: FlakySession(device=d, mode=d.mode, root=MOCK_DIR / d.name, phase=Phase.PRE)  # noqa: E731
    snap = take_snapshot(ssh_device, COMMANDS, Phase.PRE, "CHG-1", tmp_path, opener)
    assert snap.status == Status.PARTIAL
    by_cmd = {c.command: c for c in snap.commands}
    assert by_cmd["show ip route"].status == "error"
    assert by_cmd["show lldp neighbors detail"].status == "error"
    assert by_cmd["show version"].status == "ok"


def test_retake_clears_stale_files(tmp_path, ssh_device):
    folder = phase_dir(tmp_path, "CHG-1", "SW-CORE-01", Phase.PRE)
    folder.mkdir(parents=True)
    (folder / "show_old_command.txt").write_text("stale")
    take_snapshot(ssh_device, COMMANDS, Phase.PRE, "CHG-1", tmp_path, mock_opener(Phase.PRE))
    assert not (folder / "show_old_command.txt").exists()


def test_check_not_existing(tmp_path, ssh_device):
    check_not_existing(tmp_path, "CHG-1", [ssh_device], Phase.PRE)
    take_snapshot(ssh_device, COMMANDS, Phase.PRE, "CHG-1", tmp_path, mock_opener(Phase.PRE))
    with pytest.raises(SnapshotExistsError, match="--force"):
        check_not_existing(tmp_path, "CHG-1", [ssh_device], Phase.PRE)
    check_not_existing(tmp_path, "CHG-1", [ssh_device], Phase.POST)


@pytest.mark.parametrize("change_id", ["../etc", "CHG 1", "", "a/b"])
def test_unsafe_change_ids_rejected(change_id):
    with pytest.raises(Exception, match="Change ID"):
        validate_change_id(change_id)


def test_parse_falls_back_to_raw_without_template():
    result = parse("cisco_ios", "show zzz-no-such-template", "some output")
    assert result.parser is Parser.RAW and result.records is None and "no ntc-templates" in result.note


def test_cli_error_detection():
    assert is_cli_error("     ^\n% Invalid input detected at '^' marker.")
    assert not is_cli_error("Gi0/1 connected")


def test_mock_missing_output_and_missing_device(tmp_path, ssh_device):
    session = connect_mock(ssh_device, MOCK_DIR, Phase.PRE)
    with pytest.raises(CommandFailed, match="no mock output"):
        session.run("show tech-support")
    with pytest.raises(ConnectionFailed, match="no mock data"):
        connect_mock(ssh_device, tmp_path, Phase.PRE)


def test_snapshot_json_is_valid(tmp_path, ssh_device):
    take_snapshot(ssh_device, COMMANDS, Phase.PRE, "CHG-1", tmp_path, mock_opener(Phase.PRE))
    folder = phase_dir(tmp_path, "CHG-1", "SW-CORE-01", Phase.PRE)
    for path in Path(folder).glob("*.json"):
        json.loads(path.read_text(encoding="utf-8"))
