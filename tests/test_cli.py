from __future__ import annotations

import pytest
from typer.testing import CliRunner

from netcheck import cli
from netcheck.connection.ports import SerialPortInfo
from netcheck.models import Phase
from netcheck.snapshot import load_metadata, phase_dir

from .conftest import EXAMPLE_INVENTORY, MOCK_DIR

runner = CliRunner()


def run(*args: str):
    return runner.invoke(cli.app, list(args))


@pytest.fixture
def out(tmp_path):
    return tmp_path / "snapshots"


def mock_args(phase: str, out, *extra: str) -> list[str]:
    return [phase, "-c", "CHG-0042", "-i", str(EXAMPLE_INVENTORY), "--mock", str(MOCK_DIR), "-o", str(out), *extra]


def test_full_pre_post_workflow_in_mock_mode(out):
    for phase in ("pre", "post"):
        result = run(*mock_args(phase, out))
        assert result.exit_code == 0, result.output
        assert "SW-CORE-01" in result.output and "SW-ACCESS-03" in result.output
    meta = load_metadata(phase_dir(out, "CHG-0042", "SW-ACCESS-03", Phase.POST))
    assert meta.mode == "console" and meta.mocked and meta.status == "ok"


def test_existing_snapshot_needs_force(out):
    assert run(*mock_args("pre", out)).exit_code == 0
    again = run(*mock_args("pre", out))
    assert again.exit_code == 2 and "--force" in again.output
    assert run(*mock_args("pre", out, "--force")).exit_code == 0


def test_device_filter(out):
    result = run(*mock_args("pre", out, "-d", "SW-CORE-01"))
    assert result.exit_code == 0
    assert not (out / "CHG-0042" / "SW-ACCESS-03").exists()


def test_quick_serial_mode_with_mock(out):
    result = run("pre", "-c", "CHG-0042", "--serial", "COM3", "--type", "cisco_ios",
                 "--name", "SW-ACCESS-03", "--mock", str(MOCK_DIR), "-o", str(out))
    assert result.exit_code == 0, result.output
    assert load_metadata(phase_dir(out, "CHG-0042", "SW-ACCESS-03", Phase.PRE)).mode == "console"


def test_failed_device_does_not_stop_others_and_exit_code_is_1(out, tmp_path):
    inv = tmp_path / "inv.yaml"
    inv.write_text(
        "devices:\n"
        "  - {name: SW-GHOST, host: 192.0.2.99, device_type: cisco_ios}\n"
        "  - {name: FW-01, host: 192.0.2.254, device_type: fortinet}\n"
        "  - {name: SW-CORE-01, host: 192.0.2.10, device_type: cisco_ios}\n",
        encoding="utf-8",
    )
    result = run("pre", "-c", "CHG-1", "-i", str(inv), "--mock", str(MOCK_DIR), "-o", str(out))
    assert result.exit_code == 1
    assert load_metadata(phase_dir(out, "CHG-1", "SW-CORE-01", Phase.PRE)).status == "ok"
    ghost = load_metadata(phase_dir(out, "CHG-1", "SW-GHOST", Phase.PRE))
    assert ghost.status == "failed" and "no mock data" in ghost.error
    fw = load_metadata(phase_dir(out, "CHG-1", "FW-01", Phase.PRE))
    assert fw.status == "failed" and "No commands defined" in fw.error


@pytest.mark.parametrize("args, message", [
    (["pre", "-c", "CHG-1"], "inventory"),
    (["pre", "-c", "CHG-1", "--serial", "COM3"], "--name"),
    (["pre", "-c", "../x", "--serial", "COM3", "--name", "SW1"], "Change ID"),
    (["pre", "-c", "CHG-1", "-i", "missing.yaml"], "not found"),
])
def test_usage_errors_exit_2(args, message):
    result = run(*args)
    assert result.exit_code == 2
    assert message in result.output


def test_ports_lists_serial_ports(monkeypatch):
    import netcheck.connection.ports as ports_mod

    monkeypatch.setattr(ports_mod, "list_serial_ports",
                        lambda: [SerialPortInfo("COM3", "Prolific USB-to-Serial Comm Port (COM3)", "USB VID:PID=067B:2303")])
    result = run("ports")
    assert result.exit_code == 0 and "COM3" in result.output and "Prolific" in result.output


def test_ports_none_found(monkeypatch):
    import netcheck.connection.ports as ports_mod

    monkeypatch.setattr(ports_mod, "list_serial_ports", lambda: [])
    assert "No serial ports" in run("ports").output


def test_legacy_ssh_warning_printed_once_per_run(monkeypatch, tmp_path, out):
    import netcheck.connection.ssh as ssh_mod

    calls = []
    monkeypatch.setattr(ssh_mod, "enable_legacy_ssh", lambda: calls.append(1))
    monkeypatch.setattr(cli, "connect", lambda d, c, o: (_ for _ in ()).throw(
        ssh_mod.ConnectionFailed(f"{d.name}: unreachable")))
    monkeypatch.setenv("NETCHECK_USERNAME", "netops")
    monkeypatch.setenv("NETCHECK_PASSWORD", "pw")
    monkeypatch.setenv("NETCHECK_SECRET", "")
    inv = tmp_path / "inv.yaml"
    inv.write_text("devices:\n" + "".join(
        f"  - {{name: R{i}, host: 192.0.2.{i}, device_type: cisco_ios, role: router}}\n" for i in (1, 2, 3)
    ), encoding="utf-8")
    result = run("pre", "-c", "CHG-1", "-i", str(inv), "--legacy-ssh", "-o", str(out))
    assert result.exit_code == 1
    assert calls == [1]
    assert result.output.count("SHA-1") == 1


def test_legacy_ssh_unavailable_stops_before_any_device(monkeypatch, tmp_path, out):
    import netcheck.connection.ssh as ssh_mod

    def unavailable():
        raise ssh_mod.LegacySSHUnavailable("--legacy-ssh: paramiko 5.1.0 no longer implements SHA-1")

    monkeypatch.setattr(ssh_mod, "enable_legacy_ssh", unavailable)
    monkeypatch.setenv("NETCHECK_USERNAME", "netops")
    monkeypatch.setenv("NETCHECK_PASSWORD", "pw")
    result = run("pre", "-c", "CHG-1", "-i", str(EXAMPLE_INVENTORY), "--legacy-ssh", "-o", str(out))
    assert result.exit_code == 2 and "paramiko 5.1.0" in result.output
    assert not out.exists()


def test_quick_serial_mode_role_router(out):
    result = run("pre", "-c", "CHG-1", "--serial", "COM3", "--name", "R1", "--role", "router",
                 "--mock", str(MOCK_DIR), "-o", str(out))
    assert result.exit_code == 0, result.output
    meta = load_metadata(phase_dir(out, "CHG-1", "R1", Phase.PRE))
    assert meta.role == "router"
    assert "show ip ospf neighbor" in {c.command for c in meta.commands}


def test_version():
    assert "netcheck 0.1.0" in run("--version").output
