"""SSH connection tests with a fake Netmiko ConnectHandler."""

from __future__ import annotations

import paramiko
import pytest
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException, ReadTimeout

from netcheck.connection import ConnectOptions, connect
from netcheck.connection.ssh import build_ssh_params, connect_ssh, enable_legacy_ssh
from netcheck.credentials import Credentials
from netcheck.errors import AuthenticationFailed, CommandFailed, ConnectionFailed, LegacySSHUnavailable
from netcheck.models import ConnectionMode, Device

from .conftest import FakeNetmikoConn, RecordingHandler

CREDS = Credentials("netops", "pw", "en")


def test_build_params(ssh_device):
    params = build_ssh_params(ssh_device, CREDS, ConnectOptions())
    assert params["device_type"] == "cisco_ios"
    assert params["host"] == "192.0.2.10"
    assert params["username"] == "netops" and params["secret"] == "en"
    assert params["conn_timeout"] == 30.0
    assert "port" not in params


def test_build_params_custom_port_and_timeout():
    device = Device(name="FW-01", device_type="fortinet", host="192.0.2.254", port=2222)
    params = build_ssh_params(device, CREDS, ConnectOptions(timeout=5))
    assert params["port"] == 2222 and params["conn_timeout"] == 5


def test_connect_ssh_runs_commands(ssh_device):
    conn = FakeNetmikoConn(outputs={"show version": "Cisco IOS Software"})
    session = connect_ssh(ssh_device, CREDS, ConnectOptions(), handler=RecordingHandler(conn))
    assert session.mode is ConnectionMode.SSH
    assert session.run("show version") == "Cisco IOS Software"
    with session:
        pass
    assert conn.disconnected


NETMIKO_WRAPPED_KEX = (
    "A paramiko SSHException occurred during connection creation:\n\n"
    "Incompatible ssh peer (no acceptable kex algorithm)\n"
)


@pytest.mark.parametrize("error, expected, match", [
    (NetmikoAuthenticationException("auth"), AuthenticationFailed, "authentication failed"),
    (NetmikoTimeoutException("TCP connection to device failed.\n\nCommon causes..."), ConnectionFailed,
     "cannot reach 192.0.2.10"),
    (paramiko.SSHException("Incompatible ssh peer (no acceptable kex algorithm)"), ConnectionFailed,
     "only offers legacy SHA-1 key exchange, use --legacy-ssh with paramiko<4"),
    # The exact message Netmiko raised on IOSv: must not be cut after the first line.
    (NetmikoTimeoutException(NETMIKO_WRAPPED_KEX), ConnectionFailed, r"legacy SHA-1 .*no acceptable kex"),
    (paramiko.SSHException("Error reading SSH protocol banner"), ConnectionFailed,
     "SSH error: Error reading SSH protocol banner"),
])
def test_connect_ssh_error_mapping(ssh_device, error, expected, match):
    with pytest.raises(expected, match=match):
        connect_ssh(ssh_device, CREDS, ConnectOptions(), handler=RecordingHandler(error=error))


def test_command_timeout_becomes_command_failed(ssh_device):
    class SlowConn(FakeNetmikoConn):
        def send_command(self, command, read_timeout=10):
            raise ReadTimeout("pattern not detected")

    session = connect_ssh(ssh_device, CREDS, ConnectOptions(), handler=RecordingHandler(SlowConn()))
    with pytest.raises(CommandFailed, match="--timeout"):
        session.run("show tech-support")


def test_wrapped_unknown_error_keeps_underlying_cause(ssh_device):
    wrapped = NetmikoTimeoutException(
        "A paramiko SSHException occurred during connection creation:\n\nconnection reset by peer\n"
    )
    with pytest.raises(ConnectionFailed) as info:
        connect_ssh(ssh_device, CREDS, ConnectOptions(), handler=RecordingHandler(error=wrapped))
    assert "connection reset by peer" in str(info.value)
    assert "A paramiko SSHException" not in str(info.value)


def test_kex_failure_with_legacy_already_enabled(ssh_device, monkeypatch):
    import netcheck.connection.ssh as ssh_mod

    monkeypatch.setattr(ssh_mod, "_legacy_enabled", True)
    error = paramiko.SSHException("Incompatible ssh peer (no acceptable kex algorithm)")
    with pytest.raises(ConnectionFailed, match="even with --legacy-ssh"):
        connect_ssh(ssh_device, CREDS, ConnectOptions(legacy_ssh=True), handler=RecordingHandler(error=error))


@pytest.fixture(autouse=True)
def _reset_legacy(monkeypatch):
    import netcheck.connection.ssh as ssh_mod

    monkeypatch.setattr(ssh_mod, "_legacy_enabled", False)


def test_legacy_ssh_unavailable_on_modern_paramiko(monkeypatch):
    monkeypatch.setattr(paramiko.Transport, "_kex_info", {"curve25519-sha256@libssh.org": object()})
    with pytest.raises(LegacySSHUnavailable, match="paramiko<4"):
        enable_legacy_ssh()


def test_legacy_ssh_enables_sha1_when_available(monkeypatch):
    monkeypatch.setattr(paramiko.Transport, "_kex_info", {"diffie-hellman-group14-sha1": object()})
    monkeypatch.setattr(paramiko.Transport, "_preferred_kex", ("curve25519-sha256@libssh.org",))
    monkeypatch.setattr(paramiko.Transport, "_key_info", {"ssh-rsa": object()})
    monkeypatch.setattr(paramiko.Transport, "_preferred_keys", ("ssh-ed25519",))
    enable_legacy_ssh()
    assert "diffie-hellman-group14-sha1" in paramiko.Transport._preferred_kex
    assert "ssh-rsa" in paramiko.Transport._preferred_keys
    # idempotent: a second call (next device) changes nothing
    before = paramiko.Transport._preferred_kex
    enable_legacy_ssh()
    assert paramiko.Transport._preferred_kex == before


def test_connect_dispatches_by_mode(monkeypatch, ssh_device, console_device):
    import netcheck.connection.console as console_mod
    import netcheck.connection.ssh as ssh_mod

    monkeypatch.setattr(ssh_mod, "connect_ssh", lambda d, c, o: "ssh-session")
    monkeypatch.setattr(console_mod, "connect_console", lambda d, c, o: "console-session")
    assert connect(ssh_device, CREDS, ConnectOptions()) == "ssh-session"
    assert connect(console_device, CREDS, ConnectOptions()) == "console-session"
