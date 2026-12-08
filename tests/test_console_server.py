"""Console server (telnet/SSH to a console line) - fully faked, no network."""

from __future__ import annotations

from typing import Any

import pytest
from netmiko.exceptions import NetmikoAuthenticationException
from typer.testing import CliRunner

from netcheck import cli
from netcheck.connection import ConnectOptions
from netcheck.connection.console import ConsoleState, detect_console_state, wake_console
from netcheck.connection.console_server import connect_console_server
from netcheck.credentials import Credentials, resolve_credentials
from netcheck.errors import AuthenticationFailed, ConnectionFailed, CredentialsError, PortBusyError, UnsupportedPlatform
from netcheck.errors import InventoryError
from netcheck.inventory import parse_device
from netcheck.models import ConnectionMode, ConsoleServer, Device, Phase
from netcheck.snapshot import load_metadata, phase_dir

from .conftest import MOCK_DIR


class FakeTermServerConn:
    """A Netmiko terminal-server connection attached to a scripted device console."""

    def __init__(self, state: str = "priv", password: str = "pw", hostname: str = "SW1") -> None:
        self.state, self.password, self.hostname = state, password, hostname
        self.out = ""
        self.written: list[str] = []
        self.disconnected = False
        self.enabled = True

    def write_channel(self, data: str) -> None:
        self.written.append(data)
        h = self.hostname
        if self.state == "banner":
            self.state, self.out = "login", self.out + f"\r\n{h} con0 is now available\r\n\r\nPress RETURN to get started.\r\n"
        elif self.state == "login":  # any input (RETURN) -> username prompt
            self.state, self.out = "username", self.out + "\r\nUser Access Verification\r\n\r\nUsername: "
        elif self.state == "username":  # username sent -> password prompt
            self.state, self.out = "password_check", self.out + "\r\nPassword: "
        elif self.state == "password_check":
            if data.strip() == self.password:
                self.state, self.out = "priv", self.out + f"\r\n{h}#"
            else:
                self.state, self.out = "login", self.out + "\r\n% Login invalid\r\n\r\nUsername: "
        elif self.state == "forti_config":
            self.out += f"\r\n{h} (interface) # "
        elif self.state == "forti":
            self.out += f"\r\n{h} # "
        elif self.state == "config":
            if data == "end\r":
                self.state = "priv"
            self.out += f"\r\n{h}(config-if)#" if self.state == "config" else f"\r\n{h}#"
        else:
            self.out += f"\r\n{h}#"

    def read_channel(self) -> str:
        out, self.out = self.out, ""
        return out

    def check_enable_mode(self) -> bool:
        return self.enabled

    def enable(self) -> None:
        self.enabled = True

    def disconnect(self) -> None:
        self.disconnected = True


class Recorder:
    def __init__(self, conn: Any = None, error: Exception | None = None) -> None:
        self.conn, self.error, self.calls, self.redispatched = conn, error, [], []

    def handler(self, **kw: Any) -> Any:
        self.calls.append(kw)
        if self.error:
            raise self.error
        return self.conn

    def redispatch(self, conn: Any, device_type: str) -> None:
        self.redispatched.append(device_type)


def fast_wake(port, platform="cisco_ios"):
    return wake_console(port, attempts=6, read_wait=0.05, quiet=0.01, platform=platform)


def device(device_type: str = "cisco_ios", protocol: str = "telnet") -> Device:
    return Device(name="SW1", device_type=device_type,
                  console_server=ConsoleServer(host="192.0.2.200", port=2003, protocol=protocol))


def connect(dev: Device, rec: Recorder, creds: Credentials = Credentials("netops", "pw")):
    import netcheck.connection.console_server as mod

    real = mod.login_device
    mod.login_device = lambda port, c, s, d, read_wait=0.05, quiet=0.01: real(port, c, s, d, 0.05, 0.01)
    try:
        return connect_console_server(dev, creds, ConnectOptions(), handler=rec.handler,
                                      redispatcher=rec.redispatch, wake=fast_wake)
    finally:
        mod.login_device = real


def test_telnet_line_already_at_prompt():
    rec = Recorder(FakeTermServerConn("priv"))
    session = connect(device(), rec)
    call = rec.calls[0]
    assert (call["device_type"], call["host"], call["port"]) == ("generic_termserver_telnet", "192.0.2.200", 2003)
    assert call["conn_timeout"] == 90.0  # console speed, console timeout
    assert rec.redispatched == ["cisco_ios"]
    assert session.mode is ConnectionMode.CONSOLE_SERVER


def test_banner_then_device_login_with_device_credentials():
    conn = FakeTermServerConn("banner", password="pw")
    rec = Recorder(conn)
    connect(device(), rec)
    assert "netops\r" in conn.written and "pw\r" in conn.written
    assert rec.redispatched == ["cisco_ios"]


def test_wrong_device_password():
    rec = Recorder(FakeTermServerConn("banner", password="right"))
    with pytest.raises(AuthenticationFailed, match="device login on the console failed"):
        connect(device(), rec, Credentials("netops", "wrong"))
    assert rec.conn.disconnected and rec.redispatched == []


def test_config_mode_left_on_ios_is_exited():
    conn = FakeTermServerConn("config")
    session = connect(device(), Recorder(conn))
    assert "end\r" in conn.written
    assert any("configuration mode" in w for w in session.warnings)


def test_fortigate_config_block_is_never_committed_or_aborted():
    conn = FakeTermServerConn("forti_config", hostname="FW-01")
    with pytest.raises(ConnectionFailed, match="Finish it with 'end' or discard it with 'abort' yourself"):
        connect(device("fortinet"), Recorder(conn))
    assert "end\r" not in conn.written and "abort\r" not in conn.written


def test_fortigate_prompt_redispatched_to_fortinet():
    rec = Recorder(FakeTermServerConn("forti", hostname="FW-01"))
    connect(device("fortinet", "ssh"), rec, Credentials("admin", "pw", cs_username="cs", cs_password="cspw"))
    call = rec.calls[0]
    assert (call["device_type"], call["username"], call["password"]) == ("terminal_server", "cs", "cspw")
    assert rec.redispatched == ["fortinet"]


def test_line_busy_or_refused():
    with pytest.raises(PortBusyError, match="in use by another session"):
        connect(device(), Recorder(error=ConnectionRefusedError(10061, "Connection refused")))


def test_console_server_login_rejected():
    with pytest.raises(AuthenticationFailed, match="NETCHECK_CS_USERNAME"):
        connect(device(protocol="ssh"), Recorder(error=NetmikoAuthenticationException("bad")))


def test_unsupported_platform():
    with pytest.raises(UnsupportedPlatform):
        connect(device("juniper_junos"), Recorder(FakeTermServerConn()))


@pytest.mark.parametrize("text, state", [
    ("\r\nFW-01 # ", ConsoleState.PRIV_EXEC),
    ("\r\nFW-01 (interface) # ", ConsoleState.CONFIG_MODE),
    ("\r\nFW-01 login: ", ConsoleState.LOGIN_USERNAME),
])
def test_fortios_prompts(text, state):
    assert detect_console_state(text) is state


# --- inventory / credentials / CLI ------------------------------------------------------

def test_inventory_console_server_entry():
    d = parse_device({"name": "SW9", "device_type": "cisco_ios", "console_server": "192.0.2.200",
                      "console_port": 3009, "console_protocol": "SSH"})
    assert d.mode is ConnectionMode.CONSOLE_SERVER and d.target == "192.0.2.200:3009 (ssh)"


@pytest.mark.parametrize("entry, message", [
    ({"console_server": "192.0.2.200"}, "console_port"),
    ({"console_server": "192.0.2.200", "console_port": 2003, "console_protocol": "rlogin"}, "telnet or ssh"),
    ({"console_server": "192.0.2.200", "console_port": 2003, "host": "192.0.2.1"}, "exactly one of"),
    ({"host": "192.0.2.1", "console_port": 2003}, "needs 'console_server'"),
    ({"console_server": "192.0.2.200", "console_port": 2003, "baudrate": 9600}, "console_port"),
])
def test_inventory_console_server_errors(entry, message):
    with pytest.raises(InventoryError, match=message):
        parse_device({"name": "SW9", "device_type": "cisco_ios", **entry})


def test_console_server_credentials_only_when_needed():
    env = {"NETCHECK_USERNAME": "", "NETCHECK_PASSWORD": "", "NETCHECK_SECRET": ""}
    assert resolve_credentials(True, env=env).cs_username == ""
    creds = resolve_credentials(True, env={**env, "NETCHECK_CS_USERNAME": "cs", "NETCHECK_CS_PASSWORD": "x"},
                                need_console_server=True)
    assert (creds.cs_username, creds.cs_password) == ("cs", "x")
    with pytest.raises(CredentialsError, match="NETCHECK_CS_USERNAME"):
        resolve_credentials(True, env=env, need_console_server=True, interactive=False)


def test_cli_quick_console_server_mode(tmp_path):
    out = tmp_path / "snapshots"
    result = CliRunner().invoke(cli.app, ["pre", "-c", "CHG-1", "--console-server", "192.0.2.200",
                                          "--console-port", "2003", "--name", "SW-ACCESS-03",
                                          "--mock", str(MOCK_DIR), "-o", str(out)])
    assert result.exit_code == 0, result.output
    meta = load_metadata(phase_dir(out, "CHG-1", "SW-ACCESS-03", Phase.PRE))
    assert meta.mode == "console-server" and meta.target == "192.0.2.200:2003 (telnet)"


def test_cli_console_server_needs_port():
    result = CliRunner().invoke(cli.app, ["pre", "-c", "CHG-1", "--console-server", "192.0.2.200", "--name", "X"])
    assert result.exit_code == 2 and "--console-port" in result.output
