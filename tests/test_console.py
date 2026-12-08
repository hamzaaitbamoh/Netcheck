"""Console (serial) connection tests - no hardware: pyserial and Netmiko are faked."""

from __future__ import annotations

import errno

import pytest
import serial
from netmiko.exceptions import NetmikoAuthenticationException

from netcheck.connection.base import ConnectOptions
from netcheck.connection.console import (
    ConsoleState,
    WakeResult,
    classify_serial_error,
    connect_console,
    detect_console_state,
    open_serial,
    wake_console,
)
from netcheck.credentials import Credentials
from netcheck.errors import (
    AuthenticationFailed,
    ConsoleNoResponse,
    PortBusyError,
    PortNotFoundError,
    UnsupportedPlatform,
)
from netcheck.models import ConnectionMode, Device, SerialSettings

from .conftest import FakeNetmikoConn, RecordingHandler


class FakeConsole:
    """A scripted serial port that behaves like an IOS console.

    ``state`` is one of: banner, setup, more, config, user, priv, login, silent.
    """

    def __init__(self, state: str, hostname: str = "SW-ACCESS-03") -> None:
        self.state = state
        self.hostname = hostname
        self.buffer = b""
        self.written: list[bytes] = []
        self.closed = False

    # -- what the "device" prints in response to input
    def _respond(self, data: bytes) -> str:
        h = self.hostname
        if self.state == "silent":
            return ""
        if self.state == "banner":
            self.state = "user"
            return f"\r\n{h} con0 is now available\r\n\r\n\r\nPress RETURN to get started.\r\n"
        if self.state == "setup":
            if data == b"no\r":
                self.state = "banner"
                return "\r\nPress RETURN to get started!\r\n"
            return "\r\nWould you like to enter the initial configuration dialog? [yes/no]: "
        if self.state == "more":
            if data == b"q":
                self.state = "priv"
                return f"\r\n{h}#"
            return " --More-- "
        if self.state == "config":
            if data == b"end\r":
                self.state = "priv"
                return f"\r\n{h}#"
            return f"\r\n{h}(config-if)#"
        if self.state == "user":
            return f"\r\n{h}>"
        if self.state == "priv":
            return f"\r\n{h}#"
        if self.state == "login":
            return "\r\n\r\nUser Access Verification\r\n\r\nUsername: "
        raise AssertionError(self.state)

    def write(self, data: bytes) -> int:
        self.written.append(data)
        self.buffer += self._respond(data).encode()
        return len(data)

    def read(self, size: int = 1) -> bytes:
        chunk, self.buffer = self.buffer[:size], self.buffer[size:]
        return chunk

    @property
    def in_waiting(self) -> int:
        return len(self.buffer)

    def close(self) -> None:
        self.closed = True


def fast_wake(port):
    return wake_console(port, attempts=5, read_wait=0.05, quiet=0.005)


# --- pure state detection -----------------------------------------------------------

@pytest.mark.parametrize("text, state", [
    ("SW1 con0 is now available\r\n\r\nPress RETURN to get started.\r\n", ConsoleState.PRESS_RETURN),
    ("\r\nSW1>", ConsoleState.USER_EXEC),
    ("\r\nSW1#", ConsoleState.PRIV_EXEC),
    ("\r\nSW1(config)#", ConsoleState.CONFIG_MODE),
    ("\r\nSW1(config-if)#", ConsoleState.CONFIG_MODE),
    ("\r\nSW1(config-router)# ", ConsoleState.CONFIG_MODE),
    ("User Access Verification\r\n\r\nUsername: ", ConsoleState.LOGIN_USERNAME),
    ("\r\nPassword: ", ConsoleState.LOGIN_PASSWORD),
    ("Vlan10 ... \r\n --More-- ", ConsoleState.MORE),
    ("Would you like to enter the initial configuration dialog? [yes/no]: ", ConsoleState.SETUP_DIALOG),
    ("Would you like to terminate autoinstall? [yes]: ", ConsoleState.AUTOINSTALL),
    ("", ConsoleState.UNKNOWN),
    ("\x00\x00garbage at wrong baud \xff", ConsoleState.UNKNOWN),
])
def test_detect_console_state(text, state):
    assert detect_console_state(text) is state


# --- wake sequence --------------------------------------------------------------------

def test_wake_press_return_banner_reaches_user_exec():
    port = FakeConsole("banner")
    result = fast_wake(port)
    assert result.state is ConsoleState.USER_EXEC
    assert any("press-return" in n for n in result.notes)


def test_wake_exits_config_mode_with_end():
    port = FakeConsole("config")
    result = fast_wake(port)
    assert result.state is ConsoleState.PRIV_EXEC
    assert b"end\r" in port.written
    assert any("configuration mode" in n for n in result.notes)


def test_wake_quits_more_paging():
    port = FakeConsole("more")
    assert fast_wake(port).state is ConsoleState.PRIV_EXEC
    assert b"q" in port.written


def test_wake_answers_setup_dialog():
    port = FakeConsole("setup")
    assert fast_wake(port).state is ConsoleState.USER_EXEC
    assert b"no\r" in port.written


@pytest.mark.parametrize("state, expected", [
    ("priv", ConsoleState.PRIV_EXEC),
    ("user", ConsoleState.USER_EXEC),
    ("login", ConsoleState.LOGIN_USERNAME),
])
def test_wake_already_ready(state, expected):
    result = fast_wake(FakeConsole(state))
    assert result.state is expected and result.notes == []


def test_wake_no_response_gives_cable_and_baud_hint():
    with pytest.raises(ConsoleNoResponse, match="baud"):
        fast_wake(FakeConsole("silent"))


# --- port errors -----------------------------------------------------------------------

def test_busy_port_windows_message():
    exc = serial.SerialException("could not open port 'COM3': PermissionError(13, 'Access is denied.', None, 5)")
    err = classify_serial_error(exc, "COM3")
    assert isinstance(err, PortBusyError)
    assert "PuTTY" in str(err)


def test_busy_port_linux_ebusy():
    exc = serial.SerialException(errno.EBUSY, "could not open port /dev/ttyUSB0: [Errno 16] Device or resource busy")
    assert isinstance(classify_serial_error(exc, "/dev/ttyUSB0"), PortBusyError)


def test_missing_port():
    exc = serial.SerialException("could not open port 'COM9': FileNotFoundError(2, 'The system cannot find the file specified.', None, 2)")
    err = classify_serial_error(exc, "COM9")
    assert isinstance(err, PortNotFoundError)
    assert "netcheck ports" in str(err)


def test_open_serial_maps_errors():
    def busy(**kwargs):
        raise serial.SerialException("could not open port 'COM3': PermissionError(13, 'Access is denied.', None, 5)")

    with pytest.raises(PortBusyError):
        open_serial(SerialSettings(port="COM3"), factory=busy)


def test_open_serial_passes_settings():
    seen = {}

    def factory(**kwargs):
        seen.update(kwargs)
        return FakeConsole("priv")

    open_serial(SerialSettings(port="COM5", baudrate=115200, parity="E"), factory=factory)
    assert (seen["port"], seen["baudrate"], seen["parity"], seen["bytesize"]) == ("COM5", 115200, "E", 8)


# --- full connect --------------------------------------------------------------------

def make_console_device(device_type: str = "cisco_ios") -> Device:
    return Device(name="SW-ACCESS-03", device_type=device_type, serial=SerialSettings(port="COM3"))


def test_connect_console_hands_over_to_netmiko_serial():
    port = FakeConsole("config")
    handler = RecordingHandler()
    session = connect_console(
        make_console_device(), Credentials(), ConnectOptions(),
        serial_factory=lambda **kw: port, handler=handler, wake=fast_wake,
    )
    call = handler.calls[0]
    assert call["device_type"] == "cisco_ios_serial"
    assert call["serial_settings"]["port"] == "COM3"
    assert call["serial_settings"]["baudrate"] == 9600
    assert call["username"] == "" and call["password"] == ""
    assert call["conn_timeout"] == 90.0  # console default is longer than SSH
    assert port.closed, "probe port must be released before Netmiko opens it"
    assert session.mode is ConnectionMode.CONSOLE
    assert any("configuration mode" in w for w in session.warnings)


def test_connect_console_custom_timeout():
    handler = RecordingHandler()
    connect_console(make_console_device(), Credentials(), ConnectOptions(timeout=200),
                    serial_factory=lambda **kw: FakeConsole("priv"), handler=handler, wake=fast_wake)
    assert handler.calls[0]["conn_timeout"] == 200


def test_connect_console_enters_enable_when_in_user_exec():
    conn = FakeNetmikoConn(enabled=False)
    session = connect_console(make_console_device(), Credentials(), ConnectOptions(),
                              serial_factory=lambda **kw: FakeConsole("user"),
                              handler=RecordingHandler(conn), wake=fast_wake)
    assert conn.enabled and session.warnings == []


def test_connect_console_enable_failure_is_warning_not_error():
    conn = FakeNetmikoConn(enabled=False, enable_error=ValueError("Failed to enter enable mode"))
    session = connect_console(make_console_device(), Credentials(), ConnectOptions(),
                              serial_factory=lambda **kw: FakeConsole("user"),
                              handler=RecordingHandler(conn), wake=fast_wake)
    assert any("user exec" in w for w in session.warnings)


def test_connect_console_login_required_but_no_credentials():
    handler = RecordingHandler(error=NetmikoAuthenticationException("Login failed"))
    with pytest.raises(AuthenticationFailed, match="NETCHECK_USERNAME"):
        connect_console(make_console_device(), Credentials(), ConnectOptions(),
                        serial_factory=lambda **kw: FakeConsole("login"), handler=handler, wake=fast_wake)


def test_connect_console_busy_port_never_reaches_netmiko():
    handler = RecordingHandler()

    def busy(**kwargs):
        raise serial.SerialException("could not open port 'COM3': PermissionError(13, 'Access is denied.', None, 5)")

    with pytest.raises(PortBusyError, match="close PuTTY"):
        connect_console(make_console_device(), Credentials(), ConnectOptions(),
                        serial_factory=busy, handler=handler, wake=fast_wake)
    assert handler.calls == []


def test_connect_console_unsupported_platform():
    with pytest.raises(UnsupportedPlatform, match="fortinet"):
        connect_console(make_console_device("fortinet"), Credentials(), ConnectOptions(),
                        serial_factory=lambda **kw: FakeConsole("priv"), handler=RecordingHandler(),
                        wake=lambda p: WakeResult(ConsoleState.PRIV_EXEC))
