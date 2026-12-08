"""Console (serial cable) transport.

Netmiko's serial login assumes a fairly clean console. Real consoles on site are
not clean: a "Press RETURN to get started" banner, a session someone left in
``(config-if)#``, a half-printed ``--More--`` page, the setup dialog on a fresh
box. If Netmiko starts while in config mode, it learns ``SW(config`` as the base
prompt and every command afterwards misbehaves.

So connecting is two steps:

1. **Wake & normalise** with raw pyserial: send RETURN, read, classify the console
   state, act (answer the dialog, quit paging, ``end`` out of config mode) until we
   reach a login prompt or an exec prompt. Opening the port ourselves also gives
   precise "port busy / not found / permission denied" errors.
2. **Hand over to Netmiko** (``cisco_ios_serial``), which handles login (or no
   login), disables paging and enters enable mode.

The state detection is a pure function of text, so it is fully unit-tested.
"""

from __future__ import annotations

import errno
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

import serial
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from netcheck.connection.base import ConnectOptions
from netcheck.connection.netmiko_session import NetmikoSession, ensure_privileged
from netcheck.credentials import Credentials
from netcheck.errors import (
    AuthenticationFailed,
    ConnectionFailed,
    ConsoleNoResponse,
    PortBusyError,
    PortNotFoundError,
    UnsupportedPlatform,
)
from netcheck.models import ConnectionMode, Device, SerialSettings

# Platform -> Netmiko serial device_type. Netmiko only ships a Cisco-style serial
# driver; FortiGate console is not supported (use SSH or a console server).
SERIAL_DEVICE_TYPES: dict[str, str] = {
    "cisco_ios": "cisco_ios_serial",
    "cisco_xe": "cisco_ios_serial",
    # NX-OS console prompts and 'terminal length 0' match the IOS serial driver closely
    # enough; Netmiko has no dedicated nxos_serial class.
    "cisco_nxos": "cisco_ios_serial",
}


class ConsoleState(StrEnum):
    PRESS_RETURN = "press-return banner"
    SETUP_DIALOG = "initial configuration dialog"
    AUTOINSTALL = "autoinstall prompt"
    MORE = "--More-- paging"
    LOGIN_USERNAME = "username prompt"
    LOGIN_PASSWORD = "password prompt"
    USER_EXEC = "user exec"
    PRIV_EXEC = "privileged exec"
    CONFIG_MODE = "configuration mode"
    UNKNOWN = "no recognisable prompt"


READY_STATES = {
    ConsoleState.LOGIN_USERNAME,
    ConsoleState.LOGIN_PASSWORD,
    ConsoleState.USER_EXEC,
    ConsoleState.PRIV_EXEC,
}

# What to send to move a console out of a non-ready state (RETURN is sent every loop anyway).
RECOVERY_INPUT: dict[ConsoleState, bytes] = {
    ConsoleState.SETUP_DIALOG: b"no\r",
    ConsoleState.AUTOINSTALL: b"yes\r",
    ConsoleState.MORE: b"q",
    ConsoleState.CONFIG_MODE: b"end\r",
}

_PROMPT_RULES: list[tuple[ConsoleState, re.Pattern[str]]] = [
    (ConsoleState.CONFIG_MODE, re.compile(r"\(config[^)]*\)#\s*$")),
    (ConsoleState.CONFIG_MODE, re.compile(r"^[\w.\-]+ \([\w.\-]+\) #\s*$")),  # FortiOS: "FW-01 (interface) #"
    (ConsoleState.PRIV_EXEC, re.compile(r"^[\w.\-/:]+ ?#\s*$")),  # FortiOS prompt has a space: "FW-01 #"
    (ConsoleState.USER_EXEC, re.compile(r"^[\w.\-/:]+>\s*$")),
    (ConsoleState.LOGIN_USERNAME, re.compile(r"(user ?name|login|user)\s*:\s*$", re.I)),
    (ConsoleState.LOGIN_PASSWORD, re.compile(r"password\s*:\s*$", re.I)),
    (ConsoleState.MORE, re.compile(r"-+\s*more\s*-+", re.I)),
    (ConsoleState.SETUP_DIALOG, re.compile(r"initial configuration dialog\?\s*\[yes/no\]:?\s*$", re.I)),
    (ConsoleState.AUTOINSTALL, re.compile(r"terminate autoinstall\?\s*\[yes\]:?\s*$", re.I)),
]
_PRESS_RETURN = re.compile(r"press return to get started", re.I)


def detect_console_state(output: str) -> ConsoleState:
    """Classify what the console is showing, from the last non-empty line."""
    lines = [line.strip() for line in output.replace("\r", "\n").split("\n") if line.strip()]
    if not lines:
        return ConsoleState.UNKNOWN
    tail = lines[-1]
    for state, pattern in _PROMPT_RULES:
        if pattern.search(tail):
            return state
    if _PRESS_RETURN.search(output):
        return ConsoleState.PRESS_RETURN
    return ConsoleState.UNKNOWN


class SerialPort(Protocol):
    def write(self, data: bytes) -> int | None: ...
    def read(self, size: int = 1) -> bytes: ...
    @property
    def in_waiting(self) -> int: ...
    def close(self) -> None: ...


SerialFactory = Callable[..., SerialPort]
Handler = Callable[..., Any]


@dataclass
class WakeResult:
    state: ConsoleState
    notes: list[str] = field(default_factory=list)


def serial_kwargs(settings: SerialSettings) -> dict[str, Any]:
    kwargs: dict[str, Any] = settings.as_pyserial_kwargs()
    if os.name == "posix":
        # Linux/macOS let two programs share a tty; ask for an exclusive lock so we
        # detect a screen/minicom session instead of interleaving with it.
        kwargs["exclusive"] = True
    return kwargs


def open_serial(settings: SerialSettings, factory: SerialFactory = serial.Serial) -> SerialPort:
    try:
        return factory(**serial_kwargs(settings), timeout=0.2, write_timeout=5)
    except (serial.SerialException, OSError) as exc:
        raise classify_serial_error(exc, settings.port) from None


def classify_serial_error(exc: BaseException, port: str) -> ConnectionFailed:
    """Turn pyserial's OS-specific errors into an actionable message."""
    text = str(exc)
    low = text.lower()
    code = getattr(exc, "errno", None)

    if code == errno.ENOENT or "filenotfound" in low or "cannot find the file" in low or "no such file" in low:
        return PortNotFoundError(f"Serial port {port} not found - run 'netcheck ports' to list available ports.")
    if code == errno.EACCES and os.name == "posix" and "lock" not in low:
        return ConnectionFailed(
            f"Permission denied on {port} - add your user to the 'dialout' group "
            "(sudo usermod -aG dialout $USER), then log out and back in."
        )
    if (
        code in (errno.EBUSY, errno.EACCES)
        or "access is denied" in low
        or "permissionerror" in low
        or "busy" in low
        or "lock" in low
    ):
        return PortBusyError(
            f"Serial port {port} is busy - close PuTTY, SecureCRT, Tera Term, screen or any other "
            "program using it, then retry."
        )
    return ConnectionFailed(f"Cannot open serial port {port}: {text}")


def read_available(port: SerialPort, wait: float, quiet: float = 0.4) -> str:
    """Read until the line goes quiet after data, or ``wait`` seconds pass."""
    deadline = time.monotonic() + wait
    last_data = None
    chunks: list[bytes] = []
    while time.monotonic() < deadline:
        data = port.read(port.in_waiting or 1)
        if data:
            chunks.append(data)
            last_data = time.monotonic()
        elif last_data is not None and time.monotonic() - last_data >= quiet:
            break
    return b"".join(chunks).decode("utf-8", errors="replace")


def wake_console(
    port: SerialPort, attempts: int = 8, read_wait: float = 3.0, quiet: float = 0.4, platform: str = "cisco_ios"
) -> WakeResult:
    """Drive the console to a login or exec prompt."""
    notes: list[str] = []
    for _ in range(attempts):
        port.write(b"\r")
        state = detect_console_state(read_available(port, read_wait, quiet))
        if state in READY_STATES:
            return WakeResult(state, notes)
        if state is ConsoleState.UNKNOWN:
            continue
        if state is ConsoleState.CONFIG_MODE and platform.startswith("fortinet"):
            # FortiOS 'end' would COMMIT a half-finished edit and 'abort' would discard it:
            # neither is netcheck's decision.
            raise ConnectionFailed(
                "The FortiGate console is inside a 'config' block (someone's unfinished edit). "
                "Finish it with 'end' or discard it with 'abort' yourself, then retry."
            )
        note = f"Console showed {state.value}"
        if state in RECOVERY_INPUT:
            port.write(RECOVERY_INPUT[state])
            note += f" - sent {RECOVERY_INPUT[state].decode().strip() or 'RETURN'!r}"
            read_available(port, read_wait, quiet)
        if note not in notes:
            notes.append(note)
    raise ConsoleNoResponse(
        "No prompt from the console. Check the cable and that the device is powered, "
        "and try another baud rate (9600 is the Cisco default; some devices use 115200)."
    )


def connect_console(
    device: Device,
    creds: Credentials,
    options: ConnectOptions,
    serial_factory: SerialFactory = serial.Serial,
    handler: Handler = ConnectHandler,
    wake: Callable[[SerialPort], WakeResult] = wake_console,
) -> NetmikoSession:
    assert device.serial is not None
    serial_type = SERIAL_DEVICE_TYPES.get(device.device_type)
    if serial_type is None:
        supported = ", ".join(sorted(SERIAL_DEVICE_TYPES))
        raise UnsupportedPlatform(
            f"{device.name}: console mode is not supported yet for {device.device_type!r} (supported: {supported})"
        )

    port = open_serial(device.serial, serial_factory)
    try:
        woke = wake(port)
    finally:
        port.close()

    timeout = options.timeout_for(ConnectionMode.CONSOLE)
    try:
        conn = handler(
            device_type=serial_type,
            serial_settings=serial_kwargs(device.serial),
            username=creds.username,
            password=creds.password,
            secret=creds.secret,
            conn_timeout=timeout,
            fast_cli=False,
        )
    except NetmikoAuthenticationException:
        hint = (
            "the console asks for a login: set NETCHECK_USERNAME / NETCHECK_PASSWORD"
            if creds.is_empty
            else "check the console/local credentials (AAA may be unreachable; try local fallback)"
        )
        raise AuthenticationFailed(f"{device.name}: console login failed - {hint}") from None
    except (serial.SerialException, OSError) as exc:
        raise classify_serial_error(exc, device.serial.port) from None
    except NetmikoTimeoutException as exc:
        raise ConnectionFailed(f"{device.name}: console timed out ({exc}); try a larger --timeout") from None

    session = NetmikoSession(
        device=device,
        mode=ConnectionMode.CONSOLE,
        conn=conn,
        read_timeout=timeout,
        warnings=list(woke.notes),
    )
    ensure_privileged(session)
    return session
