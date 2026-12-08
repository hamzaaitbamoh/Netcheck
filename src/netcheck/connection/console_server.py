"""Console server transport: a device console reached over the network.

Typical targets:

* Cisco terminal server, reverse telnet to ``2000 + line`` (no auth on the line)
* Opengear: telnet ``2000 + port`` or SSH ``3000 + port`` (console-server login)

Same idea as the console cable, over TCP instead of pyserial:

1. connect with Netmiko's terminal-server driver (raw channel, no prompt logic),
2. wake and normalise the console with the same state machine as the cable
   (RETURN banner, setup dialog, --More--, config mode),
3. log in to the device if it asks (device credentials, not the console server's),
4. ``redispatch`` the channel to the device's own Netmiko driver (prompt, paging).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from netmiko import ConnectHandler, redispatch
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from netcheck.connection.base import ConnectOptions
from netcheck.connection.console import (
    ConsoleState,
    WakeResult,
    detect_console_state,
    read_available,
    wake_console,
)
from netcheck.connection.netmiko_session import NetmikoSession, ensure_privileged
from netcheck.credentials import Credentials
from netcheck.errors import AuthenticationFailed, ConnectionFailed, PortBusyError, UnsupportedPlatform
from netcheck.models import ConnectionMode, Device

TERMSERVER_TYPES = {"telnet": "generic_termserver_telnet", "ssh": "terminal_server"}
REDISPATCH_TYPES = {"cisco_ios": "cisco_ios", "cisco_xe": "cisco_xe", "cisco_nxos": "cisco_nxos",
                    "fortinet": "fortinet"}
LOGIN_FAILED = ("login invalid", "authentication failed", "login incorrect", "% bad", "access denied")

Handler = Callable[..., Any]
Redispatcher = Callable[..., None]


class ChannelPort:
    """Makes a Netmiko channel look like a serial port for the console state machine."""

    def __init__(self, conn: Any) -> None:
        self.conn = conn
        self._buffer = b""

    def write(self, data: bytes) -> int:
        self.conn.write_channel(data.decode("utf-8", "replace"))
        return len(data)

    def read(self, size: int = 1) -> bytes:
        if not self._buffer:
            self._buffer = self.conn.read_channel().encode("utf-8", "replace")
            if not self._buffer:
                time.sleep(0.05)
        chunk, self._buffer = self._buffer[:size], self._buffer[size:]
        return chunk

    @property
    def in_waiting(self) -> int:
        return len(self._buffer)

    def close(self) -> None:  # the Netmiko connection stays open for the session
        pass


def login_device(port: ChannelPort, creds: Credentials, state: ConsoleState, device: Device,
                 read_wait: float = 3.0, quiet: float = 0.4) -> ConsoleState:
    """Answer username/password prompts with the DEVICE credentials until an exec prompt."""
    for _ in range(6):
        if state is ConsoleState.LOGIN_USERNAME:
            port.write(f"{creds.username}\r".encode())
        elif state is ConsoleState.LOGIN_PASSWORD:
            port.write(f"{creds.password}\r".encode())
        else:
            return state
        output = read_available(port, read_wait, quiet)
        new_state = detect_console_state(output)
        failed = any(text in output.lower() for text in LOGIN_FAILED)
        if failed or (state is ConsoleState.LOGIN_PASSWORD and new_state is ConsoleState.LOGIN_USERNAME):
            hint = "set NETCHECK_USERNAME / NETCHECK_PASSWORD" if creds.is_empty else "check the device credentials"
            raise AuthenticationFailed(f"{device.name}: device login on the console failed - {hint}")
        state = new_state
    raise AuthenticationFailed(f"{device.name}: no exec prompt after logging in on the console")


def connect_console_server(
    device: Device,
    creds: Credentials,
    options: ConnectOptions,
    handler: Handler = ConnectHandler,
    redispatcher: Redispatcher = redispatch,
    wake: Callable[..., WakeResult] = wake_console,
) -> NetmikoSession:
    cs = device.console_server
    assert cs is not None
    target_type = REDISPATCH_TYPES.get(device.device_type)
    if target_type is None:
        raise UnsupportedPlatform(
            f"{device.name}: console-server mode is not supported for {device.device_type!r} "
            f"(supported: {', '.join(sorted(REDISPATCH_TYPES))})"
        )

    timeout = options.timeout_for(ConnectionMode.CONSOLE_SERVER)
    params: dict[str, Any] = {
        "device_type": TERMSERVER_TYPES[cs.protocol],
        "host": cs.host,
        "port": cs.port,
        "username": creds.cs_username,
        "password": creds.cs_password,
        "conn_timeout": timeout,
        "fast_cli": False,
    }
    try:
        conn = handler(**params)
    except NetmikoAuthenticationException:
        raise AuthenticationFailed(
            f"{device.name}: console server {cs.host} rejected the login - check NETCHECK_CS_USERNAME / "
            "NETCHECK_CS_PASSWORD"
        ) from None
    except (ConnectionRefusedError, NetmikoTimeoutException, OSError) as exc:
        raise _connect_error(device, exc) from None

    try:
        woke = wake(ChannelPort(conn), platform=device.device_type)
        state = woke.state
        if state in (ConsoleState.LOGIN_USERNAME, ConsoleState.LOGIN_PASSWORD):
            state = login_device(ChannelPort(conn), creds, state, device)
        if state not in (ConsoleState.USER_EXEC, ConsoleState.PRIV_EXEC):
            raise ConnectionFailed(f"{device.name}: unexpected console state after login ({state.value})")
        redispatcher(conn, device_type=target_type)
    except Exception:
        conn.disconnect()
        raise

    session = NetmikoSession(device=device, mode=ConnectionMode.CONSOLE_SERVER, conn=conn,
                             read_timeout=timeout, warnings=list(woke.notes))
    ensure_privileged(session)
    return session


def _connect_error(device: Device, exc: BaseException) -> ConnectionFailed:
    cs = device.console_server
    assert cs is not None
    text = str(exc).lower()
    if isinstance(exc, ConnectionRefusedError) or "refused" in text:
        return PortBusyError(
            f"{device.name}: console server {cs.host} refused port {cs.port} - the line is in use by another "
            "session (clear it on the console server) or the port number is wrong"
        )
    return ConnectionFailed(f"{device.name}: cannot reach console server {cs.host}:{cs.port} ({exc})")
