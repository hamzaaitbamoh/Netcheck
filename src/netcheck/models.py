"""Core data model shared by every module."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class ConnectionMode(StrEnum):
    SSH = "ssh"
    CONSOLE = "console"
    CONSOLE_SERVER = "console-server"


class Role(StrEnum):
    """What the device does; selects the command set (switch-only commands fail on routers)."""

    SWITCH = "switch"
    ROUTER = "router"
    FIREWALL = "firewall"


class Phase(StrEnum):
    PRE = "pre"
    POST = "post"


@dataclass(frozen=True)
class SerialSettings:
    """pyserial parameters for a console cable."""

    port: str
    baudrate: int = 9600
    bytesize: int = 8
    parity: str = "N"
    stopbits: float = 1

    def as_pyserial_kwargs(self) -> dict[str, object]:
        return {
            "port": self.port,
            "baudrate": self.baudrate,
            "bytesize": self.bytesize,
            "parity": self.parity,
            "stopbits": self.stopbits,
        }


@dataclass(frozen=True)
class ConsoleServer:
    """A device console reached through a console/terminal server TCP port."""

    host: str
    port: int  # e.g. 2003 (Cisco reverse telnet / Opengear telnet), 3003 (Opengear SSH)
    protocol: str = "telnet"  # telnet | ssh


@dataclass(frozen=True)
class Device:
    """A device to snapshot.

    ``device_type`` is always the *platform* (e.g. ``cisco_ios``), never the
    transport-specific Netmiko type (``cisco_ios_serial``). The connection layer
    derives the transport type; parsing and rules only ever see the platform.
    """

    name: str
    device_type: str
    host: str | None = None
    port: int | None = None
    serial: SerialSettings | None = None
    role: Role = Role.SWITCH
    console_server: ConsoleServer | None = None

    @property
    def mode(self) -> ConnectionMode:
        if self.console_server:
            return ConnectionMode.CONSOLE_SERVER
        return ConnectionMode.CONSOLE if self.serial else ConnectionMode.SSH

    @property
    def target(self) -> str:
        """Human-readable address: host[:port] or serial port."""
        if self.serial:
            return f"{self.serial.port} @ {self.serial.baudrate} baud"
        if self.console_server:
            cs = self.console_server
            return f"{cs.host}:{cs.port} ({cs.protocol})"
        assert self.host is not None
        return f"{self.host}:{self.port}" if self.port else self.host


def command_slug(command: str) -> str:
    """``show ip route`` -> ``show_ip_route`` (stable file name for a command)."""
    slug = re.sub(r"[^A-Za-z0-9]+", "_", command.strip().lower())
    return slug.strip("_")
