"""Session wrapper around a Netmiko connection (used by both SSH and console)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from netmiko.exceptions import NetmikoBaseException, ReadException, ReadTimeout

from netcheck.connection.base import SessionBase
from netcheck.errors import CommandFailed


# Commands with very long output (a full config at 9600 baud takes minutes).
SLOW_COMMANDS = re.compile(r"^\s*(show (running-config|full-configuration|tech)|show$)", re.I)
SLOW_FACTOR = 4


def timeout_for_command(command: str, base: float) -> float:
    return base * SLOW_FACTOR if SLOW_COMMANDS.match(command) else base


@dataclass
class NetmikoSession(SessionBase):
    conn: Any = None
    read_timeout: float = 30.0

    def run(self, command: str) -> str:
        timeout = timeout_for_command(command, self.read_timeout)
        try:
            return str(self.conn.send_command(command, read_timeout=timeout))
        except ReadTimeout:
            raise CommandFailed(
                f"'{command}' timed out after {timeout:.0f}s (raise it with --timeout)"
            ) from None
        except (ReadException, NetmikoBaseException, OSError) as exc:
            raise CommandFailed(f"'{command}' failed: {exc}") from None

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.disconnect()
            except Exception:  # noqa: BLE001 - closing must never raise
                pass
            self.conn = None


def ensure_privileged(session: NetmikoSession) -> None:
    """Enter enable mode if needed. Failure is a warning, not fatal: most show
    commands still work from user exec, and some consoles have no enable secret."""
    conn = session.conn
    try:
        if conn.check_enable_mode():
            return
        conn.enable()
    except (ValueError, NetmikoBaseException, ReadTimeout) as exc:
        session.warnings.append(
            f"Could not enter privileged exec ({exc}); continuing in user exec - "
            "some commands may fail. Set NETCHECK_SECRET if an enable secret is configured."
        )
