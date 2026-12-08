"""Connection layer: one entry point, ``connect(device) -> Session``.

The rest of netcheck never knows whether it talks over SSH, a console cable or
replayed files: snapshots, parsing, rules and reports are transport-agnostic.
"""

from __future__ import annotations

from netcheck.connection.base import ConnectOptions, Session
from netcheck.credentials import Credentials
from netcheck.models import ConnectionMode, Device

__all__ = ["ConnectOptions", "Session", "connect"]


def connect(device: Device, credentials: Credentials, options: ConnectOptions) -> Session:
    """Open a session to ``device`` (privileged exec, paging disabled)."""
    if options.mock_dir is not None:
        from netcheck.connection.mock import connect_mock

        return connect_mock(device, options.mock_dir, options.phase)
    if device.mode is ConnectionMode.CONSOLE_SERVER:
        from netcheck.connection.console_server import connect_console_server

        return connect_console_server(device, credentials, options)
    if device.mode is ConnectionMode.CONSOLE:
        from netcheck.connection.console import connect_console

        return connect_console(device, credentials, options)
    from netcheck.connection.ssh import connect_ssh

    return connect_ssh(device, credentials, options)
