"""Mock transport: replays raw command output from files.

Layout: ``<mock_dir>/<device>/<phase>/<command_slug>.txt``, falling back to
``<mock_dir>/<device>/<command_slug>.txt`` for output that does not change
between pre and post. Lets the whole workflow run without any device.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from netcheck.connection.base import SessionBase
from netcheck.errors import CommandFailed, ConnectionFailed
from netcheck.models import Device, Phase, command_slug


@dataclass
class MockSession(SessionBase):
    root: Path = Path(".")
    phase: Phase = Phase.PRE

    def run(self, command: str) -> str:
        slug = command_slug(command)
        for candidate in (self.root / self.phase.value / f"{slug}.txt", self.root / f"{slug}.txt"):
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8")
        raise CommandFailed(f"no mock output for '{command}' (expected {slug}.txt)")

    def close(self) -> None:
        pass


def connect_mock(device: Device, mock_dir: Path, phase: Phase) -> MockSession:
    root = mock_dir / device.name
    if not root.is_dir():
        raise ConnectionFailed(f"{device.name}: no mock data folder {root}")
    return MockSession(device=device, mode=device.mode, mocked=True, root=root, phase=phase)
