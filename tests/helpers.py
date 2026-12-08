"""Build normalized states straight from the mock folders (no snapshot on disk)."""

from __future__ import annotations

from netcheck.commands import load_commands
from netcheck.models import command_slug
from netcheck.normalize import DeviceState, normalize
from netcheck.parsers import parse

from .conftest import MOCK_DIR, REPO

TABLE = load_commands(REPO / "commands.yaml")


def mock_state(device: str, role: str, phase: str, platform: str = "cisco_ios") -> DeviceState:
    parsed, raw = {}, {}
    for command in TABLE[platform][role]["quick"]:
        slug = command_slug(command)
        path = MOCK_DIR / device / phase / f"{slug}.txt"
        if not path.exists():
            path = MOCK_DIR / device / f"{slug}.txt"
        raw[command] = path.read_text(encoding="utf-8")
        parsed[command] = parse(platform, command, raw[command]).records
    return normalize(device, platform, parsed, raw)
