"""Normalization: parsed per-command records (vendor specific) -> DeviceState (common).

Adding a vendor = adding a module with a ``HANDLERS`` dict and registering it here.
"""

from __future__ import annotations

from pathlib import Path

from netcheck.normalize import cisco_ios, cisco_nxos, fortinet
from netcheck.normalize.model import DeviceState, Section
from netcheck.snapshot import load_command, load_metadata

__all__ = ["DeviceState", "Section", "normalize", "load_state", "canonical_command"]

PLATFORM_MODULES = {
    "cisco_ios": cisco_ios,
    "cisco_xe": cisco_ios,
    "cisco_nxos": cisco_nxos,
    "fortinet": fortinet,
}
PLATFORM_HANDLERS = {name: mod.HANDLERS for name, mod in PLATFORM_MODULES.items()}
PLATFORM_RAW_HANDLERS = {name: mod.RAW_HANDLERS for name, mod in PLATFORM_MODULES.items()}
PLATFORM_NO_TEXT_DIFF = {name: mod.NO_TEXT_DIFF for name, mod in PLATFORM_MODULES.items()}


def canonical_command(command: str) -> str:
    return " ".join(command.lower().split())


def normalize(
    device: str,
    platform: str,
    parsed: dict[str, list[dict] | None],
    raw: dict[str, str],
    failed: set[str] | None = None,
) -> DeviceState:
    """Build a DeviceState.

    ``parsed``: command -> records (None when no template). ``raw``: command -> text.
    Commands with a handler are modelled; everything else is kept as raw text
    and compared line by line.
    """
    state = DeviceState(
        device=device, platform=platform, collected_commands=set(raw), failed_commands=set(failed or ())
    )
    handlers = PLATFORM_HANDLERS.get(platform, {})
    by_command = {canonical_command(c): c for c in parsed}

    for command, handler in handlers.items():  # handler order, not collection order
        original = by_command.get(command)
        if original is not None and parsed[original] is not None:
            handler(parsed[original], state)

    raw_handlers = PLATFORM_RAW_HANDLERS.get(platform, {})
    raw_by_command = {canonical_command(c): c for c in raw}
    for command, raw_handler in raw_handlers.items():
        original = raw_by_command.get(command)
        if original is not None:
            raw_handler(raw[original], state)

    no_text = PLATFORM_NO_TEXT_DIFF.get(platform, set())
    for command, records in parsed.items():
        if canonical_command(command) in no_text:
            continue
        if records is None or canonical_command(command) not in handlers:
            if command in raw:
                state.unmodelled[command] = raw[command]
    return state


def load_state(folder: Path) -> DeviceState:
    """Load and normalize one saved snapshot folder (``.../<device>/<phase>``)."""
    meta = load_metadata(folder)
    parsed: dict[str, list[dict] | None] = {}
    raw: dict[str, str] = {}
    failed: set[str] = set()
    for cmd in meta.commands:
        if cmd.status != "ok":
            failed.add(cmd.command)
            continue
        text, doc = load_command(folder, cmd.slug)
        if text is None:
            failed.add(cmd.command)
            continue
        raw[cmd.command] = text
        parsed[cmd.command] = doc.get("parsed") if doc else None
    return normalize(meta.device, meta.device_type, parsed, raw, failed)
