"""Collect and store snapshots.

Layout (one folder per change, device and phase)::

    snapshots/<change-id>/<device>/<pre|post>/
        metadata.json              when, how (ssh/console), which netcheck, status
        <command_slug>.txt         raw output, always kept
        <command_slug>.json        parsed records (or null + reason if unparsed)
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from netcheck import __version__
from netcheck.connection.base import Session
from netcheck.errors import CommandFailed, NetcheckError, SnapshotExistsError
from netcheck.models import SAFE_NAME, ConnectionMode, Device, Phase, command_slug
from netcheck.parsers import Parser, is_cli_error, parse
from netcheck.redact import Redactor

log = logging.getLogger(__name__)

METADATA_FILE = "metadata.json"


class Status(StrEnum):
    OK = "ok"
    PARTIAL = "partial"  # connected, but at least one command failed
    FAILED = "failed"  # could not connect at all


@dataclass
class CommandRecord:
    command: str
    slug: str
    status: str  # "ok" | "error"
    parser: str | None = None
    note: str = ""


@dataclass
class DeviceSnapshot:
    change_id: str
    device: str
    device_type: str
    phase: str
    mode: str
    target: str
    mocked: bool
    role: str = "switch"
    profile: str = "quick"
    status: str = Status.OK
    error: str = ""
    warnings: list[str] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""
    netcheck_version: str = __version__
    commands: list[CommandRecord] = field(default_factory=list)

    @property
    def ok_count(self) -> int:
        return sum(c.status == "ok" for c in self.commands)


SessionFactory = Callable[[Device], Session]


def validate_change_id(change_id: str) -> str:
    if not SAFE_NAME.match(change_id):
        raise NetcheckError(
            f"Change ID {change_id!r} may only contain letters, digits, '.', '_' and '-' (e.g. CHG-2024-0042)"
        )
    return change_id


def phase_dir(output_dir: Path, change_id: str, device_name: str, phase: Phase) -> Path:
    return output_dir / change_id / device_name / phase.value


def check_not_existing(output_dir: Path, change_id: str, devices: list[Device], phase: Phase) -> None:
    existing = [d.name for d in devices if (phase_dir(output_dir, change_id, d.name, phase) / METADATA_FILE).exists()]
    if existing:
        raise SnapshotExistsError(
            f"A {phase.value} snapshot already exists for change {change_id} on: {', '.join(existing)}. "
            "Use --force to overwrite it."
        )


def take_snapshot(
    device: Device,
    commands: list[str],
    phase: Phase,
    change_id: str,
    output_dir: Path,
    open_session: SessionFactory,
    mocked: bool = False,
    redactor: Redactor | None = None,
    profile: str = "quick",
) -> DeviceSnapshot:
    """Connect, run every command, save raw + parsed output. Never raises for device errors.

    Every output is redacted (secrets replaced) before it is written or parsed.
    """
    folder = phase_dir(output_dir, change_id, device.name, phase)
    redactor = redactor or Redactor.for_change(output_dir / change_id)
    snap = DeviceSnapshot(
        change_id=change_id,
        device=device.name,
        device_type=device.device_type,
        phase=phase.value,
        mode=device.mode.value,
        target=device.target,
        mocked=mocked,
        role=device.role.value,
        profile=profile,
        started_at=_now(),
    )
    _reset_folder(folder)
    try:
        with open_session(device) as session:
            snap.mode = ConnectionMode(session.mode).value
            snap.mocked = session.mocked
            for command in commands:
                snap.commands.append(_collect(session, device, command, folder, redactor))
            snap.warnings.extend(session.warnings)
    except NetcheckError as exc:
        snap.status, snap.error = Status.FAILED, str(exc)
    except Exception as exc:  # noqa: BLE001 - one bad device must never stop the run
        log.debug("Unexpected error on %s", device.name, exc_info=True)
        snap.status, snap.error = Status.FAILED, f"unexpected error: {type(exc).__name__}: {exc}"

    if snap.status != Status.FAILED and any(c.status != "ok" for c in snap.commands):
        snap.status = Status.PARTIAL
    snap.finished_at = _now()
    write_metadata(folder, snap)
    return snap


def save_failed(
    device: Device, phase: Phase, change_id: str, output_dir: Path, error: str, mocked: bool = False,
    profile: str = "quick",
) -> DeviceSnapshot:
    """Record a device that was skipped before connecting (e.g. no commands for its type)."""
    now = _now()
    snap = DeviceSnapshot(
        change_id=change_id, device=device.name, device_type=device.device_type, phase=phase.value,
        mode=device.mode.value, target=device.target, mocked=mocked, role=device.role.value,
        profile=profile, status=Status.FAILED, error=error, started_at=now, finished_at=now,
    )
    folder = phase_dir(output_dir, change_id, device.name, phase)
    _reset_folder(folder)
    write_metadata(folder, snap)
    return snap


def _collect(session: Session, device: Device, command: str, folder: Path, redactor: Redactor) -> CommandRecord:
    slug = command_slug(command)
    try:
        raw = redactor.redact(session.run(command), device.device_type)
    except CommandFailed as exc:
        return CommandRecord(command, slug, "error", note=str(exc))

    (folder / f"{slug}.txt").write_text(raw, encoding="utf-8")
    if is_cli_error(raw):
        _write_json(folder / f"{slug}.json", {"command": command, "parser": None, "parsed": None})
        return CommandRecord(command, slug, "error", note="device rejected the command (see raw output)")

    result = parse(device.device_type, command, raw)
    _write_json(
        folder / f"{slug}.json",
        {"command": command, "parser": result.parser.value, "note": result.note, "parsed": result.records},
    )
    return CommandRecord(command, slug, "ok", parser=result.parser.value, note=result.note)


def write_metadata(folder: Path, snap: DeviceSnapshot) -> None:
    _write_json(folder / METADATA_FILE, asdict(snap))


def load_metadata(folder: Path) -> DeviceSnapshot:
    data = json.loads((folder / METADATA_FILE).read_text(encoding="utf-8"))
    data["commands"] = [CommandRecord(**c) for c in data.get("commands", [])]
    return DeviceSnapshot(**data)


def load_command(folder: Path, slug: str) -> tuple[str | None, dict[str, Any] | None]:
    """Return (raw text, parsed document) for one command, either may be None."""
    raw_file, json_file = folder / f"{slug}.txt", folder / f"{slug}.json"
    raw = raw_file.read_text(encoding="utf-8") if raw_file.exists() else None
    doc = json.loads(json_file.read_text(encoding="utf-8")) if json_file.exists() else None
    return raw, doc


def _reset_folder(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for old in folder.iterdir():
        if old.is_file() and old.suffix in {".txt", ".json"}:
            old.unlink()


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


__all__ = [
    "DeviceSnapshot", "CommandRecord", "Status", "Parser", "take_snapshot",
    "check_not_existing", "phase_dir", "save_failed", "load_metadata", "load_command", "validate_change_id",
]
