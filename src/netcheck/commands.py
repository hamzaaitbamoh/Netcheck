"""Show-command lists per platform.

The same list is used for SSH and console: only the transport differs.
Lookup order: explicit --commands file, ./commands.yaml, then the packaged default.
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path

import yaml

from netcheck.errors import CommandsFileError
from netcheck.models import Role

LOCAL_COMMANDS_FILE = Path("commands.yaml")


def default_commands_text() -> str:
    return resources.files("netcheck").joinpath("data/commands.yaml").read_text(encoding="utf-8")


def load_commands(path: Path | None = None) -> CommandTable:
    if path is None and LOCAL_COMMANDS_FILE.is_file():
        path = LOCAL_COMMANDS_FILE
    if path is None:
        text, source = default_commands_text(), "built-in commands.yaml"
    else:
        try:
            text, source = path.read_text(encoding="utf-8"), str(path)
        except FileNotFoundError:
            raise CommandsFileError(f"Commands file not found: {path}") from None
    return parse_commands(text, source)


PROFILES = ("quick", "full")
CommandTable = dict[str, dict[str, dict[str, list[str]]]]  # platform -> role -> profile -> commands


def parse_commands(text: str, source: str = "commands.yaml") -> CommandTable:
    """Return ``{platform: {role: {"quick": [...], "full": [...]}}}``.

    ``full`` always includes ``quick`` (the file lists only the extra commands).
    A role given as a plain list is its quick profile (and full = quick).
    """
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CommandsFileError(f"{source} is not valid YAML: {exc}") from None
    if not isinstance(data, dict) or not isinstance(data.get("platforms"), dict):
        raise CommandsFileError(f"{source} must contain a top-level 'platforms:' mapping")

    roles = {r.value for r in Role}
    result: CommandTable = {}
    for platform, by_role in data["platforms"].items():
        if not isinstance(by_role, dict):
            raise CommandsFileError(
                f"{source}: platform {platform!r} must map roles ({', '.join(sorted(roles))}) to command lists"
            )
        result[str(platform)] = {}
        for role, spec in by_role.items():
            where = f"{source}: {platform}/{role}"
            if role not in roles:
                raise CommandsFileError(f"{source}: {platform}: unknown role {role!r}")
            if isinstance(spec, list):
                spec = {"quick": spec}
            if not isinstance(spec, dict) or "quick" not in spec or set(spec) - set(PROFILES):
                raise CommandsFileError(f"{where} must be a list, or a mapping with 'quick' (and optional 'full')")
            quick = _command_list(spec["quick"], f"{where}/quick")
            extra = _command_list(spec.get("full") or [], f"{where}/full")
            result[str(platform)][role] = {"quick": quick, "full": quick + [c for c in extra if c not in quick]}
    return result


def _command_list(value: object, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(c, str) and c.strip() for c in value):
        raise CommandsFileError(f"{where} must be a list of command strings")
    return [c.strip() for c in value]


def commands_for(platform: str, role: str, table: CommandTable, profile: str = "quick") -> list[str]:
    if profile not in PROFILES:
        raise CommandsFileError(f"Unknown profile {profile!r} (use: {', '.join(PROFILES)})")
    by_role = table.get(platform)
    if by_role is None:
        known = ", ".join(sorted(table)) or "none"
        raise CommandsFileError(f"No commands defined for device_type {platform!r} (defined: {known})")
    try:
        return by_role[role][profile]
    except KeyError:
        known = ", ".join(sorted(by_role)) or "none"
        raise CommandsFileError(
            f"No commands defined for {platform!r} with role {role!r} (roles defined: {known})"
        ) from None
