"""Inventory loading and validation.

A device is reached either over the network (``host``) or over a console cable
(``serial_port``) - never both. Credentials are rejected outright: they belong in
environment variables or an interactive prompt, never in a file that may end up
in a git repo or a client handover folder.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from netcheck.errors import InventoryError
from netcheck.models import SAFE_NAME, ConsoleServer, Device, Role, SerialSettings

FORBIDDEN_KEYS = {"username", "password", "secret", "enable_password", "key_file", "passphrase"}
ALLOWED_KEYS = {
    "name", "device_type", "role", "host", "port", "serial_port",
    "baudrate", "bytesize", "parity", "stopbits",
    "console_server", "console_port", "console_protocol",
}
TRANSPORT_SUFFIXES = ("_serial", "_telnet", "_ssh")
PARITY_VALUES = {"N", "E", "O", "M", "S"}


def load_inventory(path: Path) -> list[Device]:
    """Load and validate an inventory YAML file."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise InventoryError(f"Inventory file not found: {path}") from None
    except yaml.YAMLError as exc:
        raise InventoryError(f"Inventory {path} is not valid YAML: {exc}") from None

    if not isinstance(data, dict) or not isinstance(data.get("devices"), list):
        raise InventoryError(f"Inventory {path} must contain a top-level 'devices:' list")

    devices = [parse_device(entry, index) for index, entry in enumerate(data["devices"], 1)]
    _check_unique(devices)
    return devices


def parse_device(entry: Any, index: int = 1) -> Device:
    """Validate one inventory entry and build a Device."""
    if not isinstance(entry, dict):
        raise InventoryError(f"Device #{index} must be a mapping, got {type(entry).__name__}")

    label = entry.get("name", f"#{index}")
    leaked = FORBIDDEN_KEYS & entry.keys()
    if leaked:
        raise InventoryError(
            f"Device {label}: credentials ({', '.join(sorted(leaked))}) must not be stored in the "
            "inventory. Use NETCHECK_USERNAME / NETCHECK_PASSWORD / NETCHECK_SECRET or the prompt."
        )
    unknown = entry.keys() - ALLOWED_KEYS
    if unknown:
        raise InventoryError(f"Device {label}: unknown field(s): {', '.join(sorted(unknown))}")

    name = _require_str(entry, "name", label)
    if not SAFE_NAME.match(name):
        raise InventoryError(
            f"Device name {name!r} may only contain letters, digits, '.', '_' and '-' "
            "(it is used as a folder name)"
        )
    device_type = normalize_device_type(_require_str(entry, "device_type", name))
    role = parse_role(entry.get("role", Role.SWITCH.value), name)

    targets = [k for k in ("host", "serial_port", "console_server") if k in entry]
    if len(targets) != 1:
        raise InventoryError(
            f"Device {name}: set exactly one of 'host' (SSH), 'serial_port' (console cable) "
            "or 'console_server' (console server)"
        )
    if "console_server" in entry:
        return Device(name=name, device_type=device_type, role=role,
                      console_server=build_console_server(entry, name))
    for key in ("console_port", "console_protocol"):
        if key in entry:
            raise InventoryError(f"Device {name}: '{key}' needs 'console_server'")
    has_host = "host" in entry

    if has_host:
        if any(k in entry for k in ("baudrate", "bytesize", "parity", "stopbits")):
            raise InventoryError(f"Device {name}: serial settings given for an SSH (host) device")
        return Device(
            name=name,
            device_type=device_type,
            host=_require_str(entry, "host", name),
            port=_optional_port(entry.get("port"), name),
            role=role,
        )

    if "port" in entry:
        raise InventoryError(f"Device {name}: 'port' is for SSH; use 'serial_port' for console devices")
    return Device(name=name, device_type=device_type, role=role, serial=build_serial_settings(
        port=_require_str(entry, "serial_port", name),
        baudrate=entry.get("baudrate", 9600),
        bytesize=entry.get("bytesize", 8),
        parity=entry.get("parity", "N"),
        stopbits=entry.get("stopbits", 1),
        label=name,
    ))


def build_console_server(entry: dict[str, Any], label: str) -> ConsoleServer:
    if any(k in entry for k in ("port", "baudrate", "bytesize", "parity", "stopbits")):
        raise InventoryError(f"Device {label}: use 'console_port' (TCP port on the console server), "
                             "not port/baudrate settings")
    port = entry.get("console_port")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise InventoryError(f"Device {label}: console_port must be the TCP port of the line (e.g. 2003)")
    protocol = str(entry.get("console_protocol", "telnet")).lower()
    if protocol not in ("telnet", "ssh"):
        raise InventoryError(f"Device {label}: console_protocol must be telnet or ssh")
    return ConsoleServer(host=_require_str(entry, "console_server", label), port=port, protocol=protocol)


def quick_console_server_device(name: str, device_type: str, server: str, port: int, protocol: str = "telnet",
                                role: str = Role.SWITCH.value) -> Device:
    """Build one console-server device from CLI flags."""
    return parse_device({"name": name, "device_type": device_type, "role": role, "console_server": server,
                         "console_port": port, "console_protocol": protocol})


def build_serial_settings(
    port: str,
    baudrate: Any = 9600,
    bytesize: Any = 8,
    parity: Any = "N",
    stopbits: Any = 1,
    label: str = "console",
) -> SerialSettings:
    if not isinstance(baudrate, int) or baudrate <= 0:
        raise InventoryError(f"Device {label}: baudrate must be a positive integer (e.g. 9600)")
    if bytesize not in (5, 6, 7, 8):
        raise InventoryError(f"Device {label}: bytesize must be 5, 6, 7 or 8")
    parity = str(parity).upper()[:1]
    if parity not in PARITY_VALUES:
        raise InventoryError(f"Device {label}: parity must be one of N, E, O, M, S")
    if stopbits not in (1, 1.5, 2):
        raise InventoryError(f"Device {label}: stopbits must be 1, 1.5 or 2")
    return SerialSettings(port=port, baudrate=baudrate, bytesize=bytesize, parity=parity, stopbits=stopbits)


def quick_console_device(
    name: str, device_type: str, serial_port: str, baudrate: int = 9600, role: str = Role.SWITCH.value
) -> Device:
    """Build a single console device from CLI flags (on-site mode, no inventory file)."""
    return parse_device({
        "name": name,
        "device_type": device_type,
        "role": role,
        "serial_port": serial_port,
        "baudrate": baudrate,
    })


def parse_role(value: object, label: str) -> Role:
    try:
        return Role(str(value).strip().lower())
    except ValueError:
        allowed = ", ".join(r.value for r in Role)
        raise InventoryError(f"Device {label}: role must be one of {allowed} (got {value!r})") from None


def normalize_device_type(device_type: str) -> str:
    """Accept ``cisco_ios_serial`` / ``cisco_ios_telnet`` but store the platform ``cisco_ios``."""
    for suffix in TRANSPORT_SUFFIXES:
        if device_type.endswith(suffix):
            return device_type.removesuffix(suffix)
    return device_type


def filter_devices(devices: list[Device], names: list[str]) -> list[Device]:
    """Keep only the named devices (case-insensitive); error on unknown names."""
    if not names:
        return devices
    by_name = {d.name.lower(): d for d in devices}
    missing = [n for n in names if n.lower() not in by_name]
    if missing:
        raise InventoryError(f"Device(s) not in inventory: {', '.join(missing)}")
    wanted = {n.lower() for n in names}
    return [d for d in devices if d.name.lower() in wanted]


def _require_str(entry: dict[str, Any], key: str, label: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise InventoryError(f"Device {label}: '{key}' is required and must be a non-empty string")
    return value.strip()


def _optional_port(value: Any, label: str) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or not 1 <= value <= 65535:
        raise InventoryError(f"Device {label}: port must be an integer between 1 and 65535")
    return value


def _check_unique(devices: list[Device]) -> None:
    seen: set[str] = set()
    for device in devices:
        key = device.name.lower()
        if key in seen:
            raise InventoryError(f"Duplicate device name in inventory: {device.name}")
        seen.add(key)
