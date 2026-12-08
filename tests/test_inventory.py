from pathlib import Path

import pytest

from netcheck.errors import InventoryError
from netcheck.inventory import filter_devices, load_inventory, parse_device, quick_console_device
from netcheck.models import ConnectionMode, Role

from .conftest import EXAMPLE_INVENTORY


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "inv.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_example_inventory_has_ssh_and_console_devices():
    devices = load_inventory(EXAMPLE_INVENTORY)
    modes = {d.name: d.mode for d in devices}
    assert modes == {"R1": ConnectionMode.SSH, "SW-CORE-01": ConnectionMode.SSH,
                     "SW-ACCESS-03": ConnectionMode.CONSOLE, "LEAF-01": ConnectionMode.SSH,
                     "FW-01": ConnectionMode.SSH}
    roles = {d.name: d.role for d in devices}
    assert roles == {"R1": Role.ROUTER, "SW-CORE-01": Role.SWITCH, "SW-ACCESS-03": Role.SWITCH,
                     "LEAF-01": Role.SWITCH, "FW-01": Role.FIREWALL}
    console = devices[2]
    assert console.serial is not None and console.serial.port == "COM3" and console.serial.baudrate == 9600


def test_ssh_device_with_port():
    d = parse_device({"name": "R1", "device_type": "cisco_ios", "host": "198.51.100.1", "port": 2222})
    assert d.mode is ConnectionMode.SSH and d.port == 2222 and d.target == "198.51.100.1:2222"


def test_console_defaults_and_custom_serial_settings():
    d = parse_device({"name": "SW1", "device_type": "cisco_ios", "serial_port": "/dev/ttyUSB0",
                      "baudrate": 115200, "parity": "e", "stopbits": 2})
    assert d.serial is not None
    assert (d.serial.baudrate, d.serial.parity, d.serial.stopbits, d.serial.bytesize) == (115200, "E", 2, 8)
    assert d.target == "/dev/ttyUSB0 @ 115200 baud"


def test_role_default_and_validation():
    assert parse_device({"name": "R1", "device_type": "cisco_ios", "host": "192.0.2.1"}).role is Role.SWITCH
    assert parse_device({"name": "R1", "device_type": "cisco_ios", "host": "192.0.2.1",
                         "role": "Router"}).role is Role.ROUTER
    with pytest.raises(InventoryError, match="role must be one of"):
        parse_device({"name": "R1", "device_type": "cisco_ios", "host": "192.0.2.1", "role": "core"})


def test_transport_suffix_is_stripped_to_platform():
    d = parse_device({"name": "SW1", "device_type": "cisco_ios_serial", "serial_port": "COM4"})
    assert d.device_type == "cisco_ios"


@pytest.mark.parametrize("field", ["password", "username", "secret"])
def test_credentials_in_inventory_are_rejected(field):
    with pytest.raises(InventoryError, match="must not be stored"):
        parse_device({"name": "R1", "device_type": "cisco_ios", "host": "192.0.2.1", field: "x"})


@pytest.mark.parametrize("entry, message", [
    ({"name": "R1", "device_type": "cisco_ios"}, "exactly one of"),
    ({"name": "R1", "device_type": "cisco_ios", "host": "192.0.2.1", "serial_port": "COM3"}, "exactly one of"),
    ({"name": "R1", "host": "192.0.2.1"}, "device_type"),
    ({"name": "bad/name", "device_type": "cisco_ios", "host": "192.0.2.1"}, "may only contain"),
    ({"name": "R1", "device_type": "cisco_ios", "host": "192.0.2.1", "port": 70000}, "port"),
    ({"name": "R1", "device_type": "cisco_ios", "host": "192.0.2.1", "baudrate": 9600}, "serial settings"),
    ({"name": "R1", "device_type": "cisco_ios", "serial_port": "COM3", "port": 22}, "serial_port"),
    ({"name": "R1", "device_type": "cisco_ios", "serial_port": "COM3", "baudrate": "fast"}, "baudrate"),
    ({"name": "R1", "device_type": "cisco_ios", "host": "192.0.2.1", "colour": "red"}, "unknown field"),
])
def test_invalid_entries(entry, message):
    with pytest.raises(InventoryError, match=message):
        parse_device(entry)


def test_duplicate_names_rejected(tmp_path):
    path = write(tmp_path, """
devices:
  - {name: SW1, device_type: cisco_ios, host: 192.0.2.1}
  - {name: sw1, device_type: cisco_ios, host: 192.0.2.2}
""")
    with pytest.raises(InventoryError, match="Duplicate"):
        load_inventory(path)


def test_missing_file_and_bad_structure(tmp_path):
    with pytest.raises(InventoryError, match="not found"):
        load_inventory(tmp_path / "nope.yaml")
    with pytest.raises(InventoryError, match="devices"):
        load_inventory(write(tmp_path, "hosts: []"))


def test_quick_console_device():
    d = quick_console_device("SW-ACCESS-03", "cisco_ios", "COM3", 9600)
    assert d.mode is ConnectionMode.CONSOLE and d.name == "SW-ACCESS-03"


def test_filter_devices():
    devices = load_inventory(EXAMPLE_INVENTORY)
    assert [d.name for d in filter_devices(devices, ["sw-access-03"])] == ["SW-ACCESS-03"]
    assert len(filter_devices(devices, [])) == 5
    assert filter_devices(devices, []) == devices
    with pytest.raises(InventoryError, match="not in inventory"):
        filter_devices(devices, ["SW-NOPE"])
