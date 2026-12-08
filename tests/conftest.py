from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from netcheck.models import Device, SerialSettings

REPO = Path(__file__).resolve().parent.parent
MOCK_DIR = REPO / "examples" / "mock"
EXAMPLE_INVENTORY = REPO / "inventories" / "example.yaml"


@pytest.fixture
def ssh_device() -> Device:
    return Device(name="SW-CORE-01", device_type="cisco_ios", host="192.0.2.10")


@pytest.fixture
def console_device() -> Device:
    return Device(name="SW-ACCESS-03", device_type="cisco_ios", serial=SerialSettings(port="COM3"))


@dataclass
class FakeNetmikoConn:
    """Stands in for a Netmiko connection object."""

    outputs: dict[str, str] = field(default_factory=dict)
    enabled: bool = True
    enable_error: Exception | None = None
    disconnected: bool = False
    sent: list[str] = field(default_factory=list)

    def send_command(self, command: str, read_timeout: float = 10) -> str:
        self.sent.append(command)
        return self.outputs.get(command, "")

    def check_enable_mode(self) -> bool:
        return self.enabled

    def enable(self) -> str:
        if self.enable_error:
            raise self.enable_error
        self.enabled = True
        return ""

    def disconnect(self) -> None:
        self.disconnected = True


class RecordingHandler:
    """Fake ``ConnectHandler``: records kwargs, returns a conn or raises."""

    def __init__(self, conn: Any = None, error: Exception | None = None) -> None:
        self.conn = conn or FakeNetmikoConn()
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def __call__(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return self.conn
