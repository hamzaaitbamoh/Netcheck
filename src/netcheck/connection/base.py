"""The single interface every transport implements."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, Self

from netcheck.models import ConnectionMode, Device, Phase

DEFAULT_SSH_TIMEOUT = 30.0
DEFAULT_CONSOLE_TIMEOUT = 90.0  # 9600 baud: a long 'show' output can take a minute


@dataclass(frozen=True)
class ConnectOptions:
    timeout: float | None = None  # None = mode-specific default
    legacy_ssh: bool = False
    mock_dir: Path | None = None
    phase: Phase = Phase.PRE

    def timeout_for(self, mode: ConnectionMode) -> float:
        if self.timeout is not None:
            return self.timeout
        serial_speed = mode in (ConnectionMode.CONSOLE, ConnectionMode.CONSOLE_SERVER)
        return DEFAULT_CONSOLE_TIMEOUT if serial_speed else DEFAULT_SSH_TIMEOUT


class Session(Protocol):
    """An open CLI session on a device, in privileged exec with paging disabled."""

    device: Device
    mode: ConnectionMode
    mocked: bool
    warnings: list[str]

    def run(self, command: str) -> str:
        """Run a show command and return its raw text output."""
        ...

    def close(self) -> None: ...

    def __enter__(self) -> Self: ...

    def __exit__(self, *exc: object) -> None: ...


@dataclass
class SessionBase:
    """Context-manager plumbing shared by concrete sessions."""

    device: Device
    mode: ConnectionMode
    mocked: bool = False
    warnings: list[str] = field(default_factory=list)

    def close(self) -> None:  # pragma: no cover - overridden
        pass

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
