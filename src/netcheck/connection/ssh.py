"""SSH transport via Netmiko."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from netcheck.connection.base import ConnectOptions
from netcheck.connection.netmiko_session import NetmikoSession, ensure_privileged
from netcheck.credentials import Credentials
from netcheck.errors import AuthenticationFailed, ConnectionFailed, LegacySSHUnavailable
from netcheck.models import ConnectionMode, Device

log = logging.getLogger(__name__)

LEGACY_KEX = ("diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1")
LEGACY_KEYS = ("ssh-rsa",)
LEGACY_WARNING = (
    "--legacy-ssh re-enables SHA-1 key exchange (diffie-hellman-group*-sha1) and ssh-rsa host keys. "
    "These are cryptographically weak: use only for old devices you cannot upgrade, on a trusted network."
)

Handler = Callable[..., Any]

_legacy_enabled = False

# Netmiko wraps paramiko errors in a multi-line message that starts with this text;
# keeping only the first line used to hide the real cause.
_NETMIKO_WRAPPERS = (
    "A paramiko SSHException occurred during connection creation:",
    "TCP connection to device failed.",
)
_KEX_FAILURE = re.compile(r"no acceptable (kex|key exchange)|incompatible ssh peer|no matching key exchange", re.I)
_HOSTKEY_FAILURE = re.compile(r"no acceptable host ?key|no matching host key", re.I)


def build_ssh_params(device: Device, creds: Credentials, options: ConnectOptions) -> dict[str, Any]:
    timeout = options.timeout_for(ConnectionMode.SSH)
    params: dict[str, Any] = {
        "device_type": device.device_type,
        "host": device.host,
        "username": creds.username,
        "password": creds.password,
        "secret": creds.secret,
        "conn_timeout": timeout,
        "auth_timeout": timeout,
        "banner_timeout": timeout,
        "fast_cli": False,
    }
    if device.port:
        params["port"] = device.port
    return params


def connect_ssh(
    device: Device,
    creds: Credentials,
    options: ConnectOptions,
    handler: Handler = ConnectHandler,
) -> NetmikoSession:
    if options.legacy_ssh:
        enable_legacy_ssh()
    params = build_ssh_params(device, creds, options)
    try:
        conn = handler(**params)
    except NetmikoAuthenticationException:
        raise AuthenticationFailed(f"{device.name}: authentication failed for user {creds.username!r}") from None
    except ValueError as exc:  # Netmiko raises ValueError for unsupported device_type
        raise ConnectionFailed(f"{device.name}: {exc}") from None
    except Exception as exc:  # noqa: BLE001 - paramiko/netmiko raise many types
        raise ConnectionFailed(f"{device.name}: {describe_ssh_error(exc, device, options)}") from None

    session = NetmikoSession(
        device=device,
        mode=ConnectionMode.SSH,
        conn=conn,
        read_timeout=options.timeout_for(ConnectionMode.SSH),
    )
    ensure_privileged(session)
    return session


def enable_legacy_ssh() -> None:
    """Allow SHA-1 kex / ssh-rsa in paramiko, if this paramiko still implements them.

    Process-wide and idempotent: the CLI calls it once per run (and prints the
    warning once); per-device calls afterwards are no-ops.

    Paramiko >= 4 removed SHA-1 key exchange entirely, so there is nothing left to
    re-enable; in that case we fail loudly instead of silently connecting with
    modern algorithms only.
    """
    import paramiko

    global _legacy_enabled
    if _legacy_enabled:
        return

    transport = paramiko.Transport
    available = [k for k in LEGACY_KEX if k in transport._kex_info]
    if not available:
        raise LegacySSHUnavailable(
            f"--legacy-ssh: paramiko {paramiko.__version__} no longer implements SHA-1 key exchange. "
            "Use a separate virtualenv with 'pip install \"paramiko<4\"' for legacy devices."
        )
    transport._preferred_kex = tuple(transport._preferred_kex) + tuple(
        k for k in available if k not in transport._preferred_kex
    )
    transport._preferred_keys = tuple(transport._preferred_keys) + tuple(
        k for k in LEGACY_KEYS if k in transport._key_info and k not in transport._preferred_keys
    )
    _legacy_enabled = True


def describe_ssh_error(exc: BaseException, device: Device, options: ConnectOptions) -> str:
    """One readable line explaining an SSH failure, with the underlying cause."""
    detail = _exception_text(exc)
    if _KEX_FAILURE.search(detail) or _HOSTKEY_FAILURE.search(detail):
        if options.legacy_ssh:
            return f"SSH algorithm negotiation failed even with --legacy-ssh ({detail})"
        return (
            "device only offers legacy SHA-1 key exchange, use --legacy-ssh with paramiko<4 "
            f"({detail})"
        )
    if isinstance(exc, NetmikoTimeoutException) and "TCP connection to device failed" in str(exc):
        return f"cannot reach {device.target} over SSH (TCP connection failed: wrong IP/port or filtered)"
    if isinstance(exc, NetmikoTimeoutException):
        return f"SSH to {device.target} timed out ({detail})"
    return f"SSH error: {detail}"


def _exception_text(exc: BaseException) -> str:
    """Flatten an exception (and its causes) into one line, minus Netmiko boilerplate."""
    parts: list[str] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        text = str(current)
        for wrapper in _NETMIKO_WRAPPERS:
            text = text.replace(wrapper, "")
        text = " ".join(text.split())
        if text and text not in parts:
            parts.append(text)
        current = current.__cause__ or current.__context__
    return " <- ".join(parts) or type(exc).__name__
