"""Credential resolution: environment variables first, interactive prompt second.

Credentials are resolved once per run and shared across devices. Nothing is ever
written to disk, logged, or included in a snapshot.
"""

from __future__ import annotations

import getpass
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from netcheck.errors import CredentialsError

ENV_USERNAME = "NETCHECK_USERNAME"
ENV_PASSWORD = "NETCHECK_PASSWORD"
ENV_SECRET = "NETCHECK_SECRET"
ENV_CS_USERNAME = "NETCHECK_CS_USERNAME"  # console server login (SSH console servers)
ENV_CS_PASSWORD = "NETCHECK_CS_PASSWORD"


@dataclass(frozen=True)
class Credentials:
    username: str = ""
    password: str = field(default="", repr=False)
    secret: str = field(default="", repr=False)
    cs_username: str = ""
    cs_password: str = field(default="", repr=False)

    @property
    def is_empty(self) -> bool:
        return not (self.username or self.password)


def resolve_credentials(
    allow_empty: bool,
    env: Mapping[str, str] | None = None,
    ask: Callable[[str], str] = input,
    ask_secret: Callable[[str], str] = getpass.getpass,
    interactive: bool = True,
    need_console_server: bool = False,
) -> Credentials:
    """Resolve credentials.

    Each value comes from its env var if set (an explicitly empty variable counts as
    "set": useful for console ports with no login). Otherwise it is prompted for.

    ``allow_empty`` is True when every device is on a console cable: many switches
    on a bench or fresh out of the box have no login at all.
    The enable secret defaults to the password, the common Netmiko convention.
    """
    env = os.environ if env is None else env
    empty_hint = " (leave empty if none)" if allow_empty else ""

    def get(var: str, prompt: str, secret: bool) -> str | None:
        if var in env:
            return env[var]
        if not interactive:
            return None
        return (ask_secret if secret else ask)(prompt)

    username = get(ENV_USERNAME, f"Username{empty_hint}: ", secret=False)
    password = get(ENV_PASSWORD, f"Password{empty_hint}: ", secret=True)
    secret = get(ENV_SECRET, "Enable secret (leave empty to reuse password): ", secret=True)

    if username is None or password is None:
        raise CredentialsError(
            f"No credentials: set {ENV_USERNAME} and {ENV_PASSWORD} (and optionally {ENV_SECRET})"
        )
    username = username.strip()
    if not username and not allow_empty:
        raise CredentialsError("A username is required for SSH devices")
    cs_user, cs_pass = "", ""
    if need_console_server:
        cs_user = (get(ENV_CS_USERNAME, "Console server username: ", secret=False) or "").strip()
        cs_pass = get(ENV_CS_PASSWORD, "Console server password: ", secret=True) or ""
        if not cs_user:
            raise CredentialsError(f"SSH console servers need a login: set {ENV_CS_USERNAME} / {ENV_CS_PASSWORD}")
    return Credentials(username=username, password=password, secret=secret or password,
                       cs_username=cs_user, cs_password=cs_pass)
