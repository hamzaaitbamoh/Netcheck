"""Exception hierarchy.

Every error the user can act on derives from NetcheckError and carries a message
written for an engineer standing in a wiring closet, not for a Python developer.
"""


class NetcheckError(Exception):
    """Base class for all expected, user-facing errors."""


class InventoryError(NetcheckError):
    """The inventory file or quick-mode arguments are invalid."""


class CommandsFileError(NetcheckError):
    """The commands file is invalid."""


class CredentialsError(NetcheckError):
    """Credentials are missing or unusable."""


class SnapshotExistsError(NetcheckError):
    """A snapshot for this change/device/phase already exists."""


class ConnectionFailed(NetcheckError):
    """Could not open a session to a device."""


class AuthenticationFailed(ConnectionFailed):
    """The device rejected the credentials."""


class PortBusyError(ConnectionFailed):
    """The serial port is held by another program."""


class PortNotFoundError(ConnectionFailed):
    """The serial port does not exist on this machine."""


class ConsoleNoResponse(ConnectionFailed):
    """The serial port opened but the device never answered."""


class UnsupportedPlatform(ConnectionFailed):
    """The device_type is not supported in the requested connection mode."""


class LegacySSHUnavailable(ConnectionFailed):
    """--legacy-ssh was requested but the installed paramiko cannot do SHA-1 kex."""


class CommandFailed(NetcheckError):
    """A single command failed; the device session is still usable."""
