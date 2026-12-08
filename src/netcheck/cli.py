"""Command-line interface."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table

from netcheck import __version__
from netcheck.commands import PROFILES, commands_for, load_commands
from netcheck.connection import ConnectOptions, connect
from netcheck.credentials import Credentials, resolve_credentials
from netcheck.errors import CommandsFileError, InventoryError, NetcheckError
from netcheck.inventory import filter_devices, load_inventory, quick_console_device, quick_console_server_device
from netcheck.models import ConnectionMode, Device, Phase
from netcheck.redact import Redactor
from netcheck.snapshot import (
    DeviceSnapshot,
    Status,
    check_not_existing,
    save_failed,
    take_snapshot,
    validate_change_id,
)

app = typer.Typer(
    help="Pre/post network change validation over SSH or console cable.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)
console = Console()
err_console = Console(stderr=True)

STATUS_STYLE = {Status.OK: "green", Status.PARTIAL: "yellow", Status.FAILED: "bold red"}


def _version(value: bool) -> None:
    if value:
        console.print(f"netcheck {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show debug logging.")] = False,
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version and exit.")
    ] = False,
) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(message)s",
        handlers=[RichHandler(console=err_console, show_path=False, show_time=False)],
    )
    if not verbose:
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)
        logging.getLogger("netmiko").setLevel(logging.ERROR)


@app.command()
def ports() -> None:
    """List serial (COM / tty) ports on this laptop, to find your console cable."""
    from netcheck.connection.ports import list_serial_ports

    found = list_serial_ports()
    if not found:
        console.print("[yellow]No serial ports found.[/] Plug in the USB-serial adapter and check its driver.")
        return
    table = Table(title="Serial ports")
    table.add_column("Port", style="bold cyan")
    table.add_column("Description")
    table.add_column("Hardware ID", style="dim")
    for port in found:
        table.add_row(port.device, port.description, port.hwid)
    console.print(table)
    console.print("[dim]Use it with: netcheck pre -c <change-id> --serial <port> --type cisco_ios --name <device>[/]")


# --- shared options for pre/post -------------------------------------------------

ChangeId = Annotated[str, typer.Option("--change-id", "-c", help="Change reference, e.g. CHG-2024-0042.")]
InventoryOpt = Annotated[
    Path | None, typer.Option("--inventory", "-i", help="Inventory YAML (SSH and/or console devices).")
]
DeviceOpt = Annotated[
    list[str] | None, typer.Option("--device", "-d", help="Only these inventory devices (repeatable).")
]
SerialOpt = Annotated[
    str | None,
    typer.Option("--serial", help="Quick console mode: serial port (COM3, /dev/ttyUSB0), no inventory needed."),
]
TypeOpt = Annotated[str, typer.Option("--type", "-t", help="Device type for --serial, e.g. cisco_ios.")]
RoleOpt = Annotated[str, typer.Option("--role", "-r", help="Role for --serial: switch, router or firewall.")]
NameOpt = Annotated[str | None, typer.Option("--name", "-n", help="Device name for --serial / --console-server.")]
CsOpt = Annotated[
    str | None, typer.Option("--console-server", help="Quick mode: console server host (with --console-port).")
]
CsPortOpt = Annotated[int | None, typer.Option("--console-port", help="TCP port of the console line, e.g. 2003.")]
CsProtoOpt = Annotated[str, typer.Option("--console-protocol", help="telnet (default) or ssh.")]
BaudOpt = Annotated[int, typer.Option("--baudrate", "-b", help="Baud rate for --serial.")]
CommandsOpt = Annotated[Path | None, typer.Option("--commands", help="Commands YAML (default: ./commands.yaml or built-in).")]
OutputOpt = Annotated[Path, typer.Option("--output", "-o", help="Snapshots folder.")]
MockOpt = Annotated[
    Path | None, typer.Option("--mock", help="Replay raw output from <folder>/<device>/<pre|post>/ instead of connecting.")
]
TimeoutOpt = Annotated[
    float | None, typer.Option("--timeout", help="Seconds per command/connection (default 30 SSH, 90 console).")
]
LegacyOpt = Annotated[
    bool, typer.Option("--legacy-ssh", help="Allow weak SHA-1 key exchange for old devices (insecure).")
]
ForceOpt = Annotated[bool, typer.Option("--force", help="Overwrite an existing snapshot for this phase.")]
ProfileOpt = Annotated[
    str, typer.Option("--profile", "-p", help="Command profile: quick (default) or full (more commands).")
]


@dataclass
class RunArgs:
    change_id: str
    inventory: Path | None
    device: list[str] | None
    serial: str | None
    device_type: str
    role: str
    name: str | None
    console_server: str | None
    console_port: int | None
    console_protocol: str
    baudrate: int
    commands: Path | None
    output: Path
    mock: Path | None
    timeout: float | None
    legacy_ssh: bool
    force: bool
    profile: str


@app.command()
def pre(
    change_id: ChangeId,
    inventory: InventoryOpt = None,
    device: DeviceOpt = None,
    serial: SerialOpt = None,
    device_type: TypeOpt = "cisco_ios",
    role: RoleOpt = "switch",
    name: NameOpt = None,
    baudrate: BaudOpt = 9600,
    console_server: CsOpt = None,
    console_port: CsPortOpt = None,
    console_protocol: CsProtoOpt = "telnet",
    commands: CommandsOpt = None,
    output: OutputOpt = Path("snapshots"),
    mock: MockOpt = None,
    timeout: TimeoutOpt = None,
    legacy_ssh: LegacyOpt = False,
    force: ForceOpt = False,
    profile: ProfileOpt = "quick",
) -> None:
    """Take the [bold]pre-change[/] snapshot."""
    _run_phase(Phase.PRE, RunArgs(**_locals_without_phase(locals())))


@app.command()
def post(
    change_id: ChangeId,
    inventory: InventoryOpt = None,
    device: DeviceOpt = None,
    serial: SerialOpt = None,
    device_type: TypeOpt = "cisco_ios",
    role: RoleOpt = "switch",
    name: NameOpt = None,
    baudrate: BaudOpt = 9600,
    console_server: CsOpt = None,
    console_port: CsPortOpt = None,
    console_protocol: CsProtoOpt = "telnet",
    commands: CommandsOpt = None,
    output: OutputOpt = Path("snapshots"),
    mock: MockOpt = None,
    timeout: TimeoutOpt = None,
    legacy_ssh: LegacyOpt = False,
    force: ForceOpt = False,
    profile: ProfileOpt = "quick",
) -> None:
    """Take the [bold]post-change[/] snapshot (same devices and commands as pre)."""
    _run_phase(Phase.POST, RunArgs(**_locals_without_phase(locals())))


def _locals_without_phase(values: dict[str, object]) -> dict[str, object]:
    return {k: v for k, v in values.items() if k in RunArgs.__dataclass_fields__}


# --- orchestration ----------------------------------------------------------------


def _run_phase(phase: Phase, args: RunArgs) -> None:
    try:
        change_id = validate_change_id(args.change_id)
        devices = _select_devices(args)
        command_table = load_commands(args.commands)
        if args.profile not in PROFILES:
            raise NetcheckError(f"--profile must be one of: {', '.join(PROFILES)}")
        if not args.force:
            check_not_existing(args.output, change_id, devices, phase)
        if args.mock and not args.mock.is_dir():
            raise NetcheckError(f"Mock folder not found: {args.mock}")
        if args.legacy_ssh and not args.mock and any(d.mode is ConnectionMode.SSH for d in devices):
            _enable_legacy_ssh_once()
        creds = Credentials() if args.mock else _credentials_for(devices)
    except NetcheckError as exc:
        err_console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(2) from None

    options = ConnectOptions(timeout=args.timeout, legacy_ssh=args.legacy_ssh, mock_dir=args.mock, phase=phase)
    label = " [magenta](mock)[/]" if args.mock else ""
    console.print(f"[bold]netcheck {phase.value}[/] - change [cyan]{change_id}[/], {len(devices)} device(s), "
                  f"profile {args.profile}{label}")

    redactor = Redactor.for_change(args.output / change_id)
    results: list[DeviceSnapshot] = []
    for dev in devices:
        results.append(_snapshot_one(dev, phase, change_id, args, command_table, creds, options, redactor))

    _print_summary(results, args.output / change_id)
    if any(r.status == Status.FAILED for r in results):
        raise typer.Exit(1)


def _snapshot_one(
    dev: Device,
    phase: Phase,
    change_id: str,
    args: RunArgs,
    command_table: dict[str, list[str]],
    creds: Credentials,
    options: ConnectOptions,
    redactor: Redactor,
) -> DeviceSnapshot:
    try:
        cmds = commands_for(dev.device_type, dev.role.value, command_table, args.profile)
    except CommandsFileError as exc:
        cmds, missing = [], str(exc)
    else:
        missing = ""

    with console.status(f"{dev.name}: connecting via {dev.mode.value} ({dev.target})..."):
        if missing:
            snap = save_failed(dev, phase, change_id, args.output, missing, mocked=args.mock is not None,
                               profile=args.profile)
        else:
            snap = take_snapshot(
                dev, cmds, phase, change_id, args.output,
                open_session=lambda d: connect(d, creds, options),
                mocked=args.mock is not None,
                redactor=redactor,
                profile=args.profile,
            )
    style = STATUS_STYLE[Status(snap.status)]
    detail = snap.error or f"{snap.ok_count}/{len(snap.commands)} commands"
    console.print(f"  [{style}]{snap.status.upper():8}[/] {dev.name:20} {detail}")
    for warning in snap.warnings:
        console.print(f"           [yellow]! {warning}[/]")
    return snap


def _enable_legacy_ssh_once() -> None:
    """Enable SHA-1 kex for the whole run and warn once (not once per device)."""
    from netcheck.connection.ssh import LEGACY_WARNING, enable_legacy_ssh

    enable_legacy_ssh()  # raises LegacySSHUnavailable on paramiko >= 4
    err_console.print(f"[bold yellow]WARNING:[/] {LEGACY_WARNING}")


def _select_devices(args: RunArgs) -> list[Device]:
    sources = [bool(args.inventory), bool(args.serial), bool(args.console_server)]
    if sum(sources) > 1:
        raise InventoryError("Use only one of --inventory, --serial or --console-server")
    if (args.serial or args.console_server) and not args.name:
        raise InventoryError("--serial / --console-server need --name (the device name used for the snapshot folder)")
    if args.serial:
        return [quick_console_device(args.name, args.device_type, args.serial, args.baudrate, args.role)]
    if args.console_server:
        if not args.console_port:
            raise InventoryError("--console-server needs --console-port (TCP port of the line, e.g. 2003)")
        return [quick_console_server_device(args.name, args.device_type, args.console_server, args.console_port,
                                            args.console_protocol, args.role)]
    if not args.inventory:
        raise InventoryError(
            "Give an inventory (--inventory FILE), a console port (--serial PORT --name NAME) "
            "or a console server (--console-server HOST --console-port N --name NAME)"
        )
    return filter_devices(load_inventory(args.inventory), args.device or [])


def _credentials_for(devices: list[Device]) -> Credentials:
    consoles = (ConnectionMode.CONSOLE, ConnectionMode.CONSOLE_SERVER)
    all_console = all(d.mode in consoles for d in devices)
    need_cs = any(d.console_server and d.console_server.protocol == "ssh" for d in devices)
    return resolve_credentials(allow_empty=all_console, need_console_server=need_cs)


def _print_summary(results: list[DeviceSnapshot], folder: Path) -> None:
    table = Table(title="Snapshot summary", title_justify="left")
    for col in ("Device", "Type", "Role", "Mode", "Target", "Status", "Commands"):
        table.add_column(col)
    for r in results:
        mode = r.mode + (" (mock)" if r.mocked else "")
        status = f"[{STATUS_STYLE[Status(r.status)]}]{r.status}[/]"
        table.add_row(r.device, r.device_type, r.role, mode, r.target, status, f"{r.ok_count}/{len(r.commands)}")
    console.print(table)
    console.print(f"Saved to [cyan]{folder}[/]")


# --- diff ---------------------------------------------------------------------------

SEVERITY_CHOICES = ["info", "warning", "critical"]


IntentOpt = Annotated[
    Path | None, typer.Option("--intent", help="Intent YAML: expected changes and end states.")
]


@app.command()
def diff(
    change_id: ChangeId,
    output: OutputOpt = Path("snapshots"),
    intent: IntentOpt = None,
    min_severity: Annotated[
        str, typer.Option("--min-severity", "-s", help="Hide findings below: info, warning or critical.")
    ] = "info",
    details: Annotated[bool, typer.Option("--details", help="Show the line diff of unparsed commands.")] = False,
    fail_on: Annotated[
        str,
        typer.Option("--fail-on", help="Exit 3 if an UNEXPECTED finding is at least: warning, critical (or never)."),
    ] = "never",
) -> None:
    """Compare [bold]pre[/] vs [bold]post[/], explain every change, check the intent."""
    from netcheck.diff import save_diff
    from netcheck.terminal import render_diff

    try:
        threshold = _severity_option(min_severity, "--min-severity")
        fail_level = None if fail_on == "never" else _severity_option(fail_on, "--fail-on")
        change = _build_change(output, change_id, intent)
    except NetcheckError as exc:
        err_console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(2) from None

    render_diff(change, console, min_severity=threshold, details=details)
    path = save_diff(change, output)
    console.print(f"Saved to [cyan]{path}[/]")
    if fail_level is not None and any(f.severity >= fail_level for f in change.unexpected):
        raise typer.Exit(3)


@app.command()
def report(
    change_id: ChangeId,
    output: OutputOpt = Path("snapshots"),
    intent: IntentOpt = None,
    out: Annotated[
        Path | None, typer.Option("--out", help="HTML file to write (default: reports/<change-id>.html).")
    ] = None,
    title: Annotated[str | None, typer.Option("--title", help="Report title (default: intent title).")] = None,
) -> None:
    """Write a self-contained [bold]HTML report[/] for the change."""
    from netcheck.diff import save_diff
    from netcheck.report import write_report

    try:
        change = _build_change(output, change_id, intent)
    except NetcheckError as exc:
        err_console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(2) from None
    save_diff(change, output)
    path = write_report(change, out or Path("reports") / f"{change.change_id}.html", title=title)
    unexpected_critical = sum(f.severity.name == "CRITICAL" for f in change.unexpected_primary)
    style = "bold red" if unexpected_critical else "green"
    console.print(f"Report written to [cyan]{path}[/] - [{style}]{unexpected_critical} unexpected critical[/]")


def _build_change(output: Path, change_id: str, intent_path: Path | None):  # noqa: ANN202 - ChangeDiff
    from netcheck.diff import compare_change
    from netcheck.intent import apply_intent, load_intent

    intent = load_intent(intent_path) if intent_path else None  # fail fast on a bad intent file
    change = compare_change(output, validate_change_id(change_id))
    if intent:
        apply_intent(intent, change)
    return change


def _severity_option(value: str, option: str):  # noqa: ANN202 - returns Severity
    from netcheck.diff import Severity

    try:
        return Severity[value.upper()]
    except KeyError:
        raise NetcheckError(f"{option} must be one of: {', '.join(SEVERITY_CHOICES)}") from None


if __name__ == "__main__":  # pragma: no cover
    app()
