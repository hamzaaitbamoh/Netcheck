"""Rich terminal rendering of a ChangeDiff."""

from __future__ import annotations

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from netcheck.diff import ChangeDiff, DeviceDiff, Finding, Severity

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.WARNING: "bold black on yellow",
    Severity.INFO: "bold white on blue",
}
BORDER = {Severity.CRITICAL: "red", Severity.WARNING: "yellow", Severity.INFO: "blue"}


INTENT_STYLE = {"verified": ("PASS", "bold green"), "mismatch": ("FAIL", "bold red"),
                "not_verified": ("????", "bold yellow")}


def render_diff(diff: ChangeDiff, console: Console, min_severity: Severity = Severity.INFO,
                details: bool = False) -> None:
    title = f" - {diff.intent_title}" if diff.intent_title else ""
    console.print(f"[bold]netcheck diff[/] - change [cyan]{diff.change_id}[/]{title}, {len(diff.devices)} device(s)")
    if diff.intent_results:
        console.print(_intent_table(diff))
    for device in diff.devices:
        console.print(_device_panel(device, min_severity, details, with_intent=bool(diff.intent_results)))
    console.print(_summary(diff))


def _intent_table(diff: ChangeDiff) -> Panel:
    table = Table(box=None, expand=True, show_header=False, pad_edge=False)
    table.add_column(width=6, no_wrap=True)
    table.add_column(ratio=2)
    table.add_column(ratio=3, style="dim")
    for r in diff.intent_results:
        word, style = INTENT_STYLE[r.status.value]
        table.add_row(Text(word, style=style), r.item.label, r.detail)
    ok = sum(r.status.value == "verified" for r in diff.intent_results)
    return Panel(table, title=f"[bold]Intent[/] ({diff.intent_source})", title_align="left",
                 subtitle=f"{ok}/{len(diff.intent_results)} verified", subtitle_align="right",
                 border_style="green" if ok == len(diff.intent_results) else "red")


def _device_panel(device: DeviceDiff, min_severity: Severity, details: bool, with_intent: bool = False) -> Panel:
    shown = [f for f in device.findings if f.severity >= min_severity]
    worst = max((f.severity for f in device.findings), default=None)
    body: Table | Text | Group
    changes = [f for f in device.findings if not (f.category == "security" and f.change == "existing")]
    if not device.findings:
        body = Text("No changes detected", style="green")
    elif not changes and shown:
        body = Group(Text("No changes detected", style="green"),
                     _table(shown, details, with_intent=False))
    elif not shown:
        body = Text(f"{len(device.findings)} finding(s) below the selected severity", style="dim")
    else:
        body = _table(shown, details, with_intent)
    return Panel(body, title=_title(device), title_align="left", subtitle=_counts(device),
                 subtitle_align="right", border_style=BORDER.get(worst, "green") if worst else "green")


def _table(shown: list[Finding], details: bool, with_intent: bool) -> Table:
    table = Table(show_header=True, header_style="bold", box=None, expand=True, pad_edge=False)
    table.add_column("Severity", width=10, no_wrap=True)
    if with_intent:
        table.add_column("Intent", width=10, no_wrap=True)
    table.add_column("Area", width=10, no_wrap=True, style="dim")
    table.add_column("Change", ratio=1)
    for f in shown:
        row = [_badge(f.severity)]
        if with_intent:
            row.append(_expected(f))
        table.add_row(*row, f.category, _message(f, details))
    return table


def _expected(f: Finding) -> Text:
    if f.expected:
        return Text("expected", style="green")
    return Text("UNEXPECTED", style="bold red" if f.severity == Severity.CRITICAL else "yellow")


def _badge(severity: Severity) -> Text:
    return Text(f" {severity.name} ", style=SEVERITY_STYLE[severity])


def _message(f: Finding, details: bool) -> Text | Group:
    text = Text(f.message)
    if not (details and f.details and f.category in ("text", "config", "security")):
        return text
    lines = [Text(f"  {line}", style="green" if line.startswith("+") else "red") for line in f.details]
    return Group(text, *lines)


def _title(device: DeviceDiff) -> str:
    parts = [f"[bold]{device.device}[/]"]
    if device.device_type:
        parts.append(device.device_type)
    if device.role:
        parts.append(device.role)
    if device.pre and device.post:
        mode = device.pre.mode if device.pre.mode == device.post.mode else f"{device.pre.mode} -> {device.post.mode}"
        if device.pre.mocked or device.post.mocked:
            mode += " (mock)"
        parts.append(mode)
    return " · ".join(parts)


def _counts(device: DeviceDiff) -> str:
    c = device.counts
    return (f"[red]{c[Severity.CRITICAL]} critical[/] · [yellow]{c[Severity.WARNING]} warning[/] · "
            f"[blue]{c[Severity.INFO]} info[/]")


def _summary(diff: ChangeDiff) -> Text:
    findings = diff.findings
    crit = sum(f.severity == Severity.CRITICAL for f in findings)
    warn = sum(f.severity == Severity.WARNING for f in findings)
    changed = sum(bool(d.findings) for d in diff.devices)
    text = Text()
    text.append(f"{len(findings)} change(s) on {changed}/{len(diff.devices)} device(s): ")
    text.append(f"{crit} critical", style="bold red" if crit else "")
    text.append(", ")
    text.append(f"{warn} warning", style="bold yellow" if warn else "")
    text.append(f", {len(findings) - crit - warn} info")
    if diff.intent_results:
        unexpected = [f for f in findings if not f.expected]
        bad = sum(f.severity == Severity.CRITICAL for f in diff.unexpected_primary)
        text.append(f"\n{len(findings) - len(unexpected)} expected, {len(unexpected)} unexpected")
        if bad:
            text.append(f" - {bad} UNEXPECTED CRITICAL", style="bold white on red")
        failed = sum(r.status.value != "verified" for r in diff.intent_results)
        text.append(f"\nIntent: {len(diff.intent_results) - failed}/{len(diff.intent_results)} verified",
                    style="bold red" if failed else "bold green")
    return text
