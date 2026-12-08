"""Self-contained HTML report (one file, inline CSS, no external assets, no JS).

Designed to be e-mailed to a client or manager and printed: verdict first, then
intent checks, unexpected changes, expected changes, and the device list.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from importlib import resources
from pathlib import Path

from jinja2 import Environment, StrictUndefined

from netcheck import __version__
from netcheck.diff import ChangeDiff, DeviceDiff, Finding, Severity

TEMPLATE = "data/report.html.j2"


@dataclass
class Row:
    device: str
    finding: Finding

    @property
    def severity(self) -> str:
        return self.finding.severity.name.lower()


def build_context(change: ChangeDiff, title: str | None = None) -> dict[str, object]:
    findings = change.findings
    has_intent = bool(change.intent_results)
    # Observed findings linked to an intent mismatch are shown nested under it (one row),
    # not as separate rows. diff.json keeps them all.
    nested = {id(r) for f in findings if f.category == "intent" for r in f.related}
    primary = {id(f) for f in change.unexpected_primary}
    # Config section diffs get their own report section ("Configuration changes").
    # Pre-existing security issues are posture, not change outcomes: Security section only.
    unexpected = [Row(d.device, f) for d in change.devices for f in d.findings
                  if id(f) in primary and f.category != "config"
                  and not (f.category == "security" and f.change == "existing")]
    expected = [Row(d.device, f) for d in change.devices for f in d.findings
                if f.expected and f.category != "config"]
    config = [(d.device, [f for f in d.findings if f.category == "config"]) for d in change.devices]
    config = [(device, sorted(fs, key=lambda f: (f.expected, -f.severity))) for device, fs in config if fs]
    by_severity = lambda rows: sorted(rows, key=lambda r: (-r.finding.severity, r.device))  # noqa: E731
    unexpected_critical = sum(r.finding.severity == Severity.CRITICAL for r in unexpected)
    unexpected_warning = sum(r.finding.severity == Severity.WARNING for r in unexpected)
    merged_count = len(nested)
    intent_ok = sum(r.status.value == "verified" for r in change.intent_results)

    if unexpected_critical:
        verdict = ("critical", f"{unexpected_critical} unexpected critical change(s) need review")
    elif unexpected_warning:
        verdict = ("warning", f"Completed with {unexpected_warning} unexpected warning(s)")
    elif has_intent and intent_ok < len(change.intent_results):
        verdict = ("warning", "Some planned end states could not be verified")
    elif not findings:
        verdict = ("good", "No changes detected")
    else:
        verdict = ("good", "All observed changes match the plan" if has_intent else "No critical or warning changes")

    return {
        "title": title or change.intent_title or f"Change {change.change_id}",
        "change": change,
        "description": change.intent_description,
        "generated": _fmt(change.generated_at),
        "version": __version__,
        "window": _window(change.devices),
        "has_intent": has_intent,
        "verdict": verdict,
        "tiles": [
            ("Devices", len(change.devices)),
            ("Changes detected", len(findings)),
            *([("Expected", len(expected)), ("Unexpected", len(unexpected))] if has_intent else []),
            ("Unexpected critical" if has_intent else "Critical", unexpected_critical),
            *([("Intent checks passed", f"{intent_ok}/{len(change.intent_results)}")] if has_intent else []),
        ],
        "devices": [_device_row(d) for d in change.devices],
        "intent_results": change.intent_results,
        "unexpected": by_severity(unexpected),
        "merged_count": merged_count,
        "config": config,
        "security": sorted((Row(d.device, f) for d in change.devices for f in d.findings if f.category == "security"),
                           key=lambda r: (r.finding.change == "existing", -r.finding.severity, r.device)),
        "config_count": sum(len(fs) for _, fs in config),
        "expected": by_severity(expected),
        "mocked": any((d.pre and d.pre.mocked) or (d.post and d.post.mocked) for d in change.devices),
    }


def _device_row(d: DeviceDiff) -> dict[str, object]:
    def phase(meta):  # noqa: ANN001, ANN202
        if meta is None:
            return {"status": "missing", "time": "", "mode": "", "error": ""}
        return {"status": meta.status, "time": _fmt(meta.started_at), "mode": meta.mode, "error": meta.error}

    pre, post = phase(d.pre), phase(d.post)
    modes = [m for m in (pre["mode"], post["mode"]) if m]
    meta = d.post or d.pre
    return {
        "name": d.device,
        "type": d.device_type,
        "role": d.role,
        "mode": " -> ".join(dict.fromkeys(modes)) if modes else "",
        "target": meta.target if meta else "",
        "pre": pre,
        "post": post,
        "counts": {s.name.lower(): n for s, n in d.counts.items()},
        "unexpected": sum(not f.expected for f in d.findings),
    }


def _window(devices: list[DeviceDiff]) -> dict[str, str]:
    pre = [d.pre.started_at for d in devices if d.pre and d.pre.started_at]
    post = [d.post.finished_at for d in devices if d.post and d.post.finished_at]
    return {"pre": _fmt(min(pre)) if pre else "-", "post": _fmt(max(post)) if post else "-"}


def _fmt(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        return iso or ""


def render_report(change: ChangeDiff, title: str | None = None) -> str:
    env = Environment(autoescape=True, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
    template = env.from_string(resources.files("netcheck").joinpath(TEMPLATE).read_text(encoding="utf-8"))
    return template.render(**build_context(change, title))


def write_report(change: ChangeDiff, path: Path, title: str | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_report(change, title), encoding="utf-8")
    return path
