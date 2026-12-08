"""Diff engine: compare pre vs post for every device of a change."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from netcheck import __version__
from netcheck.diff.findings import Finding, Severity
from netcheck.diff.rules import RULES
from netcheck.diff.textdiff import text_diff
from netcheck.errors import NetcheckError
from netcheck.models import Phase
from netcheck.normalize import DeviceState, load_state
from netcheck.snapshot import METADATA_FILE, DeviceSnapshot, Status, load_metadata

DIFF_FILE = "diff.json"


@dataclass
class DeviceDiff:
    device: str
    device_type: str = ""
    role: str = ""
    pre: DeviceSnapshot | None = None
    post: DeviceSnapshot | None = None
    findings: list[Finding] = field(default_factory=list)
    pre_state: DeviceState | None = None  # normalized states, kept for intent end-state checks
    post_state: DeviceState | None = None

    @property
    def counts(self) -> dict[Severity, int]:
        return {s: sum(f.severity == s for f in self.findings) for s in Severity}


@dataclass
class ChangeDiff:
    change_id: str
    devices: list[DeviceDiff]
    generated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds"))
    intent_title: str = ""
    intent_description: str = ""
    intent_source: str = ""
    intent_results: list = field(default_factory=list)  # list[IntentResult], filled by apply_intent

    @property
    def unexpected(self) -> list[Finding]:
        return [f for f in self.findings if not f.expected]

    @property
    def unexpected_primary(self) -> list[Finding]:
        """Unexpected findings, minus those already shown under an intent mismatch."""
        nested = {id(r) for f in self.findings if f.category == "intent" for r in f.related}
        return [f for f in self.unexpected if id(f) not in nested]

    @property
    def findings(self) -> list[Finding]:
        return [f for d in self.devices for f in d.findings]


def compare_states(pre: DeviceState, post: DeviceState) -> list[Finding]:
    """Run every applicable rule, then text-diff unmodelled commands."""
    findings: list[Finding] = []
    for r in RULES:
        if r.sections <= pre.sections and r.sections <= post.sections:
            findings.extend(r.fn(pre, post))
    findings.extend(_text_findings(pre, post))
    findings.extend(_collection_findings(pre, post))
    from netcheck.security import security_findings  # post-change posture, new vs existing

    findings.extend(security_findings(pre, post))
    return sort_findings(findings)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    order = {"intent": -2, "security": -1, "device": 0, "interface": 1, "neighbor": 2, "stp": 3, "vlan": 4, "routing": 5,
             "ospf": 6, "bgp": 7, "route": 8, "mac": 9, "config": 10, "text": 11, "collection": 12}
    return sorted(findings, key=lambda f: (-f.severity, order.get(f.category, 99)))


def _text_findings(pre: DeviceState, post: DeviceState) -> list[Finding]:
    out = []
    for command in sorted(pre.unmodelled.keys() & post.unmodelled.keys()):
        lines = text_diff(pre.unmodelled[command], post.unmodelled[command], command)
        if not lines:
            continue
        added = sum(line.startswith("+") for line in lines)
        removed = len(lines) - added
        out.append(Finding(
            device=post.device, category="text", object=command, change="text",
            before=f"-{removed}", after=f"+{added}",
            message=f"'{command}' output changed: {added} line(s) added, {removed} removed "
                    "(no parser for this command - text diff)",
            severity=Severity.INFO, details=lines,
        ))
    return out


def _collection_findings(pre: DeviceState, post: DeviceState) -> list[Finding]:
    """Commands that worked in one phase but not the other cannot be compared: say so."""
    out = []
    for command in sorted(post.failed_commands & pre.collected_commands):
        out.append(Finding(
            device=post.device, category="collection", object=command, change="not_compared",
            before="collected", after="failed",
            message=f"'{command}' failed in the post snapshot: this area could not be compared",
            severity=Severity.WARNING,
        ))
    for command in sorted(pre.failed_commands & post.collected_commands):
        out.append(Finding(
            device=post.device, category="collection", object=command, change="not_compared",
            before="failed", after="collected",
            message=f"'{command}' failed in the pre snapshot: this area could not be compared",
            severity=Severity.INFO,
        ))
    return out


def compare_change(output_dir: Path, change_id: str) -> ChangeDiff:
    root = output_dir / change_id
    if not root.is_dir():
        raise NetcheckError(f"No snapshots for change {change_id} in {output_dir}")
    devices = sorted(p.name for p in root.iterdir() if p.is_dir())
    if not devices:
        raise NetcheckError(f"No device snapshots in {root}")
    return ChangeDiff(change_id=change_id, devices=[compare_device(root / name) for name in devices])


def compare_device(device_dir: Path) -> DeviceDiff:
    diff = DeviceDiff(device=device_dir.name)
    folders = {phase: device_dir / phase.value for phase in Phase}
    for phase, folder in folders.items():
        if (folder / METADATA_FILE).exists():
            setattr(diff, phase.value, load_metadata(folder))
    meta = diff.post or diff.pre
    if meta:
        diff.device_type, diff.role = meta.device_type, meta.role

    problem = _phase_problem(diff)
    if problem:
        diff.findings.append(problem)
        return diff
    diff.pre_state = load_state(folders[Phase.PRE])
    diff.post_state = load_state(folders[Phase.POST])
    diff.findings = compare_states(diff.pre_state, diff.post_state)
    assert diff.pre is not None and diff.post is not None
    if diff.pre.profile != diff.post.profile:
        diff.findings.append(Finding(
            device=diff.device, category="collection", object="profile", change="profile_mismatch",
            before=diff.pre.profile, after=diff.post.profile,
            message=f"Pre used profile '{diff.pre.profile}', post used '{diff.post.profile}': "
                    "only commands present in both were compared",
            severity=Severity.WARNING,
        ))
    return diff


def _phase_problem(diff: DeviceDiff) -> Finding | None:
    def finding(change: str, message: str, severity: Severity) -> Finding:
        return Finding(device=diff.device, category="collection", object="snapshot", change=change,
                       before="", after="", message=message, severity=severity)

    if diff.pre is None:
        return finding("missing_pre", "No pre snapshot: nothing to compare against", Severity.WARNING)
    if diff.post is None:
        return finding("missing_post", "No post snapshot yet: run 'netcheck post'", Severity.WARNING)
    if diff.post.status == Status.FAILED:
        return finding("post_failed", f"Post snapshot failed: {diff.post.error}", Severity.CRITICAL)
    if diff.pre.status == Status.FAILED:
        return finding("pre_failed", f"Pre snapshot failed, cannot compare: {diff.pre.error}", Severity.WARNING)
    return None


def save_diff(diff: ChangeDiff, output_dir: Path) -> Path:
    path = output_dir / diff.change_id / DIFF_FILE
    data = {
        "change_id": diff.change_id,
        "generated_at": diff.generated_at,
        "netcheck_version": __version__,
        "intent": {
            "title": diff.intent_title,
            "source": diff.intent_source,
            "results": [r.to_dict() for r in diff.intent_results],
        },
        "devices": [
            {
                "device": d.device,
                "device_type": d.device_type,
                "role": d.role,
                "pre": _meta_summary(d.pre),
                "post": _meta_summary(d.post),
                "findings": [f.to_dict() for f in d.findings],
            }
            for d in diff.devices
        ],
    }
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def _meta_summary(meta: DeviceSnapshot | None) -> dict[str, object] | None:
    if meta is None:
        return None
    return {"status": meta.status, "mode": meta.mode, "target": meta.target, "mocked": meta.mocked,
            "started_at": meta.started_at, "error": meta.error}
