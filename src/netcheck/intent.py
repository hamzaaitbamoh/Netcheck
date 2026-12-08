"""Intent file: what the engineer planned, checked against what actually happened.

Every item does two things:

1. **End-state check** on the POST snapshot - "Gi0/1 should be up", "VLAN 30 should
   exist and be named WIFI-GUEST", "OSPF neighbor 10.255.0.3 should be FULL".
   If the post state differs, a mismatch finding is raised ("expected up, but is
   down"), even if nothing changed (the change simply did not do what was planned).
2. **Expected changes**: findings that the item explains (and whose end state is
   correct) are marked ``expected``; everything else stays UNEXPECTED.

Example::

    change_id: CHG-0042                       # optional, must match if given
    title: Guest Wi-Fi on VLAN 30
    expected:
      - device: SW-CORE-01
        interface: Gi0/5
        mode: trunk
        trunk_vlans: 10,30
      - device: SW-CORE-01
        vlan: 30
        change: added
        name: WIFI-GUEST
      - device: R1
        interface: Gi0/1
        field: status                         # long form, same as "status: up"
        value: up
      - device: R1
        ospf_neighbor: 10.255.0.3
        state: FULL
      - device: R1                            # any finding can be declared expected
        finding: device
        change: reloaded
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml

from netcheck.diff.engine import ChangeDiff, DeviceDiff, sort_findings
from netcheck.diff.findings import Finding, Severity
from netcheck.diff.rules import _proto, vlan_ranges
from netcheck.errors import NetcheckError
from netcheck.normalize.cisco_ios import parse_vlan_list
from netcheck.normalize.ifnames import short_ifname
from netcheck.normalize.model import DeviceState, Section


class IntentError(NetcheckError):
    """The intent file is invalid."""


class IntentStatus(StrEnum):
    VERIFIED = "verified"
    MISMATCH = "mismatch"
    NOT_VERIFIED = "not_verified"


KIND_FIELDS: dict[str, set[str]] = {
    "interface": {"status", "protocol", "mode", "access_vlan", "native_vlan", "trunk_vlans",
                  "trunk_vlans_added", "description", "ip_address"},
    "vlan": {"name"},
    "route": {"via", "protocol"},
    "neighbor": {"interface", "protocol"},
    "ospf_neighbor": {"interface", "state"},
    "bgp_peer": {"state"},
    "routing_process": {"router_id"},
    "finding": {"object"},
}
COMMON_KEYS = {"device", "change", "field", "value", "note"}
STATUS_ALIASES = {
    "connected": "up", "notconnect": "down", "shutdown": "admin-down", "shut": "admin-down",
    "disabled": "admin-down", "administratively down": "admin-down", "admin down": "admin-down",
}


@dataclass
class IntentItem:
    index: int
    device: str
    kind: str
    key: str
    change: str | None = None
    fields: dict[str, str] = field(default_factory=dict)
    note: str = ""

    @property
    def subject(self) -> str:
        return {
            "interface": self.key,
            "vlan": f"VLAN {self.key}",
            "route": f"route {self.key}",
            "neighbor": f"neighbor {self.key}",
            "ospf_neighbor": f"OSPF neighbor {self.key}",
            "bgp_peer": f"BGP peer {self.key}",
            "routing_process": f"routing process {self.key}",
            "finding": f"{self.key} change",
        }[self.kind]

    @property
    def label(self) -> str:
        parts = [f"{k}={v}" for k, v in self.fields.items()]
        if self.change:
            parts.insert(0, self.change)
        return f"{self.device} {self.subject}" + (f": {', '.join(parts)}" if parts else "")


@dataclass
class Intent:
    items: list[IntentItem]
    change_id: str | None = None
    title: str = ""
    description: str = ""
    source: str = ""


@dataclass
class Check:
    label: str  # "exists" or a field name
    expected: str
    actual: str | None  # None = could not be read
    ok: bool | None  # None = could not be verified
    critical: bool = False
    covers: frozenset[str] = frozenset()  # Finding.change values this check explains
    reason: str = ""

    def failure(self, subject: str) -> str:
        if self.label == "exists":
            if self.expected == "yes":
                return f"expected {subject} to exist, but it is missing"
            return f"expected {subject} to be removed, but it is still present"
        return f"expected {subject} {self.label.replace('_', ' ')} {self.expected}, but it is {self.actual}"


@dataclass
class IntentResult:
    item: IntentItem
    status: IntentStatus
    checks: list[Check] = field(default_factory=list)
    covered: list[Finding] = field(default_factory=list)
    detail: str = ""
    before: dict[str, str] = field(default_factory=dict)  # check label -> value in the PRE snapshot
    related: list[Finding] = field(default_factory=list)  # unexplained findings about the same object

    def to_dict(self) -> dict[str, object]:
        return {
            "device": self.item.device,
            "item": self.item.label,
            "note": self.item.note,
            "status": self.status.value,
            "detail": self.detail,
            "checks": [
                {"check": c.label, "expected": c.expected, "actual": c.actual, "ok": c.ok} for c in self.checks
            ],
            "covered": [f.message for f in self.covered],
        }


# --- loading ----------------------------------------------------------------------------

def load_intent(path: Path) -> Intent:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise IntentError(f"Intent file not found: {path}") from None
    except yaml.YAMLError as exc:
        raise IntentError(f"Intent file {path} is not valid YAML: {exc}") from None
    if not isinstance(data, dict) or not isinstance(data.get("expected"), list):
        raise IntentError(f"Intent file {path} must contain a top-level 'expected:' list")
    items = [parse_item(entry, i) for i, entry in enumerate(data["expected"], 1)]
    change_id = data.get("change_id")
    return Intent(
        items=items,
        change_id=str(change_id) if change_id is not None else None,
        title=str(data.get("title") or ""),
        description=str(data.get("description") or ""),
        source=str(path),
    )


def parse_item(entry: Any, index: int) -> IntentItem:
    where = f"intent item #{index}"
    if not isinstance(entry, dict):
        raise IntentError(f"{where} must be a mapping")
    entry = {str(k): v for k, v in entry.items()}
    device = entry.get("device")
    if not isinstance(device, str) or not device.strip():
        raise IntentError(f"{where}: 'device' is required")
    kinds = [k for k in KIND_FIELDS if k in entry]
    if len(kinds) > 1 and "interface" in kinds:  # neighbors/OSPF use 'interface' as a field
        kinds = [k for k in kinds if k != "interface" and "interface" in KIND_FIELDS[k]] or kinds
    if len(kinds) != 1:
        raise IntentError(f"{where} ({device}): set exactly one of {', '.join(KIND_FIELDS)}")
    kind = kinds[0]
    where = f"intent item #{index} ({device} {kind} {entry[kind]})"

    unknown = entry.keys() - COMMON_KEYS - KIND_FIELDS[kind] - {kind}
    if unknown:
        allowed = ", ".join(sorted(KIND_FIELDS[kind])) or "none"
        raise IntentError(f"{where}: unknown key(s) {', '.join(sorted(unknown))} (fields for {kind}: {allowed})")

    fields = {k: v for k, v in entry.items() if k in KIND_FIELDS[kind]}  # keep the file's order
    if "field" in entry or "value" in entry:
        name = entry.get("field")
        if name not in KIND_FIELDS[kind] or "value" not in entry:
            raise IntentError(f"{where}: 'field' must be one of {', '.join(sorted(KIND_FIELDS[kind]))} with a 'value'")
        fields[name] = entry["value"]

    change = entry.get("change")
    if change is not None:
        change = str(change).lower()
        if kind != "finding" and change not in ("added", "removed"):
            raise IntentError(f"{where}: change must be 'added' or 'removed'")
        if change == "removed" and fields:
            raise IntentError(f"{where}: a removed object cannot also have expected fields")

    return IntentItem(
        index=index,
        device=device.strip(),
        kind=kind,
        key=_normalize_key(kind, entry[kind], where),
        change=change,
        fields={k: _normalize_value(k, v, where) for k, v in fields.items()},
        note=str(entry.get("note") or ""),
    )


def _normalize_key(kind: str, value: Any, where: str) -> str:
    text = str(value).strip()
    if kind == "interface":
        return short_ifname(text)
    if kind == "vlan":
        if not text.isdigit():
            raise IntentError(f"{where}: vlan must be a number")
        return str(int(text))
    if kind == "route":
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            raise IntentError(f"{where}: route must be a prefix like 10.0.0.0/24") from None
    if kind == "routing_process":
        return " ".join(text.lower().split())
    return text


def _normalize_value(name: str, value: Any, where: str) -> str:
    if name == "status":
        text = " ".join(str(value).lower().split())
        return STATUS_ALIASES.get(text, text)
    if name in ("access_vlan", "native_vlan"):
        if not str(value).strip().isdigit():
            raise IntentError(f"{where}: {name} must be a VLAN number")
        return str(int(value))
    if name in ("trunk_vlans", "trunk_vlans_added"):
        items = [str(v) for v in value] if isinstance(value, list) else [str(value)]
        return vlan_ranges(parse_vlan_list(items))
    if name in ("interface",):
        return short_ifname(str(value))
    if name == "ip_address":
        return str(value).split("/")[0].strip()
    if name in ("protocol", "mode"):
        return str(value).strip().lower()
    if name == "state":
        return str(value).strip()
    return str(value)


# --- evaluation ----------------------------------------------------------------------------

def apply_intent(intent: Intent, change: ChangeDiff) -> list[IntentResult]:
    """Evaluate every item, mark covered findings expected, add mismatch findings."""
    if intent.change_id and intent.change_id != change.change_id:
        raise IntentError(
            f"Intent file is for change {intent.change_id}, but you are comparing {change.change_id}"
        )
    by_name = {d.device.lower(): d for d in change.devices}
    results: list[IntentResult] = []
    for item in intent.items:
        device = by_name.get(item.device.lower())
        result = evaluate_item(item, device)
        results.append(result)
        for finding in result.covered:
            finding.expected = True
            finding.intent = item.label
        extra = _result_finding(result)
        if extra and device is not None:
            device.findings.append(extra)
    for device in change.devices:
        device.findings = sort_findings(device.findings)
    change.intent_results = results
    change.intent_title = intent.title
    change.intent_description = intent.description
    change.intent_source = intent.source
    return results


def evaluate_item(item: IntentItem, device: DeviceDiff | None) -> IntentResult:
    if device is None:
        return IntentResult(item, IntentStatus.NOT_VERIFIED, detail="device has no snapshots in this change")
    if item.kind == "finding":
        return _evaluate_finding(item, device)
    if device.post_state is None:
        reason = device.findings[0].message if device.findings else "no usable post snapshot"
        return IntentResult(item, IntentStatus.NOT_VERIFIED, detail=reason)

    checks = CHECKERS[item.kind](item, device.post_state)
    before = _pre_values(item, device)
    if all(c.ok for c in checks):
        # A met intent explains everything about its object and its direct side effects
        # (e.g. "Lo3 up" also explains "New interface Lo3" and the connected route via Lo3).
        covered = [f for f in device.findings if not f.expected and RELATED[item.kind](item, f)]
        related: list[Finding] = []
    else:
        covered = [f for f in device.findings if _covers(item, checks, f)]
        related = [f for f in device.findings
                   if not f.expected and f not in covered and RELATED[item.kind](item, f)]
    if any(c.ok is False for c in checks):
        status = IntentStatus.MISMATCH
        detail = "; ".join(c.failure(item.subject) for c in checks if c.ok is False)
    elif any(c.ok is None for c in checks):
        status = IntentStatus.NOT_VERIFIED
        detail = "; ".join(c.reason for c in checks if c.ok is None)
    else:
        status = IntentStatus.VERIFIED
        detail = ", ".join(
            f"{'trunk_vlans' if c.label == 'trunk_vlans_added' else c.label}={c.actual}"
            for c in checks if c.label != "exists"
        ) or "present"
        if any(c.label == "exists" and c.expected == "no" for c in checks):
            detail = "absent"
    return IntentResult(item, status, checks, covered, detail, before, related)


def _pre_values(item: IntentItem, device: DeviceDiff) -> dict[str, str]:
    """What the same checks read in the PRE snapshot: the real 'before' of an intent row."""
    if device.pre_state is None:
        return {}
    return {c.label: c.actual if c.actual is not None else "unknown"
            for c in CHECKERS[item.kind](item, device.pre_state)}


def _result_finding(result: IntentResult) -> Finding | None:
    item = result.item
    if result.status is IntentStatus.VERIFIED:
        return None
    failing = [c for c in result.checks if c.ok is False]
    planned = ""
    if result.status is IntentStatus.MISMATCH:
        severity = Severity.CRITICAL if any(c.critical for c in failing) else Severity.WARNING
        message = "Intent not met: " + result.detail
        planned = ", ".join(f"{c.label}={c.expected}" for c in failing)
        before = ", ".join(f"{c.label}={result.before.get(c.label, 'unknown')}" for c in failing)
        after = ", ".join(f"{c.label}={c.actual}" for c in failing)
        change = "mismatch"
    else:
        severity = Severity.WARNING
        verb = "Expected change not observed" if item.kind == "finding" else "Intent could not be verified"
        message = f"{verb}: {item.label} ({result.detail})"
        before, after, change = "", "", "not_verified"
        planned = item.label[len(item.device) + 1:]
    if result.related:
        severity = max(severity, *(f.severity for f in result.related))
    return Finding(
        device=item.device, category="intent", object=item.subject, change=change, before=before,
        after=after, message=message, severity=severity, expected=False, intent=item.label,
        planned=planned, related=list(result.related),
    )


def _covers(item: IntentItem, checks: list[Check], finding: Finding) -> bool:
    if finding.expected or finding.category not in CATEGORY_OF[item.kind]:
        return False
    if not MATCHERS[item.kind](item, finding):
        return False
    return any(c.ok and finding.change in c.covers for c in checks)


def _evaluate_finding(item: IntentItem, device: DeviceDiff) -> IntentResult:
    obj = item.fields.get("object")
    if obj and item.key == "interface":
        obj = short_ifname(obj)
    matched = [
        f for f in device.findings
        if f.category == item.key
        and (obj is None or f.object.lower() == obj.lower())
        and (item.change is None or f.change == item.change)
    ]
    for f in matched:
        f.expected, f.intent = True, item.label
    if matched:
        return IntentResult(item, IntentStatus.VERIFIED, covered=matched, detail=f"{len(matched)} change(s) observed")
    return IntentResult(item, IntentStatus.NOT_VERIFIED, detail="no matching change was observed")


# --- per-kind end-state checks -----------------------------------------------------------

def _need(state: DeviceState, section: Section, label: str, expected: str) -> Check | None:
    if section in state.sections:
        return None
    return Check(label, expected, None, None, reason=f"{section.value} data was not collected in the post snapshot")


def _existence(state: DeviceState, section: Section, item: IntentItem, present: bool,
               critical: bool) -> tuple[Check, bool]:
    """Return the existence check and whether field checks should follow."""
    want = item.change != "removed"
    missing = _need(state, section, "exists", "yes" if want else "no")
    if missing:
        return missing, False
    covers = frozenset({"added", "appeared"} if want else {"removed", "lost"})
    check = Check("exists", "yes" if want else "no", "yes" if present else "no", present == want,
                  critical=critical and want, covers=covers)
    return check, want and present


FIELD_SECTION = {
    "status": Section.INTERFACES, "protocol": Section.INTERFACES, "description": Section.INTERFACES,
    "ip_address": Section.INTERFACES, "mode": Section.SWITCHPORT, "access_vlan": Section.SWITCHPORT,
    "native_vlan": Section.SWITCHPORT, "trunk_vlans": Section.SWITCHPORT, "trunk_vlans_added": Section.SWITCHPORT,
}
FIELD_COVERS = {
    "status": {"status"}, "protocol": {"protocol"}, "description": {"description"}, "ip_address": {"ip_address"},
    "mode": {"mode", "access_vlan", "trunk_vlans", "native_vlan"}, "access_vlan": {"access_vlan"},
    "native_vlan": {"native_vlan"}, "trunk_vlans": {"trunk_vlans"}, "trunk_vlans_added": {"trunk_vlans"},
}


def _check_interface(item: IntentItem, state: DeviceState) -> list[Check]:
    intf = state.interfaces.get(item.key)
    exists, go_on = _existence(state, Section.INTERFACES, item, intf is not None, critical=True)
    checks = [exists] if (item.change or not go_on) else []
    if not go_on or intf is None:
        return checks
    for name, expected in item.fields.items():
        missing = _need(state, FIELD_SECTION[name], name, expected)
        if missing:
            checks.append(missing)
            continue
        actual, ok = _interface_value(intf, name, expected)
        critical = name in ("status", "protocol") and expected == "up"
        checks.append(Check(name, expected, actual, ok, critical, frozenset(FIELD_COVERS[name])))
    return checks


def _interface_value(intf: Any, name: str, expected: str) -> tuple[str, bool]:
    if name == "trunk_vlans_added":
        current = intf.trunk_vlans or frozenset()
        wanted = parse_vlan_list(expected.split(",")) or frozenset()
        return vlan_ranges(current), wanted <= current
    if name == "trunk_vlans":
        actual = vlan_ranges(intf.trunk_vlans) if intf.trunk_vlans is not None else "none"
        return actual, actual == expected
    value = getattr(intf, name)
    actual = "none" if value is None or value == "" else str(value)
    if name == "description":
        return actual, (value or "") == expected
    return actual, actual.lower() == expected.lower()


def _check_vlan(item: IntentItem, state: DeviceState) -> list[Check]:
    vlan = state.vlans.get(int(item.key))
    exists, go_on = _existence(state, Section.VLANS, item, vlan is not None, critical=False)
    checks = [exists]
    if go_on and vlan is not None and "name" in item.fields:
        checks.append(Check("name", item.fields["name"], vlan.name, vlan.name == item.fields["name"],
                            covers=frozenset({"renamed"})))
    return checks


def _check_route(item: IntentItem, state: DeviceState) -> list[Check]:
    route = state.routes.get(item.key)
    exists, go_on = _existence(state, Section.ROUTES, item, route is not None, critical=True)
    checks = [exists]
    if not go_on or route is None:
        return checks
    if "via" in item.fields:
        via = item.fields["via"]
        hops = {short_ifname(h).lower() for h in route.next_hops}
        checks.append(Check("via", via, ", ".join(route.next_hops) or "none",
                            short_ifname(via).lower() in hops, covers=frozenset({"next_hop", "added"})))
    if "protocol" in item.fields:
        want = item.fields["protocol"]
        ok = want in (route.protocol.lower(), _proto(route.protocol).lower())
        checks.append(Check("protocol", want, _proto(route.protocol), ok, covers=frozenset({"protocol", "added"})))
    return checks


def _neighbors_matching(item: IntentItem, state: DeviceState) -> list[Any]:
    proto = item.fields.get("protocol")
    intf = item.fields.get("interface")
    return [
        n for n in state.neighbors.values()
        if n.name.lower() == item.key.lower()
        and (proto is None or n.protocol == proto)
        and (intf is None or n.local_interface.lower() == intf.lower())
    ]


def _check_neighbor(item: IntentItem, state: DeviceState) -> list[Check]:
    proto = item.fields.get("protocol")
    sections = [Section(proto)] if proto in ("cdp", "lldp") else [Section.CDP, Section.LLDP]
    if not any(s in state.sections for s in sections):
        return [Check("exists", "no" if item.change == "removed" else "yes", None, None,
                      reason="CDP/LLDP data was not collected in the post snapshot")]
    present = bool(_neighbors_matching(item, state))
    want = item.change != "removed"
    return [Check("exists", "yes" if want else "no", "yes" if present else "no", present == want,
                  critical=want, covers=frozenset({"appeared"} if want else {"lost"}))]


def _check_ospf(item: IntentItem, state: DeviceState) -> list[Check]:
    intf = item.fields.get("interface")
    matches = [n for n in state.ospf_neighbors.values()
               if n.neighbor_id == item.key and (intf is None or n.interface.lower() == intf.lower())]
    exists, go_on = _existence(state, Section.OSPF, item, bool(matches), critical=True)
    if exists.ok is None or item.change == "removed":
        return [exists]
    want = item.fields.get("state", "FULL").upper()
    actual = matches[0].state if matches else "absent"
    return [Check("state", want, actual, actual == want, critical=True,
                  covers=frozenset({"appeared", "state"}))]


def _check_bgp(item: IntentItem, state: DeviceState) -> list[Check]:
    peer = state.bgp_peers.get(item.key)
    exists, go_on = _existence(state, Section.BGP, item, peer is not None, critical=True)
    if exists.ok is None or item.change == "removed":
        return [exists]
    want = item.fields.get("state", "Established")
    actual = peer.state if peer else "absent"
    return [Check("state", want, actual, actual.lower() == want.lower(), critical=True,
                  covers=frozenset({"added", "state"}))]


def _check_routing(item: IntentItem, state: DeviceState) -> list[Check]:
    proc = state.routing_processes.get(item.key)
    exists, go_on = _existence(state, Section.ROUTING, item, proc is not None, critical=False)
    checks = [exists]
    if go_on and proc is not None and "router_id" in item.fields:
        want = item.fields["router_id"]
        checks.append(Check("router_id", want, proc.router_id or "none", proc.router_id == want,
                            covers=frozenset({"router_id", "added"})))
    return checks


CHECKERS: dict[str, Callable[[IntentItem, DeviceState], list[Check]]] = {
    "interface": _check_interface,
    "vlan": _check_vlan,
    "route": _check_route,
    "neighbor": _check_neighbor,
    "ospf_neighbor": _check_ospf,
    "bgp_peer": _check_bgp,
    "routing_process": _check_routing,
}
def _related_interface(item: IntentItem, f: Finding) -> bool:
    key = item.key.lower()
    if f.category == "interface":
        return f.object.lower() == key
    if f.category == "route":  # connected / local routes through this interface
        hops = [h.lower() for h in f.attrs.get("via", "").split(",")]
        return f.attrs.get("protocol") in ("C", "L") and key in hops
    return f.category == "config" and f.attrs.get("interface", "").lower() == key


def _related_vlan(item: IntentItem, f: Finding) -> bool:
    if f.category == "vlan":
        return f.object == f"VLAN {item.key}"
    if f.category != "config":
        return False
    if f.attrs.get("vlan") == item.key:
        return True
    # NX-OS keeps the VLAN list on one global line ("vlan 1,10,20" -> "vlan 1,10,20,40"): that
    # change belongs to this VLAN only if this VLAN is the sole difference.
    if f.object == "global: vlan":
        def vlans(sign: str) -> set[int]:
            items = [line[2:].split(None, 1)[1] for line in f.details
                     if line.startswith(sign) and len(line[2:].split()) == 2]
            return set(parse_vlan_list(items) or ())
        return vlans("+") ^ vlans("-") == {int(item.key)}
    return False


def _related_process(item: IntentItem, f: Finding) -> bool:
    # Deliberately NOT the 'router ospf 1' config section: a routing-process intent such as
    # "router_id = X" must not hide an unplanned edit inside the process (passive-interface,
    # redistribution...). Declare it explicitly with {finding: config, object: "router ospf 1"}.
    return f.category == "routing" and f.object == item.key


RELATED: dict[str, Callable[[IntentItem, Finding], bool]] = {
    "interface": _related_interface,
    "vlan": _related_vlan,
    "route": lambda i, f: f.category == "route" and f.object == i.key,
    "neighbor": lambda i, f: f.category == "neighbor" and MATCHERS["neighbor"](i, f),
    "ospf_neighbor": lambda i, f: f.category == "ospf" and MATCHERS["ospf_neighbor"](i, f),
    "bgp_peer": lambda i, f: f.category == "bgp" and f.object == i.key,
    "routing_process": _related_process,
}

CATEGORY_OF = {
    "interface": {"interface"}, "vlan": {"vlan"}, "route": {"route"}, "neighbor": {"neighbor"},
    "ospf_neighbor": {"ospf"}, "bgp_peer": {"bgp"}, "routing_process": {"routing"}, "finding": set(),
}
MATCHERS: dict[str, Callable[[IntentItem, Finding], bool]] = {
    "interface": lambda i, f: f.object.lower() == i.key.lower(),
    "vlan": lambda i, f: f.object == f"VLAN {i.key}",
    "route": lambda i, f: f.object == i.key,
    "neighbor": lambda i, f: f.attrs.get("neighbor", "").lower() == i.key.lower()
    and ("interface" not in i.fields or f.object.lower() == i.fields["interface"].lower())
    and ("protocol" not in i.fields or f.attrs.get("protocol") == i.fields["protocol"]),
    "ospf_neighbor": lambda i, f: f.attrs.get("neighbor_id") == i.key
    and ("interface" not in i.fields or f.attrs.get("interface", "").lower() == i.fields["interface"].lower()),
    "bgp_peer": lambda i, f: f.object == i.key,
    "routing_process": lambda i, f: f.object == i.key,
}
