"""Deterministic change rules: (pre state, post state) -> findings.

Each rule declares the sections it needs; the engine only runs it when those
sections were collected in BOTH phases. Inside a rule, a field is compared only
when both sides have a value. Together this means a command that failed in one
phase can never produce fake "everything disappeared" findings.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from netcheck.diff.findings import Finding, Severity
from netcheck.normalize.model import ALL_VLANS, DeviceState, Interface, Neighbor, Route, Section

RuleFn = Callable[[DeviceState, DeviceState], Iterator[Finding]]


@dataclass(frozen=True)
class Rule:
    name: str
    sections: frozenset[Section]
    fn: RuleFn


RULES: list[Rule] = []


def rule(*sections: Section) -> Callable[[RuleFn], RuleFn]:
    def register(fn: RuleFn) -> RuleFn:
        RULES.append(Rule(fn.__name__, frozenset(sections), fn))
        return fn

    return register


# --- formatting helpers ---------------------------------------------------------------

def vlan_ranges(vlans: frozenset[int] | set[int] | None) -> str:
    """{1,2,3,10} -> '1-3,10'; all VLANs -> 'ALL'."""
    if vlans is None:
        return "?"
    if vlans == ALL_VLANS:
        return "ALL"
    if not vlans:
        return "none"
    items = sorted(vlans)
    parts, start, prev = [], items[0], items[0]
    for v in items[1:] + [None]:  # type: ignore[list-item]
        if v is not None and v == prev + 1:
            prev = v
            continue
        parts.append(f"{start}-{prev}" if prev > start else str(start))
        if v is not None:
            start = prev = v
    return ",".join(parts)


def _vlan_label(state: DeviceState, vid: int | None) -> str:
    if vid is None:
        return "VLAN ?"
    vlan = state.vlans.get(vid)
    return f"VLAN {vid} ({vlan.name})" if vlan and vlan.name else f"VLAN {vid}"


def _port_config(state: DeviceState, intf: Interface) -> str:
    if intf.mode == "access":
        return f"access in {_vlan_label(state, intf.access_vlan)}"
    if intf.mode == "trunk":
        native = f", native {intf.native_vlan}" if intf.native_vlan not in (None, 1) else ""
        return f"trunk (allowed VLANs {vlan_ranges(intf.trunk_vlans)}{native})"
    return intf.mode or "?"


def _f(state: DeviceState, category: str, obj: str, change: str, before: object, after: object,
       message: str, severity: Severity, details: list[str] | None = None,
       attrs: dict[str, str] | None = None) -> Finding:
    return Finding(
        device=state.device, category=category, object=obj, change=change,
        before="" if before is None else str(before), after="" if after is None else str(after),
        message=message, severity=severity, details=details or [], attrs=attrs or {},
    )


# --- device -----------------------------------------------------------------------------

@rule(Section.DEVICE)
def device_identity(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    a, b = pre.info, post.info
    if a.uptime_minutes is not None and b.uptime_minutes is not None and b.uptime_minutes < a.uptime_minutes:
        yield _f(post, "device", "uptime", "reloaded", _duration(a.uptime_minutes), _duration(b.uptime_minutes),
                 f"Device reloaded during the change (uptime now {_duration(b.uptime_minutes)}, "
                 f"was {_duration(a.uptime_minutes)})", Severity.CRITICAL)
    if a.version and b.version and a.version != b.version:
        yield _f(post, "device", "software", "version", a.version, b.version,
                 f"Software version changed from {a.version} to {b.version}", Severity.WARNING)
    if a.serial and b.serial and a.serial != b.serial:
        yield _f(post, "device", "chassis", "serial", a.serial, b.serial,
                 f"Chassis serial number changed from {a.serial} to {b.serial} (hardware replaced?)",
                 Severity.WARNING)
    if a.hostname and b.hostname and a.hostname != b.hostname:
        yield _f(post, "device", "hostname", "hostname", a.hostname, b.hostname,
                 f"Hostname changed from {a.hostname} to {b.hostname}", Severity.INFO)


def _duration(minutes: int) -> str:
    days, rem = divmod(minutes, 1440)
    hours, mins = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h"
    return f"{hours}h {mins}m" if hours else f"{mins}m"


# --- interfaces -------------------------------------------------------------------------

_STATUS_WORDS = {"up": "up", "down": "down", "admin-down": "shut down (admin down)", "err-disabled": "err-disabled"}


@rule(Section.INTERFACES)
def interface_status(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    for name in sorted(pre.interfaces.keys() | post.interfaces.keys(), key=_if_sort):
        a, b = pre.interfaces.get(name), post.interfaces.get(name)
        if a is None and b is not None:
            if b.status is not None or b.ip_address:
                extra = ", ".join(x for x in (b.status, b.ip_address, b.description) if x)
                yield _f(post, "interface", name, "added", "", b.status,
                         f"New interface {name}" + (f" ({extra})" if extra else ""), Severity.INFO)
            continue
        if b is None and a is not None:
            if a.status is not None:
                yield _f(post, "interface", name, "removed", a.status, "",
                         f"Interface {name} no longer exists (was {a.status})", Severity.WARNING)
            continue
        assert a is not None and b is not None
        if a.status and b.status and a.status != b.status:
            yield _status_finding(post, name, a.status, b.status)
        elif a.protocol and b.protocol and a.protocol != b.protocol and b.status == "up":
            sev = Severity.CRITICAL if b.protocol == "down" else Severity.INFO
            yield _f(post, "interface", name, "protocol", a.protocol, b.protocol,
                     f"{name} line protocol went {b.protocol} (interface is up)", sev)
        if a.ip_address != b.ip_address and (a.ip_address or b.ip_address):
            yield _f(post, "interface", name, "ip_address", a.ip_address, b.ip_address,
                     f"{name} IP address changed from {a.ip_address or 'none'} to {b.ip_address or 'none'}",
                     Severity.WARNING)
        if a.description is not None and b.description is not None and a.description != b.description:
            if not a.description:
                msg = f"{name} description set to '{b.description}'"
            elif not b.description:
                msg = f"{name} description '{a.description}' removed"
            else:
                msg = f"{name} description changed from '{a.description}' to '{b.description}'"
            yield _f(post, "interface", name, "description", a.description, b.description, msg, Severity.INFO)


def _status_finding(post: DeviceState, name: str, before: str, after: str) -> Finding:
    if after == "down" and before == "up":
        sev, msg = Severity.CRITICAL, f"{name} went down (was up)"
    elif after == "err-disabled":
        sev, msg = Severity.CRITICAL, f"{name} is err-disabled (was {before})"
    elif after == "up":
        sev, msg = Severity.INFO, f"{name} came up (was {_STATUS_WORDS.get(before, before)})"
    elif after == "admin-down":
        sev, msg = Severity.WARNING, f"{name} was shut down (admin down, was {before})"
    else:
        sev, msg = Severity.INFO, f"{name} is now {_STATUS_WORDS.get(after, after)} (was {before})"
    return _f(post, "interface", name, "status", before, after, msg, sev)


@rule(Section.SWITCHPORT)
def switchport_config(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    for name in sorted(pre.interfaces.keys() & post.interfaces.keys(), key=_if_sort):
        a, b = pre.interfaces[name], post.interfaces[name]
        if not a.mode or not b.mode:
            continue
        if a.mode != b.mode:
            yield _f(post, "interface", name, "mode", _port_config(pre, a), _port_config(post, b),
                     f"{name} changed from {_port_config(pre, a)} to {_port_config(post, b)}", Severity.WARNING)
            continue
        if a.mode == "access" and a.access_vlan != b.access_vlan and None not in (a.access_vlan, b.access_vlan):
            yield _f(post, "interface", name, "access_vlan", a.access_vlan, b.access_vlan,
                     f"{name} moved from {_vlan_label(pre, a.access_vlan)} to {_vlan_label(post, b.access_vlan)}",
                     Severity.WARNING)
        if a.mode == "trunk":
            yield from _trunk_changes(pre, post, name, a, b)


def _trunk_changes(pre: DeviceState, post: DeviceState, name: str, a: Interface, b: Interface) -> Iterator[Finding]:
    if a.trunk_vlans is not None and b.trunk_vlans is not None and a.trunk_vlans != b.trunk_vlans:
        added, removed = b.trunk_vlans - a.trunk_vlans, a.trunk_vlans - b.trunk_vlans
        if b.trunk_vlans == ALL_VLANS:
            yield _f(post, "interface", name, "trunk_vlans", vlan_ranges(a.trunk_vlans), "ALL",
                     f"Trunk {name} now allows ALL VLANs (was {vlan_ranges(a.trunk_vlans)})", Severity.WARNING)
            return
        parts = []
        if added:
            parts.append(f"added {vlan_ranges(added)}")
        if removed:
            parts.append(f"removed {vlan_ranges(removed)}")
        yield _f(post, "interface", name, "trunk_vlans", vlan_ranges(a.trunk_vlans), vlan_ranges(b.trunk_vlans),
                 f"Trunk {name} allowed VLANs {' and '.join(parts)} (now {vlan_ranges(b.trunk_vlans)})",
                 Severity.WARNING if removed else Severity.INFO)
    if a.native_vlan is not None and b.native_vlan is not None and a.native_vlan != b.native_vlan:
        yield _f(post, "interface", name, "native_vlan", a.native_vlan, b.native_vlan,
                 f"Trunk {name} native VLAN changed from {a.native_vlan} to {b.native_vlan}", Severity.WARNING)


def _if_sort(name: str) -> tuple:
    return tuple(int(p) if p.isdigit() else p for p in re.split(r"(\d+)", name))


# --- VLANs and STP ------------------------------------------------------------------

@rule(Section.VLANS)
def vlans(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    for vid in sorted(pre.vlans.keys() | post.vlans.keys()):
        a, b = pre.vlans.get(vid), post.vlans.get(vid)
        if a is None and b is not None:
            yield _f(post, "vlan", f"VLAN {vid}", "added", "", b.name, f"VLAN {vid} ({b.name}) created", Severity.INFO)
        elif b is None and a is not None:
            yield _f(post, "vlan", f"VLAN {vid}", "removed", a.name, "",
                     f"VLAN {vid} ({a.name}) deleted", Severity.WARNING)
        elif a and b and a.name != b.name:
            yield _f(post, "vlan", f"VLAN {vid}", "renamed", a.name, b.name,
                     f"VLAN {vid} renamed from {a.name} to {b.name}", Severity.INFO)


@rule(Section.STP)
def stp_root(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    for vid in sorted(pre.stp_roots.keys() & post.stp_roots.keys()):
        a, b = pre.stp_roots[vid], post.stp_roots[vid]
        if a.root_id != b.root_id:
            yield _f(post, "stp", f"VLAN {vid}", "root", a.root_id, b.root_id,
                     f"STP root bridge for VLAN {vid} changed from {a.root_id} (priority {a.priority}) "
                     f"to {b.root_id} (priority {b.priority})", Severity.CRITICAL)
        elif a.root_port != b.root_port:
            yield _f(post, "stp", f"VLAN {vid}", "root_port", a.root_port or "this switch", b.root_port or "this switch",
                     f"STP root port for VLAN {vid} moved from {a.root_port or 'none (root)'} "
                     f"to {b.root_port or 'none (root)'}", Severity.WARNING)


# --- neighbors ----------------------------------------------------------------------

def _neighbor_rule(protocol: str) -> RuleFn:
    def check(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
        label = protocol.upper()
        a = {k: n for k, n in pre.neighbors.items() if n.protocol == protocol}
        b = {k: n for k, n in post.neighbors.items() if n.protocol == protocol}
        for key in sorted(a.keys() - b.keys()):
            n = a[key]
            yield _f(post, "neighbor", n.local_interface, "lost", _nbr(n), "",
                     f"{label} neighbor {n.name} on {n.local_interface} disappeared"
                     + (f" (was {n.platform}, port {n.remote_interface})" if n.platform else ""),
                     Severity.CRITICAL, attrs={"neighbor": n.name, "protocol": protocol})
        for key in sorted(b.keys() - a.keys()):
            n = b[key]
            yield _f(post, "neighbor", n.local_interface, "appeared", "", _nbr(n),
                     f"New {label} neighbor {n.name} on {n.local_interface}"
                     + (f" ({n.platform}, port {n.remote_interface})" if n.platform else ""),
                     Severity.INFO, attrs={"neighbor": n.name, "protocol": protocol})

    check.__name__ = f"{protocol}_neighbors"
    return check


def _nbr(n: Neighbor) -> str:
    return f"{n.name} ({n.remote_interface})" if n.remote_interface else n.name


rule(Section.CDP)(_neighbor_rule("cdp"))
rule(Section.LLDP)(_neighbor_rule("lldp"))


# --- MAC table ----------------------------------------------------------------------

@rule(Section.MACS)
def mac_addresses(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    """MACs that disappeared from an access port (moves are reported as moves).

    MAC tables churn on trunks/uplinks all the time, so losses there are info only.
    """
    post_by_mac: dict[tuple[int, str], set[str]] = defaultdict(set)
    for e in post.macs:
        post_by_mac[(e.vlan, e.mac)].add(e.port)
    lost_by_port: dict[str, list[str]] = defaultdict(list)
    for e in sorted(pre.macs - post.macs, key=lambda e: (e.port, e.vlan, e.mac)):
        elsewhere = post_by_mac.get((e.vlan, e.mac), set()) - {e.port}
        if elsewhere:
            new_port = ", ".join(sorted(elsewhere))
            yield _f(post, "mac", e.mac, "moved", e.port, new_port,
                     f"MAC {e.mac} (VLAN {e.vlan}) moved from {e.port} to {new_port}", Severity.WARNING)
        else:
            lost_by_port[e.port].append(f"{e.mac} (VLAN {e.vlan})")
    for port in sorted(lost_by_port, key=_if_sort):
        macs = lost_by_port[port]
        trunk = (pre.interfaces.get(port) or post.interfaces.get(port) or Interface(port)).mode == "trunk"
        noun = "MAC address" if len(macs) == 1 else f"{len(macs)} MAC addresses"
        yield _f(post, "mac", port, "lost", ", ".join(macs), "",
                 f"{noun} no longer seen on {port}" + (" (trunk)" if trunk else "") + f": {', '.join(macs[:5])}"
                 + (" ..." if len(macs) > 5 else ""),
                 Severity.INFO if trunk else Severity.WARNING, details=macs)


# --- routing --------------------------------------------------------------------------

def _hops(hops: tuple[str, ...]) -> str:
    return ", ".join(hops) if hops else "?"


@rule(Section.ROUTES)
def routes(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    # Local /32 host routes ("L") just mirror interface addresses: skip the noise.
    a = {p: r for p, r in pre.routes.items() if r.protocol != "L"}
    b = {p: r for p, r in post.routes.items() if r.protocol != "L"}
    for prefix in sorted(a.keys() | b.keys(), key=_prefix_sort):
        ra, rb = a.get(prefix), b.get(prefix)
        if ra is None and rb is not None:
            yield _f(post, "route", prefix, "added", "", f"{rb.protocol} via {_hops(rb.next_hops)}",
                     f"Route {prefix} added ({_proto(rb.protocol)} via {_hops(rb.next_hops)})", Severity.INFO,
                     attrs=_route_attrs(rb))
        elif rb is None and ra is not None:
            default = prefix in ("0.0.0.0/0", "::/0")
            yield _f(post, "route", prefix, "removed", f"{ra.protocol} via {_hops(ra.next_hops)}", "",
                     f"{'Default route' if default else 'Route'} {prefix} removed "
                     f"(was {_proto(ra.protocol)} via {_hops(ra.next_hops)})",
                     Severity.CRITICAL if default else Severity.WARNING, attrs=_route_attrs(ra))
        elif ra and rb:
            if ra.protocol != rb.protocol:
                yield _f(post, "route", prefix, "protocol", _proto(ra.protocol), _proto(rb.protocol),
                         f"Route {prefix} is now learned via {_proto(rb.protocol)} (was {_proto(ra.protocol)})",
                         Severity.WARNING, attrs=_route_attrs(rb))
            elif ra.next_hops != rb.next_hops:
                lost = set(ra.next_hops) - set(rb.next_hops)
                if lost and set(rb.next_hops) < set(ra.next_hops):
                    msg = (f"Route {prefix} lost path via {', '.join(sorted(lost))} "
                           f"(still via {_hops(rb.next_hops)})")
                else:
                    msg = f"Route {prefix} now via {_hops(rb.next_hops)} (was via {_hops(ra.next_hops)})"
                if ra.metric is not None and rb.metric is not None and ra.metric != rb.metric:
                    msg += f", metric {ra.metric} -> {rb.metric}"
                yield _f(post, "route", prefix, "next_hop", _hops(ra.next_hops), _hops(rb.next_hops), msg,
                         Severity.WARNING, attrs=_route_attrs(rb))


def _route_attrs(route: Route) -> dict[str, str]:
    return {"protocol": route.protocol, "via": ",".join(route.next_hops)}


_PROTOCOLS = {"C": "connected", "L": "local", "S": "static", "O": "OSPF", "B": "BGP", "D": "EIGRP",
              "R": "RIP", "i": "IS-IS", "S*": "static"}


def _proto(code: str) -> str:
    return _PROTOCOLS.get(code, _PROTOCOLS.get(code[:1], code))


def _prefix_sort(prefix: str) -> tuple:
    net, _, length = prefix.partition("/")
    try:
        return (0, tuple(int(o) for o in net.split(".")), int(length or 0))
    except ValueError:
        return (1, prefix)


@rule(Section.OSPF)
def ospf_neighbors(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    for key in sorted(pre.ospf_neighbors.keys() | post.ospf_neighbors.keys()):
        a, b = pre.ospf_neighbors.get(key), post.ospf_neighbors.get(key)
        rid, intf = key
        attrs = {"neighbor_id": rid, "interface": intf}
        if a and not b:
            yield _f(post, "ospf", f"{rid} on {intf}", "lost", a.state, "",
                     f"OSPF adjacency with {rid} on {intf} lost (was {a.state})", Severity.CRITICAL, attrs=attrs)
        elif b and not a:
            yield _f(post, "ospf", f"{rid} on {intf}", "appeared", "", b.state,
                     f"New OSPF neighbor {rid} on {intf} ({b.state})", Severity.INFO, attrs=attrs)
        elif a and b and a.state != b.state:
            sev = Severity.CRITICAL if a.state == "FULL" else Severity.INFO
            yield _f(post, "ospf", f"{rid} on {intf}", "state", a.state, b.state,
                     f"OSPF neighbor {rid} on {intf} went from {a.state} to {b.state}", sev, attrs=attrs)


@rule(Section.ROUTING)
def routing_processes(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    for name in sorted(pre.routing_processes.keys() | post.routing_processes.keys()):
        a, b = pre.routing_processes.get(name), post.routing_processes.get(name)
        if b and not a:
            rid = f" (router ID {b.router_id})" if b.router_id else ""
            yield _f(post, "routing", name, "added", "", b.router_id or "present",
                     f"Routing process {b.label} added{rid}", Severity.WARNING)
        elif a and not b:
            yield _f(post, "routing", name, "removed", a.router_id or "present", "",
                     f"Routing process {a.label} removed", Severity.WARNING)
        elif a and b and a.router_id and b.router_id and a.router_id != b.router_id:
            yield _f(post, "routing", name, "router_id", a.router_id, b.router_id,
                     f"{b.label} router ID changed from {a.router_id} to {b.router_id}", Severity.WARNING)


# --- configuration -------------------------------------------------------------------

SENSITIVE_SECTIONS = ("router ", "crypto", "aaa", "line ", "snmp-server", "username", "enable",
                      "access-list", "ip access-list", "tacacs", "radius", "ip route", "ipv6 route",
                      "system admin", "firewall policy", "vpn ")


@rule(Section.CONFIG)
def config_changes(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    from netcheck.normalize.config import GLOBAL_PREFIX, section_attrs

    order = list(pre.config) + [k for k in post.config if k not in pre.config]
    for key in order:
        a, b = pre.config.get(key), post.config.get(key)
        attrs = section_attrs(key, post.platform)
        name = key.removeprefix(GLOBAL_PREFIX)
        label = f"Global config '{name}'" if key.startswith(GLOBAL_PREFIX) else f"Config section '{key}'"
        if a is None and b is not None:
            yield _f(post, "config", key, "added", "", f"+{len(b)}",
                     f"{label} added (+{len(b)} line{'s' if len(b) != 1 else ''})",
                     Severity.WARNING if _sensitive(name) else Severity.INFO,
                     details=[f"+ {line}" for line in b], attrs=attrs)
        elif b is None and a is not None:
            yield _f(post, "config", key, "removed", f"-{len(a)}", "",
                     f"{label} removed (-{len(a)} line{'s' if len(a) != 1 else ''})", Severity.WARNING,
                     details=[f"- {line}" for line in a], attrs=attrs)
        elif a is not None and b is not None and a != b:
            lines = _line_diff(a, b)
            if not lines:
                continue
            plus = sum(x.startswith("+") for x in lines)
            minus = len(lines) - plus
            yield _f(post, "config", key, "modified", f"-{minus}", f"+{plus}",
                     f"{label} changed (+{plus} / -{minus} lines)",
                     Severity.WARNING if _sensitive(name) else Severity.INFO, details=lines, attrs=attrs)


def _sensitive(key: str) -> bool:
    return key.startswith(SENSITIVE_SECTIONS)


def _line_diff(a: list[str], b: list[str]) -> list[str]:
    import difflib

    out: list[str] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            out.extend(f"- {line}" for line in a[i1:i2])
        if tag in ("replace", "insert"):
            out.extend(f"+ {line}" for line in b[j1:j2])
    return out


@rule(Section.BGP)
def bgp_peers(pre: DeviceState, post: DeviceState) -> Iterator[Finding]:
    for addr in sorted(pre.bgp_peers.keys() | post.bgp_peers.keys(), key=_prefix_sort):
        a, b = pre.bgp_peers.get(addr), post.bgp_peers.get(addr)
        if a and not b:
            yield _f(post, "bgp", addr, "removed", a.state, "",
                     f"BGP peer {addr} (AS {a.remote_as}) no longer configured (was {a.state})", Severity.WARNING)
        elif b and not a:
            yield _f(post, "bgp", addr, "added", "", b.state,
                     f"New BGP peer {addr} (AS {b.remote_as}), state {b.state}", Severity.INFO)
        elif a and b:
            if a.state != b.state:
                down = a.state == "Established"
                yield _f(post, "bgp", addr, "state", a.state, b.state,
                         f"BGP peer {addr} (AS {b.remote_as}) "
                         + (f"went down: {a.state} -> {b.state}" if down else f"is now {b.state} (was {a.state})"),
                         Severity.CRITICAL if down else Severity.INFO)
            elif a.prefixes is not None and b.prefixes is not None and a.prefixes != b.prefixes:
                sev = Severity.WARNING if b.prefixes == 0 else Severity.INFO
                yield _f(post, "bgp", addr, "prefixes", a.prefixes, b.prefixes,
                         f"BGP peer {addr} now sends {b.prefixes} prefixes (was {a.prefixes})", sev)
