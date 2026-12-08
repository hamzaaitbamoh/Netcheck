"""Cisco IOS / IOS-XE: ntc-templates records -> common model.

Each handler takes the parsed records of one command and fills the DeviceState.
Handlers run in COMMAND ORDER below, so a more precise source can override a
coarser one (e.g. ``show interfaces description`` has the full description,
``show interfaces status`` truncates it to 18 characters).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from netcheck.normalize.config import parse_config
from netcheck.normalize.ifnames import short_ifname
from netcheck.normalize.model import (
    ALL_VLANS,
    BgpPeer,
    DeviceState,
    MacEntry,
    Neighbor,
    OspfNeighbor,
    Route,
    RoutingProcess,
    Section,
    StpRoot,
    Vlan,
)

Record = dict[str, Any]
Handler = Callable[[list[Record], DeviceState], None]
RawHandler = Callable[[str, DeviceState], None]

STATUS_MAP = {
    "connected": "up",
    "up": "up",
    "monitoring": "up",
    "notconnect": "down",
    "notconnec": "down",
    "down": "down",
    "sfpabsent": "down",
    "xcvrabsen": "down",
    "noopermem": "down",
    "channeldo": "down",
    "inactive": "down",
    "suspended": "down",
    "disabled": "admin-down",
    "admin down": "admin-down",
    "administratively down": "admin-down",
    "err-disabled": "err-disabled",
    "err-disable": "err-disabled",
}
MODE_MAP = {
    "static access": "access",
    "access": "access",
    "trunk": "trunk",
    "dynamic auto": "dynamic",
    "dynamic desirable": "dynamic",
    "private-vlan host": "access",
    "private-vlan promiscuous": "access",
}
DEFAULT_VLANS = {1002, 1003, 1004, 1005}
NON_PORTS = {"cpu", "router", "switch", "drop", "sup-eth1", ""}


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _status(value: str) -> str | None:
    return STATUS_MAP.get(" ".join(value.lower().split())) or (value.lower() or None)


def parse_vlan_list(items: list[str] | str) -> frozenset[int] | None:
    """``["10", "20-22"]`` / ``"ALL"`` / ``"none"`` -> set of VLAN IDs."""
    if isinstance(items, str):
        items = [items]
    vlans: set[int] = set()
    for item in ",".join(items).split(","):
        item = item.strip()
        if not item:
            continue
        if item.upper() == "ALL":
            return ALL_VLANS
        if item.lower() == "none":
            continue
        if "-" in item:
            low, high = (_int(x) for x in item.split("-", 1))
            if low is not None and high is not None:
                vlans.update(range(low, high + 1))
        elif (vid := _int(item)) is not None:
            vlans.add(vid)
    return frozenset(vlans)


# --- handlers ------------------------------------------------------------------------

def _version(records: list[Record], state: DeviceState) -> None:
    if not records:
        return
    r = records[0]
    info = state.info
    info.hostname = r.get("hostname") or None
    info.version = r.get("version") or None
    info.model = (r.get("hardware") or [None])[0]
    info.serial = (r.get("serial") or [None])[0]
    info.uptime_minutes = uptime_minutes(r)
    state.sections.add(Section.DEVICE)


def uptime_minutes(r: Record) -> int | None:
    parts = {k: _int(r.get(f"uptime_{k}")) or 0 for k in ("years", "weeks", "days", "hours", "minutes")}
    if not any(parts.values()) and not r.get("uptime"):
        return None
    if not any(parts.values()):  # template did not split it: parse "3 hours, 12 minutes"
        text = r.get("uptime", "")
        for unit in parts:
            m = re.search(rf"(\d+)\s+{unit[:-1]}", text)
            parts[unit] = int(m.group(1)) if m else 0
    return (((parts["years"] * 365 + parts["weeks"] * 7 + parts["days"]) * 24 + parts["hours"]) * 60
            + parts["minutes"])


def _interfaces_status(records: list[Record], state: DeviceState) -> None:
    for r in records:
        intf = state.interface(short_ifname(r["port"]))
        intf.status = _status(r.get("status", ""))
        if r.get("name") and r["name"] != "--" and intf.description is None:
            intf.description = r["name"]
    state.sections.add(Section.INTERFACES)


def _ip_interface_brief(records: list[Record], state: DeviceState) -> None:
    for r in records:
        intf = state.interface(short_ifname(r["interface"]))
        if intf.status is None:
            intf.status = _status(r.get("status", ""))
        intf.protocol = (r.get("proto") or "").lower() or None
        ip = r.get("ip_address", "")
        intf.ip_address = None if ip in ("", "unassigned") else ip
    state.sections.add(Section.INTERFACES)


def _interfaces_description(records: list[Record], state: DeviceState) -> None:
    for r in records:
        intf = state.interface(short_ifname(r["port"]))
        if intf.status is None:
            intf.status = _status(r.get("status", ""))
        if intf.protocol is None:
            intf.protocol = (r.get("protocol") or "").lower() or None
        intf.description = r.get("description", "")  # full text, overrides truncated name
    state.sections.add(Section.INTERFACES)


def _switchport(records: list[Record], state: DeviceState) -> None:
    for r in records:
        intf = state.interface(short_ifname(r["interface"]))
        if r.get("switchport", "").lower() == "disabled":
            intf.mode = "routed"
            continue
        admin = " ".join((r.get("admin_mode") or r.get("mode", "")).lower().split())  # NX-OS: oper mode only
        intf.mode = MODE_MAP.get(admin, admin or None)
        intf.access_vlan = _int(r.get("access_vlan"))
        intf.native_vlan = _int(r.get("native_vlan"))
        intf.trunk_vlans = parse_vlan_list(r.get("trunking_vlans") or [])
    state.sections.add(Section.SWITCHPORT)


def _vlans(records: list[Record], state: DeviceState) -> None:
    for r in records:
        vid = _int(r.get("vlan_id"))
        if vid is None or vid in DEFAULT_VLANS:
            continue
        ports = tuple(short_ifname(p) for p in r.get("interfaces", []))
        state.vlans[vid] = Vlan(id=vid, name=r.get("vlan_name", ""), status=r.get("status", ""), ports=ports)
    state.sections.add(Section.VLANS)


def _stp_root(records: list[Record], state: DeviceState) -> None:
    for r in records:
        vid = _int(re.sub(r"\D", "", r.get("vlan_id", "")))
        if vid is None:
            continue
        port = r.get("root_port", "").strip()
        state.stp_roots[vid] = StpRoot(
            vlan=vid,
            root_id=r.get("root_id", "").lower(),
            priority=_int(r.get("priority")),
            root_port=short_ifname(port) if port else None,
            cost=_int(r.get("root_cost")),
        )
    state.sections.add(Section.STP)


def _neighbors(protocol: str, section: Section) -> Handler:
    def handler(records: list[Record], state: DeviceState) -> None:
        for r in records:
            local = r.get("local_interface", "")
            name = r.get("neighbor_name") or r.get("chassis_id") or ""
            if not local or not name:
                continue
            # IOS LLDP: port id is neighbor_port_id (neighbor_interface is the port *description*)
            remote = (r.get("neighbor_port_id") or r.get("neighbor_interface")) if protocol == "lldp" \
                else r.get("neighbor_interface")
            n = Neighbor(
                protocol=protocol,
                local_interface=short_ifname(local),
                name=name,
                remote_interface=short_ifname(remote or ""),
                platform=r.get("platform") or r.get("neighbor_description", "").split(",")[0],
                address=r.get("mgmt_address", ""),
            )
            state.neighbors[n.key] = n
        state.sections.add(section)

    return handler


def _macs(records: list[Record], state: DeviceState) -> None:
    for r in records:
        vid = _int(r.get("vlan_id"))
        ports = r.get("destination_port") or r.get("ports") or []  # IOS / NX-OS field names
        mac = (r.get("destination_address") or r.get("mac_address") or "").lower()
        if isinstance(ports, str):
            ports = [ports]
        if vid is None or r.get("type", "").upper() == "STATIC" and any(p.lower() == "cpu" for p in ports):
            continue
        for port in ports:
            if port.lower() in NON_PORTS or port.lower().startswith("sup-"):
                continue
            state.macs.add(MacEntry(vlan=vid, mac=mac, port=short_ifname(port)))
    state.sections.add(Section.MACS)


def _routes(records: list[Record], state: DeviceState) -> None:
    grouped: dict[str, dict[str, Any]] = {}
    for r in records:
        if r.get("vrf"):
            continue  # global table only for now
        prefix = f"{r['network']}/{r['prefix_length']}"
        entry = grouped.setdefault(prefix, {"protocol": r.get("protocol", ""), "hops": set(), "rec": r})
        hop = r.get("nexthop_ip") or short_ifname(r.get("nexthop_if", ""))
        if hop:
            entry["hops"].add(hop)
    for prefix, e in grouped.items():
        rec = e["rec"]
        state.routes[prefix] = Route(
            prefix=prefix,
            protocol=e["protocol"],
            next_hops=tuple(sorted(e["hops"])),
            distance=_int(rec.get("distance")),
            metric=_int(rec.get("metric")),
        )
    state.sections.add(Section.ROUTES)


def _ospf(records: list[Record], state: DeviceState) -> None:
    for r in records:
        n = OspfNeighbor(
            neighbor_id=r.get("neighbor_id", ""),
            interface=short_ifname(r.get("interface", "")),
            state=r.get("state", "").split("/")[0].strip().upper(),
            address=r.get("ip_address", ""),
        )
        state.ospf_neighbors[(n.neighbor_id, n.interface)] = n
    state.sections.add(Section.OSPF)


def _bgp(records: list[Record], state: DeviceState) -> None:
    for r in records:
        if r.get("router_id"):
            state.bgp_router_id = r["router_id"]
        addr = r.get("bgp_neighbor")
        if not addr:
            continue
        raw = (r.get("state_or_prefixes_received") or "").strip()
        prefixes = _int(raw)
        state.bgp_peers[addr] = BgpPeer(
            address=addr,
            remote_as=r.get("neighbor_as", ""),
            state="Established" if prefixes is not None else raw,
            prefixes=prefixes,
        )
    state.sections.add(Section.BGP)


_PROCESS = re.compile(r'^Routing Protocol is "([^"]+)"', re.M)
_ROUTER_ID = re.compile(r"^\s*Router[ -]ID:?\s+(\d+\.\d+\.\d+\.\d+)", re.M | re.I)
IGNORED_PROCESSES = {"application", "connected", "static"}


def _ip_protocols(raw: str, state: DeviceState) -> None:
    """``show ip protocols`` has no ntc-template: parse the process headers ourselves.

    The full text is still kept for the line diff (passive interfaces, networks...).
    """
    matches = list(_PROCESS.finditer(raw))
    for i, match in enumerate(matches):
        name = " ".join(match.group(1).split())
        protocol, _, process_id = name.partition(" ")
        protocol = protocol.lower()
        if protocol in IGNORED_PROCESSES:
            continue
        block = raw[match.end(): matches[i + 1].start() if i + 1 < len(matches) else len(raw)]
        rid = _ROUTER_ID.search(block)
        router_id = rid.group(1) if rid else (state.bgp_router_id if protocol == "bgp" else None)
        state.routing_processes[name.lower()] = RoutingProcess(
            name=name.lower(), protocol=protocol, process_id=process_id.strip(), router_id=router_id
        )
    state.sections.add(Section.ROUTING)


def running_config(raw: str, state: DeviceState) -> None:
    state.config = parse_config(raw, state.platform)
    state.sections.add(Section.CONFIG)


# Commands parsed from raw text by netcheck itself (run after HANDLERS).
RAW_HANDLERS: dict[str, RawHandler] = {
    "show ip protocols": _ip_protocols,
    "show running-config": running_config,
}
# Commands fully covered by a model: no extra line-based text diff.
NO_TEXT_DIFF = {"show running-config"}

# Order matters: later handlers may refine fields set by earlier ones.
HANDLERS: dict[str, Handler] = {
    "show version": _version,
    "show interfaces status": _interfaces_status,
    "show ip interface brief": _ip_interface_brief,
    "show interfaces description": _interfaces_description,
    "show interfaces switchport": _switchport,
    "show vlan brief": _vlans,
    "show vlan": _vlans,
    "show spanning-tree root": _stp_root,
    "show cdp neighbors detail": _neighbors("cdp", Section.CDP),
    "show lldp neighbors detail": _neighbors("lldp", Section.LLDP),
    "show mac address-table": _macs,
    "show ip route": _routes,
    "show ip ospf neighbor": _ospf,
    "show ip bgp summary": _bgp,
}
