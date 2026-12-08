"""Cisco NX-OS: ntc-templates records -> common model.

Most NX-OS templates use the same field names as IOS, so those handlers are
reused; only the differences are handled here.
"""

from __future__ import annotations

import re
from typing import Any

from netcheck.normalize import cisco_ios as ios
from netcheck.normalize.ifnames import short_ifname
from netcheck.normalize.model import BgpPeer, DeviceState, OspfNeighbor, Route, Section

Record = dict[str, Any]

ROUTE_PROTOCOLS = {"direct": "C", "local": "L", "static": "S", "ospf": "O", "bgp": "B", "eigrp": "D",
                   "rip": "R", "isis": "i", "hsrp": "H", "vrrp": "V", "am": "A"}


def _version(records: list[Record], state: DeviceState) -> None:
    if not records:
        return
    r = records[0]
    state.info.hostname = r.get("hostname") or None
    state.info.version = r.get("os") or None
    state.info.model = r.get("platform") or None
    state.info.serial = r.get("serial") or None
    up = r.get("uptime", "")
    parts = {u: int(m.group(1)) if (m := re.search(rf"(\d+) {u}", up)) else 0 for u in ("day", "hour", "minute")}
    if up:
        state.info.uptime_minutes = (parts["day"] * 24 + parts["hour"]) * 60 + parts["minute"]
    state.sections.add(Section.DEVICE)


def _ip_interface_brief(records: list[Record], state: DeviceState) -> None:
    for r in records:
        if r.get("vrf") not in (None, "", "default"):
            continue
        intf = state.interface(short_ifname(r["interface"]))
        if intf.status is None:
            if r.get("status") == "admin-down":
                intf.status = "admin-down"
            else:
                intf.status = "up" if r.get("link") == "link-up" else "down"
        intf.protocol = "up" if r.get("proto") == "protocol-up" else "down"
        intf.ip_address = r.get("ip_address") or None
    state.sections.add(Section.INTERFACES)


def _interface_description(records: list[Record], state: DeviceState) -> None:
    for r in records:
        desc = r.get("description", "")
        state.interface(short_ifname(r["port"])).description = "" if desc == "--" else desc
    state.sections.add(Section.INTERFACES)


def _routes(records: list[Record], state: DeviceState) -> None:
    grouped: dict[str, dict[str, Any]] = {}
    for r in records:
        if r.get("vrf") not in (None, "", "default"):
            continue
        prefix = f"{r['network']}/{r['prefix_length']}"
        code = ROUTE_PROTOCOLS.get(r.get("protocol", "").split("-")[0], r.get("protocol", ""))
        entry = grouped.setdefault(prefix, {"protocol": code, "hops": set(), "rec": r})
        if code == "C" and entry["protocol"] == "L":  # direct wins over local for the same prefix
            entry["protocol"] = "C"
        # Connected/local routes are "via" the interface, like on IOS.
        hop = short_ifname(r.get("nexthop_if", "")) if code in ("C", "L") else r.get("nexthop_ip", "")
        if hop:
            entry["hops"].add(hop)
    for prefix, e in grouped.items():
        state.routes[prefix] = Route(prefix=prefix, protocol=e["protocol"], next_hops=tuple(sorted(e["hops"])),
                                     distance=ios._int(e["rec"].get("distance")), metric=ios._int(e["rec"].get("metric")))
    state.sections.add(Section.ROUTES)


def _ospf(records: list[Record], state: DeviceState) -> None:
    for r in records:
        if r.get("vrf") not in (None, "", "default"):
            continue
        n = OspfNeighbor(neighbor_id=r.get("neighbor_id", ""), interface=short_ifname(r.get("interface", "")),
                         state=r.get("state", "").split("/")[0].strip().upper(), address=r.get("ip_address", ""))
        state.ospf_neighbors[(n.neighbor_id, n.interface)] = n
    state.sections.add(Section.OSPF)


def _bgp(records: list[Record], state: DeviceState) -> None:
    for r in records:
        if r.get("vrf") not in (None, "", "default"):
            continue
        state.bgp_router_id = r.get("router_id") or state.bgp_router_id
        raw = (r.get("state_pfxrcd") or "").strip()
        prefixes = ios._int(raw)
        state.bgp_peers[r["bgp_neigh"]] = BgpPeer(address=r["bgp_neigh"], remote_as=r.get("neigh_as", ""),
                                                  state="Established" if prefixes is not None else raw,
                                                  prefixes=prefixes)
    state.sections.add(Section.BGP)


HANDLERS: dict[str, ios.Handler] = {
    "show version": _version,
    "show interface status": ios._interfaces_status,
    "show ip interface brief": _ip_interface_brief,
    "show interface description": _interface_description,
    "show interface switchport": ios._switchport,
    "show vlan brief": ios._vlans,
    "show spanning-tree root": ios._stp_root,
    "show cdp neighbors detail": ios._neighbors("cdp", Section.CDP),
    "show lldp neighbors detail": ios._neighbors("lldp", Section.LLDP),
    "show mac address-table": ios._macs,
    "show ip route": _routes,
    "show ip ospf neighbors": _ospf,
    "show ip ospf neighbor": _ospf,
    "show ip bgp summary": _bgp,
}
RAW_HANDLERS: dict[str, ios.RawHandler] = {"show running-config": ios.running_config}
NO_TEXT_DIFF = {"show running-config"}
