"""FortiGate (FortiOS): ntc-templates records -> common model.

FortiOS has no VLAN/STP/CDP model in the switch sense; interfaces, routes, BGP and
the configuration (``show``) are what change validation needs on a firewall.
"""

from __future__ import annotations

from typing import Any

from netcheck.normalize import cisco_ios as ios
from netcheck.normalize.config import parse_config
from netcheck.normalize.model import BgpPeer, DeviceState, Route, Section

Record = dict[str, Any]


def _status(records: list[Record], state: DeviceState) -> None:
    if not records:
        return
    r = records[0]
    state.info.hostname = r.get("hostname") or None
    version = r.get("version", "")  # "FortiGate-60F v7.2.8,build1639,240313 (GA.M)"
    model, _, rest = version.partition(" ")
    state.info.model = model or None
    state.info.version = rest.split(",")[0].lstrip("v") or None
    state.info.serial = r.get("serial_number") or None
    state.sections.add(Section.DEVICE)


def _interfaces(records: list[Record], state: DeviceState) -> None:
    for r in records:
        intf = state.interface(r["name"])
        intf.status = "up" if r.get("status") == "up" else "down"
        ip = r.get("ip_address", "")
        intf.ip_address = None if ip in ("", "0.0.0.0") else ip
    state.sections.add(Section.INTERFACES)


def _routes(records: list[Record], state: DeviceState) -> None:
    grouped: dict[str, dict[str, Any]] = {}
    for r in records:
        prefix = r["destination"]
        code = (r.get("type") or "").replace("*", "").strip() or "?"
        connected = "directly connected" in r.get("gateway", "")
        entry = grouped.setdefault(prefix, {"protocol": code, "hops": set(), "rec": r})
        entry["hops"].add(r.get("interface", "") if connected else r.get("gateway", ""))
    for prefix, e in grouped.items():
        state.routes[prefix] = Route(prefix=prefix, protocol=e["protocol"], next_hops=tuple(sorted(e["hops"] - {""})),
                                     distance=ios._int(e["rec"].get("distance")), metric=ios._int(e["rec"].get("metric")))
    state.sections.add(Section.ROUTES)


def _bgp(records: list[Record], state: DeviceState) -> None:
    for r in records:
        raw = (r.get("state_pfxrcd") or "").strip()
        prefixes = ios._int(raw)
        state.bgp_peers[r["bgp_neigh"]] = BgpPeer(address=r["bgp_neigh"], remote_as=r.get("neigh_as", ""),
                                                  state="Established" if prefixes is not None else raw,
                                                  prefixes=prefixes)
    state.sections.add(Section.BGP)


def _config(raw: str, state: DeviceState) -> None:
    state.config = parse_config(raw, "fortinet")
    state.sections.add(Section.CONFIG)


HANDLERS: dict[str, ios.Handler] = {
    "get system status": _status,
    "get system interface physical": _interfaces,
    "get router info routing-table all": _routes,
    "get router info bgp summary": _bgp,
}
RAW_HANDLERS: dict[str, ios.RawHandler] = {"show": _config, "show full-configuration": _config}
NO_TEXT_DIFF = {"show", "show full-configuration"}
