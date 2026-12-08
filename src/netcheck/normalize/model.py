"""Vendor-neutral model of a device's operational state.

Every vendor normalizer fills this model; every rule reads only this model.
Fields are ``None`` when the source command was not collected or did not report
them - rules only compare a field when both pre and post have a value, so a
command that failed in one phase never shows up as a fake change.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

ALL_VLANS = frozenset(range(1, 4095))


class Section(StrEnum):
    """Groups of state; a section is compared only if collected in both phases."""

    DEVICE = "device"
    INTERFACES = "interfaces"
    SWITCHPORT = "switchport"
    VLANS = "vlans"
    STP = "stp"
    CDP = "cdp"
    LLDP = "lldp"
    MACS = "macs"
    ROUTES = "routes"
    OSPF = "ospf"
    BGP = "bgp"
    ROUTING = "routing"  # routing processes (show ip protocols)
    CONFIG = "config"  # running configuration, by section


@dataclass
class Interface:
    name: str
    status: str | None = None  # up | down | admin-down | err-disabled
    protocol: str | None = None  # up | down
    mode: str | None = None  # access | trunk | dynamic | routed
    access_vlan: int | None = None
    native_vlan: int | None = None
    trunk_vlans: frozenset[int] | None = None
    description: str | None = None
    ip_address: str | None = None


@dataclass(frozen=True)
class Vlan:
    id: int
    name: str
    status: str = "active"
    ports: tuple[str, ...] = ()


@dataclass(frozen=True)
class StpRoot:
    vlan: int
    root_id: str  # root bridge MAC
    priority: int | None = None
    root_port: str | None = None  # None = this switch is root
    cost: int | None = None


@dataclass(frozen=True)
class Neighbor:
    protocol: str  # cdp | lldp
    local_interface: str
    name: str
    remote_interface: str = ""
    platform: str = ""
    address: str = ""

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.protocol, self.local_interface, self.name.lower())


@dataclass(frozen=True)
class MacEntry:
    vlan: int
    mac: str
    port: str


@dataclass(frozen=True)
class Route:
    prefix: str  # 10.0.0.0/24
    protocol: str  # C, L, S, O, B, ... (vendor code)
    next_hops: tuple[str, ...] = ()  # sorted IPs and/or interfaces
    distance: int | None = None
    metric: int | None = None


@dataclass(frozen=True)
class OspfNeighbor:
    neighbor_id: str
    interface: str
    state: str  # FULL, 2WAY, INIT, ...
    address: str = ""


@dataclass(frozen=True)
class BgpPeer:
    address: str
    remote_as: str
    state: str  # Established, Idle, Active, Idle (Admin), ...
    prefixes: int | None = None


@dataclass(frozen=True)
class RoutingProcess:
    name: str  # "ospf 1", "eigrp 100", "bgp 65001", "rip"
    protocol: str  # ospf | eigrp | bgp | rip | isis ...
    process_id: str = ""
    router_id: str | None = None

    @property
    def label(self) -> str:
        proto = self.protocol.upper()
        if not self.process_id:
            return proto
        return f"{proto} AS {self.process_id}" if self.protocol in ("bgp", "eigrp") else f"{proto} {self.process_id}"


@dataclass
class DeviceInfo:
    hostname: str | None = None
    version: str | None = None
    model: str | None = None
    serial: str | None = None
    uptime_minutes: int | None = None


@dataclass
class DeviceState:
    device: str
    platform: str
    sections: set[Section] = field(default_factory=set)
    info: DeviceInfo = field(default_factory=DeviceInfo)
    interfaces: dict[str, Interface] = field(default_factory=dict)
    vlans: dict[int, Vlan] = field(default_factory=dict)
    stp_roots: dict[int, StpRoot] = field(default_factory=dict)
    neighbors: dict[tuple[str, str, str], Neighbor] = field(default_factory=dict)
    macs: set[MacEntry] = field(default_factory=set)
    routes: dict[str, Route] = field(default_factory=dict)
    ospf_neighbors: dict[tuple[str, str], OspfNeighbor] = field(default_factory=dict)
    bgp_peers: dict[str, BgpPeer] = field(default_factory=dict)
    bgp_router_id: str | None = None
    routing_processes: dict[str, RoutingProcess] = field(default_factory=dict)
    config: dict[str, list[str]] = field(default_factory=dict)  # section -> lines (redacted)
    # Commands with no model: compared as text. command -> raw output.
    unmodelled: dict[str, str] = field(default_factory=dict)
    # Commands collected successfully / that failed or were rejected in this phase.
    collected_commands: set[str] = field(default_factory=set)
    failed_commands: set[str] = field(default_factory=set)

    def interface(self, name: str) -> Interface:
        if name not in self.interfaces:
            self.interfaces[name] = Interface(name=name)
        return self.interfaces[name]
