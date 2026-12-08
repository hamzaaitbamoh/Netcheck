"""Post-change security checks.

Each check looks at the POST state for risky configuration. The same check is run
on the PRE state so every issue is classified:

* **introduced** - not there before: this change created it (full severity)
* **existing**   - already there before the change (info: worth fixing, not caused by this change)
* **present**    - the pre snapshot lacks the data to tell

Issues of the same check and class are grouped into one finding ("BPDU Guard
missing on Gi0/11, Gi0/12").
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from netcheck.diff.findings import Finding, Severity
from netcheck.normalize.config import GLOBAL_PREFIX, section_attrs
from netcheck.normalize.model import ALL_VLANS, DeviceState, Section


@dataclass(frozen=True)
class Issue:
    key: str  # what is affected (port, line, interface...) - compared between pre and post
    detail: str = ""


@dataclass(frozen=True)
class Check:
    name: str
    title: str  # sentence start: "BPDU Guard missing on access ports"
    severity: Severity
    needs: frozenset[Section]
    platforms: tuple[str, ...]  # platform prefixes this check applies to
    fn: Callable[[DeviceState], list[Issue]]
    advice: str


CHECKS: list[Check] = []


def check(name: str, title: str, severity: Severity, needs: set[Section], platforms: tuple[str, ...],
          advice: str) -> Callable[[Callable[[DeviceState], list[Issue]]], Callable[[DeviceState], list[Issue]]]:
    def register(fn: Callable[[DeviceState], list[Issue]]) -> Callable[[DeviceState], list[Issue]]:
        CHECKS.append(Check(name, title, severity, frozenset(needs), platforms, fn, advice))
        return fn

    return register


CISCO = ("cisco_ios", "cisco_xe", "cisco_nxos")


# --- helpers --------------------------------------------------------------------------

def interface_configs(state: DeviceState) -> dict[str, list[str]]:
    """Short interface name -> its config lines."""
    out: dict[str, list[str]] = {}
    for key, lines in state.config.items():
        intf = section_attrs(key, state.platform).get("interface")
        if intf and key.startswith("interface"):
            out[intf] = [line.strip() for line in lines]
    return out


def global_lines(state: DeviceState) -> list[str]:
    return [line.strip() for key, lines in state.config.items() if key.startswith(GLOBAL_PREFIX) for line in lines]


def _active_access_ports(state: DeviceState) -> list[str]:
    return sorted(
        (name for name, i in state.interfaces.items()
         if i.mode == "access" and i.status not in (None, "admin-down")),
        key=_port_sort,
    )


def _port_sort(name: str) -> tuple:
    return tuple(int(p) if p.isdigit() else p for p in re.split(r"(\d+)", name))


# --- Cisco checks ------------------------------------------------------------------------

@check("trunk_all_vlans", "Trunk allows all VLANs", Severity.WARNING, {Section.SWITCHPORT}, CISCO,
       "Prune trunks to the VLANs they need: switchport trunk allowed vlan <list>")
def trunk_all_vlans(state: DeviceState) -> list[Issue]:
    return [Issue(name) for name, i in sorted(state.interfaces.items(), key=lambda x: _port_sort(x[0]))
            if i.mode == "trunk" and i.trunk_vlans == ALL_VLANS and i.status != "admin-down"]


@check("telnet_enabled", "Telnet management access enabled", Severity.CRITICAL, {Section.CONFIG}, CISCO,
       "Use SSH only: transport input ssh (IOS) / no feature telnet (NX-OS)")
def telnet_enabled(state: DeviceState) -> list[Issue]:
    issues = []
    for key, lines in state.config.items():
        if key.startswith("line vty"):
            for line in lines:
                words = line.split()
                if words[:2] == ["transport", "input"] and ({"telnet", "all"} & set(words[2:])):
                    issues.append(Issue(key, line.strip()))
    if any(line == "feature telnet" for line in global_lines(state)):
        issues.append(Issue("feature telnet", "feature telnet"))
    return issues


@check("ssh_v1", "SSH version 1 allowed", Severity.WARNING, {Section.CONFIG}, ("cisco_ios", "cisco_xe"),
       "Configure ip ssh version 2")
def ssh_v1(state: DeviceState) -> list[Issue]:
    lines = global_lines(state)
    if "ip ssh version 1" in lines:
        return [Issue("ip ssh version", "ip ssh version 1")]
    if "ip ssh version 2" not in lines:
        return [Issue("ip ssh version", "ip ssh version 2 not configured (default 1.99 accepts SSH v1)")]
    return []


@check("bpduguard_missing", "BPDU Guard missing on access ports", Severity.WARNING,
       {Section.SWITCHPORT, Section.INTERFACES, Section.CONFIG}, CISCO,
       "spanning-tree bpduguard enable on edge ports, or enable it globally for portfast/edge ports")
def bpduguard_missing(state: DeviceState) -> list[Issue]:
    glob = " ".join(global_lines(state))
    if re.search(r"spanning-tree (portfast (edge )?|port type edge )bpduguard default", glob):
        return []
    configs = interface_configs(state)
    return [Issue(port) for port in _active_access_ports(state)
            if not any(line.startswith("spanning-tree bpduguard enable") for line in configs.get(port, []))]


@check("user_ports_vlan1", "Access ports in use in VLAN 1", Severity.WARNING,
       {Section.SWITCHPORT, Section.INTERFACES}, CISCO,
       "Move user ports to a dedicated VLAN; keep VLAN 1 unused")
def user_ports_vlan1(state: DeviceState) -> list[Issue]:
    return [Issue(name) for name in _active_access_ports(state)
            if state.interfaces[name].access_vlan == 1 and state.interfaces[name].status == "up"]


@check("snmp_rw", "SNMP read-write community configured", Severity.WARNING, {Section.CONFIG}, CISCO,
       "Remove RW communities; use SNMPv3 with authPriv for write access")
def snmp_rw(state: DeviceState) -> list[Issue]:
    return [Issue(line.split()[2] if len(line.split()) > 2 else line, line)
            for line in global_lines(state)
            if line.startswith("snmp-server community") and re.search(r"\bRW\b", line)]


@check("enable_password", "Enable password instead of enable secret", Severity.WARNING, {Section.CONFIG},
       ("cisco_ios", "cisco_xe"), "Use enable secret (type 9) and remove enable password")
def enable_password(state: DeviceState) -> list[Issue]:
    return [Issue("enable password") for line in global_lines(state) if line.startswith("enable password")]


@check("http_server", "Unencrypted HTTP management server enabled", Severity.WARNING, {Section.CONFIG},
       ("cisco_ios", "cisco_xe"), "no ip http server (keep ip http secure-server only if needed)")
def http_server(state: DeviceState) -> list[Issue]:
    return [Issue("ip http server") for line in global_lines(state) if line == "ip http server"]


# --- FortiGate -------------------------------------------------------------------------------

def _forti_allowaccess(state: DeviceState, protocol: str) -> list[Issue]:
    issues = []
    for key, lines in state.config.items():
        if not key.startswith("system interface > "):
            continue
        for line in lines:
            if line.startswith("set allowaccess") and protocol in line.split()[2:]:
                issues.append(Issue(key.split(" > ", 1)[1], line))
    return issues


@check("forti_telnet", "Telnet admin access enabled on interfaces", Severity.CRITICAL, {Section.CONFIG},
       ("fortinet",), "Remove telnet from set allowaccess; use ssh/https only (never on WAN)")
def forti_telnet(state: DeviceState) -> list[Issue]:
    return _forti_allowaccess(state, "telnet")


@check("forti_http", "HTTP (unencrypted) admin access enabled on interfaces", Severity.WARNING, {Section.CONFIG},
       ("fortinet",), "Remove http from set allowaccess; use https")
def forti_http(state: DeviceState) -> list[Issue]:
    return _forti_allowaccess(state, "http")


# --- engine -------------------------------------------------------------------------------

def _has_data(state: DeviceState, needs: frozenset[Section]) -> bool:
    # An empty config means "not collected", never "nothing configured".
    return needs <= state.sections and (Section.CONFIG not in needs or bool(state.config))


def security_findings(pre: DeviceState | None, post: DeviceState) -> Iterator[Finding]:
    for c in CHECKS:
        if not post.platform.startswith(c.platforms) or not _has_data(post, c.needs):
            continue
        post_issues = c.fn(post)
        if not post_issues:
            continue
        known = pre is not None and _has_data(pre, c.needs)
        before = {i.key for i in c.fn(pre)} if known and pre is not None else set()
        groups: dict[str, list[Issue]] = {"introduced": [], "existing": [], "present": []}
        for issue in post_issues:
            kind = "present" if not known else ("existing" if issue.key in before else "introduced")
            groups[kind].append(issue)
        for kind, issues in groups.items():
            if issues:
                yield _finding(post, c, kind, issues)


SUFFIX = {"introduced": "new in this change", "existing": "already present before the change",
          "present": "pre snapshot has no data to compare"}


def _finding(post: DeviceState, c: Check, kind: str, issues: list[Issue]) -> Finding:
    keys = [i.key for i in issues]
    shown = ", ".join(keys[:8]) + (f" (+{len(keys) - 8} more)" if len(keys) > 8 else "")
    return Finding(
        device=post.device, category="security", object=c.name, change=kind,
        before="" if kind == "introduced" else "present", after=shown,
        message=f"{c.title}: {shown} ({SUFFIX[kind]})",
        severity=Severity.INFO if kind == "existing" else c.severity,
        details=[f"{i.key}: {i.detail}" if i.detail else i.key for i in issues] + [f"Fix: {c.advice}"],
        attrs={"check": c.name, "items": ",".join(keys)},
    )
