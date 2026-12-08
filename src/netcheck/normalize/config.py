"""Running configuration -> sections, for a readable "Configuration changes" diff.

IOS / IOS-XE / NX-OS: a top-level line with indented children is one section
(``interface Gi0/1``, ``router ospf 1``, ``line vty 0 4``). Top-level lines without
children are grouped by keyword (all ``ip route`` lines together, all ``snmp-server``
lines together...), so a new static route reads as "global config 'ip route'".

FortiOS: ``config system interface`` / ``edit "port1"`` becomes the section
``system interface > port1``; a ``config`` block without ``edit`` is one section.

Volatile lines (timestamps, byte counts, ntp clock-period...) are dropped first.
"""

from __future__ import annotations

import re

from netcheck.normalize.ifnames import short_ifname

VOLATILE = [re.compile(p, re.I) for p in (
    r"^Building configuration",
    r"^Current configuration\s*:",
    r"^!\s*Last configuration change",
    r"^!\s*NVRAM config last updated",
    r"^!\s*No configuration change since last restart",
    r"^\s*ntp clock-period",
    r"^!\s*Time:",
    r"^!\s*Command:",
    r"^!\s*Running configuration last done",
    r"^#config-version=",
    r"^#conf_file_ver=",
    r"^#buildno=",
    r"^#global_vdom=",
    r"^\s*$",
)]
GLOBAL_TWO_WORDS = {"ip", "ipv6", "no", "access-list", "spanning-tree", "vtp", "mac", "errdisable", "crypto",
                    "service", "aaa", "feature", "logging", "snmp-server"}
BANNER = re.compile(r"^banner \S+ (\^C|\S)")
GLOBAL_PREFIX = "global: "  # key prefix for grouped top-level lines without children


def clean_config(text: str) -> list[str]:
    return [line.rstrip() for line in text.splitlines() if not any(p.match(line) for p in VOLATILE)]


def parse_config(text: str, platform: str) -> dict[str, list[str]]:
    lines = clean_config(text)
    if platform.startswith("fortinet"):
        return _fortinet_sections(lines)
    return _ios_sections(lines)


def _ios_sections(lines: list[str]) -> dict[str, list[str]]:
    blocks: list[tuple[str, list[str]]] = []
    current: list[str] | None = None
    banner_end: str | None = None
    for line in lines:
        if banner_end is not None:
            assert current is not None
            current.append(line)
            if banner_end in line:
                banner_end = None
            continue
        if line.startswith("!") or line == "end":  # top-level separator ends the section
            current = None
            continue
        if line.strip() == "!":  # indented separator inside a section (e.g. BGP address-families)
            continue
        if not line[0].isspace():
            current = []
            blocks.append((line, current))
            m = BANNER.match(line)
            if m and line.count(m.group(1)) < 2:
                banner_end = m.group(1)
            continue
        if current is None:  # indented line with no parent (shouldn't happen): keep it
            current = []
            blocks.append(("(no section)", current))
        current.append(line)

    sections: dict[str, list[str]] = {}
    for header, children in blocks:
        if children or header.startswith("banner "):
            sections.setdefault(header, []).extend(children)
        else:
            sections.setdefault(GLOBAL_PREFIX + global_group(header), []).append(header)
    return sections


def global_group(line: str) -> str:
    words = line.split()
    if words[0] in GLOBAL_TWO_WORDS and len(words) > 1:
        if words[0] == "access-list":
            return f"access-list {words[1]}"
        return " ".join(words[:2]) if words[0] != "no" else "no " + " ".join(words[1:3])
    return words[0]


def _fortinet_sections(lines: list[str]) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    depth = 0  # nesting of config/edit blocks
    top = ""
    key = ""
    for line in lines:
        s = line.strip()
        if depth == 0 and s.startswith("config "):
            top, key = s[len("config "):], s[len("config "):]
            sections.setdefault(key, [])
            depth = 1
            continue
        if depth == 1 and s.startswith("edit "):
            key = f"{top} > {s[len('edit '):].strip(chr(34))}"
            sections.setdefault(key, [])
            depth = 2
            continue
        if depth == 2 and s == "next":
            key, depth = top, 1
            continue
        if depth == 1 and s == "end":
            depth = 0
            continue
        if s.startswith("config ") or s.startswith("edit "):
            depth += 1
        elif s in ("end", "next"):
            depth -= 1
        if key:
            sections.setdefault(key, []).append(s)
    return {k: v for k, v in sections.items() if v or " > " in k}


def section_attrs(key: str, platform: str) -> dict[str, str]:
    """Identify what a section is about, so intent items can claim it."""
    if platform.startswith("fortinet"):
        if key.startswith("system interface > "):
            return {"interface": key.split(" > ", 1)[1]}
        return {}
    words = key.split()
    if words[0] == "interface" and len(words) > 1:
        return {"interface": short_ifname(" ".join(words[1:]))}
    if words[0] == "vlan" and len(words) == 2 and words[1].isdigit():
        return {"vlan": words[1]}
    if words[0] == "router" and len(words) >= 2:
        return {"process": " ".join(words[1:3]).lower()}
    return {}
