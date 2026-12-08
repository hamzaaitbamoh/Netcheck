"""Interface name canonicalization: everything is stored in short form (Gi0/1).

CDP says ``GigabitEthernet0/1``, ``show interfaces status`` says ``Gi0/1``; intent
files are written by humans in either form. One canonical form makes them match.
"""

from __future__ import annotations

import re

_PREFIXES: list[tuple[str, str]] = [
    ("hundredgigabitethernet", "Hu"),
    ("hundredgige", "Hu"),
    ("fortygigabitethernet", "Fo"),
    ("twentyfivegige", "Twe"),
    ("twentyfivegigabitethernet", "Twe"),
    ("tengigabitethernet", "Te"),
    ("twogigabitethernet", "Tw"),
    ("fivegigabitethernet", "Fi"),
    ("gigabitethernet", "Gi"),
    ("fastethernet", "Fa"),
    ("ethernet", "Eth"),
    ("port-channel", "Po"),
    ("loopback", "Lo"),
    ("tunnel", "Tu"),
    ("vlan", "Vlan"),
    ("management", "Mgmt"),
    ("serial", "Se"),
]
# Explicit abbreviations only: guessing by prefix would turn FortiGate "port2" into Po2.
_SHORT = {short.lower(): short for _, short in _PREFIXES} | {
    "gig": "Gi", "ge": "Gi", "et": "Eth", "lo": "Lo", "po": "Po", "vl": "Vlan", "tu": "Tu",
}
_SPLIT = re.compile(r"^([A-Za-z\-]+)\s*([\d/.:]+.*)$")


def short_ifname(name: str) -> str:
    """``GigabitEthernet0/1`` -> ``Gi0/1``; ``gi 0/1`` -> ``Gi0/1``; unknown names unchanged."""
    name = name.strip()
    match = _SPLIT.match(name)
    if not match:
        return name
    prefix, rest = match.group(1).lower(), match.group(2)
    for long, short in _PREFIXES:
        if prefix == long:
            return short + rest
    if prefix in _SHORT:
        return _SHORT[prefix] + rest
    return name
