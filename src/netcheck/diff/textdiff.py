"""Line-based diff for commands with no parser (or no model).

Counters and timers change on every run; they are removed or masked before
comparing so only real changes show up. Generic masks (clock times, ages) apply to
every command; COMMAND_FILTERS add per-command rules for the "full" profile's
volatile commands. Raw output on disk is never modified - filtering is diff-time only.
"""

from __future__ import annotations

import difflib
import re

DROP = None  # filter action: drop the whole line

_VOLATILE = [
    (re.compile(r"\b\d{1,2}:\d{2}:\d{2}(\.\d+)?\b"), "<time>"),
    (re.compile(r"\b\d+[ywdh]\d+[wdhm]\b"), "<age>"),
    (re.compile(r"\buptime is .*", re.I), "uptime is <age>"),
    (re.compile(r"\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d+ [\d:.]+( \d{4})?"),
     "<date>"),
]

_IF_COUNTERS = re.compile(
    r"packets (input|output)|input errors|output errors|\brate \d+|Last input|Last clearing|runts|collisions|"
    r"babbles|lost carrier|no carrier|unknown protocol drops|output buffer|Input queue|Output queue|"
    r"Queueing strategy|Total output drops|reliability \d+/255|broadcasts|watchdog|dribble|underruns|"
    r"interface resets|PAUSE|pause (input|output)|\bmulticast\b|\bCRC\b|throttles|giants|deferred|"
    r"late collision|Conversations|Reserved Conversations|Available Bandwidth|Last output|output hang",
    re.I,
)

_NXOS_COUNTERS = re.compile(
    r"^\s*(RX|TX)\s*$|unicast packets|multicast packets|broadcast packets|jumbo packets|storm suppression|"
    r"bytes|Load-Interval|input rate|output rate|Last link flapped|input discard|output discard|"
    r"bad etype|bad proto|if down drop|Rx pause|Tx pause|EEE|ignored|overrun|underrun",
    re.I,
)

# canonical command -> list of (pattern, replacement or DROP)
COMMAND_FILTERS: dict[str, list[tuple[re.Pattern[str], str | None]]] = {
    "show interfaces": [(_IF_COUNTERS, DROP)],
    "show interface": [(_IF_COUNTERS, DROP), (_NXOS_COUNTERS, DROP)],  # NX-OS
    "show interfaces counters errors": [(re.compile(r"\b\d+\b"), "N")],
    "show ip arp": [(re.compile(r"^(Internet\s+\S+\s+)(\d+|-)"), r"\1<age>")],
    "show access-lists": [(re.compile(r"\s*\(\d+ matche?s?\)"), "")],
    "show ip access-lists": [(re.compile(r"\s*\(\d+ matche?s?\)"), "")],
    "show ip ospf database": [(re.compile(r"\s+\d+\s+0x[0-9A-Fa-f]+\s+0x[0-9A-Fa-f]+"), " <age> <seq> <cksum>")],
    "show ip bgp": [(re.compile(r"BGP table version is \d+"), "BGP table version is N")],
    "show ip bgp summary": [(re.compile(r"table version is \d+"), "table version is N")],
    "show ip eigrp neighbors": [(re.compile(r"(\s+\d+){4}\s*$"), " <srtt rto q seq>")],
    "show power inline": [(re.compile(r"\b\d+\.\d+\b"), "N.N")],
    "show ip route summary": [(re.compile(r"\b\d{3,}\b"), "N")],  # memory byte counts
    "show processes cpu": [(re.compile(r".*"), DROP)],
}


def mask(line: str, command: str | None = None) -> str | None:
    """Return the comparable form of a line, or None if the line is ignored."""
    for pattern, repl in COMMAND_FILTERS.get(_canonical(command), []):
        if repl is DROP:
            if pattern.search(line):
                return None
        else:
            line = pattern.sub(repl, line)
    for pattern, repl in _VOLATILE:
        line = pattern.sub(repl, line)
    return " ".join(line.split())  # column alignment shifts when a masked number changes width


def text_diff(before: str, after: str, command: str | None = None) -> list[str]:
    """Return changed lines as ``+ line`` / ``- line``.

    Lines are compared with volatile values masked, but reported as the device
    printed them.
    """
    a = _comparable(before, command)
    b = _comparable(after, command)
    matcher = difflib.SequenceMatcher(a=[m for _, m in a], b=[m for _, m in b], autojunk=False)
    out: list[str] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag in ("replace", "delete"):
            out.extend(f"- {orig}" for orig, _ in a[i1:i2])
        if tag in ("replace", "insert"):
            out.extend(f"+ {orig}" for orig, _ in b[j1:j2])
    return out


def _comparable(text: str, command: str | None) -> list[tuple[str, str]]:
    pairs = []
    for line in text.splitlines():
        if not line.strip():
            continue
        masked = mask(line, command)
        if masked is not None:
            pairs.append((line.rstrip(), masked))
    return pairs


def _canonical(command: str | None) -> str:
    return " ".join((command or "").lower().split())
