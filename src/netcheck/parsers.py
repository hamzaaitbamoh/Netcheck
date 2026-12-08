"""Raw text -> structured records via ntc-templates (TextFSM).

Parsing is done here, after collection, rather than with Netmiko's
``use_textfsm=True``: it is the same ntc-templates lookup, but it runs identically
for SSH, console and mock output, it tells us explicitly whether a template
existed, and raw text is always kept so a snapshot can be re-parsed later with
newer templates.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from ntc_templates.parse import parse_output

CLI_ERROR = re.compile(r"^\s*% ?(Invalid input|Incomplete command|Ambiguous command|Unknown command)", re.M)


class Parser(StrEnum):
    TEXTFSM = "textfsm"
    RAW = "raw"  # no template: the diff falls back to a line-based text diff


@dataclass(frozen=True)
class ParseResult:
    parser: Parser
    records: list[dict[str, Any]] | None
    note: str = ""


def is_cli_error(raw: str) -> bool:
    return bool(CLI_ERROR.search(raw))


# Lines that real devices print but the ntc-template does not expect (the template would
# fail on the whole output). Removed from the parser input only; raw output is kept as is.
TEMPLATE_WORKAROUNDS: dict[tuple[str, str], re.Pattern[str]] = {
    # FortiOS 7.x adds this code to the legend
    ("fortinet", "get router info routing-table all"): re.compile(r"^\s*V - BGP VPNv4\s*$", re.M),
}


def parse(platform: str, command: str, raw: str) -> ParseResult:
    workaround = TEMPLATE_WORKAROUNDS.get((platform, " ".join(command.lower().split())))
    data = workaround.sub("", raw) if workaround else raw
    try:
        records = parse_output(platform=platform, command=command, data=data)
    except Exception as exc:  # noqa: BLE001 - ntc-templates/TextFSM raise generic errors
        if "no template found" in str(exc).lower():
            return ParseResult(Parser.RAW, None, "no ntc-templates template for this command")
        return ParseResult(Parser.RAW, None, f"template failed to parse output: {exc}")
    return ParseResult(Parser.TEXTFSM, records)
