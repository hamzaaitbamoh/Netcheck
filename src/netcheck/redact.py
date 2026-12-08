"""Secret redaction, applied to every command's raw output BEFORE it touches disk.

Everything downstream (snapshots, parsing, diff.json, terminal, HTML report) only
ever sees redacted text.

A secret is replaced by ``<removed:1a2b3c4d>``: a keyed fingerprint (HMAC-SHA256,
first 8 hex chars). The key is random per change and stored only in the snapshot
folder (``.netcheck-key``), never in diff.json or the report. So:

* a changed secret still shows up as a changed line in the config diff, and
* the report alone cannot be used to brute-force even a weak secret ("public").

The rules over-redact on purpose: hiding a harmless value is fine, leaking a key is not.
Type digits (``secret 9``, ``password 7``) are kept: they matter for security checks.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections.abc import Callable
from pathlib import Path

KEY_FILE = ".netcheck-key"
PLACEHOLDER = re.compile(r"<removed(:[0-9a-f]{8})?>")

# Each rule: (pattern, group index of the secret). Patterns run per line.
_T = r"(?:\s+[0-9])?"  # optional IOS encryption type digit (0, 5, 6, 7, 8, 9)
IOS_RULES: list[re.Pattern[str]] = [
    re.compile(rf"^\s*enable (?:secret|password)(?: level \d+)?{_T}\s+(?P<s>\S+)"),
    re.compile(rf"^\s*username \S+ .*?\b(?:secret|password){_T}\s+(?P<s>\S+)"),
    re.compile(r"^\s*snmp-server community\s+(?P<s>\S+)"),
    re.compile(r"\bauth (?:md5|sha\S*)\s+(?P<s>\S+)"),  # snmp-server user ... auth sha X
    # ... priv aes 128 X (IOS) / ... priv 0xKEY (NX-OS, no algorithm keyword)
    re.compile(r"\bpriv(?: (?:aes(?:-?\d+)?(?: \d+)?|des|3des))?\s+"
               r"(?!(?:read|write|notify|access|context|match)\b)(?P<s>\S+)"),
    re.compile(rf"^\s*(?:tacacs-server|radius-server)\b.*?\bkey{_T}\s+(?P<s>\S+)"),
    re.compile(rf"^\s+key{_T}\s+(?P<s>\S+)"),  # 'key 7 x' inside tacacs/radius server blocks
    re.compile(rf"\bserver-key{_T}\s+(?P<s>\S+)"),
    re.compile(rf"^\s*server-private \S+ .*?\bkey{_T}\s+(?P<s>\S+)"),
    re.compile(rf"^\s*crypto isakmp key{_T}\s+(?P<s>\S+)"),
    re.compile(rf"\bpre-shared-key(?: (?:local|remote))?{_T}\s+(?P<s>\S+)"),
    re.compile(rf"\bpre-share key{_T}\s+(?P<s>\S+)"),
    re.compile(rf"\bkey-string{_T}\s+(?P<s>\S+)"),
    re.compile(r"^\s*ntp authentication-key \d+ (?:md5|sha\d*|cmac-aes-128|hmac-sha\S*)\s+(?P<s>\S+)"),
    # ip ospf / area virtual-link ('ntp authentication-key <id> md5 <key>' has its own rule above)
    re.compile(rf"^(?!\s*ntp\b).*?\bauthentication-key{_T}\s+(?P<s>\S+)"),
    re.compile(rf"\bmessage-digest-key \d+ md5{_T}\s+(?P<s>\S+)"),
    re.compile(rf"\bneighbor \S+ password{_T}\s+(?P<s>\S+)"),
    re.compile(rf"\bwpa-psk ascii{_T}\s+(?P<s>\S+)"),
    re.compile(rf"\bauthentication (?:text|md5 key-string){_T}\s+(?P<s>\S+)"),  # hsrp/vrrp
    re.compile(rf"\b(?:password|secret)(?!\s+encryption\b){_T}\s+(?P<s>\S+)"),  # catch-all
]
# snmp-server host <ip> [informs|traps] [version 1|2c|3 <level>] <community|user> ...
SNMP_HOST = re.compile(
    r"^\s*snmp-server host \S+(?:\s+vrf \S+)?(?:\s+(?:informs|traps))?"
    r"(?:\s+version\s+(?:1|2c|3\s+(?:auth|noauth|priv)))?\s+(?P<s>\S+)"
)
HASHES = re.compile(r"(?P<s>\$(?:\d|[0-9a-z]{2})\$[^\s\"']+)")  # $1$..., $9$..., $sha512$...

FORTI_SET = re.compile(
    r"^\s*set (?P<k>[\w-]*(?:pass|psk|secret|passphrase|pwd|private-key|key-string)[\w-]*|key|pin)\s+(?P<s>.+?)\s*$"
)
FORTI_ENC = re.compile(r"^\s*set \S+ (?P<s>ENC \S+)")
FORTI_NOT_SECRET = ("passive", "passwd-time", "password-expire", "password-policy", "pass-through",
                    "psksecret-type")  # prefixes of setting names that look secret but are not


class Redactor:
    def __init__(self, key: bytes) -> None:
        self._key = key

    @classmethod
    def for_change(cls, change_dir: Path) -> Redactor:
        """Load (or create) the per-change key so pre and post fingerprints match."""
        change_dir.mkdir(parents=True, exist_ok=True)
        path = change_dir / KEY_FILE
        if path.exists():
            return cls(bytes.fromhex(path.read_text(encoding="ascii").strip()))
        key = os.urandom(32)
        path.write_text(key.hex(), encoding="ascii")
        return cls(key)

    def token(self, secret: str) -> str:
        if PLACEHOLDER.fullmatch(secret):
            return secret
        digest = hmac.new(self._key, secret.encode("utf-8", "replace"), hashlib.sha256).hexdigest()
        return f"<removed:{digest[:8]}>"

    def redact(self, text: str, platform: str = "") -> str:
        if platform.startswith("fortinet"):
            return self._redact_fortinet(text)
        return "\n".join(self._redact_ios_line(line) for line in text.split("\n"))

    # --- Cisco IOS / IOS-XE / NX-OS ------------------------------------------------
    def _redact_ios_line(self, line: str) -> str:
        for pattern in (*IOS_RULES, SNMP_HOST, HASHES):
            line = _sub_all(pattern, line, self.token)
        return line

    # --- FortiOS -------------------------------------------------------------------
    def _redact_fortinet(self, text: str) -> str:
        out: list[str] = []
        lines = text.split("\n")
        in_snmp_community = False
        i = 0
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()
            if stripped.startswith("config "):
                in_snmp_community = stripped in ("config system snmp community", "config community")
            m = FORTI_SET.match(line)
            if m and not m.group("k").startswith(FORTI_NOT_SECRET):
                value = m.group("s")
                if value.startswith('"') and (len(value) == 1 or not value.endswith('"')):
                    # multi-line quoted value (private key, certificate): consume up to the closing quote
                    block = [value]
                    while i + 1 < len(lines):
                        i += 1
                        block.append(lines[i])
                        if lines[i].rstrip().endswith('"'):
                            break
                    value = "\n".join(block)
                out.append(line[: m.start("s")] + self.token(value))
            elif in_snmp_community and re.match(r"^\s*set name\s+", line):
                head, _, value = line.partition("set name ")
                out.append(f"{head}set name {self.token(value.strip())}")
            else:
                out.append(_sub_all(FORTI_ENC, _sub_all(HASHES, line, self.token), self.token))
            i += 1
        return "\n".join(out)


def _sub_all(pattern: re.Pattern[str], line: str, token: Callable[[str], str]) -> str:
    def repl(m: re.Match[str]) -> str:
        start, end = m.span("s") if "s" in pattern.groupindex else m.span()
        s0, e0 = m.span()
        return line[s0:start] + token(line[start:end]) + line[end:e0]

    return pattern.sub(repl, line)
