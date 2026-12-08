"""A finding is one explained change between pre and post."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 1
    WARNING = 2
    CRITICAL = 3

    def __str__(self) -> str:
        return self.name.lower()


@dataclass
class Finding:
    device: str
    category: str  # interface, vlan, stp, neighbor, mac, route, ospf, bgp, device, text, collection
    object: str  # what changed: "Gi0/5", "VLAN 30", "10.0.0.0/24", "show ip protocols"
    change: str  # machine-readable kind: "status", "mode", "added", "removed", ...
    before: str
    after: str
    message: str  # plain-language sentence
    severity: Severity
    expected: bool = False  # set by the intent matcher
    details: list[str] = field(default_factory=list)
    attrs: dict[str, str] = field(default_factory=dict)  # extra keys for intent matching
    intent: str = ""  # label of the intent item that covers (or failed) this finding
    planned: str = ""  # intent mismatch only: the planned value(s)
    # intent mismatch only: the observed findings about the same object (merged in the report)
    related: list[Finding] = field(default_factory=list, repr=False)

    def to_dict(self) -> dict[str, object]:
        return {
            "device": self.device,
            "category": self.category,
            "object": self.object,
            "change": self.change,
            "before": self.before,
            "after": self.after,
            "message": self.message,
            "severity": str(self.severity),
            "expected": self.expected,
            "details": self.details,
            "attrs": self.attrs,
            "intent": self.intent,
            "planned": self.planned,
            "related": [f.message for f in self.related],
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> Finding:
        data = dict(data)
        data["severity"] = Severity[str(data["severity"]).upper()]
        data["related"] = []  # only messages are stored; links are rebuilt by re-running the diff
        return cls(**data)  # type: ignore[arg-type]
