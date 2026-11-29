"""Finding model."""
from __future__ import annotations

import datetime
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Finding:
    url: str
    method: str
    point_kind: str
    point_name: str
    technique: str
    dbms: str
    confidence: float
    payload: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    requests: int = 0
    timestamp: str = ""

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

    @property
    def fingerprint(self) -> str:
        return "%s|%s|%s|%s" % (self.url.split("?")[0], self.point_kind, self.point_name, self.technique)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def line(self) -> str:
        return "[%s] %s %s (%s, %.2f)" % (
            self.technique,
            self.method,
            self.url,
            self.point_kind + ":" + self.point_name,
            self.confidence,
        )


TECHNIQUE_NAMES = {
    "E": "error-based",
    "B": "boolean-blind",
    "T": "time-blind",
    "U": "union",
}
