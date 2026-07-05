"""Dataclasses for triage output."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Verdict(str, Enum):
    RELEVANT = "RELEVANT"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NOT_TRACKED = "NOT_TRACKED"


@dataclass
class PackageCoordinate:
    raw_purl: str
    package_type: str
    ecosystem: str
    # For maven this is "group:artifact", otherwise the plain package name.
    name: str
    version: str
    namespace: Optional[str] = None
    qualifiers: Dict[str, str] = field(default_factory=dict)


@dataclass
class Severity:
    source: str
    score: Optional[float]
    level: Optional[str]

    def to_dict(self) -> Dict[str, Any]:
        return {"source": self.source, "score": self.score, "level": self.level}


@dataclass
class TriageResult:
    purl: str
    cve: str
    verdict: Verdict
    source: str
    installed_version: str
    fixed_versions: List[str] = field(default_factory=list)
    severity: Optional[Severity] = None
    note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "purl": self.purl,
            "cve": self.cve,
            "verdict": self.verdict.value,
            "source": self.source,
            "installed_version": self.installed_version,
            "fixed_versions": self.fixed_versions,
            "severity": self.severity.to_dict() if self.severity else None,
            "note": self.note,
        }
