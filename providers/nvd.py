"""NVD CVSS severity lookup. Best-effort; set NVD_API_KEY to raise the rate limit."""
from __future__ import annotations

import os
from typing import Any, Dict, Optional

from ..http import HttpClient
from ..models import Severity

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NVDProvider:
    name = "NVD"

    def __init__(self, http: Optional[HttpClient] = None, api_key: Optional[str] = None,
                 base_url: str = NVD_API_URL) -> None:
        self._http = http or HttpClient()
        self._key = api_key or os.environ.get("NVD_API_KEY", "")
        self._base = base_url

    def severity(self, cve: str) -> Optional[Severity]:
        cve = (cve or "").strip().upper()
        if not cve:
            return None
        headers = {"apiKey": self._key} if self._key else None
        try:
            data = self._http.get_json(f"{self._base}?cveId={cve}", headers)
        except Exception:
            return None
        return _extract_severity(data)


def _extract_severity(data: Any) -> Optional[Severity]:
    if not isinstance(data, dict):
        return None
    vulns = data.get("vulnerabilities") or []
    if not vulns or not isinstance(vulns[0], dict):
        return None
    metrics = ((vulns[0].get("cve") or {}).get("metrics")) or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if not arr or not isinstance(arr[0], dict):
            continue
        item = arr[0]
        cdata = item.get("cvssData") or {}
        score = cdata.get("baseScore")
        try:
            score = float(score) if score is not None else None
        except (TypeError, ValueError):
            score = None
        # v3 keeps baseSeverity in cvssData, v2 puts it at the item level.
        level = (cdata.get("baseSeverity") or item.get("baseSeverity") or "")
        level = level.strip().upper() or _level_from_score(score)
        return Severity(source="NVD", score=score, level=level)
    return None


def _extract_severity_from_score(score: Optional[float]) -> Optional[str]:  # pragma: no cover
    return _level_from_score(score)


def _level_from_score(score: Optional[float]) -> Optional[str]:
    """Map a CVSS base score to a qualitative level using FIRST.org thresholds."""
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"
