"""Route each (PURL, CVE) pair to the right vulnerability provider."""
from __future__ import annotations

from typing import List, Optional

from .http import HttpClient
from .models import PackageCoordinate, Severity, TriageResult, Verdict
from .providers.alpine import AlpineProvider
from .providers.nvd import NVDProvider
from .providers.osv import OSVProvider
from .purl_parser import PurlError, parse_purl


class TriageEngine:
    def __init__(
        self,
        http: Optional[HttpClient] = None,
        osv: Optional[OSVProvider] = None,
        alpine: Optional[AlpineProvider] = None,
        nvd: Optional[NVDProvider] = None,
        with_severity: bool = True,
    ) -> None:
        http = http or HttpClient()
        self._osv = osv or OSVProvider(http)
        self._alpine = alpine or AlpineProvider(http)
        self._nvd = nvd or NVDProvider(http)
        self._with_severity = with_severity

    def triage(self, purl: str, cve: str) -> TriageResult:
        cve = (cve or "").strip().upper()
        try:
            coord = parse_purl(purl)
        except PurlError as exc:
            return TriageResult(purl, cve, Verdict.NOT_TRACKED, "-", "",
                                note=f"could not parse PURL: {exc}")

        source, verdict, fixed, note = self._route(coord, cve)
        severity = self._severity(cve)
        return TriageResult(
            purl=purl, cve=cve, verdict=verdict, source=source,
            installed_version=coord.version, fixed_versions=fixed,
            severity=severity, note=note,
        )

    def triage_all(self, pairs: List[tuple]) -> List[TriageResult]:
        return [self.triage(purl, cve) for purl, cve in pairs]

    def _route(self, coord: PackageCoordinate, cve: str):
        provider = self._alpine if coord.package_type == "apk" else self._osv
        try:
            verdict, fixed, note = provider.triage(coord, cve)
        except Exception as exc:
            # A single bad pair should degrade to NOT_TRACKED, not abort the batch.
            return (provider.name, Verdict.NOT_TRACKED, [], f"triage error: {exc}")
        return (provider.name, verdict, fixed, note)

    def _severity(self, cve: str) -> Optional[Severity]:
        if not self._with_severity or not cve:
            return None
        return self._nvd.severity(cve)
