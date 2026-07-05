"""OSV.dev provider for triaging application packages (Maven, PyPI, npm, Go)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..http import FetchError, HttpClient
from ..models import PackageCoordinate, Verdict

OSV_BASE_URL = "https://api.osv.dev"


class OSVProvider:
    name = "OSV"

    def __init__(self, http: Optional[HttpClient] = None, base_url: str = OSV_BASE_URL) -> None:
        self._http = http or HttpClient()
        self._base = base_url.rstrip("/")

    def triage(self, coord: PackageCoordinate, cve: str) -> Tuple[Verdict, List[str], str]:
        cve = cve.strip().upper()
        name, eco = coord.name, coord.ecosystem

        try:
            result = self._query(name, eco, coord.version)
        except FetchError as exc:
            return (Verdict.NOT_TRACKED, [], f"OSV /query failed: {exc}")

        for vuln in result.get("vulns", []) or []:
            if _cve_in_vuln(vuln, cve):
                fixed = _fixed_versions(vuln, name, eco)
                hint = f"; fixed in {', '.join(fixed)}" if fixed else ""
                return (Verdict.RELEVANT, fixed,
                        f"{cve} affects {name}@{coord.version} (OSV {vuln.get('id')}){hint}.")

        # The CVE doesn't hit this version. Query the package across all versions
        # and match on aliases to tell FALSE_POSITIVE apart from NOT_TRACKED.
        try:
            pkg_result = self._query(name, eco, version=None)
        except FetchError as exc:
            return (Verdict.NOT_TRACKED, [], f"OSV package /query failed: {exc}")

        for vuln in pkg_result.get("vulns", []) or []:
            if _cve_in_vuln(vuln, cve):
                fixed = _fixed_versions(vuln, name, eco)
                hint = f"; fixed in {', '.join(fixed)}" if fixed else ""
                return (Verdict.FALSE_POSITIVE, fixed,
                        f"{name}@{coord.version} is not in the affected range for {cve}"
                        f" (OSV {vuln.get('id')}){hint}.")

        return (Verdict.NOT_TRACKED, [], self._not_tracked_note(cve, name, eco))

    def fixed_versions(self, coord: PackageCoordinate, cve: str) -> List[str]:
        cve = cve.strip().upper()
        try:
            pkg_result = self._query(coord.name, coord.ecosystem, version=None)
        except FetchError:
            return []
        for vuln in pkg_result.get("vulns", []) or []:
            if _cve_in_vuln(vuln, cve):
                return _fixed_versions(vuln, coord.name, coord.ecosystem)
        return []

    def _not_tracked_note(self, cve: str, name: str, eco: str) -> str:
        # GET /vulns/{CVE} lets us say "no record" vs "tracked, wrong component".
        try:
            vuln = self._get_vuln(cve)
        except FetchError:
            return f"OSV has no record for {cve}."
        if not vuln:
            return f"OSV has no record for {cve}."
        if not _package_affected(vuln, name, eco):
            return f"OSV tracks {cve}, but not for {name} ({eco})."
        return f"{cve} is not applicable to {name}."

    def _query(self, name: str, ecosystem: str, version: Optional[str]) -> Dict[str, Any]:
        body: Dict[str, Any] = {"package": {"name": name, "ecosystem": ecosystem}}
        if version is not None:
            body["version"] = version
        return self._http.post_json(f"{self._base}/v1/query", body)

    def _get_vuln(self, cve: str) -> Optional[Dict[str, Any]]:
        return self._http.get_json(f"{self._base}/v1/vulns/{cve}")


def _cve_in_vuln(vuln: Dict[str, Any], cve: str) -> bool:
    if str(vuln.get("id", "")).upper() == cve:
        return True
    for key in ("aliases", "related", "upstream"):
        for alias in vuln.get(key, []) or []:
            if str(alias).upper() == cve:
                return True
    return False


def _package_affected(vuln: Dict[str, Any], name: str, ecosystem: str) -> bool:
    for aff in vuln.get("affected", []) or []:
        pkg = aff.get("package") or {}
        if pkg.get("name") == name and _eco_matches(pkg.get("ecosystem"), ecosystem):
            return True
    return False


def _fixed_versions(vuln: Optional[Dict[str, Any]], name: str, ecosystem: str) -> List[str]:
    out: List[str] = []
    if not vuln:
        return out
    for aff in vuln.get("affected", []) or []:
        pkg = aff.get("package") or {}
        if pkg.get("name") != name or not _eco_matches(pkg.get("ecosystem"), ecosystem):
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                fixed = ev.get("fixed")
                if fixed and fixed not in out:
                    out.append(fixed)
    return out


def _eco_matches(actual: Optional[str], expected: str) -> bool:
    # OSV sometimes suffixes ecosystems like 'Debian:12', so compare base names.
    if not actual:
        return False
    return actual.split(":", 1)[0].lower() == expected.lower()
