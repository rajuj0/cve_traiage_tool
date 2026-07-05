"""Triage apk (Alpine Linux) packages against Alpine SecDB."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..http import FetchError, HttpClient
from ..models import PackageCoordinate, Verdict
from ..versioning import is_vulnerable

SECDB_BASE_URL = "https://secdb.alpinelinux.org"
_REPOS = ("main", "community")


class AlpineProvider:
    name = "Alpine SecDB"

    def __init__(self, http: Optional[HttpClient] = None, base_url: str = SECDB_BASE_URL) -> None:
        self._http = http or HttpClient()
        self._base = base_url.rstrip("/")

    def triage(self, coord: PackageCoordinate, cve: str) -> Tuple[Verdict, List[str], str]:
        cve = cve.strip().upper()
        alpine_ver = _alpine_version(coord)
        if not alpine_ver:
            return (Verdict.NOT_TRACKED, [],
                    "Alpine version missing (need ?distro=alpine-X.Y in the PURL).")

        secfixes = self._find_secfixes(alpine_ver, coord.name)
        if secfixes is None:
            return (Verdict.NOT_TRACKED, [],
                    f"{coord.name} not found in Alpine {alpine_ver} SecDB (main/community).")

        fixed_version = _fixed_version_for_cve(secfixes, cve)
        if fixed_version is None:
            return (Verdict.NOT_TRACKED, [],
                    f"{cve} not present in Alpine secfixes for {coord.name}.")

        # secfixes uses the fixed version "0" to mean the CVE will not be fixed.
        if fixed_version == "0":
            return (Verdict.RELEVANT, [],
                    f"{cve} is marked will-not-fix (secfixes '0') for {coord.name}; still vulnerable.")

        if is_vulnerable(coord.version, fixed_version):
            return (Verdict.RELEVANT, [fixed_version],
                    f"installed {coord.version} < fixed {fixed_version} for {cve}.")
        return (Verdict.FALSE_POSITIVE, [fixed_version],
                f"installed {coord.version} >= fixed {fixed_version} for {cve}.")

    def _find_secfixes(self, alpine_ver: str, name: str) -> Optional[Dict[str, List[str]]]:
        for repo in _REPOS:
            data = self._fetch_repo(alpine_ver, repo)
            if not data:
                continue
            index = _index_packages(data)
            for candidate in _name_candidates(name):
                if candidate in index:
                    return index[candidate]
        return None

    def _fetch_repo(self, alpine_ver: str, repo: str) -> Optional[Dict[str, Any]]:
        url = f"{self._base}/{alpine_ver}/{repo}.json"
        try:
            return self._http.get_json(url)
        except FetchError:
            # A missing community.json must not abort the triage.
            return None


def _alpine_version(coord: PackageCoordinate) -> Optional[str]:
    """Turn a distro qualifier like 'alpine-3.19' (or '3.19', 'v3.19') into 'v3.19'."""
    distro = coord.qualifiers.get("distro", "")
    token = distro.split("-", 1)[1] if distro.lower().startswith("alpine-") else distro
    token = token.strip()
    if not token:
        return None
    return token if token.startswith("v") else f"v{token}"


def _name_candidates(name: str) -> List[str]:
    # Scanners emit e.g. "libexpat" but Alpine ships the package as "expat".
    candidates = [name]
    if name.startswith("lib"):
        candidates.append(name[3:])
    else:
        candidates.append("lib" + name)
    seen: set = set()
    return [c for c in candidates if c and not (c in seen or seen.add(c))]


def _index_packages(data: Dict[str, Any]) -> Dict[str, Dict[str, List[str]]]:
    index: Dict[str, Dict[str, List[str]]] = {}
    for entry in data.get("packages", []) or []:
        pkg = entry.get("pkg") or {}
        name = pkg.get("name")
        if name:
            index[name] = pkg.get("secfixes") or {}
    return index


def _fixed_version_for_cve(secfixes: Dict[str, List[str]], cve: str) -> Optional[str]:
    for fixed_version, cves in secfixes.items():
        for entry in cves or []:
            if str(entry).upper() == cve:
                return fixed_version
    return None
