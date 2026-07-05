"""Parser for the subset of the Package URL (PURL) spec we care about."""
from __future__ import annotations

from typing import Dict
from urllib.parse import unquote

from .models import PackageCoordinate

# apk maps to an empty string because Alpine SecDB handles it, not OSV.
_ECOSYSTEM = {
    "maven": "Maven",
    "pypi": "PyPI",
    "npm": "npm",
    "golang": "Go",
    "go": "Go",
    "cargo": "crates.io",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "composer": "Packagist",
    "apk": "",
}


class PurlError(ValueError):
    """Raised when a string is not a parseable PURL."""


def _parse_qualifiers(raw: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for pair in raw.split("&"):
        if not pair:
            continue
        key, _, value = pair.partition("=")
        if key:
            out[key.strip().lower()] = unquote(value)
    return out


def parse_purl(purl: str) -> PackageCoordinate:
    """Parse a PURL string into a normalised PackageCoordinate."""
    if not purl or not isinstance(purl, str):
        raise PurlError("empty PURL")
    s = purl.strip()
    if not s.lower().startswith("pkg:"):
        raise PurlError(f"not a PURL (missing 'pkg:' scheme): {purl!r}")
    s = s[4:]

    # Peel off the subpath and qualifiers before touching the type/name part.
    s, _, _subpath = s.partition("#")
    s, _, qual_raw = s.partition("?")
    qualifiers = _parse_qualifiers(qual_raw)

    if "/" not in s:
        raise PurlError(f"PURL missing type/name separator: {purl!r}")
    ptype, _, remainder = s.partition("/")
    ptype = ptype.strip().lower()
    if not ptype:
        raise PurlError(f"PURL missing type: {purl!r}")

    name_and_version, _, version = remainder.partition("@")
    version = unquote(version.strip())
    if not version:
        raise PurlError(f"PURL missing @version: {purl!r}")

    segments = [unquote(seg) for seg in name_and_version.split("/") if seg != ""]
    if not segments:
        raise PurlError(f"PURL missing name: {purl!r}")
    name = segments[-1]
    namespace_parts = segments[:-1]
    namespace = "/".join(namespace_parts) if namespace_parts else None

    ecosystem = _ECOSYSTEM.get(ptype, ptype)
    lookup_name = _lookup_name(ptype, namespace_parts, name)

    return PackageCoordinate(
        raw_purl=purl,
        package_type=ptype,
        ecosystem=ecosystem,
        name=lookup_name,
        version=version,
        namespace=namespace,
        qualifiers=qualifiers,
    )


def _lookup_name(ptype: str, namespace_parts: list, name: str) -> str:
    if ptype == "maven" and namespace_parts:
        return f"{'.'.join(namespace_parts)}:{name}"
    if ptype in ("golang", "go") and namespace_parts:
        return "/".join(namespace_parts + [name])
    if ptype == "npm" and namespace_parts:
        return "/".join(namespace_parts + [name])
    return name
