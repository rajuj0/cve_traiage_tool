"""Recorded, trimmed API responses for the offline tests.

Each blob keeps only the fields the tool actually reads from OSV, Alpine SecDB,
and NVD.
"""

ALPINE_MAIN = {
    "v3.19": {
        "packages": [
            {"pkg": {"name": "busybox", "secfixes": {
                "1.36.1-r17": ["CVE-2023-42363"],
                "1.36.1-r19": ["CVE-2023-42364", "CVE-2023-42365"],
            }}},
            {"pkg": {"name": "curl", "secfixes": {
                "8.5.0-r0": ["CVE-2023-46218", "CVE-2023-46219"],
                "8.6.0-r0": ["CVE-2024-0853"],
            }}},
            # Scanner emits "libexpat"; Alpine ships it as "expat" (alias test).
            {"pkg": {"name": "expat", "secfixes": {
                "2.6.2-r0": ["CVE-2024-28757"],
                "2.6.3-r0": ["CVE-2024-45490", "CVE-2024-45491", "CVE-2024-45492"],
            }}},
        ]
    },
    "v3.21": {
        "packages": [
            {"pkg": {"name": "busybox", "secfixes": {
                "1.36.1-r30": ["CVE-2023-42364", "CVE-2023-42365"],
            }}},
            {"pkg": {"name": "openssl", "secfixes": {
                "3.3.2-r0": ["CVE-2024-6119"],
                "3.3.2-r3": ["CVE-2024-9143"],
            }}},
            {"pkg": {"name": "musl", "secfixes": {
                "1.2.5-r9": ["CVE-2025-26519"],
            }}},
        ]
    },
}


def _maven(name, fixed, aliases, ghsa):
    return {
        "id": ghsa,
        "aliases": aliases,
        "summary": f"advisory for {name}",
        "affected": [{
            "package": {"ecosystem": "Maven", "name": name},
            "ranges": [{"type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": fixed}]}],
        }],
    }


# Keyed by (package_name, version). A set version returns only the vulns
# affecting that version; version None returns every vuln for the package, which
# is the unversioned FP/NOT_TRACKED probe.
OSV_QUERY = {
    ("net.minidev:json-smart", "2.4.7"): {
        "vulns": [_maven("net.minidev:json-smart", "2.4.9",
                         ["CVE-2023-1370"], "GHSA-493p-pfq6-5258")]},
    ("net.minidev:json-smart", "2.5.1"): {"vulns": []},
    ("net.minidev:json-smart", None): {
        "vulns": [_maven("net.minidev:json-smart", "2.4.9",
                         ["CVE-2023-1370"], "GHSA-493p-pfq6-5258")]},
    ("org.apache.commons:commons-lang3", "3.17.0"): {
        "vulns": [_maven("org.apache.commons:commons-lang3", "3.18.0",
                         ["CVE-2025-48924"], "GHSA-j288-6988-3jhr")]},
    ("io.netty:netty-codec-http", "4.1.100.Final"): {"vulns": []},
    # tracked for this package, but not CVE-2023-44487 (that one is netty-codec-http2)
    ("io.netty:netty-codec-http", None): {
        "vulns": [_maven("io.netty:netty-codec-http", "4.1.108.Final",
                         ["CVE-2024-29025"], "GHSA-5jpm-x58v-624v")]},
    ("io.netty:netty-codec-dns", "4.2.10.Final"): {"vulns": []},
    ("io.netty:netty-codec-dns", None): {"vulns": []},
    ("org.bouncycastle:bcprov-jdk18on", "1.78.1"): {"vulns": []},
    ("org.bouncycastle:bcprov-jdk18on", None): {
        "vulns": [_maven("org.bouncycastle:bcprov-jdk18on", "1.78",
                         ["CVE-2024-29857"], "GHSA-8xfc-gm6g-vgpv")]},
}


# CVE-2023-44487 deliberately lists netty-codec-http2, not netty-codec-http.
OSV_VULNS = {
    "CVE-2023-1370": _maven("net.minidev:json-smart", "2.4.9",
                            ["CVE-2023-1370"], "GHSA-493p-pfq6-5258"),
    "CVE-2023-44487": _maven("io.netty:netty-codec-http2", "4.1.100.Final",
                             ["CVE-2023-44487"], "GHSA-qq5t-p6j9-2rr9"),
    "CVE-2024-29857": _maven("org.bouncycastle:bcprov-jdk18on", "1.78",
                             ["CVE-2024-29857"], "GHSA-v435-xc8x-wvr9"),
    # CVE-2026-46340 is intentionally absent, so the GET 404s and we get NOT_TRACKED.
}


def _nvd(score, level):
    return {"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [
        {"cvssData": {"baseScore": score, "baseSeverity": level,
                      "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}]}}}]}


NVD_CVES = {
    "CVE-2023-1370": _nvd(7.5, "HIGH"),
    "CVE-2024-45490": _nvd(9.8, "CRITICAL"),
}
