"""End-to-end engine test: every assessment pair maps to its exact verdict, offline."""
import pytest

from cve_triage.engine import TriageEngine
from cve_triage.models import Verdict

# (purl, cve, expected verdict, expected fixed_versions)
CASES = [
    # Alpine SecDB
    ("pkg:apk/alpine/busybox@1.36.1-r15?distro=alpine-3.19", "CVE-2023-42364",
     Verdict.RELEVANT, ["1.36.1-r19"]),
    ("pkg:apk/alpine/busybox@1.37.0-r12?distro=alpine-3.21", "CVE-2023-42364",
     Verdict.FALSE_POSITIVE, ["1.36.1-r30"]),
    ("pkg:apk/alpine/curl@8.5.0-r0?distro=alpine-3.19", "CVE-2024-0853",
     Verdict.RELEVANT, ["8.6.0-r0"]),
    # libexpat resolves to the "expat" apk package via the name alias
    ("pkg:apk/alpine/libexpat@2.5.0-r3?distro=alpine-3.19", "CVE-2024-45490",
     Verdict.RELEVANT, ["2.6.3-r0"]),
    ("pkg:apk/alpine/openssl@3.3.2-r4?distro=alpine-3.21", "CVE-2024-9143",
     Verdict.FALSE_POSITIVE, ["3.3.2-r3"]),
    ("pkg:apk/alpine/musl@1.2.5-r0?distro=alpine-3.21", "CVE-2025-26519",
     Verdict.RELEVANT, ["1.2.5-r9"]),
    # OSV
    ("pkg:maven/net.minidev/json-smart@2.4.7", "CVE-2023-1370",
     Verdict.RELEVANT, ["2.4.9"]),
    ("pkg:maven/net.minidev/json-smart@2.5.1", "CVE-2023-1370",
     Verdict.FALSE_POSITIVE, ["2.4.9"]),
    ("pkg:maven/org.apache.commons/commons-lang3@3.17.0", "CVE-2025-48924",
     Verdict.RELEVANT, ["3.18.0"]),
    # scanner reported netty-codec-http, but the CVE only tracks netty-codec-http2
    ("pkg:maven/io.netty/netty-codec-http@4.1.100.Final", "CVE-2023-44487",
     Verdict.NOT_TRACKED, []),
    ("pkg:maven/io.netty/netty-codec-dns@4.2.10.Final", "CVE-2026-46340",
     Verdict.NOT_TRACKED, []),
    ("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1", "CVE-2024-29857",
     Verdict.FALSE_POSITIVE, ["1.78"]),
]


@pytest.fixture
def engine(fake_http):
    # severity off keeps the verdict gate deterministic and network-free
    return TriageEngine(http=fake_http, with_severity=False)


@pytest.mark.parametrize("purl,cve,expected,fixed", CASES,
                         ids=[f"{c[1]}:{c[0].split('/')[-1]}" for c in CASES])
def test_expected_verdicts(engine, purl, cve, expected, fixed):
    result = engine.triage(purl, cve)
    assert result.verdict is expected, f"{purl} {cve}: {result.note}"
    assert result.fixed_versions == fixed


def test_verdict_distribution(engine):
    results = engine.triage_all([(p, c) for p, c, _, _ in CASES])
    tally = {}
    for r in results:
        tally[r.verdict] = tally.get(r.verdict, 0) + 1
    assert tally[Verdict.RELEVANT] == 6
    assert tally[Verdict.FALSE_POSITIVE] == 4
    assert tally[Verdict.NOT_TRACKED] == 2


def test_severity_enrichment_attaches_nvd(fake_http):
    eng = TriageEngine(http=fake_http, with_severity=True)
    result = eng.triage("pkg:maven/net.minidev/json-smart@2.4.7", "CVE-2023-1370")
    assert result.severity is not None
    assert result.severity.source == "NVD"
    assert result.severity.level == "HIGH"
    assert result.severity.score == 7.5
