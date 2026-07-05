"""OSV provider: alias matching + the FALSE_POSITIVE vs NOT_TRACKED distinction."""
from cve_triage.models import Verdict
from cve_triage.providers.osv import (
    OSVProvider,
    _cve_in_vuln,
    _fixed_versions,
    _package_affected,
)
from cve_triage.purl_parser import parse_purl


def _triage(fake_http, purl, cve):
    return OSVProvider(fake_http).triage(parse_purl(purl), cve)


def test_cve_matched_via_alias_is_relevant(fake_http):
    verdict, fixed, note = _triage(
        fake_http, "pkg:maven/net.minidev/json-smart@2.4.7", "CVE-2023-1370")
    assert verdict is Verdict.RELEVANT
    assert fixed == ["2.4.9"]


def test_fixed_version_is_false_positive(fake_http):
    verdict, fixed, note = _triage(
        fake_http, "pkg:maven/net.minidev/json-smart@2.5.1", "CVE-2023-1370")
    assert verdict is Verdict.FALSE_POSITIVE
    assert fixed == ["2.4.9"]


def test_wrong_component_is_not_tracked(fake_http):
    # CVE-2023-44487's OSV record lists netty-codec-http2, not netty-codec-http.
    verdict, fixed, note = _triage(
        fake_http, "pkg:maven/io.netty/netty-codec-http@4.1.100.Final", "CVE-2023-44487")
    assert verdict is Verdict.NOT_TRACKED
    assert "netty-codec-http" in note


def test_unknown_cve_is_not_tracked(fake_http):
    verdict, fixed, note = _triage(
        fake_http, "pkg:maven/io.netty/netty-codec-dns@4.2.10.Final", "CVE-2026-46340")
    assert verdict is Verdict.NOT_TRACKED
    assert "no record" in note


def test_cve_in_vuln_matching():
    vuln = {"id": "GHSA-xxxx", "aliases": ["CVE-2023-1370"]}
    assert _cve_in_vuln(vuln, "CVE-2023-1370") is True
    assert _cve_in_vuln({"id": "CVE-2023-1370"}, "CVE-2023-1370") is True
    assert _cve_in_vuln(vuln, "CVE-9999-0000") is False


def test_package_affected_and_fixed_helpers():
    vuln = {"affected": [{
        "package": {"ecosystem": "Maven", "name": "a:b"},
        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}],
    }]}
    assert _package_affected(vuln, "a:b", "Maven") is True
    assert _package_affected(vuln, "a:c", "Maven") is False
    assert _fixed_versions(vuln, "a:b", "Maven") == ["1.2.3"]
