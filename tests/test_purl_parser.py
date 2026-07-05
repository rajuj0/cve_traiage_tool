"""PURL parsing: ecosystem mapping, maven group:artifact, apk qualifiers."""
import pytest

from cve_triage.purl_parser import PurlError, parse_purl


def test_maven_group_and_artifact():
    c = parse_purl("pkg:maven/net.minidev/json-smart@2.4.7")
    assert c.package_type == "maven"
    assert c.ecosystem == "Maven"
    assert c.name == "net.minidev:json-smart"
    assert c.version == "2.4.7"
    assert c.namespace == "net.minidev"


def test_apk_with_distro_qualifier():
    c = parse_purl("pkg:apk/alpine/busybox@1.36.1-r15?distro=alpine-3.19")
    assert c.package_type == "apk"
    assert c.name == "busybox"
    assert c.version == "1.36.1-r15"
    assert c.qualifiers["distro"] == "alpine-3.19"


def test_npm_and_pypi_ecosystems():
    assert parse_purl("pkg:npm/lodash@4.17.20").ecosystem == "npm"
    assert parse_purl("pkg:pypi/requests@2.28.0").ecosystem == "PyPI"


def test_npm_scoped_package_keeps_scope():
    c = parse_purl("pkg:npm/%40angular/core@12.0.0")
    assert c.name == "@angular/core"


def test_golang_module_path():
    c = parse_purl("pkg:golang/github.com/gin-gonic/gin@1.9.0")
    assert c.ecosystem == "Go"
    assert c.name == "github.com/gin-gonic/gin"


def test_maven_final_version_qualifier_survives():
    c = parse_purl("pkg:maven/io.netty/netty-codec-http@4.1.100.Final")
    assert c.name == "io.netty:netty-codec-http"
    assert c.version == "4.1.100.Final"


@pytest.mark.parametrize("bad", ["", "net.minidev/json-smart@1", "pkg:maven/x", "pkg:maven/x/y"])
def test_invalid_purls_raise(bad):
    with pytest.raises(PurlError):
        parse_purl(bad)
