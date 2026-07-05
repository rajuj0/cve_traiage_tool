"""Fake HttpClient that serves recorded fixtures to the providers."""
from __future__ import annotations

import json
import os
import sys

import pytest

# Run tests against a checkout without installing the package first.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cve_triage.http import FetchError  # noqa: E402
from tests import data  # noqa: E402


class FakeHttp:
    """Stand-in for HttpClient that routes GET/POST to fixtures.

    A URL or query with no fixture raises FetchError(status=404), the same way
    the real client signals a missing record.
    """

    def __init__(self, alpine_main=None, osv_query=None, osv_vulns=None, nvd=None):
        self.alpine_main = alpine_main if alpine_main is not None else data.ALPINE_MAIN
        self.osv_query = osv_query if osv_query is not None else data.OSV_QUERY
        self.osv_vulns = osv_vulns if osv_vulns is not None else data.OSV_VULNS
        self.nvd = nvd if nvd is not None else data.NVD_CVES
        self.calls = []

    def get(self, url, headers=None):
        self.calls.append(("GET", url))
        return json.dumps(self._resolve_get(url))

    def post(self, url, body, headers=None):
        self.calls.append(("POST", url, body))
        return json.dumps(self._resolve_post(url, body))

    def get_json(self, url, headers=None):
        return json.loads(self.get(url, headers))

    def post_json(self, url, body, headers=None):
        return json.loads(self.post(url, body, headers))

    def _resolve_get(self, url):
        if "secdb.alpinelinux.org" in url:
            # community.json is intentionally unmapped so it 404s.
            parts = url.rstrip("/").split("/")
            ver, repo_file = parts[-2], parts[-1]
            if repo_file == "main.json" and ver in self.alpine_main:
                return self.alpine_main[ver]
            raise FetchError(f"404 {url}", status=404)
        if "/v1/vulns/" in url:
            cve = url.rstrip("/").split("/")[-1].upper()
            if cve in self.osv_vulns:
                return self.osv_vulns[cve]
            raise FetchError(f"404 {url}", status=404)
        if "services.nvd.nist.gov" in url:
            cve = url.split("cveId=")[-1].strip().upper()
            if cve in self.nvd:
                return self.nvd[cve]
            raise FetchError(f"404 {url}", status=404)
        raise FetchError(f"404 {url}", status=404)

    def _resolve_post(self, url, body):
        if url.endswith("/v1/query"):
            pkg = body.get("package", {})
            key = (pkg.get("name"), body.get("version"))
            if key in self.osv_query:
                return self.osv_query[key]
            return {"vulns": []}
        raise FetchError(f"404 {url}", status=404)


@pytest.fixture
def fake_http():
    return FakeHttp()
