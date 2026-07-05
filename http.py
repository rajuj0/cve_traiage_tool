"""Stdlib HTTP client with timeout, retry, and an in-memory GET cache."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

_USER_AGENT = "cve-triage/0.1 (+https://github.com/)"
_RETRYABLE = {429, 500, 502, 503, 504}


class FetchError(Exception):
    def __init__(self, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status


class HttpClient:
    def __init__(self, timeout: int = 20, retries: int = 2, sleep: float = 1.0) -> None:
        self._timeout = timeout
        self._retries = retries
        self._sleep = sleep
        self._cache: Dict[str, str] = {}

    def get(self, url: str, headers: Optional[Dict[str, str]] = None) -> str:
        if url in self._cache:
            return self._cache[url]
        body = self._request("GET", url, None, headers)
        self._cache[url] = body
        return body

    def post(self, url: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> str:
        return self._request("POST", url, body, headers)

    def get_json(self, url: str, headers: Optional[Dict[str, str]] = None) -> Any:
        return json.loads(self.get(url, headers))

    def post_json(self, url: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Any:
        return json.loads(self.post(url, body, headers))

    def _request(self, method: str, url: str, body: Optional[Dict[str, Any]],
                 headers: Optional[Dict[str, str]]) -> str:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = {"User-Agent": _USER_AGENT, "Accept": "application/json"}
        if data is not None:
            hdrs["Content-Type"] = "application/json"
        hdrs.update(headers or {})

        last: Optional[Exception] = None
        for attempt in range(self._retries + 1):
            req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
            try:
                with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                    return resp.read().decode("utf-8", errors="replace")
            except urllib.error.HTTPError as exc:
                # Only throttling and 5xx are worth retrying; a 404 won't fix itself.
                if exc.code in _RETRYABLE and attempt < self._retries:
                    last = exc
                    time.sleep(self._sleep * (attempt + 1))
                    continue
                raise FetchError(f"HTTP {exc.code} for {url}", status=exc.code) from exc
            except urllib.error.URLError as exc:
                last = exc
                if attempt < self._retries:
                    time.sleep(self._sleep * (attempt + 1))
                    continue
                raise FetchError(f"network error for {url}: {exc}") from exc
        raise FetchError(f"request failed for {url}: {last}")
