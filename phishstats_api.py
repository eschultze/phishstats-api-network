"""Small async client for the public PhishStats REST API (api.phishstats.info).

Only read endpoints are used: /api/phishing, /api/phishing_details and
/api/phishing_requests. The API key (optional) is read from the environment
and is never sent to the browser.
"""
from __future__ import annotations

import os
from typing import Any

import httpx

API_BASE = os.environ.get("PHISHSTATS_API_BASE", "https://api.phishstats.info/api").rstrip("/")
USER_AGENT = "phishstats-api-network/3.0 (+https://github.com/eschultze/phishstats-api-network)"

# Fields kept from /api/phishing rows (page_text and other bulky fields are dropped).
RECORD_FIELDS = [
    "id", "url", "redirect_url", "ip", "countrycode", "countryname", "asn", "bgp", "isp",
    "title", "date", "hash", "score", "host", "domain", "tld", "domain_registered_n_days_ago",
    "ssl_issuer", "ssl_subject", "http_code", "http_server", "tags", "technology", "ports",
    "n_times_seen_ip", "n_times_seen_host", "n_times_seen_domain",
]
DETAILS_FIELDS = [
    "hash", "rdns", "gtm_ids", "facebook_pixel_ids", "google_analytics_ids",
    "favicon_hash", "body_hash", "form_action_urls", "redirect_chain",
]
REQUEST_FIELDS = [
    "url_hash", "request_url", "host", "resource_type", "http_code", "content_type",
    "content_length", "content_hash", "ip", "asn", "countrycode",
]

# Characters that break xmysql's _where parser: (field,op,value)~and(...)
_UNSAFE = set(",()~")


class ApiError(Exception):
    """Raised for API failures, with a message that is safe to show to users."""


def api_key() -> str | None:
    key = os.environ.get("PHISHSTATS_API_KEY") or os.environ.get("PHISHSTATS_API")
    return key.strip() if key and key.strip() else None


def cond(field: str, op: str, value: str) -> str:
    """Build one _where condition. Values with parser-breaking characters are
    turned into a `like` query where each such character is a wildcard."""
    value = str(value).strip()
    if op == "eq" and any(c in _UNSAFE for c in value):
        op = "like"
        value = "".join("~" if c in _UNSAFE else c for c in value)
    elif op == "like":
        inner = value.strip("~")
        value = "~" + "".join("~" if c in _UNSAFE else c for c in inner) + "~"
    return f"({field},{op},{value})"


class PhishStatsClient:
    def __init__(self) -> None:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        self._http = httpx.AsyncClient(base_url=API_BASE, headers=headers, timeout=30)
        self.authenticated = False
        self.set_key(api_key())
        self.calls = 0  # API calls made by this process (each one counts against the daily quota)

    def set_key(self, key: str | None) -> None:
        """Use `key` for every following request (None goes back to anonymous)."""
        if key:
            self._http.headers["X-API-Key"] = key
        else:
            self._http.headers.pop("X-API-Key", None)
        self.authenticated = bool(key)

    async def close(self) -> None:
        await self._http.aclose()

    async def _get(self, resource: str, where: str | None, *, size: int, page: int = 1,
                   sort: str | None = "-id", fields: list[str] | None = None) -> list[dict[str, Any]]:
        # `page` is 1-based here; the API's _p is 0-based (_p=0 is the first page).
        params: dict[str, Any] = {"_size": max(1, min(int(size), 100)), "_p": max(1, int(page)) - 1}
        if where:
            params["_where"] = where
        if sort:
            params["_sort"] = sort
        if fields:
            params["_fields"] = ",".join(fields)
        self.calls += 1
        try:
            r = await self._http.get(f"/{resource}", params=params)
        except httpx.TimeoutException:
            raise ApiError(f"PhishStats API timed out ({resource}). Try a smaller or more specific query.")
        except httpx.HTTPError as e:
            raise ApiError(f"Could not reach the PhishStats API: {type(e).__name__}")
        if r.status_code == 429:
            hint = "" if self.authenticated else " Add an API key for a higher quota (free account: 150/day)."
            raise ApiError("PhishStats API daily quota reached (HTTP 429)." + hint)
        if r.status_code in (401, 403):
            raise ApiError(f"PhishStats API refused the request (HTTP {r.status_code}). Check your API key.")
        if r.status_code >= 400:
            raise ApiError(f"PhishStats API error HTTP {r.status_code} on {resource}.")
        try:
            data = r.json()
        except ValueError:
            raise ApiError(f"PhishStats API returned invalid JSON on {resource}.")
        if isinstance(data, dict):  # xmysql reports errors as an object
            raise ApiError(f"PhishStats API rejected the query on {resource}.")
        return data

    # --- phishing -------------------------------------------------------
    async def records(self, where: str, size: int = 10, page: int = 1) -> list[dict[str, Any]]:
        return await self._get("phishing", where, size=size, page=page, fields=RECORD_FIELDS)

    async def latest(self, size: int = 10) -> list[dict[str, Any]]:
        return await self._get("phishing", None, size=size, fields=RECORD_FIELDS)

    async def records_by_hashes(self, hashes: list[str]) -> list[dict[str, Any]]:
        hashes = [h for h in dict.fromkeys(hashes) if h]
        # The phishing table can hold several rows for one hash (the same URL submitted twice),
        # so asking for exactly len(chunk) rows let a duplicate push a page out of the results.
        # Over-fetch, keep the newest row per hash, and look up any hash still missing on its own.
        found: dict[str, dict[str, Any]] = {}
        for i in range(0, len(hashes), 20):
            chunk = hashes[i:i + 20]
            where = "~or".join(cond("hash", "eq", h) for h in chunk)
            for r in await self._get("phishing", where, size=100, fields=RECORD_FIELDS):
                found.setdefault(r.get("hash"), r)
            for h in chunk:
                if h not in found:
                    rows = await self._get("phishing", cond("hash", "eq", h), size=1, fields=RECORD_FIELDS)
                    if rows:
                        found[h] = rows[0]
        return [found[h] for h in hashes if h in found]

    # --- phishing_details ----------------------------------------------
    async def details(self, url_hash: str) -> dict[str, Any] | None:
        rows = await self._get("phishing_details", cond("hash", "eq", url_hash), size=1,
                               sort="-date", fields=DETAILS_FIELDS)
        return rows[0] if rows else None

    async def details_hashes(self, where: str, size: int = 10, page: int = 1) -> list[str]:
        rows = await self._get("phishing_details", where, size=size, page=page, sort="-date", fields=["hash"])
        return [r["hash"] for r in rows if r.get("hash")]

    # --- phishing_requests ---------------------------------------------
    async def page_requests(self, url_hash: str, size: int = 100) -> list[dict[str, Any]]:
        return await self._get("phishing_requests", cond("url_hash", "eq", url_hash), size=size,
                               sort="-id", fields=REQUEST_FIELDS)

    async def requests_hashes(self, where: str, size: int = 10, page: int = 1) -> tuple[list[str], bool]:
        """Pages (url_hash) whose requests match. Returns (hashes, more_rows_available).
        A page can make many requests to the same host, so extra rows are fetched and deduped."""
        want = min(size * 5, 100)
        rows = await self._get("phishing_requests", where, size=want, page=page,
                               sort="-id", fields=["url_hash"])
        hashes = list(dict.fromkeys(r["url_hash"] for r in rows if r.get("url_hash")))[:size]
        return hashes, len(rows) >= want
