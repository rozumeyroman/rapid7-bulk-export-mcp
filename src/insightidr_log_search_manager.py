"""
InsightIDR Log Search Manager

Business logic for querying log data, managing saved queries, and listing
logs/logsets, built on top of the REST transport in insightidr_client.py.

Separate API family from Investigations/Comments: /log_search path prefix,
no Accept-version header, and query endpoints are async/pollable (an LEQL
query can return 202 with a polling link instead of immediate results).

See rapid7-insightidr-skill/references/log-search-api.md for the full API
reference (no official OpenAPI spec exists for this API).

Author: rozumeyroman@gmail.com
"""

import time
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

import requests

from .insightidr_client import send_idr_request

_LOG_SEARCH_BASE = "/log_search"

_DEFAULT_MAX_WAIT_SECONDS = 30.0
_DEFAULT_POLL_INTERVAL_SECONDS = 1.0
DEFAULT_PER_PAGE = 50
MAX_PER_PAGE = 500  # API maximum
# 400 errorCode for paging params on a groupby/calculate query (live, 2026-12-23):
# "Pagination is not supported with statistic queries".
_STATISTIC_PAGINATION_ERROR = "101009"


def _send_paged(config: Dict[str, str], method: str, path: str, params: Dict[str, Any], **kwargs: Any) -> Dict:
    """Send a search with paging params, resending without them if the query turns out to be statistical."""
    try:
        return send_idr_request(method, config["idr_base"], path, config["api_key"], params=params, **kwargs)
    except requests.HTTPError as e:
        if e.response is None or _STATISTIC_PAGINATION_ERROR not in (e.response.text or ""):
            raise
        unpaged = {k: v for k, v in params.items() if k not in ("per_page", "sequence_number")}
        return send_idr_request(method, config["idr_base"], path, config["api_key"], params=unpaged, **kwargs)


def _build_during(time_range: Optional[str], from_ms: Optional[int], to_ms: Optional[int]) -> Dict[str, Any]:
    if time_range:
        return {"time_range": time_range}
    return {"from": from_ms, "to": to_ms}


def _poll_until_ready(
    config: Dict[str, str],
    initial_result: Dict[str, Any],
    max_wait_seconds: float,
    poll_interval_seconds: float,
) -> Dict[str, Any]:
    """Follow a query's self-link until it returns a final result or max_wait_seconds elapses.

    A pending (202) response already contains an "events" key — an empty
    list, not an absent key — so completion is signaled by the "links"
    self-href disappearing, not by "events" being present. Pending
    responses carry no events (live, 2026-12-23); the final one holds the
    whole page. More pages are announced by a "Next" link: see next_page().
    """
    result = initial_result
    elapsed = 0.0
    while elapsed < max_wait_seconds:
        poll_url = _link(result, "self")
        if not poll_url:
            break
        time.sleep(poll_interval_seconds)
        elapsed += poll_interval_seconds
        # poll_url is already a full absolute URL — pass it as `path` with
        # an empty base_url rather than re-deriving idr_base + a relative path.
        result = send_idr_request("GET", "", poll_url, config["api_key"])
    return result


def _link(result: Dict[str, Any], rel: str) -> Optional[str]:
    return next((x["href"] for x in result.get("links", []) if x.get("rel", "").lower() == rel), None)


def next_page(result: Dict[str, Any]) -> Optional[Dict[str, int]]:
    """The window and sequence_number that continue an event search, or None on the last page.

    Read from the "Next" link. Re-running the same query with this window and
    sequence_number returns the next page with the filter intact (verified
    live), so callers never need to follow a URL from the response.
    """
    href = _link(result, "next")
    if not href:
        return None
    qs = parse_qs(urlparse(href).query)
    try:
        return {k: int(qs[k][0]) for k in ("from", "to", "sequence_number")}
    except (KeyError, ValueError):
        return None


def list_logs(config: Dict[str, str]) -> Dict[str, Any]:
    """List all logs configured for this account."""
    return send_idr_request("GET", config["idr_base"], f"{_LOG_SEARCH_BASE}/management/logs", config["api_key"])


def list_logsets(config: Dict[str, str]) -> Dict[str, Any]:
    """List all logsets (named groupings of logs) configured for this account."""
    return send_idr_request("GET", config["idr_base"], f"{_LOG_SEARCH_BASE}/management/logsets", config["api_key"])


def query_logs(
    config: Dict[str, str],
    log_ids: List[str],
    statement: str,
    time_range: Optional[str] = None,
    from_ms: Optional[int] = None,
    to_ms: Optional[int] = None,
    per_page: int = DEFAULT_PER_PAGE,
    most_recent_first: bool = True,
    sequence_number: Optional[int] = None,
    max_wait_seconds: float = _DEFAULT_MAX_WAIT_SECONDS,
    poll_interval_seconds: float = _DEFAULT_POLL_INTERVAL_SECONDS,
) -> Dict[str, Any]:
    """Run a LEQL query against one or more logs: one page of events, or the statistics.

    Args:
        config: Config dict from load_config() (needs api_key, idr_base).
        log_ids: One or more log IDs to query (from list_logs).
        statement: A LEQL statement, e.g. "where(user)" or
            "where(result=FAILED) groupby(source_ip) calculate(count)".
        time_range: A relative window like "Last 1 Day", "Today", "Last 7
            Days". Takes precedence over from_ms/to_ms if given.
        from_ms: Start of an explicit time window, Unix ms. Used only if
            time_range is not given.
        to_ms: End of an explicit time window, Unix ms.
        per_page: Events per page, 1 to MAX_PER_PAGE. Ignored by the API for
            groupby/calculate statements.
        most_recent_first: Newest events first (the API default is oldest).
        sequence_number: From next_page(), with its from/to, to get the next page.
        max_wait_seconds: How long to keep polling before giving up.
        poll_interval_seconds: Delay between polls.

    Returns:
        The final API response: "events" for a plain search, "statistics"
        for groupby/calculate. Still pending if max_wait_seconds ran out
        (the "links" self-href is still there).
    """
    body = {
        "logs": log_ids,
        "leql": {"statement": statement, "during": _build_during(time_range, from_ms, to_ms)},
    }
    params: Dict[str, Any] = {"per_page": max(1, min(per_page, MAX_PER_PAGE))}
    if most_recent_first:
        params["most_recent_first"] = "true"
    if sequence_number is not None:
        params["sequence_number"] = sequence_number
    initial = _send_paged(config, "POST", f"{_LOG_SEARCH_BASE}/query/logs", params, json_body=body)
    return _poll_until_ready(config, initial, max_wait_seconds, poll_interval_seconds)


def list_saved_queries(config: Dict[str, str]) -> Dict[str, Any]:
    """List all saved queries for this account."""
    return send_idr_request("GET", config["idr_base"], f"{_LOG_SEARCH_BASE}/query/saved_queries", config["api_key"])


def create_saved_query(
    config: Dict[str, str],
    name: str,
    log_ids: List[str],
    statement: str,
    time_range: Optional[str] = None,
    from_ms: Optional[int] = None,
    to_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """Create a saved query.

    The request body must be wrapped in a top-level "saved_query" key.
    """
    body = {
        "saved_query": {
            "name": name,
            "logs": log_ids,
            "leql": {"statement": statement, "during": _build_during(time_range, from_ms, to_ms)},
        }
    }
    return send_idr_request(
        "POST", config["idr_base"], f"{_LOG_SEARCH_BASE}/query/saved_queries", config["api_key"], json_body=body
    )


def delete_saved_query(config: Dict[str, str], saved_query_id: str) -> Dict[str, Any]:
    """Delete a saved query by ID. Returns an empty dict on success (API returns 204)."""
    return send_idr_request(
        "DELETE",
        config["idr_base"],
        f"{_LOG_SEARCH_BASE}/query/saved_queries/{saved_query_id}",
        config["api_key"],
    )


def run_saved_query(
    config: Dict[str, str],
    saved_query_id: str,
    per_page: int = DEFAULT_PER_PAGE,
    max_wait_seconds: float = _DEFAULT_MAX_WAIT_SECONDS,
    poll_interval_seconds: float = _DEFAULT_POLL_INTERVAL_SECONDS,
) -> Dict[str, Any]:
    """Run a previously saved query: one page of events, or the statistics.

    Note the path is /query/saved_query/{id} (singular) — a different,
    real path from /query/saved_queries (plural, used for list/create).
    """
    initial = _send_paged(
        config,
        "GET",
        f"{_LOG_SEARCH_BASE}/query/saved_query/{saved_query_id}",
        {"per_page": max(1, min(per_page, MAX_PER_PAGE))},
    )
    return _poll_until_ready(config, initial, max_wait_seconds, poll_interval_seconds)
