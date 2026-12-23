"""
Tests for the Log Search MCP tools: statistics rendering, compact event
pages with a next-page call, list_logs filtering and inspect_log.

Response shapes mirror the live API (2026-12-23).
"""

import pytest

from src import mcp_server

CONFIG = {"api_key": "k", "idr_base": "https://eu.api.insight.rapid7.com"}
NEXT = "https://eu.api.insight.rapid7.com/log_search/query/logs/l1?from=10&to=20&per_page=2&sequence_number=99"


class _Recorder:
    def __init__(self, response):
        self.response, self.calls = response, []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.response


@pytest.fixture(autouse=True)
def _config(monkeypatch):
    monkeypatch.setattr(mcp_server, "load_config", lambda: CONFIG)


def _query(monkeypatch, response, **kwargs):
    rec = _Recorder(response)
    monkeypatch.setattr(mcp_server, "idr_query_logs", rec)
    return mcp_server.query_logs(**{"log_ids": "l1", "statement": "", **kwargs}), rec


class TestQueryLogsStatistics:
    def test_groupby_groups_are_shown(self, monkeypatch):
        stats = {
            "from": 0,
            "to": 86400000,
            "granularity": 8640000,
            "groups": [{"10.0.0.1": {"count": 120.0}}, {"10.0.0.2": {"count": 7.0}}],
            "groups_timeseries": [],
            "stats": {},
            "timeseries": {},
        }
        out, _ = _query(monkeypatch, {"statistics": stats}, statement="groupby(ip) calculate(count)")
        assert "Groups (2):" in out
        assert "10.0.0.1: count=120\n" in out and "10.0.0.2: count=7" in out
        # Large counts stay exact, not 2.4e+06.
        big = {**stats, "groups": [{"log": {"count": 2433156.0, "average": 1.23456}}]}
        out, _ = _query(monkeypatch, {"statistics": big})
        assert "log: count=2433156, average=1.235" in out
        assert "no matching events" not in out

    def test_timeslice_total_and_buckets(self, monkeypatch):
        stats = {
            "from": 0,
            "to": 43200000,
            "granularity": 21600000,
            "groups": [],
            "stats": {"global_timeseries": {"count": 30.0}},
            "timeseries": {"global_timeseries": [{"count": 10.0}, {"count": 20.0}]},
        }
        out, _ = _query(monkeypatch, {"statistics": stats}, statement="calculate(count) timeslice(6h)")
        assert "Total: count=30" in out
        assert "By time (2 buckets of 21600 s):" in out
        assert "1970-01-01T06:00:00Z  count=20" in out

    def test_empty_statistics(self, monkeypatch):
        out, _ = _query(monkeypatch, {"statistics": {"groups": [], "stats": {}, "timeseries": {}}})
        assert "(no matching events)" in out


class TestQueryLogsEvents:
    def test_compact_lines_and_next_page_call(self, monkeypatch):
        events = [
            {"timestamp": 0, "log_id": "l1", "message": '{"user": "ana", "result": "FAILED"}'},
            {"timestamp": 1000, "log_id": "l1", "message": "plain text line"},
        ]
        out, rec = _query(
            monkeypatch,
            {"events": events, "links": [{"rel": "Next", "href": NEXT}]},
            statement='where(result="FAILED")',
            per_page=2,
        )
        assert out.startswith("2 event(s):")
        assert '1970-01-01T00:00:00Z [l1] {"user":"ana","result":"FAILED"}' in out
        assert "1970-01-01T00:00:01Z [l1] plain text line" in out
        assert 'statement="where(result=\\"FAILED\\")"' in out
        assert "from_ms=10, to_ms=20, sequence_number=99)" in out
        assert rec.calls[0][1]["per_page"] == 2

    def test_explicit_window_and_sequence_number_passed(self, monkeypatch):
        _, rec = _query(monkeypatch, {"events": []}, from_ms=10, to_ms=20, sequence_number=99)
        kwargs = rec.calls[0][1]
        assert (kwargs["from_ms"], kwargs["to_ms"], kwargs["sequence_number"]) == (10, 20, 99)
        assert "time_range" not in kwargs

    def test_last_page_has_no_next_call(self, monkeypatch):
        out, _ = _query(monkeypatch, {"events": []})
        assert "More events" not in out and "(no matching events)" in out

    def test_still_pending(self, monkeypatch):
        out, _ = _query(monkeypatch, {"events": [], "links": [{"rel": "Self", "href": "x"}]})
        assert out.startswith("⏳")


LOGS = {
    "logs": [
        {
            "id": "l1",
            "name": "Firewall Activity",
            "event_type": "FIREWALL",
            "source_type": "token",
            "retention_period": "default",
            "logsets_info": [{"name": "Network"}],
            "event_sources": [{"product": {"display_name": "FortiGate"}}],
        },
        {"id": "l2", "name": "DNS Query", "event_type": "DNS", "logsets_info": [], "event_sources": []},
    ]
}


class TestListLogs:
    def test_shows_type_logsets_products(self, monkeypatch):
        monkeypatch.setattr(mcp_server, "idr_list_logs", _Recorder(LOGS))
        out = mcp_server.list_logs()
        assert "Found 2 log(s)" in out
        assert "type: FIREWALL" in out and "logsets: Network" in out and "products: FortiGate" in out

    @pytest.mark.parametrize("kwargs", [{"name_contains": "forti"}, {"event_type": "firewall"}])
    def test_filters(self, monkeypatch, kwargs):
        monkeypatch.setattr(mcp_server, "idr_list_logs", _Recorder(LOGS))
        out = mcp_server.list_logs(**kwargs)
        assert "Found 1 log(s)" in out and "Firewall Activity" in out and "DNS Query" not in out

    def test_no_match(self, monkeypatch):
        monkeypatch.setattr(mcp_server, "idr_list_logs", _Recorder(LOGS))
        assert mcp_server.list_logs(name_contains="nothing") == "No logs match the filter (of 2 logs)."


def test_inspect_log_fetches_ten_recent_events(monkeypatch):
    rec = _Recorder({"events": [{"timestamp": 0, "log_id": "l1", "message": "x"}]})
    monkeypatch.setattr(mcp_server, "idr_query_logs", rec)
    out = mcp_server.inspect_log(" l1 ")
    args, kwargs = rec.calls[0]
    assert args[1:] == (["l1"], "")
    assert kwargs == {"time_range": "Last 1 Day", "per_page": 10}
    assert out.startswith("1 event(s):")
