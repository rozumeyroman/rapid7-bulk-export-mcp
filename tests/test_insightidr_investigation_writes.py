"""
Tests for the Investigations v2 write endpoints added after close/assign:
status, priority, disposition, update (PATCH), create, and AI SOC clusters.

Manager tests check the HTTP call (method, path, body, preview header);
tool tests check the preview-then-confirm flow and input validation.
"""

import json

import pytest
import requests
import responses

from src import mcp_server
from src.insightidr_manager import (
    change_investigation_aisoc_clusters,
    create_investigation,
    set_investigation_disposition,
    set_investigation_priority,
    set_investigation_status,
    update_investigation,
)

CONFIG = {"api_key": "test-api-key", "idr_base": "https://eu.api.insight.rapid7.com"}
BASE = f"{CONFIG['idr_base']}/idr/v2/investigations"
RRN = "rrn:investigation:eu:org:investigation:ABC"

INVESTIGATION = {
    "rrn": RRN,
    "title": "Suspicious Authentication",
    "priority": "HIGH",
    "status": "OPEN",
    "disposition": "UNKNOWN",
    "assignee": {"name": "Ana", "email": "ana@example.com"},
}


def _last():
    call = responses.calls[-1]
    body = json.loads(call.request.body) if call.request.body else None
    return call.request, body


# --------------------------------------------------------------------------- manager


class TestManagerSetters:
    @pytest.mark.parametrize("status", ["OPEN", "INVESTIGATING", "WAITING"])
    @responses.activate
    def test_status(self, status):
        responses.add(responses.PUT, f"{BASE}/inv-1/status/{status}", json={"status": status})
        assert set_investigation_status(CONFIG, "inv-1", status)["status"] == status
        request, body = _last()
        assert body is None
        assert request.headers["Accept-version"] == "investigations-preview"

    def test_status_closed_refused(self):
        with pytest.raises(ValueError, match="Invalid status"):
            set_investigation_status(CONFIG, "inv-1", "CLOSED")

    @responses.activate
    def test_priority(self):
        responses.add(responses.PUT, f"{BASE}/inv-1/priority/CRITICAL", json={"priority": "CRITICAL"})
        set_investigation_priority(CONFIG, "inv-1", "CRITICAL")
        assert responses.calls[0].request.headers["Accept-version"] == "investigations-preview"

    def test_priority_invalid(self):
        with pytest.raises(ValueError, match="Invalid priority"):
            set_investigation_priority(CONFIG, "inv-1", "URGENT")

    @responses.activate
    def test_disposition(self):
        responses.add(responses.PUT, f"{BASE}/inv-1/disposition/MALICIOUS", json={"disposition": "MALICIOUS"})
        set_investigation_disposition(CONFIG, "inv-1", "MALICIOUS")
        assert "/status/" not in responses.calls[0].request.url

    def test_disposition_undecided_refused(self):
        with pytest.raises(ValueError, match="Invalid disposition"):
            set_investigation_disposition(CONFIG, "inv-1", "UNKNOWN")


class TestManagerUpdate:
    @responses.activate
    def test_patch_sends_only_given_fields(self):
        responses.add(responses.PATCH, f"{BASE}/inv-1", json=INVESTIGATION)
        update_investigation(CONFIG, "inv-1", title="New", priority="LOW", assignee_email="bob@example.com")
        request, body = _last()
        assert body == {"title": "New", "priority": "LOW", "assignee": {"email": "bob@example.com"}}
        assert request.headers["Accept-version"] == "investigations-preview"

    def test_nothing_to_update(self):
        with pytest.raises(ValueError, match="Nothing to update"):
            update_investigation(CONFIG, "inv-1")

    def test_waiting_not_patchable(self):
        with pytest.raises(ValueError, match="Invalid status"):
            update_investigation(CONFIG, "inv-1", status="WAITING")

    def test_closing_needs_disposition(self):
        with pytest.raises(ValueError, match="requires a disposition"):
            update_investigation(CONFIG, "inv-1", status="CLOSED")


class TestManagerCreate:
    @responses.activate
    def test_plain_create(self):
        responses.add(responses.POST, BASE, json=INVESTIGATION)
        create_investigation(CONFIG, "Hunt finding", priority="MEDIUM")
        _, body = _last()
        assert body == {"title": "Hunt finding", "priority": "MEDIUM"}

    @responses.activate
    def test_with_clusters_uses_aisoc_endpoint(self):
        responses.add(responses.POST, f"{BASE}/aisoc-clusters", json=INVESTIGATION)
        create_investigation(CONFIG, "Hunt finding", alert_cluster_rrns=["c1", "c2"])
        _, body = _last()
        assert body == {"title": "Hunt finding", "alert_cluster_rrns": ["c1", "c2"]}

    def test_empty_title(self):
        with pytest.raises(ValueError, match="Title cannot be empty"):
            create_investigation(CONFIG, "  ")


class TestManagerClusters:
    @pytest.mark.parametrize("action,method", [("add", responses.POST), ("remove", responses.DELETE)])
    @responses.activate
    def test_add_remove_send_bare_list(self, action, method):
        responses.add(method, f"{BASE}/{RRN}/aisoc-clusters", status=204)
        assert change_investigation_aisoc_clusters(CONFIG, RRN, ["c1"], action) == {}
        _, body = _last()
        assert body == ["c1"]

    def test_bad_action(self):
        with pytest.raises(ValueError, match="Invalid action"):
            change_investigation_aisoc_clusters(CONFIG, RRN, ["c1"], "replace")

    def test_no_clusters(self):
        with pytest.raises(ValueError, match="at least one"):
            change_investigation_aisoc_clusters(CONFIG, RRN, [], "add")


# --------------------------------------------------------------------------- tools


class _Recorder:
    def __init__(self, response=None, exc=None):
        self.response, self.exc, self.calls = response, exc, []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.exc:
            raise self.exc
        return self.response


@pytest.fixture(autouse=True)
def _config(monkeypatch):
    monkeypatch.setattr(mcp_server, "load_config", lambda: CONFIG)
    monkeypatch.setattr(mcp_server, "idr_get_investigation", _Recorder(INVESTIGATION))


class TestSetterTools:
    def test_status_preview_makes_no_change(self, monkeypatch):
        setter = _Recorder({})
        monkeypatch.setattr(mcp_server, "idr_set_investigation_status", setter)
        out = mcp_server.set_investigation_status("inv-1", " investigating ")
        assert out.startswith("⚠️")
        assert "from OPEN to INVESTIGATING" in out
        assert 'status="INVESTIGATING", confirm=True' in out
        assert setter.calls == []

    def test_status_confirm_applies(self, monkeypatch):
        setter = _Recorder({**INVESTIGATION, "status": "WAITING"})
        monkeypatch.setattr(mcp_server, "idr_set_investigation_status", setter)
        out = mcp_server.set_investigation_status("inv-1", "waiting", confirm=True)
        assert out.startswith("✓ Investigation status set to WAITING")
        assert setter.calls[0][0][1:] == ("inv-1", "WAITING")

    def test_status_closed_redirects_to_close_tool(self):
        assert "close_investigation" in mcp_server.set_investigation_status("inv-1", "closed", confirm=True)

    def test_same_value_is_noop(self, monkeypatch):
        setter = _Recorder({})
        monkeypatch.setattr(mcp_server, "idr_set_investigation_priority", setter)
        out = mcp_server.set_investigation_priority("inv-1", "high", confirm=True)
        assert out.startswith("ℹ️")
        assert setter.calls == []

    def test_invalid_priority_rejected_before_api(self):
        assert mcp_server.set_investigation_priority("inv-1", "urgent").startswith("✗ Invalid priority")

    def test_disposition_confirm(self, monkeypatch):
        setter = _Recorder({**INVESTIGATION, "disposition": "BENIGN"})
        monkeypatch.setattr(mcp_server, "idr_set_investigation_disposition", setter)
        out = mcp_server.set_investigation_disposition("inv-1", "benign", confirm=True)
        assert "disposition set to BENIGN" in out

    def test_api_error_reported(self, monkeypatch):
        monkeypatch.setattr(mcp_server, "idr_set_investigation_priority", _Recorder(exc=RuntimeError("boom")))
        out = mcp_server.set_investigation_priority("inv-1", "LOW", confirm=True)
        assert out == "✗ Error setting investigation priority: boom"


class TestUpdateTool:
    def test_preview_lists_new_values_and_rerun_call(self, monkeypatch):
        updater = _Recorder({})
        monkeypatch.setattr(mcp_server, "idr_update_investigation", updater)
        out = mcp_server.update_investigation("inv-1", title="Renamed", priority="low")
        assert "title: Renamed" in out and "priority: LOW" in out
        assert 'title="Renamed", priority="LOW", confirm=True' in out
        assert updater.calls == []

    def test_preview_warns_on_close(self):
        out = mcp_server.update_investigation("inv-1", status="closed", disposition="benign")
        assert "This CLOSES the investigation" in out

    def test_confirm_passes_normalized_fields(self, monkeypatch):
        updater = _Recorder(INVESTIGATION)
        monkeypatch.setattr(mcp_server, "idr_update_investigation", updater)
        mcp_server.update_investigation("inv-1", status="investigating", assignee_email="bob@example.com", confirm=True)
        _, kwargs = updater.calls[0]
        assert kwargs["status"] == "INVESTIGATING"
        assert kwargs["assignee_email"] == "bob@example.com"
        assert kwargs["title"] is None

    def test_nothing_given(self):
        assert mcp_server.update_investigation("inv-1", title=" ").startswith("✗ Nothing to update")

    def test_waiting_rejected(self):
        out = mcp_server.update_investigation("inv-1", status="waiting")
        assert out.startswith("✗ Invalid status")


class TestCreateTool:
    def test_preview_creates_nothing(self, monkeypatch):
        creator = _Recorder(INVESTIGATION)
        monkeypatch.setattr(mcp_server, "idr_create_investigation", creator)
        out = mcp_server.create_investigation("Hunt finding", priority="high", alert_cluster_rrns=["c1", " "])
        assert "CREATE a new investigation" in out
        assert "alert_cluster_rrns: c1" in out
        assert creator.calls == []

    def test_confirm_creates(self, monkeypatch):
        creator = _Recorder(INVESTIGATION)
        monkeypatch.setattr(mcp_server, "idr_create_investigation", creator)
        out = mcp_server.create_investigation("Hunt finding", priority="high", confirm=True)
        assert out.startswith("✓ Investigation created.")
        args, kwargs = creator.calls[0]
        assert args[1] == "Hunt finding"
        assert kwargs["priority"] == "HIGH"
        assert kwargs["alert_cluster_rrns"] is None

    def test_clusters_all_linked_unwraps_investigation(self, monkeypatch):
        monkeypatch.setattr(mcp_server, "idr_create_investigation", _Recorder({"investigation": INVESTIGATION}))
        out = mcp_server.create_investigation("Hunt", alert_cluster_rrns=["c1"], confirm=True)
        assert out.startswith("✓ Investigation created with 1 cluster(s) linked.")
        assert "Suspicious Authentication" in out

    def test_clusters_partial_207_reports_skipped(self, monkeypatch):
        response = {"investigation": INVESTIGATION, "metadata": {"c2": "rrn:other-investigation"}}
        monkeypatch.setattr(mcp_server, "idr_create_investigation", _Recorder(response))
        out = mcp_server.create_investigation("Hunt", alert_cluster_rrns=["c1", "c2"], confirm=True)
        assert out.startswith("⚠️ Investigation created, but some clusters were NOT linked")
        assert "rrn:other-investigation" in out and "Suspicious Authentication" in out

    def test_forbidden_mentions_user_key(self, monkeypatch):
        response = requests.Response()
        response.status_code = 403
        error = requests.HTTPError("403 Forbidden", response=response)
        monkeypatch.setattr(mcp_server, "idr_create_investigation", _Recorder(exc=error))
        out = mcp_server.create_investigation("Hunt finding", confirm=True)
        assert "user API key" in out

    def test_empty_title(self):
        assert mcp_server.create_investigation(" ", confirm=True) == "✗ Title cannot be empty."


class TestClusterTool:
    def test_preview(self, monkeypatch):
        changer = _Recorder({})
        monkeypatch.setattr(mcp_server, "idr_change_investigation_aisoc_clusters", changer)
        out = mcp_server.change_investigation_aisoc_clusters(RRN, ["c1", "c2"], "Add")
        assert "LINK to" in out and "2 AI SOC" in out
        assert changer.calls == []

    def test_confirm_success(self, monkeypatch):
        changer = _Recorder({})
        monkeypatch.setattr(mcp_server, "idr_change_investigation_aisoc_clusters", changer)
        out = mcp_server.change_investigation_aisoc_clusters(RRN, ["c1"], "remove", confirm=True)
        assert out.startswith("✓ 1 cluster(s) unlinked")
        assert changer.calls[0][0][1:] == (RRN, ["c1"], "remove")

    def test_partial_207(self, monkeypatch):
        monkeypatch.setattr(
            mcp_server, "idr_change_investigation_aisoc_clusters", _Recorder({"alert_cluster_rrns": ["c2"]})
        )
        out = mcp_server.change_investigation_aisoc_clusters(RRN, ["c1", "c2"], "add", confirm=True)
        assert out.startswith("⚠️ Partly done")

    def test_bad_action(self):
        assert mcp_server.change_investigation_aisoc_clusters(RRN, ["c1"], "move").startswith("✗ Invalid action")
