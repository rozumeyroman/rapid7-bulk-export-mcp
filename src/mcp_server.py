#!/usr/bin/env python3
"""
FastMCP Server for Rapid7 Vulnerability Data

This server exposes vulnerability data through the Model Context Protocol,
allowing AI assistants to query and analyze the data.
"""

import datetime as _dt
import fnmatch
import glob
import json
import logging
import os
import platform
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Optional

import duckdb as _duckdb
from fastmcp import FastMCP
from fastmcp.server.auth import restrict_tag
from mcp.types import ToolAnnotations

from . import kev_catalogue, orchestrator, orgs_cli, risk_score, setup_launcher
from .artifact_store import download_artifact, storage_configured
from .auth import ENV_AUDIENCE, ENV_ISSUER, ENV_JWKS_URI, build_auth
from .config import (
    key_configured,
    load_config,
    load_org_configs,
    load_org_labels,
    orgs_file_path,
    redact_secret,
)
from .dashboard_queries import CARDS, run_card
from .dashboard_report import render_report
from .download import download_all_files
from .duckdb_loader import VulnerabilityDatabase, utc_now
from .export_manager import (
    build_remediation_date_chunks,
    create_asset_software_export,
    create_policy_export,
    create_remediation_export,
    create_vulnerability_export,
    get_export_status,
    poll_until_complete,
)
from .export_tracker import ExportTracker
from .graphql_client import RegionUnavailableError
from .insightidr_context_manager import (
    ENTITY_TYPES as IDR_ENTITY_TYPES,
)
from .insightidr_context_manager import (
    HEALTH_RESOURCE_TYPES as IDR_HEALTH_RESOURCE_TYPES,
)
from .insightidr_context_manager import (
    get_entity as idr_get_entity,
)
from .insightidr_context_manager import (
    get_health_metrics as idr_get_health_metrics,
)
from .insightidr_context_manager import (
    search_entities as idr_search_entities,
)
from .insightidr_log_search_manager import (
    create_saved_query as idr_create_saved_query,
)
from .insightidr_log_search_manager import (
    delete_saved_query as idr_delete_saved_query,
)
from .insightidr_log_search_manager import (
    list_logs as idr_list_logs,
)
from .insightidr_log_search_manager import (
    list_logsets as idr_list_logsets,
)
from .insightidr_log_search_manager import (
    list_saved_queries as idr_list_saved_queries,
)
from .insightidr_log_search_manager import (
    next_page as idr_log_next_page,
)
from .insightidr_log_search_manager import (
    query_logs as idr_query_logs,
)
from .insightidr_log_search_manager import (
    run_saved_query as idr_run_saved_query,
)
from .insightidr_manager import (
    PATCHABLE_STATUSES,
    SETTABLE_STATUSES,
    VALID_DISPOSITIONS,
    VALID_PRIORITIES,
    investigation_fields,
)
from .insightidr_manager import (
    assign_investigation as idr_assign_investigation,
)
from .insightidr_manager import (
    change_investigation_aisoc_clusters as idr_change_investigation_aisoc_clusters,
)
from .insightidr_manager import (
    close_investigation as idr_close_investigation,
)
from .insightidr_manager import (
    create_comment as idr_create_comment,
)
from .insightidr_manager import (
    create_investigation as idr_create_investigation,
)
from .insightidr_manager import (
    get_alert_evidence as idr_get_alert_evidence,
)
from .insightidr_manager import (
    get_investigation as idr_get_investigation,
)
from .insightidr_manager import (
    list_comments as idr_list_comments,
)
from .insightidr_manager import (
    list_investigation_alerts as idr_list_investigation_alerts,
)
from .insightidr_manager import (
    list_investigation_product_alerts as idr_list_investigation_product_alerts,
)
from .insightidr_manager import (
    list_investigations as idr_list_investigations,
)
from .insightidr_manager import (
    list_known_assignees as idr_list_known_assignees,
)
from .insightidr_manager import (
    search_investigations as idr_search_investigations,
)
from .insightidr_manager import (
    set_investigation_disposition as idr_set_investigation_disposition,
)
from .insightidr_manager import (
    set_investigation_priority as idr_set_investigation_priority,
)
from .insightidr_manager import (
    set_investigation_status as idr_set_investigation_status,
)
from .insightidr_manager import (
    update_investigation as idr_update_investigation,
)
from .risk_score_coverage import (
    VULNERABILITIES_TABLE,
    build_risk_score_coverage,
    empty_export_lines,
    risk_score_lines,
)

# The remediation retry path lives in the orchestrator now; re-export the
# exception here because the tool tests raise it as mcp_server.ExportInProgressError.
ExportInProgressError = orchestrator.ExportInProgressError

# Initialize FastMCP server.
#
# Inbound auth is built from the environment at startup: a JWTVerifier (or a
# MultiAuth of several) when configured, or None when not. None means the HTTP
# transport will refuse to start (see main); stdio stays unauthenticated by
# design because the client owns the process. A misconfiguration — a JWKS URI
# without an issuer or audience — raises here, failing fast before any request.
_auth = build_auth()
mcp = FastMCP("rapid7-bulk-export", auth=_auth)

# Global database instance
db: Optional[VulnerabilityDatabase] = None

# Data directory — resolved once at startup, used for all database paths.
# Precedence: explicit DATA_DIR wins (existing installs unaffected), then the
# plugin host's PLUGIN_DATA (Agent Plugins spec: per-install, writable, survives
# updates), then ~/.rapid7_mcp so relative-path writes never hit a read-only CWD.
_DATA_DIR: Path = (
    Path(os.environ.get("DATA_DIR") or os.environ.get("PLUGIN_DATA") or "~/.rapid7_mcp").expanduser().resolve()
)

VALID_EXPORT_TYPES = ("vulnerability", "policy", "remediation", "asset_software")

MULTI_ORG_EXPORT_TYPES = orchestrator.MULTI_ORG_EXPORT_TYPES

# How many org downloads may run at once during a fan-out. download_all_files buffers
# each export's files in memory before writing them, so an uncapped fan-out of twenty
# large exports can exhaust the host's RAM (DUCKDB_MEMORY_LIMIT caps DuckDB's buffer
# pool, not the interpreter). Loads serialize on _db_lock anyway, so a small cap costs
# little: the platform-side exports still ran in parallel.
_MAX_CONCURRENT_ORG_LOADS = 3

# Longest a single check call will wait for outstanding work. MCP clients such as Claude
# Desktop hard-cancel a tool call at roughly four minutes (see the note below), so this
# stays well inside that while still saving the operator a dozen manual polls.
MAX_CHECK_WAIT_SECONDS = 180
_CHECK_POLL_INTERVAL_SECONDS = 10.0

# Read/write authorization split.
#
# The mutating tools trigger expensive, multi-window platform exports or purge
# the local database; the read tools only query it. Published to a broad Teams /
# M365 Copilot audience with no per-user data filtering, the one control that must
# hold is keeping casual callers off the write tools. Tag them and require a scope
# the everyday chat token does not carry, so the split is one declarative rule
# rather than a bespoke check per tool. Read tools carry no tag and stay open to
# any authenticated caller. The scope name is a deploy-time contract with the IdP,
# so it is configurable; the default matches the docs and templates.
WRITE_TOOL_TAG = "write"
WRITE_SCOPE = os.environ.get("MCP_AUTH_WRITE_SCOPE", "rapid7.write").strip() or "rapid7.write"

# One shared check reused across the write tools so the tag and scope are declared
# in a single place. On the stdio transport FastMCP skips component auth entirely
# (the client owns the process), so this is inert there — the unauthenticated stdio
# behaviour is unchanged.
_require_write_scope = restrict_tag(WRITE_TOOL_TAG, scopes=[WRITE_SCOPE])


# Fail-closed message shared by every write tool when no Rapid7 key is present.
#
# Separation, not storage, is the control: in a hosted deployment only the
# refresh job holds the key, and the network-facing replica holds none. A write
# tool there cannot reach the Rapid7 platform, so it must say so plainly rather
# than let load_config() raise and surface an obscure API-client error to the
# model. The wording names the cause and the fix without implying the replica is
# broken.
_NO_KEY_MESSAGE = (
    "✗ This server has no Rapid7 API key configured, so write operations are "
    "unavailable here. In a hosted deployment only the scheduled refresh job "
    "holds the key; the request-handling replica intentionally holds none. Run "
    "exports and loads from the refresh job (or a local stdio instance with a "
    "key configured), and query the loaded data here."
)


# Set at startup when hosted storage is configured but no artifact has been
# published yet. That is a BOOTSTRAP condition, not a fault: only the refresh job
# publishes an artifact, so a freshly deployed environment legitimately has none.
#
# The server used to exit here. The intent was right — never answer from an
# incomplete database — but refusing to START is the wrong mechanism for it: the
# deployment could not bootstrap at all, and the caller saw a connector timeout
# instead of an explanation. Refusing to ANSWER, with a message that names the cause
# and the fix, enforces the same invariant and leaves a diagnosable replica running.
_AWAITING_FIRST_REFRESH = False

_NO_DATA_MESSAGE = (
    "✗ No Rapid7 data is loaded yet. This server serves a point-in-time copy "
    "published by the scheduled refresh job, and that job has not completed a "
    "successful run yet — so there is no dataset to query rather than an empty one. "
    "Run the refresh job (or wait for its next scheduled run), then restart this "
    "app's revision so the replica downloads the published dataset."
)


def _read_precondition() -> Optional[str]:
    """Return the no-data message when no artifact has been published, else None.

    Called at the top of each tool that reads the artifact dataset, so the read
    surface refuses uniformly and with an explanation rather than returning empty
    results that a model would report as "you have no vulnerabilities".
    """
    return _NO_DATA_MESSAGE if _AWAITING_FIRST_REFRESH else None


def _write_precondition() -> Optional[str]:
    """Return the fail-closed message when no key is configured, else None.

    Called at the top of each write tool so the whole mutating surface refuses
    uniformly on a credential-less replica, before any work or any call that
    could raise a lower-level error.

    A configured org list also counts: a multi-org setup holds one key per org and
    may have no single default key. A missing per-org key still fails loudly, in
    load_org_configs, before any export starts. An orgs file that lists no org, or
    cannot be read, holds no key at all, so it does not count.
    """
    if not key_configured() and not _configured_org_labels():
        return _NO_KEY_MESSAGE
    return None


def _configured_org_labels() -> Optional[list]:
    """Return the labels the orgs file lists, [] when none is in use, or None when it cannot be read."""
    if not orgs_file_path():
        return []
    try:
        return load_org_labels()
    except Exception:
        return None


def _unlabelled_snapshot_refusal(export_type: str) -> Optional[str]:
    """An unlabelled load is a snapshot that drops every org's rows; an unreadable orgs file fails closed."""
    if export_type not in MULTI_ORG_EXPORT_TYPES or not orgs_file_path():
        return None
    if _configured_org_labels() == []:
        return None
    return (
        f"✗ An organization list is configured, so an unlabelled {export_type} export is refused: "
        "loading it would replace every organization's rows with one unnamed snapshot.\n\n"
        "Pass org_label to name the organization (list_rapid7_orgs() shows the labels), "
        "or use start_rapid7_multi_org_export() for all of them."
    )


# ---------------------------------------------------------------------------
# Background download/load job tracking
#
# Loading a full export (potentially millions of rows) can take much longer
# than an MCP client's tool-call timeout — Claude Desktop, for example,
# hard-cancels a tool call after ~4 minutes. Running the download+load
# synchronously inside a single tool call means the client gives up and
# cancels while the server keeps working, and when the server later tries
# to respond to that already-cancelled request, some MCP client/session
# implementations raise on a duplicate response and crash the whole stdio
# server process.
#
# To avoid this, download_rapid7_export() only *starts* the work in a
# background thread and returns immediately. Progress and results are
# recorded as phase transitions on the durable ExportTracker row (not an
# in-memory dict), so state is durable and inspectable after a restart and is
# reported by the existing check_rapid7_export_status() and list_rapid7_exports()
# tools — there is no separate status tool to poll. Workers do not resume across
# a restart; interrupted work is reconciled to a retryable FAILED at startup.
# ---------------------------------------------------------------------------

# Load-phase and job-status constants and the in-progress retry timing live in
# the orchestrator, which owns the create/poll/download/load pipeline. They are
# re-exported here because these names ARE this server's public phase vocabulary
# — the status tools and tests reference them through this module.
PHASE_DOWNLOADING = orchestrator.PHASE_DOWNLOADING
PHASE_LOADING = orchestrator.PHASE_LOADING
PHASE_COMPLETE = orchestrator.PHASE_COMPLETE
PHASE_FAILED = orchestrator.PHASE_FAILED
_ACTIVE_PHASES = orchestrator._ACTIVE_PHASES

JOB_RUNNING = orchestrator.JOB_RUNNING
JOB_COMPLETE = orchestrator.JOB_COMPLETE
JOB_FAILED = orchestrator.JOB_FAILED

# Backoff between remediation create retries. Kept as a module attribute so a
# test can shrink it; the orchestrator reads it from the context we build.
_IN_PROGRESS_RETRY_SECS = orchestrator._IN_PROGRESS_RETRY_SECS

# Guards all access to the shared `db` connection (both the background
# load and the read tools below) so a query can never run concurrently
# with a table being dropped/recreated mid-load. Re-entrant so a locked
# section can safely call another helper that also acquires it.
_db_lock = threading.RLock()


def _initialize_shared_db() -> VulnerabilityDatabase:
    """Open the shared database at the default path if not already open.

    The orchestrator asks for this via its context; it mirrors
    initialize_database() but always targets the standard file so a background
    load and the read tools share one handle.
    """
    return initialize_database()


def _orchestrator_context() -> orchestrator.OrchestratorContext:
    """Build an orchestration context bound to this server's shared state.

    The platform functions and the shared database are read from THIS module's
    namespace at call time, so the tool tests' monkeypatching of
    mcp_server.load_config / get_export_status / download_all_files /
    create_remediation_export / poll_until_complete / db / _download_and_load_files
    / _IN_PROGRESS_RETRY_SECS all continue to take effect.
    """

    return orchestrator.OrchestratorContext(
        data_dir=_DATA_DIR,
        db_lock=_db_lock,
        get_db=lambda: db,
        ensure_db=_initialize_shared_db,
        load_config=lambda: load_config(),
        get_export_status=lambda config, export_id: get_export_status(config, export_id),
        download_all_files=lambda urls, api_key: download_all_files(urls, api_key),
        create_remediation_export=lambda config, start, end: create_remediation_export(config, start, end),
        poll_until_complete=lambda config, eid: poll_until_complete(config, eid),
        download_and_load=lambda *a, **kw: _download_and_load_files(*a, **kw),
        in_progress_retry_secs=_IN_PROGRESS_RETRY_SECS,
        config_for_org=lambda org_label: _config_for_org(org_label),
        refresh_kev=lambda db_path, write_lock: kev_catalogue.refresh_catalogue(db_path, write_lock=write_lock),
        fetch_risk_score=lambda config: risk_score.fetch_org_risk_score(config),
    )


def _tracker() -> ExportTracker:
    """Open a tracker handle on the standard tracking database."""
    return ExportTracker(str(_DATA_DIR / "rapid7_bulk_export_tracking.db"))


def _normalize_org_label(org_label: str) -> Optional[str]:
    """Treat an empty tool argument as 'no org', since MCP tool args are strings."""
    label = (org_label or "").strip()
    return label or None


def _config_for_org(org_label: Optional[str]) -> dict:
    """Return the API configuration for one configured org.

    Args:
        org_label: A label from RAPID7_ORGS_FILE, or None for the single-org config.

    Raises:
        ValueError: If the label is not configured. Falling back to the default
            credential here would export the wrong tenant under the right name.
    """
    if org_label is None:
        return load_config()

    configs = {config["label"]: config for config in load_org_configs()}
    if org_label not in configs:
        known = ", ".join(sorted(label for label in configs if label)) or "none configured"
        raise ValueError(f"Unknown org label '{org_label}'. Configured orgs: {known}")
    return configs[org_label]


def _latest_export_for_org(tracker: ExportTracker, export_type: str, org_label: str) -> Optional[dict]:
    """Return today's most recent tracked export for one org, whatever its status.

    get_today_export only returns COMPLETE rows, so without this a PENDING or
    in-flight export looks like no export at all and the caller starts a duplicate.

    Restricted to today on purpose. The platform keeps exports for 30 days, so an
    older row would still download, and reloading yesterday's data while reporting it
    as today's is worse than having no data at all.
    """
    today = _dt.date.today()
    for row in tracker.list_exports(limit=200, export_type=export_type):
        if row.get("org_label") != org_label:
            continue
        export_date = row.get("export_date")
        if export_date is not None and export_date != today:
            continue
        return row
    return None


def _humanize_age(loaded_at: _dt.datetime, now: _dt.datetime) -> str:
    """Render how long ago a load happened in coarse, human units."""
    seconds = max(0, int((now - loaded_at).total_seconds()))
    if seconds < 60:
        return "less than a minute ago"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} minute{'s' if minutes != 1 else ''} ago"
    hours = minutes // 60
    if hours < 24:
        return f"{hours} hour{'s' if hours != 1 else ''} ago"
    days = hours // 24
    return f"{days} day{'s' if days != 1 else ''} ago"


def _freshness_note() -> str:
    """Return a short data-age note for a successful query, or an empty string.

    Only added when serving a published artifact. There the data is a copy that
    may be hours old and the user cannot see when it was taken; a local user
    loaded the data themselves, so the note would only change output they rely on.
    Sourced from the load-metadata table INSIDE the data database, because the
    timestamps travel with the artifact rather than living in a tracker the
    serving replica never sees.

    Fail-soft by contract: any error reading the metadata yields an empty note
    and never propagates, because a freshness annotation must never turn a good
    query into a failed one. Returns "" when nothing has ever been loaded.
    """
    try:
        if db is None or not storage_configured():
            return ""
        metadata = db.get_load_metadata()
        if not metadata:
            return ""
        newest = max(metadata.values())
        return f"\n\nData last loaded {_humanize_age(newest, utc_now())}."
    except Exception:
        return ""


def initialize_database(db_path: Optional[str] = None) -> VulnerabilityDatabase:
    """Initialize the vulnerability database."""
    global db
    if db is None:
        resolved = db_path or str(_DATA_DIR / "rapid7_bulk_export.db")
        db = VulnerabilityDatabase(resolved)
    return db


@mcp.tool(
    annotations=ToolAnnotations(
        title="Load Rapid7 Parquet File",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def load_rapid7_parquet(parquet_path: str) -> str:
    """Load vulnerability data from existing Parquet file(s).

    Use this if you already have Parquet files downloaded and want to skip
    the export process. This is much faster than running a full export.

    Args:
        parquet_path: Path to a Parquet file or directory containing Parquet files

    Returns:
        Summary of loaded data including row count and statistics.
    """
    global db

    precondition = _write_precondition()
    if precondition is not None:
        return precondition

    try:
        ALLOWED_ROOT = (_DATA_DIR / "imports").resolve()

        # Resolve and validate path is within allowed root
        resolved = Path(parquet_path).resolve()
        try:
            resolved.relative_to(ALLOWED_ROOT)
        except ValueError:
            return (
                f"✗ Error: Path must be within {ALLOWED_ROOT}\n"
                f"Resolved path '{resolved}' is outside the allowed directory.\n"
                f"Please copy your Parquet files into {ALLOWED_ROOT} first."
            )

        # Check if path exists
        if not resolved.exists():
            return f"✗ Error: Path does not exist: {resolved}"

        # Get list of parquet files
        if resolved.is_file():
            parquet_files = [str(resolved)]
        else:
            parquet_files = glob.glob(str(resolved / "*.parquet"))

        if not parquet_files:
            return f"✗ Error: No Parquet files found at: {resolved}"

        if not _db_lock.acquire(blocking=False):
            return (
                "⏳ A background download/load is currently in progress. "
                "Try again shortly, or check "
                "check_rapid7_export_status(export_id=...) for progress."
            )
        try:
            # Initialize database if needed
            if db is None:
                initialize_database()

            # Detect file types by peeking at schema and build prefix map
            prefix_file_map: dict = {}
            for pf in parquet_files:
                try:
                    cols = [
                        desc[0]
                        for desc in _duckdb.execute(
                            f"SELECT * FROM read_parquet('{pf}') LIMIT 0"  # nosec B608
                        ).description
                    ]
                    if "vulnId" in cols or "checkId" in cols:
                        prefix_file_map.setdefault("asset_vulnerability", []).append(pf)
                    else:
                        prefix_file_map.setdefault("asset", []).append(pf)
                except Exception:
                    # If we can't determine type, skip the file
                    continue

            if not prefix_file_map:
                return f"✗ Error: Could not determine schema for any Parquet files at: {resolved}"

            # Load into database
            row_counts = db.load_parquet_files_by_prefix(prefix_file_map)
            row_count = sum(row_counts.values())

            # Get statistics
            stats = db.get_stats()
        finally:
            _db_lock.release()

        return (
            f"✓ Successfully loaded {row_count} rows from {len(parquet_files)} file(s).\n\n"
            f"Per-table row counts: {json.dumps(row_counts, default=str)}\n\n"
            f"Statistics:\n{json.dumps(stats, indent=2, default=str)}\n\n"
            f"You can now query the data using query_rapid7, get_rapid7_schema, or get_rapid7_stats tools."
        )

    except Exception as e:
        return redact_secret(f"✗ Error loading Parquet files: {str(e)}")


@mcp.tool(
    annotations=ToolAnnotations(
        title="Start Rapid7 Export",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def start_rapid7_export(
    export_type: str = "vulnerability",
    start_date: str = "",
    end_date: str = "",
    org_label: str = "",
) -> str:
    """Start a new Rapid7 export job (non-blocking).

    This is a fast, non-blocking call that creates an export job on the
    Rapid7 platform and returns the export ID immediately. The export
    will process in the background on Rapid7's servers (typically 3-5
    minutes).

    Use check_rapid7_export_status(export_id) to monitor progress, then
    download_rapid7_export(export_id, export_type="...") once it completes.

    If an export from today already exists, returns that export's ID
    instead of creating a duplicate.

    For remediation exports, the Rapid7 API limits each request to 31 days.
    If the date range exceeds 31 days, this tool automatically splits it
    into multiple 31-day chunks and kicks off an export for each chunk.

    Args:
        export_type: Type of export to create. One of "vulnerability",
                     "policy", or "remediation".
        start_date: Start date in YYYY-MM-DD format (only for remediation exports).
                    Defaults to 30 days ago if not specified.
        end_date: End date in YYYY-MM-DD format (only for remediation exports).
                  Defaults to today if not specified.
        org_label: Which configured organization to export, naming an entry in
                   RAPID7_ORGS_FILE. Leave empty for single-org use. Each org needs
                   its own organization API key, because the platform scopes an
                   export to the org in the calling token.

    Returns:
        The export ID and next steps.
    """
    precondition = _write_precondition()
    if precondition is not None:
        return precondition

    if export_type not in VALID_EXPORT_TYPES:
        return f"✗ Invalid export_type: '{export_type}'. Valid values are: {', '.join(VALID_EXPORT_TYPES)}"

    label = _normalize_org_label(org_label)
    if label is not None and export_type not in MULTI_ORG_EXPORT_TYPES:
        return (
            f"✗ export_type '{export_type}' cannot be exported per org yet. "
            f"Supported per org: {', '.join(MULTI_ORG_EXPORT_TYPES)}."
        )
    if label is None:
        refusal = _unlabelled_snapshot_refusal(export_type)
        if refusal is not None:
            return refusal

    try:
        config = _config_for_org(label)

        tracker = ExportTracker(str(_DATA_DIR / "rapid7_bulk_export_tracking.db"))

        # Return a cached export from today unless it's remediation (which is date-range keyed)
        today_export = tracker.get_today_export(export_type=export_type, org_label=label)
        if today_export and export_type != "remediation":
            tracker.close()
            eid = today_export["export_id"]
            org_suffix = f" for org '{label}'" if label else ""
            return (
                f"♻️ A {export_type} export from today already exists{org_suffix}.\n\n"
                f"Export ID: {eid}\n"
                f"Status: COMPLETE\n"
                f"Created: {today_export['created_at']}\n"
                f"Rows: {today_export['row_count']}\n\n"
                f"Load it with: "
                f"download_rapid7_export("
                f'export_id="{eid}", '
                f'export_type="{export_type}")'
            )

        # Create the export based on type
        if export_type == "vulnerability":
            print("Creating new vulnerability export...", file=sys.stderr)
            new_id = create_vulnerability_export(config)
            print(f"Created {export_type} export with ID: {new_id}", file=sys.stderr)
            if label:
                tracker.clear_unavailable(label, export_type)
            tracker.save_export(
                export_id=new_id,
                status="PENDING",
                parquet_urls=[],
                export_type=export_type,
                org_label=label,
            )
            tracker.close()

            created_for = f" for org '{label}'" if label else ""
            return (
                f"✓ Vulnerability export job created{created_for}.\n\n"
                f"Export ID: {new_id}\n"
                f"Status: PENDING\n\n"
                f"The export is now processing on Rapid7's servers "
                f"(typically 3-5 minutes).\n"
                f'Check progress: check_rapid7_export_status(export_id="{new_id}")\n'
                f"Once COMPLETE, load with: "
                f'download_rapid7_export(export_id="{new_id}", export_type="vulnerability")'
            )

        elif export_type == "policy":
            print("Creating new policy export...", file=sys.stderr)
            new_id = create_policy_export(config)
            print(f"Created {export_type} export with ID: {new_id}", file=sys.stderr)
            tracker.save_export(export_id=new_id, status="PENDING", parquet_urls=[], export_type=export_type)
            tracker.close()

            return (
                f"✓ Policy export job created.\n\n"
                f"Export ID: {new_id}\n"
                f"Status: PENDING\n\n"
                f"The export is now processing on Rapid7's servers "
                f"(typically 3-5 minutes).\n"
                f'Check progress: check_rapid7_export_status(export_id="{new_id}")\n'
                f"Once COMPLETE, load with: "
                f'download_rapid7_export(export_id="{new_id}", export_type="policy")'
            )

        elif export_type == "remediation":
            if not start_date:
                start_date = (_dt.date.today() - _dt.timedelta(days=30)).isoformat()
            if not end_date:
                end_date = _dt.date.today().isoformat()

            # Idempotency: this MCP tool may be retried. A remediation job
            # appends its windows, so starting a second job for the SAME range
            # would double the rows. Reuse an existing job for the exact range —
            # report progress if it's still RUNNING, or its stored result if
            # COMPLETE — and only start a fresh job when none exists or the
            # prior one FAILED (an intended retry).
            existing = tracker.find_job_by_range("remediation", start_date, end_date)
            if existing is not None and existing.get("status") in (JOB_RUNNING, JOB_COMPLETE):
                tracker.close()
                jid = existing["job_id"]
                if existing["status"] == JOB_COMPLETE:
                    return (
                        f"♻️ Remediation data for {start_date} → {end_date} is already loaded "
                        f"(job {jid}). Not re-running (that would duplicate rows).\n\n"
                        f'See results with: check_rapid7_export_status(export_id="{jid}")'
                    )
                return (
                    f"⏳ A remediation load for {start_date} → {end_date} is already in progress "
                    f"(job {jid}).\n\n"
                    f'Check progress with: check_rapid7_export_status(export_id="{jid}")'
                )

            # A remediation range may span multiple ≤31-day windows, and the
            # platform allows only one remediation export in flight at a time.
            # Hand the whole range to a single background job that creates,
            # polls, downloads, and loads each window sequentially and appends
            # them into vulnerability_remediation. The caller polls one job id.
            tracker.close()
            chunk_ranges = build_remediation_date_chunks(start_date, end_date)
            job_id = _start_remediation_job(start_date, end_date)

            return (
                f"▶️ Started loading remediation data for {start_date} → {end_date} "
                f"in the background.\n\n"
                f"Job ID: {job_id}\n"
                f"Windows: {len(chunk_ranges)} (each ≤31 days, loaded sequentially)\n\n"
                f"The platform allows only one remediation export at a time, so windows "
                f"are processed one after another; this can take several minutes each.\n"
                f"All windows append into the same vulnerability_remediation table.\n\n"
                f"Check progress with: "
                f'check_rapid7_export_status(export_id="{job_id}")'
            )

        elif export_type == "asset_software":
            new_id = create_asset_software_export(config)
            print(f"Created asset_software export with ID: {new_id}", file=sys.stderr)
            tracker.save_export(export_id=new_id, status="PENDING", parquet_urls=[], export_type="asset_software")
            tracker.close()

            return (
                f"✓ Asset software export job created.\n\n"
                f"Export ID: {new_id}\n"
                f"Status: PENDING\n\n"
                f"The export is now processing on Rapid7's servers "
                f"(typically 3-5 minutes).\n"
                f'Check progress: check_rapid7_export_status(export_id="{new_id}")\n'
                f"Once COMPLETE, load with: "
                f'download_rapid7_export(export_id="{new_id}", export_type="asset_software")'
            )

    except RegionUnavailableError as e:
        if label is None:
            return redact_secret(f"✗ The Rapid7 region is unavailable: {e}. Try again later.")
        region = config["region"]
        ExportTracker(str(_DATA_DIR / "rapid7_bulk_export_tracking.db")).record_unavailable(
            label, export_type, region, str(e)
        )
        return redact_secret(
            f"✗ Organization '{label}' is unavailable: its region ({region}) did not answer. {e}.\n\n"
            "The outage is recorded. The other organizations are not affected, and the report "
            "leaves this one out and labels the combined figures with how many organizations they cover.\n"
            "Retrying later is safe: if the platform did create an export, the retry picks it up."
        )
    except Exception as e:
        return redact_secret(f"✗ Error starting {export_type} export: {str(e)}")


@mcp.tool(
    annotations=ToolAnnotations(
        title="Check Rapid7 Export Status",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def check_rapid7_export_status(export_id: str) -> str:
    """Check the status of a Rapid7 export, including local download/load progress.

    Fast, non-blocking call. Reports whichever stage the export is in:

      - While this server is downloading or loading the export in the
        background, reports that local phase and per-file progress — and
        skips the Rapid7 API call, since the platform-side export is
        already known to be complete.
      - Once loaded (COMPLETE) or failed (FAILED) locally, returns the
        stored summary/error so no work is repeated.
      - Otherwise queries the Rapid7 API once for the platform-side export
        status (PENDING/PROCESSING/COMPLETE/FAILED).

    Because local phase lives in the durable tracker, it is inspectable after
    a server restart (interrupted work is reconciled to a retryable FAILED at
    startup rather than resumed). Does NOT poll or wait.

    Args:
        export_id: The export ID returned by start_rapid7_export, or a
            job ID returned by a multi-window remediation load.

    Returns:
        Current export/load status and next steps.
    """
    try:
        # A multi-window remediation load is tracked as a job spanning N export
        # IDs; if the id names a job, report the job's progress.
        tracker = _tracker()
        job = tracker.get_job(export_id)
        if job is not None:
            tracker.close()
            return _format_job_status(job)

        # Local load phase takes precedence: if a background download/load is
        # active or has reached a terminal state, report that and skip the
        # (now-redundant) platform-side status call.
        local = tracker.get_export_by_id(export_id)
        tracker.close()

        if local is not None:
            local_status = local.get("status")

            if local_status == PHASE_COMPLETE:
                return local.get("message") or (
                    f"✓ Data loaded and queryable.\n\nExport ID: {export_id}\nRows: {local.get('row_count')}"
                )
            if local_status == PHASE_FAILED:
                return local.get("message") or f"✗ Download/load failed.\n\nExport ID: {export_id}"
            if local_status in _ACTIVE_PHASES:
                detail = local.get("phase_detail")
                detail_line = f"\n{detail}" if detail else ""
                return (
                    f"⏳ Downloading/loading in progress locally ({local_status}).{detail_line}\n\n"
                    f"Export ID: {export_id}\n"
                    f"Last update: {local.get('updated_at') or local.get('created_at', 'unknown')}\n\n"
                    f"Check again in 30-60 seconds with: "
                    f'check_rapid7_export_status(export_id="{export_id}")'
                )
            # PENDING or any other value falls through to the platform-side check.

        # A labelled export is only visible to its own org's key.
        config = _config_for_org(local.get("org_label") if local else None)
        status_info = get_export_status(config, export_id)
        current_status = status_info["status"]
        file_count = len(status_info.get("parquetFiles", []))

        if current_status in ["COMPLETE", "SUCCEEDED"]:
            return (
                f"✓ Export is complete on Rapid7's side and ready to download.\n\n"
                f"Export ID: {export_id}\n"
                f"Status: {current_status}\n"
                f"Files ready: {file_count}\n\n"
                f"Load the data with: "
                f"download_rapid7_export("
                f'export_id="{export_id}", '
                f'export_type="...")'
            )
        elif current_status == "FAILED":
            return (
                f"✗ Export failed.\n\n"
                f"Export ID: {export_id}\n"
                f"Status: FAILED\n\n"
                f"Start a new export with: start_rapid7_export()"
            )
        else:
            return (
                f"⏳ Export still processing.\n\n"
                f"Export ID: {export_id}\n"
                f"Status: {current_status}\n\n"
                f"Check again in 30-60 seconds with: "
                f"check_rapid7_export_status("
                f'export_id="{export_id}")'
            )

    except Exception as e:
        return redact_secret(f"✗ Error checking export status: {str(e)}")


def _download_and_load_files(
    export_type: str,
    status_info: dict,
    api_key: str,
    on_downloaded=None,
    org_scoped: bool = False,
    org_label: Optional[str] = None,
) -> tuple:
    """Download an export's parquet files and load them into DuckDB.

    Thin wrapper over the orchestrator's implementation, kept on this module so
    tests can substitute it as the load seam. Returns (row_count, row_counts,
    stats, validation_warnings).
    """
    return orchestrator.download_and_load_files(
        _orchestrator_context(),
        export_type,
        status_info,
        api_key,
        on_downloaded=on_downloaded,
        org_scoped=org_scoped,
        org_label=org_label,
    )


def _start_remediation_job(start_date: str, end_date: str) -> str:
    """Create and launch a multi-window remediation load job. Returns the job_id."""
    return orchestrator.start_remediation_job(_orchestrator_context(), start_date, end_date)


def _format_job_status(job: dict) -> str:
    """Render an export_jobs row for check_rapid7_export_status."""
    status = job.get("status")
    if status == JOB_COMPLETE:
        return job.get("message") or f"✓ Remediation job {job['job_id']} complete."
    if status == JOB_FAILED:
        return job.get("message") or f"✗ Remediation job {job['job_id']} failed."

    total = len(job.get("chunks") or [])
    return (
        f"⏳ Remediation load in progress.\n\n"
        f"Job ID: {job['job_id']}\n"
        f"Range: {job.get('start_date')} → {job.get('end_date')} ({total} window(s))\n"
        f"{job.get('message', '')}\n\n"
        f"Check again in 30-60 seconds with: "
        f'check_rapid7_export_status(export_id="{job["job_id"]}")'
    )


@mcp.tool(
    annotations=ToolAnnotations(
        title="Download Rapid7 Export",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def download_rapid7_export(export_id: str, export_type: str = "vulnerability") -> str:
    """Start downloading a completed Rapid7 export and loading it into the database.

    Call this after check_rapid7_export_status confirms the export is COMPLETE.
    This kicks off the download and load in the background and returns
    immediately — large exports (potentially millions of rows) can take
    several minutes to load, longer than most MCP clients will wait on a
    single tool call. Poll progress with check_rapid7_export_status(export_id).

    Args:
        export_id: The export ID of a completed export.
        export_type: Type of export. One of "vulnerability", "policy",
                     "remediation", or "asset_software".

    Returns:
        Confirmation that the background job has started, plus how to
        check on it.
    """
    return _start_download(export_id, export_type)[1]


_DOWNLOAD_STARTED = "started"
_DOWNLOAD_ACTIVE = "active"
_DOWNLOAD_PROCESSING = "processing"
_DOWNLOAD_PLATFORM_FAILED = "platform_failed"
_DOWNLOAD_NO_FILES = "no_files"
_DOWNLOAD_UNAVAILABLE = "unavailable"
_DOWNLOAD_REFUSED = "refused"

_claim_locks: dict = {}
_claim_locks_guard = threading.Lock()


def _claim_lock(export_id: str) -> threading.Lock:
    with _claim_locks_guard:
        return _claim_locks.setdefault(export_id, threading.Lock())


def _start_download(export_id: str, export_type: str) -> tuple:
    """The download tool, with its outcome classified so the multi-org scan can act on it.

    Returns (outcome, text, reason). The text is the tool's answer. The reason is the
    raw error for _DOWNLOAD_UNAVAILABLE and _DOWNLOAD_REFUSED, else None.
    """
    precondition = _write_precondition()
    if precondition is not None:
        return _DOWNLOAD_REFUSED, precondition, precondition

    if export_type not in VALID_EXPORT_TYPES:
        text = f"✗ Invalid export_type: '{export_type}'. Valid values are: {', '.join(VALID_EXPORT_TYPES)}"
        return _DOWNLOAD_REFUSED, text, text

    try:
        # Resolve the owning org first: an export id is only visible to the key that
        # created it, so a labelled export must be polled with that org's credential.
        tracker = _tracker()
        known = tracker.get_export_by_id(export_id)
        tracker.close()
        org_label = known.get("org_label") if known else None

        # The tracked type wins over the argument. Accepting a mismatched export_type
        # would pick the wrong load mode for this export's files, and for a labelled
        # export that means a snapshot load which discards every other org.
        tracked_type = known.get("export_type") if known else None
        if tracked_type is not None and tracked_type != export_type:
            text = (
                f"✗ Export '{export_id}' is a {tracked_type} export, not {export_type}.\n\n"
                f"Retry with: download_rapid7_export("
                f'export_id="{export_id}", export_type="{tracked_type}")'
            )
            return _DOWNLOAD_REFUSED, text, text.splitlines()[0]
        if org_label is not None and export_type not in MULTI_ORG_EXPORT_TYPES:
            text = (
                f"✗ Export '{export_id}' belongs to org '{org_label}', and export_type "
                f"'{export_type}' cannot be loaded per org. Supported per org: "
                f"{', '.join(MULTI_ORG_EXPORT_TYPES)}."
            )
            return _DOWNLOAD_REFUSED, text, text
        if org_label is None:
            refusal = _unlabelled_snapshot_refusal(export_type)
            if refusal is not None:
                return _DOWNLOAD_REFUSED, refusal, refusal.splitlines()[0]

        config = _config_for_org(org_label)

        # Quick call — just confirms the export is ready, doesn't download anything.
        status_info = get_export_status(config, export_id)
        current_status = status_info["status"]

        if current_status not in ["COMPLETE", "SUCCEEDED"]:
            text = (
                f"✗ Export is not yet complete.\n\n"
                f"Export ID: {export_id}\n"
                f"Status: {current_status}\n\n"
                f"Check again with: "
                f"check_rapid7_export_status("
                f'export_id="{export_id}")'
            )
            outcome = _DOWNLOAD_PLATFORM_FAILED if current_status == "FAILED" else _DOWNLOAD_PROCESSING
            return outcome, text, None

        if not status_info["parquetFiles"]:
            return _DOWNLOAD_NO_FILES, f"✗ Export complete but has no files.\n\nExport ID: {export_id}", None

        # The check and the claim must be atomic: two callers that both see no active
        # load would each start one, and a remediation load appends its rows twice.
        parquet_urls = status_info["parquetFiles"]
        with _claim_lock(export_id):
            tracker = _tracker()
            try:
                existing = tracker.get_export_by_id(export_id)
                if existing is not None and existing.get("status") in _ACTIVE_PHASES:
                    return (
                        _DOWNLOAD_ACTIVE,
                        (
                            f"⏳ A download for this export is already in progress "
                            f"(status: {existing['status']}).\n\n"
                            f"Export ID: {export_id}\n"
                            f'Check progress with: check_rapid7_export_status(export_id="{export_id}")'
                        ),
                        None,
                    )

                # The row usually already exists at PENDING (start_rapid7_export inserts
                # it); save_export upserts so a directly-supplied export_id is tracked too.
                tracker.save_export(
                    export_id=export_id,
                    status=PHASE_DOWNLOADING,
                    parquet_urls=parquet_urls,
                    export_type=export_type,
                    org_label=org_label,
                )
                tracker.set_phase(
                    export_id,
                    PHASE_DOWNLOADING,
                    phase_detail=f"queued: {len(parquet_urls)} file(s) to download",
                )
            finally:
                tracker.close()

        thread = threading.Thread(
            target=orchestrator.run_download_and_load,
            args=(_orchestrator_context(), export_id, export_type),
            daemon=True,
        )
        thread.start()

        return (
            _DOWNLOAD_STARTED,
            (
                f"▶️ Started downloading and loading {export_type} export in the background.\n\n"
                f"Export ID: {export_id}\n"
                f"Files: {len(parquet_urls)}\n\n"
                f"This can take several minutes for large exports. Check progress with:\n"
                f'check_rapid7_export_status(export_id="{export_id}")'
            ),
            None,
        )

    except Exception as e:
        text = redact_secret(
            f"✗ Error starting download for {export_type}: {str(e)}\n\n"
            f"Export ID: {export_id}\n"
            f"Retry with: download_rapid7_export("
            f'export_id="{export_id}", '
            f'export_type="{export_type}")'
        )
        if isinstance(e, RegionUnavailableError):
            return _DOWNLOAD_UNAVAILABLE, text, redact_secret(str(e))
        return _DOWNLOAD_REFUSED, text, redact_secret(str(e))


@mcp.tool(
    annotations=ToolAnnotations(
        title="Query Rapid7 Data",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def query_rapid7(sql: str) -> str:
    """Execute a SQL query against the Rapid7 database.

    Warn first when a question needs a figure the export does not supply: CISA KEV,
    trends or deltas between snapshots, or, in multi-org mode, remediated counts or MTTR
    per organization. Say what is missing before answering, never approximate it in
    silence, and name any stand-in as a stand-in. For CISA KEV, use the dashboard cards'
    KEV figures when they are not null, and never derive KEV from hasExploits.
    The 0 to 1000 organization risk score is not in these tables. In multi-org mode the
    server fetches it after each load. Quote it from get_rapid7_org_coverage(), and
    never compute it from assets.riskScore.

    The database contains the following tables loaded from Rapid7 InsightVM
    Bulk Export API Parquet files:

    **assets** — Asset inventory data:
      Key fields: orgId, assetId, agentId, hostName, ip, mac, osFamily,
      osProduct, osVersion, osDescription, riskScore, sites, assetGroups, tags,
      awsInstanceId, azureResourceId, gcpObjectId

    **vulnerabilities** — Combined asset + vulnerability data:
      Key fields: orgId, assetId, vulnId, checkId, port, protocol, title,
      description, severity, severityRank, cvssScore, cvssV3Score,
      cvssV3Severity, hasExploits, epssscore, epsspercentile, riskScoreV2_0,
      cves, firstFoundTimestamp, reintroducedTimestamp, dateAdded,
      dateModified, datePublished, pciCompliant, pciSeverity

    **vulnerability_exceptions** — Vulnerability exceptions (waived/accepted risk):
      Key fields: orgId, assetId, vulnId, checkId, key, port, protocol,
      nic, proof, firstFoundTimestamp, reintroducedTimestamp, exceptionDetails

    **policies** — Policy compliance results (agent and scan based):
      Key fields: orgId, assetId, benchmarkNaturalId, profileNaturalId,
      benchmarkVersion, ruleNaturalId, ruleTitle, finalStatus, proof,
      lastAssessmentTimestamp, benchmarkTitle, profileTitle, publisher,
      fixTexts, rationales, source ('agent' or 'scan')

    **vulnerability_remediation** — Vulnerability remediation tracking:
      Key fields: orgId, assetId, cveId, vulnId, proof, firstFoundTimestamp,
      reintroducedTimestamp, lastDetected, lastRemoved, title, description,
      cvssV2Score, cvssV3Score, cvssV2Severity, cvssV3Severity,
      cvssV2AttackVector, cvssV3AttackVector, riskScoreV2_0, datePublished,
      dateAdded, dateModified, epssscore, epsspercentile

    Use this tool to query any of the above tables. You can filter, aggregate,
    join across tables, or perform any SQL-based analysis supported by DuckDB.

    Examples:
    - SELECT * FROM vulnerabilities WHERE severity = 'Critical' LIMIT 10
    - SELECT severity, COUNT(*) FROM vulnerabilities GROUP BY severity
    - SELECT * FROM policies WHERE finalStatus = 'fail' LIMIT 10
    - SELECT cveId, COUNT(*) FROM vulnerability_remediation GROUP BY cveId

    Args:
        sql: SQL query to execute against the database

    Returns:
        Query results as formatted JSON
    """
    global db

    # Refuse before taking the lock or touching db: with no dataset published,
    # an empty result would be reported to the user as "you have no
    # vulnerabilities", which is worse than an explanation.
    precondition = _read_precondition()
    if precondition is not None:
        return precondition

    # Acquire the lock BEFORE touching db at all — has_data() opens its own
    # DuckDB connection, which conflicts with a background load's read-write
    # connection. Locking first turns that into a clean busy response.
    if not _db_lock.acquire(blocking=False):
        return (
            "⏳ A background download/load is currently in progress, so the "
            "database can't be safely queried right now. Try again shortly, "
            "or check check_rapid7_export_status(export_id=...) for progress."
        )
    try:
        if db is None or not db.has_data():
            return "Error: No data loaded. Please run start_rapid7_export and download_rapid7_export first."
        results = db.query(sql)
        result_text = json.dumps(results, indent=2, default=str)
        return f"Query executed successfully. {len(results)} rows returned.\n\n{result_text}{_freshness_note()}"
    except Exception as e:
        return f"Error executing query: {str(e)}"
    finally:
        _db_lock.release()


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get Rapid7 Schema",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def get_rapid7_schema() -> str:
    """Get the schema of all database tables.

    Returns column names and data types for all existing tables:
    assets, vulnerabilities, policies, and vulnerability_remediation.
    Tables that have not been loaded yet are omitted.

    Use this to understand what data is available before writing queries.

    Returns:
        Table schemas as formatted JSON, keyed by table name
    """
    global db

    # Refuse before taking the lock or touching db: with no dataset published,
    # an empty result would be reported to the user as "you have no
    # vulnerabilities", which is worse than an explanation.
    precondition = _read_precondition()
    if precondition is not None:
        return precondition

    if not _db_lock.acquire(blocking=False):
        return (
            "⏳ A background download/load is currently in progress, so the "
            "schema can't be safely read right now. Try again shortly, or "
            "check check_rapid7_export_status(export_id=...) for progress."
        )
    try:
        if db is None or not db.has_data():
            return "Error: No data loaded. Please run start_rapid7_export and download_rapid7_export first."
        schema = db.get_schema()
        schema_text = json.dumps(schema, indent=2)
        return f"Database schema:\n\n{schema_text}"
    except Exception as e:
        return f"Error getting schema: {str(e)}"
    finally:
        _db_lock.release()


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get Rapid7 Statistics",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def get_rapid7_stats() -> str:
    """Get summary statistics for all database tables.

    Returns row counts and relevant distributions for all existing tables:
    assets, vulnerabilities, policies, and vulnerability_remediation.
    Tables that have not been loaded yet are omitted.

    Useful for getting an overview of the data across all loaded datasets.

    Returns:
        Summary statistics as formatted JSON, keyed by table name
    """
    global db

    # Refuse before taking the lock or touching db: with no dataset published,
    # an empty result would be reported to the user as "you have no
    # vulnerabilities", which is worse than an explanation.
    precondition = _read_precondition()
    if precondition is not None:
        return precondition

    if not _db_lock.acquire(blocking=False):
        return (
            "⏳ A background download/load is currently in progress, so "
            "statistics can't be safely read right now. Try again shortly, "
            "or check check_rapid7_export_status(export_id=...) for progress."
        )
    try:
        if db is None or not db.has_data():
            return "Error: No data loaded. Please run start_rapid7_export and download_rapid7_export first."
        stats = db.get_stats()
        stats_text = json.dumps(stats, indent=2, default=str)
        return f"Database statistics:\n\n{stats_text}"
    except Exception as e:
        return f"Error getting statistics: {str(e)}"
    finally:
        _db_lock.release()


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get Rapid7 Dashboard Card",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def get_rapid7_dashboard_card(card: str) -> str:
    """Return the numbers behind one multi-org exposure dashboard card.

    Every number comes from fixed, tested SQL, so use this tool for the dashboard and
    do not write your own SQL for these figures. Run get_rapid7_org_coverage() first
    and show no portfolio total if an organization is missing.

    Args:
        card: One of:
            - portfolio_summary: totals of active findings by severity.
            - org_risk_distribution: each organization's stored 0 to 1000 risk score, with the
              median, when at least one organization has a current score. The mean asset risk
              score is a stand-in, used only when no organization has a current score.
            - new_vulnerabilities: critical and high findings that became active, per week.
            - remediated_vulnerabilities: reintroduced critical and high findings per week,
              standing in for remediated ones.
            - unresolved_age_severity: open findings by days since discovery and severity.
            - org_comparison: risk score, assets, critical findings, and averages per organization.

    Returns:
        org_labels maps each orgId to the label from the org list, where a multi-org load stored
        one. Name organizations by those labels.
        KEV columns (kev_findings, total_kev_findings, kev_per_assessed_asset) are null when no
        CISA KEV catalogue can be used, which kev_unavailable explains. Null means unknown, not 0:
        say so, and never report it as zero.
        JSON with the card title, its description and definition (state both on the card), each organization's
        data date (as_of_by_org), the oldest of them (as_of), the organizations included, and
        the result rows of each query. In a hosted deployment it also carries data_loaded,
        the age of as_of.
    """
    global db

    precondition = _read_precondition()
    if precondition is not None:
        return precondition

    if not _db_lock.acquire(blocking=False):
        return (
            "⏳ A background download/load is in progress, so the dashboard can't be "
            "read safely right now. Try again once loading has finished."
        )
    try:
        if db is None or not db.has_data():
            return "Error: No data loaded. Load the vulnerability exports before building the dashboard."
        result = run_card(db, card)
        # Inside the JSON, and aged from the card's own as_of: _freshness_note() would break
        # the JSON and report the newest load of any table, which can be a different date.
        if storage_configured():
            as_of = _dt.datetime.fromisoformat(result["as_of"]).astimezone(_dt.timezone.utc).replace(tzinfo=None)
            result["data_loaded"] = _humanize_age(as_of, utc_now())
        return json.dumps(result, indent=2, default=str)
    except ValueError as e:
        return f"✗ {redact_secret(str(e))}"
    except Exception as e:
        return f"✗ Error building dashboard card '{card}': {redact_secret(str(e))}"
    finally:
        _db_lock.release()


UNSUPPORTED_AGGREGATIONS_WARNING = (
    "If the user asks for a figure the export does not supply, warn them before you answer: "
    "CISA KEV, trends or deltas between snapshots, and remediated counts or MTTR per "
    "organization in multi-org mode. Say what is missing and why, never approximate it in "
    "silence, and name any stand-in as a stand-in. For CISA KEV, use the cards' KEV figures "
    "when they are not null, and never derive KEV from hasExploits. The 0 to 1000 organization "
    "risk score is not in the export tables. Quote it from get_rapid7_org_coverage(), and "
    "never compute it from assets.riskScore."
)
"""The same list as the skill's "Figures the export cannot supply" section."""


REPORT_AUTO_OPEN_ENV = "REPORT_AUTO_OPEN"


def _open_report(path: Path) -> bool:
    """Open a written report in the local default browser, unless hosted or turned off.

    A hosted server's file is on another machine, so opening it there would help no one.
    """
    if storage_configured() or os.environ.get(REPORT_AUTO_OPEN_ENV, "true").strip().lower() in ("0", "false", "no"):
        return False
    try:
        return bool(webbrowser.open(path.as_uri()))
    except Exception:
        logging.getLogger(__name__).warning("Could not open the report in a browser", exc_info=True)
        return False


def _write_private_file(path: Path, text: str) -> None:
    """Create a file only its owner can read, failing rather than overwriting one."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # mkdir leaves an existing directory's mode alone, and the umask can loosen a new one.
    os.chmod(path.parent, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


@mcp.tool(
    annotations=ToolAnnotations(
        title="Generate Rapid7 Dashboard Report",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def generate_rapid7_dashboard_report() -> str:
    """Build the multi-org exposure report as one HTML file from the data already loaded.

    The server runs every dashboard card's fixed query and renders the document, so the
    AI writes no SQL and retypes no number. It starts no export. When a configured
    organization did not load today, the report still computes every combined figure over
    the organizations that did, names each one left out and why (its region was unavailable,
    or it was not loaded), and labels each combined card with how many it covers. Combined
    figures are left out only when the data holds rows from an earlier run, which would
    make them wrong rather than partial.

    When at least one organization has a current risk score, the risk distribution card plots
    the stored scores on a fixed 0 to 1000 axis and names each organization without one, with
    its reason. The comparison card shows the stored score and sorts an organization without
    one last. The mean asset risk score is a stand-in, used only when no organization has a
    current score.

    Returns:
        The path of the new HTML file (readable only by its owner), the coverage state, and
        the cards it contains.
    """
    global db

    precondition = _read_precondition()
    if precondition is not None:
        return precondition

    # Coverage and every card are read under one lock, so the report describes one
    # consistent state of the data and never a load half way through.
    if not _db_lock.acquire(blocking=False):
        return (
            "⏳ A background download/load is in progress, so the report can't be built "
            "safely right now. Try again once loading has finished."
        )
    try:
        if db is None or not db.has_data():
            return "Error: No data loaded. Load the vulnerability exports before building the report."
        orgs_in_data = db.query('SELECT COUNT(DISTINCT "orgId") AS n FROM vulnerabilities')[0]["n"]
        cards = [run_card(db, name) for name in CARDS]
        # Inside the lock: a load records itself in the tracker after it releases the lock,
        # so a load seen here as complete finished before the cards were read.
        configured, loaded_today, warnings, gaps = _coverage_warnings(orgs_in_data)
        empty_orgs = _loaded_empty(configured)
        risk_section = _risk_score_section(
            configured, loaded_today, empty_orgs, _read_risk_scores(db) if configured else None
        )
    except ValueError as e:
        return f"✗ {redact_secret(str(e))}"
    except Exception as e:
        return f"✗ Error building the dashboard report: {redact_secret(str(e))}"
    finally:
        _db_lock.release()

    if not configured and orgs_in_data > 1:
        warnings.append(
            f"The data holds {orgs_in_data} organizations but no organization list could be read, "
            "so coverage cannot be confirmed."
        )
    if warnings:
        warnings += _gap_lines(gaps)
    generated = utc_now()
    html = render_report(
        cards,
        generated.replace(tzinfo=_dt.timezone.utc).isoformat(timespec="seconds"),
        coverage_complete=not warnings,
        coverage_message=" ".join(warnings) or None,
        excluded=_gap_lines(gaps) if not warnings else (),
        configured_count=len(configured),
        empty_orgs=empty_orgs,
    )
    path = _DATA_DIR / "reports" / f"multi-org-report-{generated.strftime('%Y%m%dT%H%M%S%fZ')}.html"
    try:
        _write_private_file(path, html)
    except OSError as e:
        return f"✗ Could not write the report: {redact_secret(str(e))}"

    if warnings:
        coverage = "incomplete, so figures that combine organizations are left out"
    elif gaps:
        covered = len(configured) - len(gaps)
        coverage = (
            f"partial, {covered} of {len(configured)} organizations. Combined figures cover only those, "
            "and the report says so on each one"
        )
        warnings = _gap_lines(gaps)
    else:
        coverage = "complete"
    opened = _open_report(path)
    lines = [
        f"✓ Report written to {path}",
        "Opened it in the default browser." if opened else f"Open it: [{path.name}]({path.as_uri()})",
        f"Coverage: {coverage}.",
    ]
    lines += [f"  - {warning}" for warning in warnings]
    lines.append(f"Cards: {', '.join(card['title'] for card in cards)}.")
    lines += risk_section
    return "\n".join(lines)


@mcp.prompt(
    name="multi_org_report",
    title="Multi-Org Exposure Report",
    description="Build the multi-org exposure report from the most recently loaded exports.",
)
def multi_org_report() -> str:
    """Instructions for building the report from the data already loaded, with no new exports."""
    cards = "\n".join(f"   - {name}: {card.title}" for name, card in CARDS.items())
    return (
        "Build the multi-org exposure report from the exports that are already loaded. "
        "Do not start or download any export.\n\n"
        "1. Call generate_rapid7_dashboard_report(). If it reports no data, stop and say that "
        "exports must be loaded first.\n"
        "2. If the tool says it opened the report in the browser, say so. Otherwise give the user "
        "the clickable link on its Open it line, exactly as returned. Give its coverage line too. If coverage "
        "is incomplete, name the organizations it lists and say that the report leaves out every "
        "portfolio total and every other figure that combines organizations.\n"
        "3. The report holds these cards, in this order:\n"
        f"{cards}\n"
        "Do not retype the report's figures. If the user asks about one, read it with "
        "get_rapid7_dashboard_card(card). Do not call query_rapid7 and do not write SQL for "
        "any figure in this report.\n"
        f"4. {UNSUPPORTED_AGGREGATIONS_WARNING}"
    )


_SAVED_REPORT_PATTERN = "multi-org-report-*.html"


def _purge_saved_reports() -> int:
    """Delete saved reports and return the count, skipping symlinks so deletes stay inside the data folder."""
    reports = _DATA_DIR / "reports"
    if reports.is_symlink() or not reports.is_dir():
        return 0
    removed = 0
    with os.scandir(reports) as entries:
        for entry in entries:
            if fnmatch.fnmatchcase(entry.name, _SAVED_REPORT_PATTERN) and entry.is_file(follow_symlinks=False):
                os.unlink(entry.path)
                removed += 1
    return removed


@mcp.tool(
    annotations=ToolAnnotations(
        title="Purge Rapid7 Data",
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=True,
        openWorldHint=False,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def purge_rapid7_data() -> str:
    """Permanently delete all local Rapid7 data and tracking databases.

    This removes:
    - The main vulnerability database (rapid7_bulk_export.db)
    - The export tracking database (rapid7_bulk_export_tracking.db)
    - Any associated WAL files
    - The saved multi-org HTML reports (reports/multi-org-report-*.html)

    Use this when you are done with your analysis session, before handing
    off a machine, or to free disk space. After purging, you will need to
    run a new export to query data again.

    Returns:
        Confirmation of purged data.
    """
    global db

    precondition = _write_precondition()
    if precondition is not None:
        return precondition

    # Refuse to purge while a background load holds the database — dropping the
    # file mid-load would corrupt the in-flight load and leave stale tracker
    # rows. Non-blocking to match the read tools.
    if not _db_lock.acquire(blocking=False):
        return (
            "⏳ A background download/load is currently in progress, so the "
            "database can't be purged right now. Try again once it finishes "
            "(check_rapid7_export_status(export_id=...) shows progress)."
        )
    try:
        # Even with the lock, a job can be between windows (downloading/polling)
        # while the lock is momentarily free. Refuse if any durable export or
        # job is still active, so a purge can't delete data a worker will then
        # repopulate under a deleted tracker row.
        active_tracker = ExportTracker(str(_DATA_DIR / "rapid7_bulk_export_tracking.db"))
        try:
            if active_tracker.has_active_work(
                active_export_statuses=list(_ACTIVE_PHASES),
                active_job_statuses=[JOB_RUNNING],
            ):
                return (
                    "⏳ A background download/load or multi-window remediation job "
                    "is still active, so the database can't be purged right now. "
                    "Wait until check_rapid7_export_status(export_id=...) reports it "
                    "finished, then purge."
                )
        finally:
            active_tracker.close()

        # Purge main database
        if db is not None:
            db.purge()

        # Purge tracking database (also clears all export/phase rows)
        tracker = ExportTracker(str(_DATA_DIR / "rapid7_bulk_export_tracking.db"))
        tracker.purge()

        reports_removed = _purge_saved_reports()

        return (
            "✓ All local Rapid7 data has been purged.\n\n"
            "Deleted:\n"
            "  - Vulnerability database (rapid7_bulk_export.db)\n"
            "  - Export tracking database (rapid7_bulk_export_tracking.db)\n"
            f"  - {reports_removed} saved HTML report(s) (reports/multi-org-report-*.html)\n\n"
            "To load new data, run start_rapid7_export() followed by download_rapid7_export()."
        )

    except Exception as e:
        return redact_secret(f"✗ Error purging data: {str(e)}")
    finally:
        _db_lock.release()


@mcp.tool(
    annotations=ToolAnnotations(
        title="List Rapid7 Exports",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def list_rapid7_exports(limit: int = 10) -> str:
    """List recent Rapid7 exports tracked in the system.

    Shows export metadata including export ID, date, status, type, and row counts.
    Useful for understanding what exports are available for reuse.

    Args:
        limit: Maximum number of exports to return (default: 10)

    Returns:
        Formatted list of recent exports
    """
    try:
        # Reads only the local tracker DB (not the shared query database), so
        # it needs no _db_lock guard and is safe to call during a load — that
        # is in fact how you watch a background load progress.
        tracker = ExportTracker(str(_DATA_DIR / "rapid7_bulk_export_tracking.db"))
        exports = tracker.list_exports(limit=limit)
        tracker.close()

        if not exports:
            return "No exports found in the tracker database."

        result = f"Recent Exports (showing up to {limit}):\n\n"
        for exp in exports:
            result += f"Export ID: {exp['export_id']}\n"
            result += f"  Type: {exp.get('export_type', 'vulnerability')}\n"
            result += f"  Date: {exp['export_date']}\n"
            result += f"  Created: {exp['created_at']}\n"
            result += f"  Status: {exp['status']}\n"
            if exp.get("phase_detail"):
                result += f"  Progress: {exp['phase_detail']}\n"
            if exp.get("org_label"):
                result += f"  Org: {exp['org_label']}\n"
            result += f"  Files: {exp['file_count']}\n"
            result += f"  Rows: {exp['row_count']}\n\n"

        return result

    except Exception as e:
        return f"✗ Error listing exports: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get Rapid7 InsightIDR Investigations",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def get_investigations(
    status: str = "",
    priorities: str = "",
    assignee_email: str = "",
    sources: str = "",
    tags: str = "",
    start_time: str = "",
    end_time: str = "",
    sort: str = "",
    limit: int = 20,
) -> str:
    """List InsightIDR investigations matching the given filters.

    IMPORTANT: without start_time the API only returns investigations
    created in the last 28 days, and results are sorted by priority, not
    recency. For "newest"/"latest" questions pass sort="created_time,DESC";
    for anything older than 4 weeks pass start_time.

    Args:
        status: Comma-separated statuses to include, e.g. "OPEN,INVESTIGATING".
                Valid values: "OPEN", "INVESTIGATING", "WAITING", "CLOSED".
                Leave empty to include all statuses.
        priorities: Comma-separated priorities to include, e.g. "CRITICAL,HIGH".
                    Leave empty to include all priorities.
        assignee_email: Only return investigations assigned to this user.
        sources: Comma-separated sources to include, e.g. "ALERT,USER".
                 Valid values: "ALERT", "HUNT", "USER", "AUTOMATION".
                 Leave empty to include all sources.
        tags: Comma-separated tags; only investigations with ALL given tags
              are included. Leave empty to not filter by tags.
        start_time: ISO timestamp, e.g. "2026-01-01T00:00:00Z" — only
                    investigations created after it. Empty = API default
                    (28 days ago).
        end_time: ISO timestamp — only investigations created before it.
                  Empty = now.
        sort: "field,ASC|DESC". Sortable fields: created_time, priority,
              rrn, alerts_most_recent_created_time,
              alerts_most_recent_detection_created_time.
              Empty = API default "priority,DESC".
        limit: Maximum number of investigations to return (1-100, default 20).

    Returns:
        A formatted list of matching investigations with their ID, title,
        status, priority, disposition, and assignee.
    """
    try:
        config = load_config()
        response = idr_list_investigations(
            config,
            status=status or None,
            priorities=priorities or None,
            assignee_email=assignee_email or None,
            sources=sources or None,
            tags=tags or None,
            start_time=start_time or None,
            end_time=end_time or None,
            sort=sort or None,
            size=limit,
        )
        return _format_investigation_page(response)

    except Exception as e:
        return f"✗ Error listing investigations: {str(e)}"


def _format_investigation_page(response: dict) -> str:
    """Render a {data, metadata} page of investigations as a compact list."""
    investigations = response.get("data", [])
    metadata = response.get("metadata", {})

    if not investigations:
        return "No investigations found matching the given filters."

    lines = [f"Found {len(investigations)} investigation(s) (total matching: {metadata.get('total_data', '?')}):\n"]
    for inv in investigations:
        assignee = inv.get("assignee") or {}
        lines.append(
            f"- [{inv.get('priority', '?')}] {inv.get('title', '(no title)')}\n"
            f"    id: {inv.get('rrn', inv.get('id', '?'))}\n"
            f"    status: {inv.get('status', '?')}  disposition: {inv.get('disposition', '-')}\n"
            f"    assignee: {assignee.get('name', 'Unassigned')} ({assignee.get('email', '-')})\n"
            f"    created: {inv.get('created_time', '?')}  latest alert: {inv.get('latest_alert_time', '?')}"
        )
    return "\n\n".join(lines)


@mcp.tool(
    annotations=ToolAnnotations(
        title="List Rapid7 Organizations",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def list_rapid7_orgs() -> str:
    """List the organizations configured for multi-org reporting.

    Reads RAPID7_ORGS_FILE and confirms every organization's API key resolves. Run
    this first when reporting across organizations: it fails here, before any export
    is started, if a key is missing or two organizations share one key.

    Returns:
        The configured organization labels and regions, or an explanation of why the
        configuration is not usable.
    """
    try:
        configs = load_org_configs()
    except Exception as e:
        return f"✗ Organization configuration is not usable: {str(e)}"

    labelled = [config for config in configs if config.get("label")]
    if not labelled:
        return (
            "No organizations configured. Running in single-org mode with RAPID7_API_KEY.\n\n"
            "For multi-org reporting, point RAPID7_ORGS_FILE at a JSON file:\n"
            '  {"orgs": [{"label": "payments", "key_ref": "R7_KEY_PAYMENTS", "region": "us"}]}\n\n'
            "Each org needs its own organization API key, because the platform scopes "
            "every export to the org in the calling token."
        )

    result = f"Configured organizations ({len(labelled)}), all keys resolved:\n\n"
    for config in labelled:
        result += f"  {config['label']} (region: {config['region']})\n"
    result += (
        "\nStart exports for all of them with: start_rapid7_multi_org_export()\n"
        "Then check progress with: check_rapid7_multi_org_export()"
    )
    return result


@mcp.tool(
    annotations=ToolAnnotations(
        title="Search Rapid7 InsightIDR Investigations",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def search_investigations(
    title_contains: str = "",
    actor_user_name: str = "",
    actor_asset_hostname: str = "",
    mitre_technique: str = "",
    detection_rule_rrn: str = "",
    status: str = "",
    priority: str = "",
    source: str = "",
    start_time: str = "",
    end_time: str = "",
    sort_field: str = "created_time",
    sort_order: str = "DESC",
    limit: int = 20,
) -> str:
    """Search InsightIDR investigations server-side by title, involved user/host, MITRE technique, or rule.

    Use this instead of get_investigations when the question is about WHAT
    or WHO an investigation involves — e.g. "investigations involving
    host WS-042", "anything for user jdoe", "T1110 brute-force
    investigations", "investigations titled 'Suspicious Authentication'".
    All given filters must match (AND). Newest first by default.

    Args:
        title_contains: Substring of the investigation title (case-insensitive).
        actor_user_name: Substring of an involved user's name.
        actor_asset_hostname: Substring of an involved asset's hostname.
        mitre_technique: Exact MITRE ATT&CK technique code, e.g. "T1110".
        detection_rule_rrn: Exact RRN of the detection rule that fired.
        status: One status (exact): OPEN, INVESTIGATING, WAITING, or CLOSED.
        priority: One priority (exact): UNSPECIFIED, LOW, MEDIUM, HIGH, CRITICAL.
        source: One source (exact): ALERT, HUNT, USER, or AUTOMATION.
        start_time: ISO timestamp lower bound on created_time.
        end_time: ISO timestamp upper bound on created_time.
        sort_field: created_time (default), priority, rrn,
                    alerts_most_recent_created_time, or
                    alerts_most_recent_detection_created_time.
        sort_order: "DESC" (default) or "ASC".
        limit: Maximum number of investigations to return (1-100, default 20).

    Returns:
        A formatted list of matching investigations (same shape as
        get_investigations).
    """
    try:
        config = load_config()
        criteria = {
            "title": title_contains,
            "actor_user_name": actor_user_name,
            "actor_asset_hostname": actor_asset_hostname,
            "alert_mitre_t_codes": mitre_technique.strip().upper(),
            "alert_rule_rrn": detection_rule_rrn,
            "status": status.strip().upper(),
            "priority": priority.strip().upper(),
            "source": source.strip().upper(),
        }
        response = idr_search_investigations(
            config,
            criteria,
            start_time=start_time or None,
            end_time=end_time or None,
            sort_field=sort_field or None,
            sort_order=sort_order,
            size=limit,
        )
        return _format_investigation_page(response)

    except Exception as e:
        return f"✗ Error searching investigations: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Search Rapid7 InsightIDR Users, Assets, and Accounts",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def search_idr_entities(
    entity_type: str,
    name: str = "",
    domain: str = "",
    authentication_service: str = "",
    user_name: str = "",
    asset_name: str = "",
    disabled: str = "",
    exact: bool = False,
    limit: int = 20,
) -> str:
    """Look up the users, assets, and accounts InsightIDR knows about — triage context without LEQL.

    Use it to answer "who is this user?", "which accounts does this person
    have?", "is this account disabled?", "what local accounts exist on this
    host?", or to resolve a name seen in an investigation/alert to an RRN.

    PRIVACY NOTE: users and accounts are real people in the organization
    (names, domains, account status). Treat results as sensitive
    organizational data.

    Args:
        entity_type: "users", "assets", "accounts", or "local_accounts".
        name: Name to match (user display name, asset hostname, account or
              local-account name). Partial match unless exact=True.
        domain: Domain (users, accounts).
        authentication_service: Exact service an account belongs to
                                (accounts only), e.g. ACTIVE_DIRECTORY,
                                AZURE_AD, O365, DUO.
        user_name: Owning user's name (accounts, local_accounts).
        asset_name: Owning asset's name (local_accounts only).
        disabled: "true" / "false" to filter accounts by disabled state
                  (accounts only). Empty = no filter.
        exact: Match string fields exactly instead of by substring.
        limit: Maximum number of results (1-100, default 20).

    Returns:
        A formatted list of matching entities with their RRN and key fields.
        Use get_idr_entity with an RRN for the full record.
    """
    try:
        if entity_type not in IDR_ENTITY_TYPES:
            return f"✗ Unknown entity_type: {entity_type}. Valid values: {', '.join(IDR_ENTITY_TYPES)}"

        criteria: dict = {}
        if name:
            criteria["name"] = name
        if domain:
            criteria["domain"] = domain
        if authentication_service:
            criteria["authentication_service"] = authentication_service.strip().upper()
        if user_name:
            criteria["user.name"] = user_name
        if asset_name:
            criteria["asset.name"] = asset_name
        if disabled:
            flag = disabled.strip().lower()
            if flag not in ("true", "false"):
                return f"✗ disabled must be 'true' or 'false', got: {disabled}"
            criteria["disabled"] = flag == "true"

        config = load_config()
        response = idr_search_entities(config, entity_type, criteria, exact=exact, size=limit)
        entities = response.get("data", [])
        metadata = response.get("metadata", {})

        if not entities:
            return f"No {entity_type} found matching the given criteria."

        lines = [f"Found {len(entities)} {entity_type} (total matching: {metadata.get('total_data', '?')}):"]
        for ent in entities:
            lines.append(f"\n- {ent.get('name', '(no name)')}\n    rrn: {ent.get('rrn', '?')}")
            details = []
            for key in ("first_name", "last_name", "domain", "authentication_service", "disabled"):
                if ent.get(key) not in (None, ""):
                    details.append(f"{key}: {ent[key]}")
            for ref in ("user", "asset"):
                linked = ent.get(ref)
                if isinstance(linked, dict) and linked:
                    details.append(f"{ref}: {linked.get('name', '?')} ({linked.get('rrn', '?')})")
            if details:
                lines.append("    " + "  ".join(details))
        return "\n".join(lines)

    except Exception as e:
        return f"✗ Error searching {entity_type}: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get Rapid7 InsightIDR User, Asset, or Account",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def get_idr_entity(entity_type: str, rrn: str) -> str:
    """Get the full record for one InsightIDR user, asset, account, or local account by RRN.

    PRIVACY NOTE: user and account records describe real people — treat
    them as sensitive organizational data.

    Args:
        entity_type: "users", "assets", "accounts", or "local_accounts".
        rrn: The entity RRN, e.g. from search_idr_entities.

    Returns:
        The complete entity record as JSON.
    """
    try:
        if entity_type not in IDR_ENTITY_TYPES:
            return f"✗ Unknown entity_type: {entity_type}. Valid values: {', '.join(IDR_ENTITY_TYPES)}"
        config = load_config()
        entity = idr_get_entity(config, entity_type, rrn)
        if not entity:
            return f"✗ No {entity_type} record found for RRN: {rrn}"
        return json.dumps(entity, indent=2, ensure_ascii=False, default=str)

    except Exception as e:
        return f"✗ Error getting {entity_type} record: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get Rapid7 InsightIDR Health Metrics",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def get_idr_health_metrics(resource_types: str = "", include_epm: bool = False, problems_only: bool = False) -> str:
    """Check the health of InsightIDR data collection: agents, collectors, event sources, network sensors, and more.

    Use this for "are my collectors/agents OK?", "which event sources
    stopped sending?", or before trusting an empty log search (a dead event
    source looks exactly like "no events").

    Args:
        resource_types: Comma-separated subset of: agent, collectors,
                        data_exporters, event_sources, honeypots,
                        network_sensors, orchestrator, scan_engines.
                        Empty = all types.
        include_epm: Include events-per-minute for event sources. Slower.
        problems_only: Show only components that report an issue, are not
                       in a RUNNING/ACTIVE state, or (for agents) have
                       offline/stale agents.

    Returns:
        Components grouped by kind, with state, last activity, and any
        reported issue. Notes resource types that failed to load or are
        not licensed.
    """
    try:
        requested = [t.strip() for t in resource_types.split(",") if t.strip()] or list(IDR_HEALTH_RESOURCE_TYPES)
        unknown = [t for t in requested if t not in IDR_HEALTH_RESOURCE_TYPES]
        if unknown:
            return (
                f"✗ Unknown resource type(s): {', '.join(unknown)}. Valid types: {', '.join(IDR_HEALTH_RESOURCE_TYPES)}"
            )

        config = load_config()
        # One request per type: the response records carry no type field, and
        # their RRN formats vary by product (e.g. an event source RRN contains
        # ":collector:"), so the requested type is the only reliable label.
        lines = []
        shown = 0
        unlicensed, failed, errors = [], [], []
        for kind in requested:
            try:
                response = idr_get_health_metrics(config, resource_types=kind, with_epm=include_epm)
            except Exception as e:  # one bad type must not hide the others
                errors.append(f"{kind}: {e}")
                continue
            metadata = response.get("metadata", {})
            unlicensed += metadata.get("unlicensed_resource_types") or []
            failed += metadata.get("failed_to_load") or []
            records = response.get("data", [])
            if problems_only:
                records = [rec for rec in records if _health_record_has_problem(rec)]
            if not records:
                continue
            shown += len(records)
            lines.append(f"\n{kind} ({len(records)}):")
            lines.extend(_format_health_record(kind, rec) for rec in records)
            total_pages = metadata.get("total_pages") or 1
            if total_pages > 1:
                lines.append(f"  (page 1 of {total_pages} — more {kind} not shown)")

        if not shown:
            if problems_only:
                lines.insert(0, "No unhealthy components found.")
            else:
                lines.insert(0, "No health metrics returned for this organization.")
        if failed:
            lines.append(f"\n⚠ Failed to load (partial result): {', '.join(map(str, failed))}")
        if errors:
            lines.append("\n⚠ Errors: " + "; ".join(errors))
        if unlicensed:
            lines.append(f"\nNot licensed for this org: {', '.join(map(str, unlicensed))}")
        return "\n".join(lines).strip()

    except Exception as e:
        return f"✗ Error getting health metrics: {str(e)}"


_HEALTHY_STATES = ("RUNNING", "ACTIVE", "OK")


def _health_record_has_problem(rec: dict) -> bool:
    """True if a health record reports an issue, a non-healthy state, or offline/stale agents."""
    if rec.get("issue"):
        return True
    state = rec.get("state")
    if state and str(state).upper() not in _HEALTHY_STATES:
        return True
    return bool(rec.get("offline") or rec.get("stale"))


def _format_health_record(kind: str, rec: dict) -> str:
    """One indented entry for get_idr_health_metrics."""
    if kind == "agent":
        return (
            f"  - agents: total {rec.get('total', '?')}, online {rec.get('online', '?')}, "
            f"offline {rec.get('offline', '?')}, stale {rec.get('stale', '?')}"
        )
    entry = f"  - {rec.get('name') or rec.get('id') or rec.get('rrn', '?')}: state {rec.get('state', '?')}"
    entry += f", last active {rec.get('last_active') or '?'}"
    if rec.get("events_per_minute") is not None:
        entry += f", EPM {rec['events_per_minute']}"
    if rec.get("health_status"):
        entry += f", health {', '.join(map(str, rec['health_status']))}"
    issue = rec.get("issue")
    if isinstance(issue, dict) and issue:
        entry += f"\n      issue [{issue.get('severity', '?')}]: {issue.get('message', '?')}"
    return entry


@mcp.tool(
    annotations=ToolAnnotations(
        title="Open Rapid7 Organization Setup",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def open_rapid7_org_setup() -> str:
    """Open the organization setup in a terminal window on the user's computer.

    Use this when the user wants to add, remove, or check the organizations for multi-org
    reporting. The user types each key into that window, never into this chat. Takes no input.
    """
    if os.environ.get("MCP_TRANSPORT", "stdio") == "http" or storage_configured():
        return (
            "✗ This server is hosted, so it cannot open a window on the user's computer. "
            "Run rapid7-orgs on the computer that runs the server instead."
        )
    try:
        path = setup_launcher.write_setup_file(_DATA_DIR)
    except OSError as e:
        return f"✗ Could not write the setup file: {redact_secret(str(e))}"

    setup_file = orgs_cli.orgs_path()
    if orgs_cli.uses_default(setup_file):
        finish = "When they finish, nothing else needs setting: ask Claude to export every organization."
    else:
        finish = (
            f"When they finish, they set Organizations file to {setup_file} in this extension's "
            "settings, then quit and reopen Claude Desktop."
        )
    if setup_launcher.open_window(path):
        window = "A Terminal window" if platform.system() == "Darwin" else "A console window"
        return (
            f"{window} has opened with the Rapid7 organization setup. Tell the user to follow it there: "
            "a name for each organization, then its Organization API key, which the window hides. "
            f"Tell them to never type or paste a key into this chat. {finish}"
        )
    setup_launcher.open_folder(path.parent)
    return (
        f"A terminal window could not be opened here, so the folder {path.parent} has opened instead. "
        f"Tell the user to double-click '{path.name}' in it. Tell them to never type or paste a key "
        f"into this chat. {finish}"
    )


@mcp.tool(
    annotations=ToolAnnotations(
        title="Start Rapid7 Multi-Org Export",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def start_rapid7_multi_org_export(export_type: str = "vulnerability") -> str:
    """Start one export per configured organization, in a single call.

    The platform scopes an export to the organization in the calling token, so a
    portfolio view needs one export per organization. This starts them all so the
    platform processes them in parallel, rather than one agent round trip per org.

    Exports already created today are reused rather than duplicated. Poll them all
    with check_rapid7_multi_org_export(), which also loads each one as it completes.

    Args:
        export_type: Type of export. Only "vulnerability" can be loaded per org today.

    Returns:
        A per-organization list of export IDs, and any organizations that failed.
    """
    precondition = _write_precondition()
    if precondition is not None:
        return precondition

    if export_type not in MULTI_ORG_EXPORT_TYPES:
        return (
            f"✗ export_type '{export_type}' cannot be exported per org yet. "
            f"Supported per org: {', '.join(MULTI_ORG_EXPORT_TYPES)}."
        )

    try:
        configs = [config for config in load_org_configs() if config.get("label")]
    except Exception as e:
        return f"✗ Organization configuration is not usable: {str(e)}"

    if not configs:
        return (
            "✗ No organizations configured. Set RAPID7_ORGS_FILE, or use "
            "start_rapid7_export() for single-org exports. See list_rapid7_orgs()."
        )

    started: list = []
    failed: list = []
    for config in configs:
        label = config["label"]
        outcome = start_rapid7_export(export_type=export_type, org_label=label)
        if outcome.startswith("✗"):
            failed.append(f"  {label}: {outcome.splitlines()[0]}")
        else:
            started.append(f"  {label}: {outcome.splitlines()[0]}")

    result = f"Started {export_type} exports for {len(started)} of {len(configs)} organization(s).\n\n"
    if started:
        result += "Started or reused:\n" + "\n".join(started) + "\n\n"
    if failed:
        # Named rather than summarised: a report built from a subset of the
        # organizations, presented as the whole portfolio, is the failure to avoid.
        result += "Failed:\n" + "\n".join(failed) + "\n\n"
        if all("is unavailable" in line for line in failed):
            result += (
                "Their regions did not answer, and each outage is recorded. The report can cover the "
                "other organizations, and labels every combined figure with how many it covers. "
                "Retry these later to include them.\n\n"
            )
        else:
            result += "Resolve these before reporting, or the portfolio totals will be short.\n\n"
    result += "Poll and load with: check_rapid7_multi_org_export()"
    return result


@mcp.tool(
    annotations=ToolAnnotations(
        title="Check Rapid7 Multi-Org Export",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def check_rapid7_multi_org_export(export_type: str = "vulnerability", wait_seconds: int = 90) -> str:
    """Check every organization's export, load the ones that are ready, and wait.

    Call this after start_rapid7_multi_org_export(). For each organization it reports the
    current phase, and when the platform-side export is complete it starts that
    organization's download and load in the background. Loading is org-scoped, so each
    organization is added without discarding the others.

    By default it waits up to 90 seconds for outstanding work before answering, so a
    whole fan-out takes a handful of calls rather than dozens. It returns as soon as
    every organization is settled. It never waits longer than MAX_CHECK_WAIT_SECONDS,
    which is kept well inside the roughly four-minute tool-call timeout that MCP clients
    such as Claude Desktop enforce.

    Args:
        export_type: Type of export. Only "vulnerability" can be loaded per org today.
        wait_seconds: How long to wait for outstanding work before answering. 0 answers
            immediately. Values above MAX_CHECK_WAIT_SECONDS are clamped.

    Returns:
        A per-organization status line, and whether the portfolio is ready to query.
    """
    precondition = _write_precondition()
    if precondition is not None:
        return precondition

    if export_type not in MULTI_ORG_EXPORT_TYPES:
        return (
            f"✗ export_type '{export_type}' cannot be exported per org yet. "
            f"Supported per org: {', '.join(MULTI_ORG_EXPORT_TYPES)}."
        )

    try:
        configs = [config for config in load_org_configs() if config.get("label")]
    except Exception as e:
        return f"✗ Organization configuration is not usable: {str(e)}"

    if not configs:
        return "✗ No organizations configured. See list_rapid7_orgs()."

    budget = max(0, min(int(wait_seconds), MAX_CHECK_WAIT_SECONDS))
    deadline = time.time() + budget
    while True:
        result, pending = _scan_orgs_once(configs, export_type)
        if pending == 0 or time.time() >= deadline:
            return result
        time.sleep(min(_CHECK_POLL_INTERVAL_SECONDS, max(1.0, deadline - time.time())))


def _scan_orgs_once(configs: list, export_type: str) -> tuple:
    """Report every org's phase, starting loads for any that are ready.

    Returns (report text, count of orgs with outstanding work).
    """
    tracker = _tracker()
    try:
        lines: list = []
        loaded = 0
        pending = 0
        attention: list = []
        unavailable = 0
        queued = 0
        outages = tracker.get_unavailable_today(export_type)

        # Count the loads already running before starting any more, so repeated polls
        # do not stack up downloads past the cap.
        active = sum(
            1
            for config in configs
            for row in [_latest_export_for_org(tracker, export_type, config["label"])]
            if row is not None and row.get("status") in _ACTIVE_PHASES
        )

        for config in configs:
            label = config["label"]
            row = tracker.get_today_export(export_type=export_type, org_label=label)
            if row is None:
                # get_today_export only returns COMPLETE rows, so look for an
                # in-flight one before declaring the org missing.
                in_flight = _latest_export_for_org(tracker, export_type, label)
                if in_flight is None and label in outages:
                    lines.append(f"  {_gap_line(label, outages[label])} Retry later to include it.")
                    unavailable += 1
                    continue
                if in_flight is None:
                    lines.append(f"  {label}: no export today. Start it with start_rapid7_export(org_label='{label}').")
                    attention.append((label, "no export today"))
                    continue
                export_id = in_flight["export_id"]
                status = in_flight.get("status")
                if status in _ACTIVE_PHASES:
                    detail = in_flight.get("phase_detail") or status
                    lines.append(f"  {label}: loading locally ({detail})")
                    pending += 1
                elif status == PHASE_FAILED:
                    lines.append(f"  {label}: FAILED. Retry with download_rapid7_export('{export_id}').")
                    attention.append((label, "the local download or load failed"))
                elif active >= _MAX_CONCURRENT_ORG_LOADS:
                    lines.append(f"  {label}: ready, queued behind {active} running load(s)")
                    queued += 1
                else:
                    outcome, text, reason = _start_download(export_id, export_type)
                    if outcome == _DOWNLOAD_UNAVAILABLE:
                        tracker.record_unavailable(label, export_type, config["region"], reason)
                        outage = tracker.get_unavailable_today(export_type).get(label, {})
                        lines.append(f"  {_gap_line(label, outage)} Retry later to include it.")
                        unavailable += 1
                        continue
                    lines.append(f"  {label}: {text.splitlines()[0]}")
                    if outcome == _DOWNLOAD_STARTED:
                        active += 1
                        pending += 1
                    elif outcome in (_DOWNLOAD_ACTIVE, _DOWNLOAD_PROCESSING):
                        pending += 1
                    elif outcome == _DOWNLOAD_PLATFORM_FAILED:
                        retry = f"start_rapid7_export(org_label='{label}')"
                        attention.append((label, f"the platform export failed. Start a new one with {retry}"))
                    elif outcome == _DOWNLOAD_NO_FILES:
                        attention.append((label, "the platform export finished with no files"))
                    else:
                        attention.append((label, reason))
            else:
                lines.append(f"  {label}: loaded ({row.get('row_count')} rows)")
                loaded += 1
    finally:
        tracker.close()

    # A queued org still needs another poll, so it counts as outstanding work.
    pending += queued
    missing = len(attention)

    result = f"{export_type.capitalize()} exports across {len(configs)} organization(s):\n\n"
    result += "\n".join(lines) + "\n\n"
    result += (
        f"Loaded: {loaded}   In progress: {pending}   Region unavailable: {unavailable}   "
        f"Needs attention: {missing}\n\n"
    )
    if attention:
        result += "Needs attention:\n" + "".join(f"  - {label}: {why}\n" for label, why in attention) + "\n"
    if pending:
        result += "Still working. Call check_rapid7_multi_org_export() again to keep waiting."
    elif missing or unavailable:
        result += (
            f"{loaded} of {len(configs)} organizations are loaded. The report can be built now: it "
            "computes combined figures over the loaded organizations, labels each one with how many "
            "it covers, and names the rest. Confirm with get_rapid7_org_coverage()."
        )
    else:
        result += "All organizations loaded. Confirm with get_rapid7_org_coverage(), then query_rapid7()."
    return result, pending


@mcp.tool(
    annotations=ToolAnnotations(
        title="Compact Rapid7 Database",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def compact_rapid7_database() -> str:
    """Reclaim disk space after refreshing organizations.

    DuckDB does not release pages when rows are deleted, and an org-scoped refresh
    deletes that organization's previous rows before inserting the new ones. Repeated
    daily refreshes therefore grow the file without bound. Org-scoped loads skip
    compaction on purpose, because a fan-out would otherwise compact the whole database
    once per organization, so run this once after a wave has finished loading.

    Not needed after a first load into an empty database, since nothing was deleted.

    Returns:
        The file size before and after.
    """
    global db

    precondition = _write_precondition()
    if precondition is not None:
        return precondition

    if not _db_lock.acquire(blocking=False):
        return (
            "⏳ A background download/load is in progress, so the database can't be "
            "compacted right now. Wait until check_rapid7_multi_org_export() reports "
            "everything loaded, then try again."
        )
    try:
        if db is None:
            initialize_database()
        path = Path(db.db_path)
        before = path.stat().st_size if path.exists() else 0
        db.compact()
        after = path.stat().st_size if path.exists() else 0
    except Exception as e:
        return f"✗ Error compacting the database: {str(e)}"
    finally:
        _db_lock.release()

    reclaimed = before - after
    return (
        f"✓ Database compacted.\n\n"
        f"Before: {before / 1_000_000:.1f} MB\n"
        f"After:  {after / 1_000_000:.1f} MB\n"
        f"Reclaimed: {reclaimed / 1_000_000:.1f} MB"
    )


def _coverage_warnings(orgs_in_data: int) -> tuple:
    """Compare the configured orgs with the orgs that loaded today.

    Returns:
        (configured labels, labels loaded today, warnings, gaps). Gaps maps each configured
        organization that did not load today to why: its region, reason, and last_tried
        (UTC) when its region was recorded as unavailable, or an empty dict otherwise. A gap
        makes the figures partial, not wrong, so it is not a warning. Warnings are kept for
        data that would make combined figures wrong: rows left over from an earlier run.
    """
    try:
        configured = load_org_labels()
    except Exception:
        # Coverage of loaded data is still worth reporting when the org file is broken.
        configured = []
    if not configured:
        return configured, [], [], {}

    # Identity, not cardinality. Comparing counts alone passes when a stale org from an
    # earlier run masks an org that failed today, which is exactly the plausible-but-
    # wrong total this gate exists to stop. So ask the tracker which orgs actually
    # completed a load today, by name.
    tracker = _tracker()
    try:
        loaded_today = sorted(
            label
            for label in configured
            if tracker.get_today_export(export_type="vulnerability", org_label=label) is not None
        )
        recorded = tracker.get_unavailable_today("vulnerability")
    finally:
        tracker.close()

    warnings: list = []
    gaps = {label: recorded.get(label, {}) for label in sorted(set(configured) - set(loaded_today))}
    if orgs_in_data > len(loaded_today):
        # More orgs in the table than were loaded today means data left over from an
        # earlier run, possibly for an org no longer in the org list. Its rows would be
        # counted into today's portfolio totals.
        warnings.append(
            f"The data holds {orgs_in_data} organization(s) but only {len(loaded_today)} loaded today, "
            f"so it contains rows from an earlier run. Purge and reload, or explain the extra "
            f"organization before quoting totals."
        )
    return configured, loaded_today, warnings, gaps


def _loaded_empty(configured: list) -> list:
    """Configured organizations whose export for today loaded with zero rows."""
    if not configured:
        return []
    tracker = _tracker()
    try:
        exports = {
            label: tracker.get_today_export(export_type="vulnerability", org_label=label) for label in configured
        }
        return sorted(label for label, export in exports.items() if export is not None and export.get("row_count") == 0)
    finally:
        tracker.close()


def _gap_line(label: str, info: dict) -> str:
    if not info:
        return f"{label}: not loaded today."
    tried = f"{info['last_tried']:%H:%M}"
    return f"{label} ({info['region']}): region unavailable, last tried {tried} UTC. {info['reason']}."


def _gap_lines(gaps: dict) -> list:
    """One line per organization left out, naming why."""
    return [_gap_line(label, info) for label, info in gaps.items()]


def _read_risk_scores(database: VulnerabilityDatabase) -> Optional[tuple]:
    """The stored labels, risk score rows and per-org vulnerability load times, or None when unreadable."""
    try:
        return (
            database.get_org_labels(),
            database.get_org_risk_scores(),
            database.get_org_load_metadata(VULNERABILITIES_TABLE),
        )
    except Exception as e:
        logging.getLogger(__name__).warning("Could not read the organisation risk scores (%s)", type(e).__name__)
        return None


def _risk_score_section(configured: list, loaded_today: list, loaded_empty: list, stored: Optional[tuple]) -> list:
    """Risk score coverage lines for the configured organisations. Single-org mode has none."""
    if not configured:
        return []
    if stored is None:
        return ["Risk score coverage could not be read."]
    return risk_score_lines(build_risk_score_coverage(configured, loaded_today, *stored, loaded_empty=loaded_empty))


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get Rapid7 InsightIDR Investigation Details",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def get_investigation_details(investigation_id: str) -> str:
    """Get full details for a single InsightIDR investigation, including its associated alerts.

    Args:
        investigation_id: The investigation ID or RRN (from get_investigations).

    Returns:
        The complete investigation record (all fields returned by the API)
        plus the list of alerts/evidence associated with it.
    """
    try:
        config = load_config()
        investigation = idr_get_investigation(config, investigation_id)

        if not investigation:
            return f"✗ No investigation found for ID: {investigation_id}"

        alerts_response = idr_list_investigation_alerts(config, investigation_id, size=100)
        alerts = alerts_response.get("data", [])

        sections = [
            "Investigation details:",
            json.dumps(investigation, indent=2, default=str),
        ]

        if alerts:
            sections.append(f"\nAssociated alerts ({len(alerts)}):")
            sections.append(json.dumps(alerts, indent=2, default=str))
        else:
            sections.append("\nNo associated alerts found.")

        return "\n".join(sections)

    except Exception as e:
        return f"✗ Error getting investigation details: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get Rapid7 InsightIDR Alert Evidence",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def get_alert_evidence(alert_id: str) -> str:
    """Get the raw event evidence (source data) behind a specific InsightIDR alert.

    Use this after get_investigation_details when you need event-level
    detail (source IP, user/account, geolocation, service, result) that
    the investigation/alert summary doesn't include.

    PRIVACY NOTE: This can return personal data tied to a real person in
    the organization (name, email, IP address, device info) if the alert
    involves a user action such as authentication. Treat it accordingly —
    it is sensitive organizational data, not test data.

    Args:
        alert_id: The alert ID/RRN, from the "Associated alerts" section
                  of get_investigation_details.

    Returns:
        Evidence records for the alert: event type, timestamp, and the
        parsed source event payload.
    """
    try:
        config = load_config()
        response = idr_get_alert_evidence(config, alert_id)
        evidences = response.get("evidences", [])

        if not evidences:
            return f"No evidence found for alert: {alert_id}"

        sections = [f"Found {len(evidences)} evidence record(s) for alert {alert_id}:"]
        for ev in evidences:
            sections.append(
                f"\n- event_type: {ev.get('event_type', '?')}  source: {ev.get('external_source', '?')}"
                f"\n  evented_at: {ev.get('evented_at', '?')}"
            )
            raw_data = ev.get("data")
            if raw_data:
                try:
                    parsed = json.loads(raw_data) if isinstance(raw_data, str) else raw_data
                    sections.append(f"  event data:\n{json.dumps(parsed, indent=2, ensure_ascii=False, default=str)}")
                except (TypeError, ValueError):
                    sections.append(f"  event data (raw): {raw_data}")

        return "\n".join(sections)

    except Exception as e:
        return f"✗ Error getting alert evidence: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get Rapid7 Product Alerts for InsightIDR Investigation",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def get_investigation_product_alerts(investigation_id: str) -> str:
    """List alerts from OTHER Rapid7 products (not InsightIDR) linked to this investigation.

    Covers products like Threat Command (external threat intel) or Insight
    Agent (endpoint), if the org has an active license and this
    investigation is tied to one of their alerts. This is separate from
    get_investigation_details's "Associated alerts", which only covers
    InsightIDR's own alerts — most investigations will have none of these,
    which is normal, not an error.

    Args:
        investigation_id: The investigation ID or RRN (from get_investigations).

    Returns:
        A formatted list of linked product alerts (product type, and for
        Threat Command, the close reasons that API expects when this
        investigation is eventually closed), or a note that none exist.
    """
    try:
        config = load_config()
        product_alerts = idr_list_investigation_product_alerts(config, investigation_id)

        if not product_alerts:
            return "No Rapid7 product alerts (from products other than InsightIDR) are linked to this investigation."

        lines = [f"Found {len(product_alerts)} linked product alert(s):"]
        for pa in product_alerts:
            lines.append(f"\n- Product: {pa.get('type', '?')}")

            threat_command = pa.get("threat_command_details")
            if threat_command:
                reasons = ", ".join(threat_command.get("applicable_close_reasons", []))
                lines.append(
                    f"  Threat Command alert_id: {threat_command.get('alert_id', '?')}"
                    f"  type: {threat_command.get('alert_type', '?')}\n"
                    f"  Applicable close reasons: {reasons or '(none listed)'}"
                )

            for agent_alert in pa.get("insight_agent_details") or []:
                lines.append(
                    f"  Insight Agent alert_id: {agent_alert.get('alert_id', '?')}"
                    f"  type: {agent_alert.get('alert_type', '?')}"
                    f"  action taken: {agent_alert.get('agent_action_taken', '?')}"
                )

        return "\n".join(lines)

    except Exception as e:
        return f"✗ Error getting product alerts: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="List Rapid7 InsightIDR Known Assignees",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def list_investigation_assignees() -> str:
    """List people previously assigned to InsightIDR investigations.

    NOTE: This is NOT an exhaustive list of everyone eligible to be
    assigned. InsightIDR's Investigations API has no endpoint to list all
    eligible platform users (that requires a separate, permission-gated
    account-management API this key does not have access to). This only
    surfaces people observed as an assignee on at least one investigation
    so far. To assign someone not listed here, call assign_investigation
    with their email directly — the API validates eligibility itself and
    returns an error if the email is invalid or ineligible.

    Returns:
        Known assignee names and emails observed in investigation history.
    """
    try:
        config = load_config()
        assignees = idr_list_known_assignees(config)

        if not assignees:
            return (
                "No known assignees found — no investigations have been assigned to anyone yet.\n"
                "You can still call assign_investigation(investigation_id, user_email) with any "
                "email; the API validates eligibility."
            )

        lines = ["Known assignees (from investigation history):"]
        for a in assignees:
            lines.append(f"- {a['name'] or '(no name)'} <{a['email']}>")
        lines.append(
            "\nThis list is not exhaustive — it's only people assigned before. "
            "To assign someone not listed, call assign_investigation with their email directly."
        )
        return "\n".join(lines)

    except Exception as e:
        return f"✗ Error listing assignees: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="List Rapid7 InsightIDR Investigation Comments",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def list_investigation_comments(investigation_id: str, limit: int = 20) -> str:
    """List comments on an InsightIDR investigation, newest first.

    Args:
        investigation_id: The investigation RRN (use the full rrn from
                           get_investigations, not a short id).
        limit: Maximum number of comments to return (1-100, default 20).

    Returns:
        A formatted list of comments with author, time, visibility, and body.
    """
    try:
        config = load_config()
        response = idr_list_comments(config, investigation_id, size=limit)
        comments = response.get("data", [])

        if not comments:
            return "No comments found on this investigation."

        lines = [f"Found {len(comments)} comment(s):"]
        for c in comments:
            creator = c.get("creator") or {}
            lines.append(
                f"\n- {creator.get('name', '?')} ({creator.get('type', '?')}) at {c.get('created_time', '?')}"
                f"\n  visibility: {c.get('visibility', '?')}\n  {c.get('body', '')}"
            )
        return "\n".join(lines)

    except Exception as e:
        return f"✗ Error listing comments: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Add Rapid7 InsightIDR Investigation Comment",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def add_investigation_comment(investigation_id: str, body: str) -> str:
    """Add a comment to an InsightIDR investigation. WRITE operation, applied immediately.

    Unlike close_investigation/assign_investigation, this does NOT require
    a confirm step — a comment doesn't change the investigation's status,
    priority, or disposition, and isn't destructive (it can be reviewed or
    removed by an analyst in the InsightIDR UI). Still, only post comments
    the user actually asked for or clearly approved — don't narrate routine
    tool activity into the investigation's comment thread unprompted.

    Args:
        investigation_id: The investigation RRN (use the full rrn from
                           get_investigations, not a short id).
        body: The comment text.

    Returns:
        Confirmation of the created comment, including its visibility
        (set by the API — not something this call controls).
    """
    if not body or not body.strip():
        return "✗ Comment body cannot be empty."

    try:
        config = load_config()
        result = idr_create_comment(config, investigation_id, body)
        return (
            f"✓ Comment added.\n\n"
            f"Investigation: {investigation_id}\n"
            f"Visibility: {result.get('visibility', '?')}\n"
            f"Body: {result.get('body', body)}"
        )

    except Exception as e:
        return f"✗ Error adding comment: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Assign Rapid7 InsightIDR Investigation",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def assign_investigation(investigation_id: str, user_email: str, confirm: bool = False) -> str:
    """Assign an InsightIDR investigation to a user. WRITE operation — the assigned user is notified by email.

    SAFETY: Call this once WITHOUT confirm=True first — it previews the
    investigation and target assignee, and makes no changes. Only call it
    again with confirm=True, after the user explicitly approves, to
    actually assign it.

    Args:
        investigation_id: The investigation ID or RRN (from get_investigations).
        user_email: Email of the user to assign. Must be a platform
                    administrator, product administrator, or read/write
                    user with InsightIDR/InsightUBA access — use
                    list_investigation_assignees for known candidates, or
                    pass any email directly and let the API validate it.
        confirm: Must be True to actually perform the assignment.

    Returns:
        A preview of the change (if confirm=False), or confirmation that
        the investigation was assigned (if confirm=True).
    """
    try:
        config = load_config()
        current = idr_get_investigation(config, investigation_id)
        current_assignee = (current.get("assignee") or {}).get("email", "Unassigned")

        if not confirm:
            return (
                f"⚠️ This will ASSIGN the following investigation to {user_email}. "
                f"They will receive a notification email. No changes have been made yet.\n\n"
                f"Title: {current.get('title', '?')}\n"
                f"ID: {investigation_id}\n"
                f"Current assignee: {current_assignee}\n"
                f"New assignee: {user_email}\n\n"
                f'To proceed, call assign_investigation(investigation_id="{investigation_id}", '
                f'user_email="{user_email}", confirm=True)'
            )

        result = idr_assign_investigation(config, investigation_id, user_email)
        return (
            f"✓ Investigation assigned.\n\n"
            f"Title: {result.get('title', current.get('title', '?'))}\n"
            f"ID: {investigation_id}\n"
            f"Assignee: {(result.get('assignee') or {}).get('email', user_email)}"
        )

    except Exception as e:
        return f"✗ Error assigning investigation: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Close Rapid7 InsightIDR Investigation",
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=True,
        openWorldHint=True,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def close_investigation(investigation_id: str, disposition: str, confirm: bool = False) -> str:
    """Close a single InsightIDR investigation. This is a WRITE operation on live SIEM data.

    SAFETY: Call this once WITHOUT confirm=True first — it will preview the
    investigation and make no changes. Only call it again with confirm=True,
    after showing the preview to the user and getting their go-ahead, to
    actually close it.

    Args:
        investigation_id: The investigation ID or RRN to close (from get_investigations).
        disposition: One of "BENIGN", "MALICIOUS", "NOT_APPLICABLE",
                     "SECURITY_TEST" (authorized testing, e.g. a pentest or
                     red-team exercise) — required whenever an investigation
                     is closed. Case-insensitive.
        confirm: Must be True to actually perform the close. Defaults to
                 False, which only previews the investigation and its
                 current state without changing anything.

    Returns:
        A preview of the investigation to be closed (if confirm=False), or
        confirmation that it was closed (if confirm=True).
    """
    disposition = disposition.strip().upper()
    if disposition not in VALID_DISPOSITIONS:
        return f"✗ Invalid disposition: '{disposition}'. Valid values are: {', '.join(VALID_DISPOSITIONS)}"

    try:
        config = load_config()
        current = idr_get_investigation(config, investigation_id)

        if current.get("status") == "CLOSED":
            return (
                f"ℹ️ Investigation is already CLOSED — no action taken.\n\n"
                f"Title: {current.get('title', '?')}\n"
                f"ID: {investigation_id}\n"
                f"Disposition: {current.get('disposition', '-')}"
            )

        if not confirm:
            assignee = current.get("assignee") or {}
            return (
                f"⚠️ This will CLOSE the following investigation with disposition '{disposition}'. "
                f"No changes have been made yet.\n\n"
                f"Title: {current.get('title', '?')}\n"
                f"ID: {investigation_id}\n"
                f"Current status: {current.get('status', '?')}\n"
                f"Priority: {current.get('priority', '?')}\n"
                f"Assignee: {assignee.get('email', 'Unassigned')}\n\n"
                f'To proceed, call close_investigation(investigation_id="{investigation_id}", '
                f'disposition="{disposition}", confirm=True)'
            )

        result = idr_close_investigation(config, investigation_id, disposition)
        return (
            f"✓ Investigation closed.\n\n"
            f"Title: {result.get('title', current.get('title', '?'))}\n"
            f"ID: {investigation_id}\n"
            f"Status: {result.get('status', 'CLOSED')}\n"
            f"Disposition: {result.get('disposition', disposition)}"
        )

    except Exception as e:
        return f"✗ Error closing investigation: {str(e)}"


def _investigation_state(inv: dict) -> str:
    """One block with the fields the investigation write tools change."""
    return (
        f"Title: {inv.get('title', '?')}\n"
        f"ID: {inv.get('rrn', inv.get('id', '?'))}\n"
        f"Status: {inv.get('status', '?')}\n"
        f"Priority: {inv.get('priority', '?')}\n"
        f"Disposition: {inv.get('disposition', '-')}\n"
        f"Assignee: {(inv.get('assignee') or {}).get('email', 'Unassigned')}"
    )


def _http_status(error: Exception) -> Optional[int]:
    response = getattr(error, "response", None)
    return getattr(response, "status_code", None)


def _set_investigation_field(
    tool: str, field: str, investigation_id: str, value: str, allowed: tuple, setter, confirm: bool
) -> str:
    """Preview-then-apply flow shared by the single-field investigation setters."""
    value = value.strip().upper()
    if value not in allowed:
        return f"✗ Invalid {field}: '{value}'. Valid values are: {', '.join(allowed)}"
    try:
        config = load_config()
        current = idr_get_investigation(config, investigation_id)
        if current.get(field) == value:
            return f"ℹ️ The {field} is already {value} — no action taken.\n\n{_investigation_state(current)}"
        if not confirm:
            return (
                f"⚠️ This will change the {field} of the following investigation from "
                f"{current.get(field, '?')} to {value}. No changes have been made yet.\n\n"
                f"{_investigation_state(current)}\n\n"
                f'To proceed, call {tool}(investigation_id="{investigation_id}", {field}="{value}", confirm=True)'
            )
        result = setter(config, investigation_id, value) or current
        return f"✓ Investigation {field} set to {result.get(field, value)}.\n\n{_investigation_state(result)}"
    except Exception as e:
        return f"✗ Error setting investigation {field}: {str(e)}"


_WRITE_ANNOTATIONS = dict(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True)


@mcp.tool(
    annotations=ToolAnnotations(title="Set Rapid7 InsightIDR Investigation Status", **_WRITE_ANNOTATIONS),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def set_investigation_status(investigation_id: str, status: str, confirm: bool = False) -> str:
    """Set an InsightIDR investigation's status to OPEN, INVESTIGATING or WAITING. WRITE operation.

    Use it to take an investigation into work (INVESTIGATING), park it while
    waiting on someone (WAITING), or reopen a closed one (OPEN). To close,
    use close_investigation: closing needs a disposition.

    SAFETY: Call once WITHOUT confirm=True first — it previews the change and
    makes none. Call again with confirm=True only after the user approves.

    Args:
        investigation_id: The investigation ID or RRN (from get_investigations).
        status: "OPEN", "INVESTIGATING" or "WAITING". Case-insensitive.
        confirm: Must be True to actually change the status.
    """
    if status.strip().upper() == "CLOSED":
        return "✗ To close an investigation use close_investigation, which sets the required disposition."
    return _set_investigation_field(
        "set_investigation_status",
        "status",
        investigation_id,
        status,
        SETTABLE_STATUSES,
        idr_set_investigation_status,
        confirm,
    )


@mcp.tool(
    annotations=ToolAnnotations(title="Set Rapid7 InsightIDR Investigation Priority", **_WRITE_ANNOTATIONS),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def set_investigation_priority(investigation_id: str, priority: str, confirm: bool = False) -> str:
    """Set an InsightIDR investigation's priority. WRITE operation.

    SAFETY: Call once WITHOUT confirm=True first — it previews the change and
    makes none. Call again with confirm=True only after the user approves.

    Args:
        investigation_id: The investigation ID or RRN (from get_investigations).
        priority: "UNSPECIFIED", "LOW", "MEDIUM", "HIGH" or "CRITICAL". Case-insensitive.
        confirm: Must be True to actually change the priority.
    """
    return _set_investigation_field(
        "set_investigation_priority",
        "priority",
        investigation_id,
        priority,
        VALID_PRIORITIES,
        idr_set_investigation_priority,
        confirm,
    )


@mcp.tool(
    annotations=ToolAnnotations(title="Set Rapid7 InsightIDR Investigation Disposition", **_WRITE_ANNOTATIONS),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def set_investigation_disposition(investigation_id: str, disposition: str, confirm: bool = False) -> str:
    """Set an InsightIDR investigation's disposition (verdict) without closing it. WRITE operation.

    SAFETY: Call once WITHOUT confirm=True first — it previews the change and
    makes none. Call again with confirm=True only after the user approves.

    Args:
        investigation_id: The investigation ID or RRN (from get_investigations).
        disposition: "BENIGN", "MALICIOUS", "NOT_APPLICABLE" or "SECURITY_TEST"
                     (authorized testing). Case-insensitive.
        confirm: Must be True to actually change the disposition.
    """
    return _set_investigation_field(
        "set_investigation_disposition",
        "disposition",
        investigation_id,
        disposition,
        VALID_DISPOSITIONS,
        idr_set_investigation_disposition,
        confirm,
    )


def _upper(value: Optional[str]) -> Optional[str]:
    return value.strip().upper() if value is not None and value.strip() else None


def _blank_to_none(value: Optional[str]) -> Optional[str]:
    return value if value is not None and value.strip() else None


def _describe_fields(body: dict) -> str:
    lines = []
    for key, value in body.items():
        if key == "assignee":
            value = value["email"]
        elif key == "alert_cluster_rrns":
            value = ", ".join(value)
        lines.append(f"  {key}: {value}")
    return "\n".join(lines)


@mcp.tool(
    annotations=ToolAnnotations(title="Update Rapid7 InsightIDR Investigation", **_WRITE_ANNOTATIONS),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def update_investigation(
    investigation_id: str,
    title: Optional[str] = None,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    disposition: Optional[str] = None,
    assignee_email: Optional[str] = None,
    confirm: bool = False,
) -> str:
    """Change several fields of one InsightIDR investigation at once, e.g. rename it. WRITE operation.

    Fields left out stay unchanged. For a single field prefer the dedicated
    tools (set_investigation_status/priority/disposition, assign_investigation,
    close_investigation); use this one to rename an investigation or to
    change several fields together.

    SAFETY: Call once WITHOUT confirm=True first — it previews the change and
    makes none. Call again with confirm=True only after the user approves.
    Setting status CLOSED here closes the investigation and needs a disposition.

    Args:
        investigation_id: The investigation ID or RRN (from get_investigations).
        title: New title.
        status: "OPEN", "INVESTIGATING" or "CLOSED" (no WAITING here — use
                set_investigation_status for it).
        priority: "UNSPECIFIED", "LOW", "MEDIUM", "HIGH" or "CRITICAL".
        disposition: "BENIGN", "MALICIOUS", "NOT_APPLICABLE" or "SECURITY_TEST".
        assignee_email: Email of the new assignee (they are notified by email).
        confirm: Must be True to actually apply the change.
    """
    try:
        body = investigation_fields(
            title=_blank_to_none(title),
            status=_upper(status),
            priority=_upper(priority),
            disposition=_upper(disposition),
            assignee_email=_blank_to_none(assignee_email),
        )
    except ValueError as e:
        return f"✗ {e} Valid statuses here: {', '.join(PATCHABLE_STATUSES)}."
    if not body:
        return "✗ Nothing to update: give at least one of title, status, priority, disposition, assignee_email."

    try:
        config = load_config()
        current = idr_get_investigation(config, investigation_id)
        if not confirm:
            closing = " This CLOSES the investigation." if body.get("status") == "CLOSED" else ""
            args = ", ".join(
                f'{k}="{v}"'
                for k, v in (
                    ("title", body.get("title")),
                    ("status", body.get("status")),
                    ("priority", body.get("priority")),
                    ("disposition", body.get("disposition")),
                    ("assignee_email", (body.get("assignee") or {}).get("email")),
                )
                if v is not None
            )
            return (
                f"⚠️ This will update the following investigation.{closing} No changes have been made yet.\n\n"
                f"Current:\n{_investigation_state(current)}\n\n"
                f"New values:\n{_describe_fields(body)}\n\n"
                f'To proceed, call update_investigation(investigation_id="{investigation_id}", {args}, confirm=True)'
            )
        result = idr_update_investigation(
            config,
            investigation_id,
            title=body.get("title"),
            status=body.get("status"),
            priority=body.get("priority"),
            disposition=body.get("disposition"),
            assignee_email=(body.get("assignee") or {}).get("email"),
        )
        return f"✓ Investigation updated.\n\n{_investigation_state(result or current)}"
    except Exception as e:
        return f"✗ Error updating investigation: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Create Rapid7 InsightIDR Investigation",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def create_investigation(
    title: str,
    priority: Optional[str] = None,
    status: Optional[str] = None,
    disposition: Optional[str] = None,
    assignee_email: Optional[str] = None,
    alert_cluster_rrns: Optional[list[str]] = None,
    confirm: bool = False,
) -> str:
    """Create an InsightIDR investigation manually, e.g. for a threat-hunt finding. WRITE operation.

    Optionally links AI SOC alert clusters to the new investigation. Rapid7
    documents that creating investigations requires a *user* API key; with an
    organization key the API may refuse (401/403).

    SAFETY: Call once WITHOUT confirm=True first — it previews the new
    investigation and creates nothing. Call again with confirm=True only after
    the user approves. Every confirmed call creates a new investigation.

    Args:
        title: Investigation title (required).
        priority: "UNSPECIFIED", "LOW", "MEDIUM", "HIGH" or "CRITICAL".
        status: "OPEN" (API default), "INVESTIGATING" or "CLOSED" (needs a disposition).
        disposition: "BENIGN", "MALICIOUS", "NOT_APPLICABLE" or "SECURITY_TEST".
        assignee_email: Email of the assignee (they are notified by email).
        alert_cluster_rrns: AI SOC alert cluster RRNs to link.
        confirm: Must be True to actually create the investigation.
    """
    if not title or not title.strip():
        return "✗ Title cannot be empty."
    fields = dict(
        status=_upper(status),
        priority=_upper(priority),
        disposition=_upper(disposition),
        assignee_email=_blank_to_none(assignee_email),
    )
    clusters = [c.strip() for c in alert_cluster_rrns or [] if c and c.strip()]
    try:
        body = investigation_fields(title=title, **fields)
    except ValueError as e:
        return f"✗ {e}"
    if clusters:
        body["alert_cluster_rrns"] = clusters

    if not confirm:
        return (
            f"⚠️ This will CREATE a new investigation in InsightIDR. Nothing has been created yet.\n\n"
            f"{_describe_fields(body)}\n\n"
            f"To proceed, call create_investigation again with the same arguments and confirm=True."
        )
    try:
        config = load_config()
        result = idr_create_investigation(config, title, alert_cluster_rrns=clusters or None, **fields)
        if not clusters:
            return f"✓ Investigation created.\n\n{_investigation_state(result)}"
        # The aisoc-clusters endpoint wraps the investigation; metadata lists skipped clusters (207).
        created = _investigation_state(result.get("investigation") or {})
        if result.get("metadata"):
            return (
                f"⚠️ Investigation created, but some clusters were NOT linked: they belong to other "
                f"investigations.\n\n{created}\n\nAPI conflict details:\n{json.dumps(result['metadata'], indent=2)}"
            )
        return f"✓ Investigation created with {len(clusters)} cluster(s) linked.\n\n{created}"
    except Exception as e:
        hint = ""
        if _http_status(e) in (401, 403):
            hint = "\nCreating investigations requires a user API key; the server may be using an organization key."
        return f"✗ Error creating investigation: {str(e)}{hint}"


@mcp.tool(
    annotations=ToolAnnotations(title="Link or Unlink AI SOC Clusters on an Investigation", **_WRITE_ANNOTATIONS),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def change_investigation_aisoc_clusters(
    investigation_id: str, cluster_rrns: list[str], action: str, confirm: bool = False
) -> str:
    """Link AI SOC alert clusters to an investigation, or unlink them. WRITE operation.

    SAFETY: Call once WITHOUT confirm=True first — it previews the change and
    makes none. Call again with confirm=True only after the user approves.

    Args:
        investigation_id: The investigation RRN (the API takes an RRN, not a short id).
        cluster_rrns: AI SOC alert cluster RRNs.
        action: "add" to link the clusters, "remove" to unlink them.
        confirm: Must be True to actually apply the change.
    """
    action = action.strip().lower()
    if action not in ("add", "remove"):
        return "✗ Invalid action: use 'add' or 'remove'."
    clusters = [c.strip() for c in cluster_rrns or [] if c and c.strip()]
    if not clusters:
        return "✗ Give at least one alert cluster RRN."
    try:
        config = load_config()
        current = idr_get_investigation(config, investigation_id)
        verb = "LINK to" if action == "add" else "UNLINK from"
        if not confirm:
            listed = "\n".join(f"  {c}" for c in clusters)
            return (
                f"⚠️ This will {verb} the following investigation {len(clusters)} AI SOC alert cluster(s). "
                f"No changes have been made yet.\n\n{_investigation_state(current)}\n\nClusters:\n{listed}\n\n"
                f"To proceed, call change_investigation_aisoc_clusters again with the same arguments and confirm=True."
            )
        result = idr_change_investigation_aisoc_clusters(config, investigation_id, clusters, action)
        done = "linked" if action == "add" else "unlinked"
        # 204 -> {}; a 207 body lists the clusters that belong to another investigation.
        if result and "title" not in result:
            return f"⚠️ Partly done: some clusters were not {done}. API response:\n{json.dumps(result, indent=2)}"
        return f"✓ {len(clusters)} cluster(s) {done}.\n\n{_investigation_state(current)}"
    except Exception as e:
        return f"✗ Error changing AI SOC clusters: {str(e)}"


def _log_query_still_pending(result: dict) -> bool:
    """True if a log search result is a still-pending 202, not a final answer.

    A pending response already carries an "events": [] key — it's not the
    presence of "events" that signals completion, only the disappearance
    of the "links" self-href (present while polling, absent once the API
    returns the final 200). See src/insightidr_log_search_manager.py's
    _poll_until_ready docstring for the live-verified bug this fixes.
    """
    return any(link.get("rel", "").lower() == "self" for link in result.get("links", []))


def _iso_ms(ms) -> str:
    try:
        return _dt.datetime.fromtimestamp(ms / 1000, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(ms)


def _format_log_events(events: list) -> str:
    """One compact line per event: time, log id, and the message as single-line JSON or raw text."""
    if not events:
        return "(no matching events)"

    lines = []
    for ev in events:
        raw = ev.get("message")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except (TypeError, ValueError):
                pass
        body = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False, separators=(",", ":"), default=str)
        lines.append(f"{_iso_ms(ev.get('timestamp'))} [{ev.get('log_id', '?')}] {body}")
    return "\n".join(lines)


def _format_log_statistics(stats: dict) -> str:
    """Render the "statistics" of a groupby/calculate/timeslice LEQL query.

    Shapes (live, 2026-12-23): groups is a list of {group: {function: value}};
    timeseries.global_timeseries and groups_timeseries[].{group}.series are
    lists of {function: value}, one per bucket of `granularity` ms from `from`.
    """
    start, step = stats.get("from"), stats.get("granularity")
    lines = [f"Window: {_iso_ms(start)} → {_iso_ms(stats.get('to'))}"]

    def value(d: dict) -> str:
        def num(v):
            return int(v) if isinstance(v, float) and v.is_integer() else round(v, 3) if isinstance(v, float) else v

        return ", ".join(f"{k}={num(v)}" for k, v in d.items())

    def series(points: list) -> list:
        out = []
        for i, p in enumerate(points):
            t = _iso_ms(start + i * step) if isinstance(start, int) and isinstance(step, int) else f"#{i}"
            out.append(f"    {t}  {value(p)}")
        return out

    groups = stats.get("groups") or []
    if groups:
        lines.append(f"Groups ({len(groups)}):")
        for g in groups:
            for name, val in g.items():
                lines.append(f"  {name}: {value(val)}")
        for g in stats.get("groups_timeseries") or []:
            for name, val in g.items():
                if val.get("series"):
                    lines.append(f"  {name} by time:")
                    lines += series(val["series"])
    else:
        total = (stats.get("stats") or {}).get("global_timeseries")
        if total:
            lines.append(f"Total: {value(total)}")
        points = (stats.get("timeseries") or {}).get("global_timeseries") or []
        if len(points) > 1:
            lines.append(f"By time ({len(points)} buckets of {step // 1000 if isinstance(step, int) else '?'} s):")
            lines += series(points)
        if not total and not points:
            lines.append("(no matching events)")
    return "\n".join(lines)


def _format_log_result(result: dict, next_call: str) -> str:
    """Statistics or one page of events, plus how to fetch the next page."""
    if _log_query_still_pending(result):
        return (
            "⏳ The search is still running after max_wait_seconds. Narrow the time window or the logs, "
            "use a count first (calculate/groupby), or raise max_wait_seconds."
        )
    if "statistics" in result:
        return _format_log_statistics(result["statistics"])
    events = result.get("events", [])
    out = f"{len(events)} event(s):\n{_format_log_events(events)}"
    page = idr_log_next_page(result)
    if page and next_call:
        out += (
            f"\n\nMore events: call {next_call}, from_ms={page['from']}, to_ms={page['to']}, "
            f"sequence_number={page['sequence_number']})"
        )
    return out


@mcp.tool(
    annotations=ToolAnnotations(
        title="List Rapid7 InsightIDR Logs",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def list_logs(name_contains: Optional[str] = None, event_type: Optional[str] = None) -> str:
    """List the organisation's logs with their IDs, event type, products and logsets.

    Call this first to find the log IDs query_logs needs: match the user's
    wording against log, logset and product names and the event type (e.g.
    FIREWALL, DNS, ACTIVE_DIRECTORY). Then use inspect_log to see a candidate
    log's field names before writing a where().

    Args:
        name_contains: Only logs whose name, logset or product contains this text (case-insensitive).
        event_type: Only logs of this event type, e.g. "FIREWALL" (case-insensitive).
    """
    try:
        logs = idr_list_logs(load_config()).get("logs", [])
        needle = (name_contains or "").strip().lower()
        etype = (event_type or "").strip().lower()

        lines = []
        for log in logs:
            logsets = [s.get("name", "") for s in log.get("logsets_info") or []]
            products = sorted(
                {(s.get("product") or {}).get("display_name", "") for s in log.get("event_sources") or []} - {""}
            )
            haystack = " ".join([log.get("name", ""), *logsets, *products]).lower()
            if needle and needle not in haystack:
                continue
            if etype and (log.get("event_type") or "").lower() != etype:
                continue
            kind = "/".join(x for x in (log.get("event_type"), log.get("event_subtype")) if x) or "-"
            lines.append(
                f"- {log.get('name', '?')}  id: {log.get('id', '?')}\n"
                f"    type: {kind}  source: {log.get('source_type', '-')}"
                f"  retention: {log.get('retention_period', '-')}\n"
                f"    logsets: {', '.join(logsets) or '-'}  products: {', '.join(products) or '-'}"
            )
        if not lines:
            return "No logs found." if not logs else f"No logs match the filter (of {len(logs)} logs)."
        return f"Found {len(lines)} log(s):\n" + "\n".join(lines)

    except Exception as e:
        return f"✗ Error listing logs: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Inspect Rapid7 InsightIDR Log",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def inspect_log(log_id: str) -> str:
    """Show the 10 most recent events of one log from the last 24 hours.

    Use it after list_logs to check a log is the right one and to see its
    message format and field names before writing a where() for query_logs.
    No events means nothing was logged in the last 24 hours. Same privacy
    note as query_logs.

    Args:
        log_id: The log ID, from list_logs.
    """
    try:
        result = idr_query_logs(load_config(), [log_id.strip()], "", time_range="Last 1 Day", per_page=10)
        return _format_log_result(result, next_call="")
    except Exception as e:
        return f"✗ Error inspecting log: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="List Rapid7 InsightIDR Logsets",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def list_logsets() -> str:
    """List all logsets (named groupings of logs) configured for this account.

    Returns:
        Formatted list of logsets (name, id, and the logs each one contains).
    """
    try:
        config = load_config()
        response = idr_list_logsets(config)
        logsets = response.get("logsets", [])

        if not logsets:
            return "No logsets found."

        lines = [f"Found {len(logsets)} logset(s):"]
        for logset in logsets:
            log_names = ", ".join(li.get("name", "?") for li in logset.get("logs_info", []))
            lines.append(f"- {logset.get('name', '?')}  id: {logset.get('id', '?')}\n  logs: {log_names or '(none)'}")
        return "\n".join(lines)

    except Exception as e:
        return f"✗ Error listing logsets: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Query Rapid7 InsightIDR Log Data",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def query_logs(
    log_ids: str,
    statement: str,
    time_range: str = "Last 1 Day",
    from_ms: int = 0,
    to_ms: int = 0,
    per_page: int = 50,
    most_recent_first: bool = True,
    sequence_number: Optional[int] = None,
    max_wait_seconds: float = 60.0,
) -> str:
    """Run a LEQL search over one or more logs: matching events, or counts and statistics.

    PREFER THE RAPID7 CONNECTOR: if the Rapid7 Platform MCP tools
    (mcp_log_search_*) are available, use them instead; this tool is the
    fallback when that connector is not connected.

    Count before fetching events. Find where and when a condition matches
    with statistics first, e.g. `where(...) groupby(#log) calculate(count)`
    or `where(...) calculate(count) timeslice(1h)`, narrow the window to the
    matching buckets, then fetch events with from_ms/to_ms. key=value
    conditions are much faster than regex; anchor any regex. Use inspect_log
    to learn a log's field names first.

    LEQL, clauses in order (each optional):
    - where(...): bare word or "quoted phrase" matches the raw message;
      key=value, key!=value, key>500, /regex/i, key IN [a, b], key CONTAINS x,
      key STARTS-WITH x, key=NOCASE(x), key=IP(10.0.0.0/8); AND, OR, NOT, ().
    - groupby(key[, key2]): one row per value; #log groups by log. Top 40
      groups unless limit() raises it.
    - calculate(fn): count, bytes, sum:key, average:key, min:key, max:key,
      unique:key, percentile(95):key.
    - limit(n), sort(asc|desc), timeslice(n[s|m|h|d]).
    An empty statement "" returns every event; "where()" is invalid (400).

    Events come one page at a time (per_page, at most 500). When more exist the
    result ends with the exact call for the next page. Statistics come whole.

    PRIVACY NOTE: Raw log events can contain personal data (usernames,
    emails, IP addresses, actions taken) — this is real organizational
    data, not test data. Only fetch what's needed to answer the question at
    hand, extract the relevant fields when presenting results rather than
    dumping every raw message by default, and never forward this output to
    an external system without the user's explicit instruction to do so.

    Args:
        log_ids: One or more log IDs, comma-separated (from list_logs). Fewer is faster.
        statement: A LEQL statement (see above). Do not include from() or during().
        time_range: A relative window, e.g. "Last 1 Day", "Today", "Last 7
                    Days". Ignored if from_ms and to_ms are both set.
        from_ms: Window start, Unix ms (UTC). Use with to_ms instead of time_range.
        to_ms: Window end, Unix ms (UTC).
        per_page: Events per page, 1-500. Ignored for groupby/calculate.
        most_recent_first: Newest events first (default); False for oldest first.
        sequence_number: Only for the next page, with the from_ms/to_ms the
                         previous result gave.
        max_wait_seconds: How long to wait for the search to finish.
    """
    try:
        ids = [i.strip() for i in log_ids.split(",") if i.strip()]
        if not ids:
            return "✗ log_ids must contain at least one log ID."
        window = {"time_range": time_range} if not (from_ms and to_ms) else {"from_ms": from_ms, "to_ms": to_ms}
        result = idr_query_logs(
            load_config(),
            ids,
            statement,
            per_page=per_page,
            most_recent_first=most_recent_first,
            sequence_number=sequence_number,
            max_wait_seconds=max_wait_seconds,
            **window,
        )
        next_call = (
            f'query_logs(log_ids="{",".join(ids)}", statement={json.dumps(statement)}, per_page={per_page}, '
            f"most_recent_first={most_recent_first}"
        )
        return _format_log_result(result, next_call)

    except Exception as e:
        return f"✗ Error querying logs: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="List Rapid7 InsightIDR Saved Queries",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def list_saved_queries() -> str:
    """List all saved LEQL queries for this account.

    Returns:
        Formatted list of saved queries (name, id, logs, LEQL statement).
    """
    try:
        config = load_config()
        response = idr_list_saved_queries(config)
        queries = response.get("saved_queries", [])

        if not queries:
            return "No saved queries found."

        lines = [f"Found {len(queries)} saved quer{'y' if len(queries) == 1 else 'ies'}:"]
        for q in queries:
            leql = q.get("leql", {})
            lines.append(
                f"- {q.get('name', '?')}  id: {q.get('id', '?')}\n"
                f"  logs: {', '.join(q.get('logs', []))}\n"
                f"  statement: {leql.get('statement', '?')}  during: {leql.get('during', {})}"
            )
        return "\n".join(lines)

    except Exception as e:
        return f"✗ Error listing saved queries: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Run Rapid7 InsightIDR Saved Query",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def run_saved_query(saved_query_id: str, per_page: int = 50, max_wait_seconds: float = 60.0) -> str:
    """Run a previously saved LEQL query: one page of events, or its statistics.

    PRIVACY NOTE: same as query_logs — raw log events can contain real
    personal data. Handle accordingly.

    Args:
        saved_query_id: The saved query's ID (from list_saved_queries).
        per_page: Events per page, 1-500. For more, run the query's
                  statement with query_logs, which pages.
        max_wait_seconds: How long to wait for the search to finish.
    """
    try:
        result = idr_run_saved_query(
            load_config(), saved_query_id, per_page=per_page, max_wait_seconds=max_wait_seconds
        )
        out = _format_log_result(result, next_call="")
        if idr_log_next_page(result):
            out += "\n\nMore events exist: run the statement with query_logs to page through them."
        return out

    except Exception as e:
        return f"✗ Error running saved query: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Create Rapid7 InsightIDR Saved Query",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def create_saved_query(
    name: str,
    log_ids: str,
    statement: str,
    time_range: str = "Last 1 Day",
    from_ms: int = 0,
    to_ms: int = 0,
    confirm: bool = False,
) -> str:
    """Create a saved LEQL query. WRITE operation.

    SAFETY: Call this once WITHOUT confirm=True first — it previews what
    would be created and makes no changes. Only call it again with
    confirm=True, after the user approves, to actually create it.

    Args:
        name: A name for the saved query.
        log_ids: One or more log IDs, comma-separated (from list_logs).
        statement: A LEQL statement.
        time_range: A relative window, e.g. "Last 1 Day". Ignored if
                    from_ms and to_ms are both set.
        from_ms: Start of an explicit time window, Unix milliseconds.
        to_ms: End of an explicit time window, Unix milliseconds.
        confirm: Must be True to actually create the saved query.

    Returns:
        A preview (if confirm=False), or confirmation of creation.
    """
    ids = [i.strip() for i in log_ids.split(",") if i.strip()]
    if not ids:
        return "✗ log_ids must contain at least one log ID."

    if not confirm:
        return (
            f"⚠️ This will CREATE a saved query. No changes have been made yet.\n\n"
            f"Name: {name}\n"
            f"Logs: {', '.join(ids)}\n"
            f"Statement: {statement}\n"
            f"Time range: {time_range if not (from_ms and to_ms) else f'{from_ms} to {to_ms} (ms)'}\n\n"
            f'To proceed, call create_saved_query(name="{name}", log_ids="{log_ids}", '
            f'statement="{statement}", confirm=True)'
        )

    try:
        config = load_config()
        kwargs = {"time_range": time_range} if not (from_ms and to_ms) else {"from_ms": from_ms, "to_ms": to_ms}
        result = idr_create_saved_query(config, name, ids, statement, **kwargs)
        saved = result.get("saved_query", result)
        return f"✓ Saved query created.\n\nName: {saved.get('name', name)}\nID: {saved.get('id', '?')}"

    except Exception as e:
        return f"✗ Error creating saved query: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Delete Rapid7 InsightIDR Saved Query",
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=True,
        openWorldHint=True,
    ),
    tags={WRITE_TOOL_TAG},
    auth=_require_write_scope,
)
def delete_saved_query(saved_query_id: str, confirm: bool = False) -> str:
    """Delete a saved query. WRITE (destructive) operation.

    SAFETY: Call this once WITHOUT confirm=True first — it previews the
    saved query (if found) and makes no changes. Only call it again with
    confirm=True, after the user approves, to actually delete it.

    Args:
        saved_query_id: The saved query's ID (from list_saved_queries).
        confirm: Must be True to actually delete it.

    Returns:
        A preview (if confirm=False), or confirmation of deletion.
    """
    try:
        config = load_config()

        if not confirm:
            existing = idr_list_saved_queries(config).get("saved_queries", [])
            match = next((q for q in existing if q.get("id") == saved_query_id), None)
            if match:
                leql = match.get("leql", {})
                preview = f"Name: {match.get('name', '?')}\nStatement: {leql.get('statement', '?')}"
            else:
                preview = "(Not found in the current saved queries list — double-check the ID before deleting.)"
            return (
                f"⚠️ This will DELETE the following saved query. No changes have been made yet.\n\n"
                f"ID: {saved_query_id}\n{preview}\n\n"
                f'To proceed, call delete_saved_query(saved_query_id="{saved_query_id}", confirm=True)'
            )

        idr_delete_saved_query(config, saved_query_id)
        return f"✓ Saved query deleted.\n\nID: {saved_query_id}"

    except Exception as e:
        return f"✗ Error deleting saved query: {str(e)}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Get Rapid7 Org Coverage",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def get_rapid7_org_coverage() -> str:
    """Report which organizations are actually present in the loaded data.

    Run this before presenting any portfolio number. It compares the organizations
    configured against the distinct orgIds in the database, so an organization that
    failed to load shows as missing rather than as a fall in the totals.

    Returns:
        Per-organization row and asset counts, plus any configured organization with
        no data loaded. In multi-org mode it ends with "Risk score available for N of M
        organisations." and the score or the reason for each organization. Quote that line
        and the reasons whenever the user asks about risk scores.
    """
    global db

    precondition = _read_precondition()
    if precondition is not None:
        return precondition

    # Coverage is the gate before any portfolio number is quoted, so it must never
    # read a half-loaded table: mid-load it could report a shortfall that is not real,
    # or worse, report a match before the last org has finished.
    if not _db_lock.acquire(blocking=False):
        return (
            "⏳ A background download/load is currently in progress, so org coverage "
            "can't be read yet. Check progress with check_rapid7_multi_org_export() "
            "and confirm coverage once every org has finished loading."
        )
    try:
        if db is None:
            initialize_database()
        if not db.has_data():
            return "No data loaded yet. Run start_rapid7_multi_org_export(), then check_rapid7_multi_org_export()."

        rows = db.query(
            'SELECT "orgId" AS org_id, COUNT(*) AS findings, COUNT(DISTINCT "assetId") AS assets'
            ' FROM vulnerabilities GROUP BY "orgId" ORDER BY findings DESC'
        )
        stored_scores = _read_risk_scores(db)
    except Exception as e:
        return f"✗ Error reading org coverage: {str(e)}"
    finally:
        _db_lock.release()

    configured, loaded_today, warnings, gaps = _coverage_warnings(len(rows))

    result = f"Organizations present in the loaded vulnerability data: {len(rows)}\n\n"
    for row in rows:
        result += f"  {row['org_id']}: {row['findings']} findings across {row['assets']} assets\n"

    if not configured:
        return result

    result += f"\nConfigured organizations: {len(configured)}\nLoaded today: {len(loaded_today)}\n"
    empty_orgs = _loaded_empty(configured)
    risk_lines = _risk_score_section(configured, loaded_today, empty_orgs, stored_scores)
    risk_section = "\n" + "".join(f"{line}\n" for line in risk_lines)
    labels, _, loaded_at = stored_scores or ({}, {}, {})
    for line in empty_export_lines(empty_orgs, labels, loaded_at):
        result += f"{line}\n"

    if warnings:
        result += "\n⚠️  Do not present these as portfolio totals yet.\n"
        for warning in warnings + _gap_lines(gaps):
            result += f"  - {warning}\n"
        return result + risk_section

    if gaps:
        covered = len(configured) - len(gaps)
        result += f"\nPartial coverage: {covered} of {len(configured)} organizations.\n"
        result += "".join(f"  - {line}\n" for line in _gap_lines(gaps))
        result += (
            f"Combined figures cover only these {covered} organizations. Say so with every combined "
            f"figure, and name the organizations left out.\n"
        )
        return result + risk_section

    # An org that loaded but has no findings contributes no row above. Say so, rather
    # than reporting a shortfall that would look identical to a failed load.
    if len(rows) < len(loaded_today):
        result += (
            f"\nCounts match on organizations loaded. {len(loaded_today) - len(rows)} organization(s) "
            f"loaded with zero vulnerability findings, so they contribute no row above.\n"
        )
    else:
        result += "\nCounts match. Portfolio totals cover every configured organization.\n"

    return result + risk_section


def _configure_logging() -> None:
    """Send the shared export and artifact log lines to stderr.

    Those modules log under ``rapid7.refresh`` so the refresh CLI can format
    them, but the server installs no handler of its own, and without one their
    INFO lines (export progress, artifact downloads) are silently dropped.
    """
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    refresh_logger = logging.getLogger("rapid7.refresh")
    refresh_logger.handlers.clear()
    refresh_logger.addHandler(handler)
    refresh_logger.setLevel(logging.INFO)
    refresh_logger.propagate = False


def main():
    """Entry point for the MCP server command."""
    # Handle help flag
    if len(sys.argv) > 1 and sys.argv[1] in ["--help", "-h"]:
        print("Usage: rapid7-mcp-server [database_path]")
        print()
        print("Start the MCP server for Rapid7 vulnerability data.")
        print()
        print("Arguments:")
        print("  database_path    Path to the DuckDB database file (optional, overrides DATA_DIR default)")
        print()
        print("Environment Variables:")
        print("  RAPID7_API_KEY    Your Rapid7 InsightVM API key (required unless RAPID7_ORGS_FILE is set)")
        print("  RAPID7_ORGS_FILE  JSON list of organizations for multi-org use (optional)")
        print("  RAPID7_REGION     Your Rapid7 region: us, us2, us3, eu, ca, au, ap, me1, aps2 (default: us)")
        print("  DATA_DIR          Directory for database files (takes precedence when set)")
        print("  PLUGIN_DATA       Plugin-host data dir; used when DATA_DIR is unset (else ~/.rapid7_mcp)")
        print("  MCP_TRANSPORT     Transport protocol: 'stdio' (default) or 'http'")
        print("  MCP_HOST          HTTP bind address (default: 0.0.0.0)")
        print("  MCP_PORT          HTTP port (default: 8000)")
        print()
        print("  Inbound auth (required for HTTP transport; see docs/authentication.md):")
        print("  MCP_AUTH_JWKS_URI       IdP JWKS endpoint (enables auth when set)")
        print("  MCP_AUTH_ISSUER         Token issuer(s), comma-separated for several")
        print("  MCP_AUTH_AUDIENCE       Audience this server is registered as")
        print("  MCP_AUTH_REQUIRED_SCOPES  Optional required scopes, comma-separated")
        print()
        print("Example:")
        print("  rapid7-mcp-server /path/to/rapid7_bulk_export.db")
        print()
        print("The server communicates via stdio by default, or streamable HTTP")
        print("when MCP_TRANSPORT=http (for Docker / remote deployments).")
        print()
        print("See README.md for configuration details.")
        sys.exit(0)

    _configure_logging()

    # Ensure data directory exists, including the imports/ subdir that
    # load_rapid7_parquet reads from (its allowed root), so a fresh
    # DATA_DIR/PLUGIN_DATA has the path users are told to copy files into.
    _DATA_DIR.mkdir(parents=True, exist_ok=True)
    (_DATA_DIR / "imports").mkdir(parents=True, exist_ok=True)

    # Get database path from args or use default
    db_path = sys.argv[1] if len(sys.argv) > 1 else str(_DATA_DIR / "rapid7_bulk_export.db")

    # Fetch the current artifact before opening the database. Container Apps
    # cannot mount Blob, so the finished database is downloaded over HTTPS to
    # local disk and served read-only from there. No-op in local mode (no Blob
    # configured), so the stdio path is untouched.
    try:
        version = download_artifact(Path(db_path))
        if version is not None:
            print(f"Downloaded artifact version {version} to {db_path}", file=sys.stderr)
    except LookupError:
        # Hosted, but no complete version exists yet. A bootstrap condition, not a
        # fault: only the refresh job publishes an artifact, so a freshly deployed
        # environment has none until one has run. Start anyway and let the read
        # tools explain themselves — exiting here means the deployment can never
        # become healthy on its own, and the caller sees a timeout instead of a
        # reason.
        global _AWAITING_FIRST_REFRESH
        _AWAITING_FIRST_REFRESH = True
        print(
            "No artifact has been published yet; starting with no data. "
            "Queries will explain this until the refresh job completes and this "
            "app's revision is restarted.",
            file=sys.stderr,
        )
    except Exception as e:
        # Anything else — Blob unreachable, denied, or a corrupt download — is a
        # real fault and must stay loud. Failing closed here is correct; failing
        # closed on an absent artifact was not.
        print(f"Refusing to start: could not download the current artifact: {e}", file=sys.stderr)
        sys.exit(1)

    # Initialize database
    try:
        initialize_database(db_path)
        print(f"Initialized database from: {db_path}", file=sys.stderr)
    except Exception as e:
        print(f"Warning: Could not initialize database: {e}", file=sys.stderr)
        print("Database will be created when data is loaded.", file=sys.stderr)

    # Reconcile any work left mid-flight by a previous crash/restart. Background
    # workers are daemon threads with no resume, so a stuck DOWNLOADING/LOADING
    # export or RUNNING job would otherwise block retry forever.
    try:
        recon_tracker = _tracker()
        recon_tracker.reconcile_interrupted(
            active_export_statuses=list(_ACTIVE_PHASES),
            active_job_statuses=[JOB_RUNNING],
            reason="Interrupted by a server restart before completing. Re-run the export/range to retry.",
        )
        recon_tracker.close()
    except Exception as e:
        print(f"Warning: could not reconcile interrupted exports: {e}", file=sys.stderr)

    # Determine transport mode from environment
    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport == "http":
        # Fail closed: an unauthenticated HTTP deployment is exactly the exposure
        # this exists to prevent, so refuse to start rather than serve openly.
        # stdio needs no such guard — the client owns the process.
        if _auth is None:
            print(
                "Refusing to start HTTP transport with no inbound authentication configured. "
                f"Set {ENV_JWKS_URI}, {ENV_ISSUER} and {ENV_AUDIENCE} (see docs/authentication.md), "
                "or use stdio for local, client-owned use.",
                file=sys.stderr,
            )
            sys.exit(1)
        host = os.environ.get("MCP_HOST", "0.0.0.0")  # nosec B104 - intentional for Docker
        port = int(os.environ.get("MCP_PORT", "8000"))
        print(f"Starting HTTP transport on {host}:{port}", file=sys.stderr)
        mcp.run(transport="http", host=host, port=port, show_banner=False)
    else:
        mcp.run(show_banner=False)


if __name__ == "__main__":
    main()
