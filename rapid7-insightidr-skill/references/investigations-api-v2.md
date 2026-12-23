# InsightIDR Investigations API v2 — Reference

Condensed from the **official** OpenAPI spec (`investigations-api-v2.json` in this
same directory — authoritative source, fetched from
`help.rapid7.com/insightidr/en-us/api/v2/insightidr-api-v2.json`, the JSON
backing `docs.rapid7.com`'s ReDoc page). Consult this file before assuming an
endpoint doesn't exist or guessing a parameter name — check the JSON directly
for anything not covered here.

Base URL: `https://{region}.api.insight.rapid7.com` (see `src/config.py`'s
`IDR_BASE_ENDPOINTS`). All `/idr/v2/investigations*` operations require header
`Accept-version: investigations-preview` (preview API). `/idr/v2/health-metrics`
is sent without it (it is not part of the Investigations preview).

**Last reviewed against the published spec: 2026-11-24.** Changes since the
previous copy (2026-08-27): added the three AISOC-cluster operations and
`GET /idr/v2/health-metrics` (`withEpm` param, records no longer carry `type`).

**A caught bug**: `listInvestigations`'s status filter query param is
**`statuses`** (plural), not `status`. Sending `status=` is silently ignored
by the API (no error — it just returns unfiltered results). This actually
happened in this codebase; see `src/insightidr_manager.py::list_investigations`
and the fix noted in `WHATS_NEW_INSIGHTIDR.md`. Treat this as a general
lesson: **verify query param names against this spec, don't assume from a
"reasonable" guess** — a silently-ignored filter fails without any error to
notice.

## Endpoints

| Method | Path | operationId | Implemented as | Notes |
|---|---|---|---|---|
| GET | `/idr/v2/investigations` | `listInvestigations` | `list_investigations` (tool: `get_investigations`) | Query params below — `start_time`/`end_time`/`sort` exposed since 2026-11 |
| POST | `/idr/v2/investigations` | `createInvestigation` | `create_investigation` | Body: `CreateInvestigationRequestV2`. Requires a **user** API key per the spec |
| POST | `/idr/v2/investigations/_search` | `searchInvestigations` | `search_investigations` | Richer filtering than `listInvestigations` — see Search fields below |
| POST | `/idr/v2/investigations/bulk_close` | `bulkCloseInvestigations` | — deliberately NOT implemented | Filter-based bulk close — see "Why bulk_close is intentionally unused" below |
| GET | `/idr/v2/investigations/{id}` | `getInvestigationById` | `get_investigation` | `id` accepts either short id or full rrn |
| PATCH | `/idr/v2/investigations/{id}` | `updateInvestigation` | `update_investigation` | Multi-field update in one call (title, status without WAITING, priority, disposition, assignee) |
| PUT | `/idr/v2/investigations/{id}/status/{status}` | `setStatus` | `close_investigation` (`CLOSED` + disposition); `set_investigation_status` (`OPEN`/`INVESTIGATING`/`WAITING`, no body) | Body: `{disposition, threat_command_close_reason?, threat_command_free_text?}` |
| PUT | `/idr/v2/investigations/{id}/priority/{priority}` | `setPriority` | `set_investigation_priority` | No request body |
| PUT | `/idr/v2/investigations/{id}/disposition/{disposition}` | `setDisposition` | `set_investigation_disposition` | No request body |
| PUT | `/idr/v2/investigations/{id}/assignee` | `assignUserToInvestigation` | `assign_investigation` | Body: `{user_email_address}` |
| GET | `/idr/v2/investigations/{identifier}/alerts` | `listInvestigationAlerts` | `list_investigation_alerts` | Alert metadata only, not event evidence |
| DELETE | `/idr/v2/investigations/{identifier}/alerts/{alertRrn}` | `removeAlertFromInvestigation` | — deliberately NOT implemented | Unlinking an alert removes evidence from an investigation |
| POST | `/idr/v2/investigations/aisoc-clusters` | `createAiSocClusterInvestigation` | `create_investigation` with `alert_cluster_rrns` | New 2026-11. Create an investigation from AISOC alert clusters; requires a **user** API key |
| POST | `/idr/v2/investigations/{investigationRrn}/aisoc-clusters` | `addAiSocClusters` | `change_investigation_aisoc_clusters` (`add`) | New 2026-11. Body: bare list of alert-cluster RRNs. `204` = all linked; `207` body lists clusters that belong to another investigation |
| DELETE | `/idr/v2/investigations/{investigationRrn}/aisoc-clusters` | `removeAiSocClusters` | `change_investigation_aisoc_clusters` (`remove`) | New 2026-11. Body: bare list of alert-cluster RRNs |
| GET | `/idr/v2/health-metrics` | `getMetricsV2` | `get_health_metrics` (tool: `get_idr_health_metrics`) | Params `resourceTypes`, `withEpm`, `orgId`. Valid `resourceTypes` (live 400 message): `agent, collectors, network_sensors, orchestrator, data_exporters, scan_engines, honeypots, event_sources` — the spec's `sensors` is rejected. Records carry no `type`, and RRN formats differ per product (`rrn:agents:…`, `rrn:collection:…:eventsource:collector:…`, `rrn:icon:…:orchestrator:…`), so the tool requests one type per call. `207`/`200` metadata may carry `failed_to_load` / `unlicensed_resource_types` |
| GET | `/idr/v2/investigations/{identifier}/rapid7-product-alerts` | `getInvestigationRapid7ProductAlertInfo` | `list_investigation_product_alerts` | Alerts from OTHER Rapid7 products (Threat Command, Insight Agent) tied to this investigation — separate from InsightIDR's own alerts. Response is a plain JSON array, not a paginated `{data, metadata}` object like other list endpoints here. |

Alert evidence (`get_alert_evidence`) uses a **different** API path entirely —
`/idr/at/alerts/{alert_rrn}/evidences` (alert-triage API) — not present in
this spec at all. That endpoint was found via community/forum research, not
an official spec; treat it as less stable than everything in this document.

## `listInvestigations` query parameters

| Param | Type | Notes |
|---|---|---|
| `index` | int, ≥0, default 0 | Page index |
| `size` | int, 1-100, default 20 | Page size |
| `statuses` | comma-separated string | **Not `status`** — see caught bug above |
| `sources` | comma-separated string | `ALERT`, `HUNT`, `USER`, `AUTOMATION` — **verified live 2026-11-24**. The spec's `InvestigationV2.source` enum still says `MANUAL`, which the API rejects with `400` |
| `priorities` | comma-separated string | `UNSPECIFIED,LOW,MEDIUM,HIGH,CRITICAL` |
| `assignee.email` | string | Exact match, single email |
| `start_time` / `end_time` | ISO timestamp | Filters on `created_time`; default window is the last 28 days if omitted |
| `sort` | string | `field,DIRECTION` — sortable: `created_time`, `priority`, `rrn`, `alerts_most_recent_created_time`, `alerts_most_recent_detection_created_time`. Default: `priority,DESC` |
| `tags` | comma-separated string | ALL given tags must be present |
| `multi-customer` | bool | MSP-style cross-org access; requires a user API key, not covered by this server |

**Default sort is by priority, not creation time, and the default window is 28 days** — for "newest"/"most recent" pass `sort="created_time,DESC"` to `get_investigations`; for older periods pass `start_time`. `list_investigations` validates `sort` client-side (field must be sortable, direction ASC/DESC) because an unrecognized value could be silently ignored, like `status` was.

## `_search` (searchInvestigations) — searchable/sortable fields

More powerful filtering than `listInvestigations`, exposed as `search_investigations`. The operator per field is fixed in code (`SEARCHABLE_INVESTIGATION_FIELDS` in `src/insightidr_manager.py`) to the one this table documents:

| Field | Searchable | Sortable | Operator |
|---|---|---|---|
| `actor_asset_hostname` | Yes | No | CONTAINS |
| `actor_user_name` | Yes | No | CONTAINS |
| `alert_mitre_t_codes` | Yes | No | EQUALS |
| `alert_rule_rrn` | Yes | No | EQUALS |
| `alerts_most_recent_created_time` | No | Yes | — |
| `alerts_most_recent_detection_created_time` | No | Yes | — |
| `assignee_id` | Yes | No | EQUALS |
| `created_time` | No | Yes | — |
| `organization_id` | Yes | No | EQUALS |
| `priority` | Yes | Yes | EQUALS |
| `rrn` | Yes | Yes | EQUALS |
| `source` | Yes | No | EQUALS |
| `status` | Yes | No | EQUALS |
| `title` | Yes | No | CONTAINS |

`title` + CONTAINS is notable: `listInvestigations` has no free-text title search at all — `_search` does it server-side. Body shape: `{"search": [{field, operator, value}], "sort": [{field, order}], "start_time"?, "end_time"?}`; paging (`size`, `index`) stays in the query string.

## Enums (from `InvestigationV2` and request schemas)

| Field | Values |
|---|---|
| `status` | `OPEN`, `INVESTIGATING`, `WAITING`, `CLOSED` |
| `priority` | `UNSPECIFIED`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `disposition` | Spec: `UNDECIDED` (default on creation), `BENIGN`, `MALICIOUS`, `NOT_APPLICABLE`. **Live data (2026-11-24)** also has `SECURITY_TEST`, and the undecided state shows as `UNKNOWN`, not `UNDECIDED`. `close_investigation` accepts `BENIGN`, `MALICIOUS`, `NOT_APPLICABLE`, `SECURITY_TEST` |
| `source` | `ALERT`, `HUNT`, `USER`, `AUTOMATION` (live API; the spec's `MANUAL` is stale and rejected with `400`) |

## Why `bulk_close` is intentionally unused

`bulkCloseInvestigations` closes **every investigation matching filter
criteria** (source, alert_type, detection_rule_rrn, a time range, an optional
max-count cap) — not a specific set of IDs. This server's `close_investigation`
deliberately uses the per-ID `setStatus` endpoint instead, so closing always
targets one explicit, already-reviewed investigation. Do not propose using
`bulk_close` as a shortcut for closing several investigations the user has
reviewed — loop `close_investigation` (with its confirm flow) per ID instead.
See `WHATS_NEW_INSIGHTIDR.md` (Phase 1 entry) for the original reasoning.

## `updateInvestigation` (PATCH)

Sets `title`, `status`, `priority`, `disposition` and `assignee`
(`{"email": "..."}`) in one call, exposed as `update_investigation`. Its status
enum is `OPEN`/`INVESTIGATING`/`CLOSED` — no `WAITING` (use
`set_investigation_status`), and `CLOSED` needs a disposition. For a single
field the dedicated tools are clearer; use PATCH to rename an investigation or
change several fields atomically. Unassigning (`{"email": null}`) and the
Threat Command close-reason fields are not exposed.

**Known gap**: `list_investigation_product_alerts` surfaces
`applicable_close_reasons` for Threat Command-linked investigations (e.g.
`ProblemSolved`, `FalsePositive`), but `close_investigation` doesn't accept
a `threat_command_close_reason` — it only sends `disposition` to `setStatus`
(`InvestigationStatusRequestV2` also has `threat_command_close_reason` and
`threat_command_free_text` fields, unused here). Closing a Threat
Command-linked investigation currently works but won't pass a close reason
back to Threat Command. If that becomes a real need, extend
`close_investigation` (or add a Threat-Command-specific close path) to
accept it — don't silently drop a reason the user explicitly gives.
