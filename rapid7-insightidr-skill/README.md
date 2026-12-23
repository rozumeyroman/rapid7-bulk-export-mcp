# Rapid7 InsightIDR Investigations Expert - Agent Skill

This is a standalone agent skill that provides domain expertise for triaging, reviewing, and closing Rapid7 InsightIDR investigations via the InsightIDR REST API (Investigations v2, preview).

## What is This?

An agent skill is a markdown file that gives AI assistants (like Claude, Kiro) knowledge about a specific domain. This skill provides:

- Understanding of InsightIDR investigation and alert data
- The mandatory safety flow for closing an investigation (preview, then explicit confirmation)
- Status and disposition reference values
- Common triage patterns
- Error handling guidance

## Installation

### For Kiro

Copy the skill file to your Kiro skills directory:

```bash
# User-level (available in all workspaces)
cp SKILL.md ~/.kiro/skills/rapid7-insightidr.md

# Workspace-level (only in current workspace)
cp SKILL.md .kiro/skills/rapid7-insightidr.md
```

### For Other AI Assistants

The skill file is just a markdown document. You can:
- Include it in your prompts
- Add it to your context
- Reference it in conversations

## Usage

### In Kiro

Activate the skill in chat:

```
#rapid7-insightidr
```

Or reference it when asking questions:

```
Using #rapid7-insightidr, show me all open critical investigations
```

### What It Does

The skill provides:
- ✅ Domain knowledge about InsightIDR investigations and alerts
- ✅ The required preview-then-confirm flow for closing investigations
- ✅ Status/disposition/priority reference
- ✅ Triage and analysis patterns
- ❌ Does NOT call the API itself (see MCP server for that)

## Skill-Only vs Full MCP Setup

### Skill Only (This Package)
- **What you get**: AI guidance on triage patterns and safe close procedure
- **What you need**: Just copy the .md file
- **Actions**: You review and act on investigations manually
- **Best for**: Learning the workflow, understanding the safety flow before automating it

### With MCP Server (Full Package)
- **What you get**: AI can actually list, inspect, and close investigations
- **What you need**: Install the full package and configure the MCP server (`RAPID7_API_KEY` + `RAPID7_REGION` — same credentials as the InsightVM Bulk Export tools)
- **Actions**: AI executes `get_investigations`, `get_investigation_details`, and `close_investigation` directly
- **Best for**: Interactive triage, SOC workflows

See the [main package documentation](https://github.com/rozumeyroman/rapid7-bulk-export-mcp) for MCP server setup.

## Currently Available MCP Tools

As of this version, the skill covers three MCP tools:

| Tool | Purpose |
|---|---|
| `get_investigations(status?, priorities?, assignee_email?, sources?, tags?, start_time?, end_time?, sort?, limit?)` | List investigations. Defaults to the last 28 days, sorted by priority — set `start_time` / `sort` to change that |
| `search_investigations(title_contains?, actor_user_name?, actor_asset_hostname?, mitre_technique?, ...)` | Server-side search by title, involved user/host, MITRE technique, or detection rule — newest first |
| `get_investigation_details(investigation_id)` | Full record + associated alerts for one investigation |
| `get_alert_evidence(alert_id)` | Raw source event behind one alert — user, IP, geolocation, service, result. Contains real personal data; see the skill's privacy note. |
| `get_investigation_product_alerts(investigation_id)` | Alerts from OTHER Rapid7 products (Threat Command, Insight Agent) linked to this investigation — most have none |
| `list_investigation_assignees()` | Known assignees observed in investigation history — not an exhaustive list of everyone eligible (InsightIDR has no such API). |
| `assign_investigation(investigation_id, user_email, confirm?)` | Assign one investigation to a user — two-step confirm required, since the person is notified by email |
| `list_investigation_comments(investigation_id, limit?)` | List comments on an investigation, newest first |
| `add_investigation_comment(investigation_id, body)` | Add a comment — no confirm needed, it doesn't change investigation state |
| `close_investigation(investigation_id, disposition, confirm?)` | Close one investigation — two-step confirm required |
| `set_investigation_status(investigation_id, status, confirm?)` | Move to `INVESTIGATING` / `WAITING`, or reopen (`OPEN`) — two-step confirm |
| `set_investigation_priority(investigation_id, priority, confirm?)` | Change priority — two-step confirm |
| `set_investigation_disposition(investigation_id, disposition, confirm?)` | Set the verdict without closing — two-step confirm |
| `update_investigation(investigation_id, title?, status?, priority?, disposition?, assignee_email?, confirm?)` | Rename or change several fields at once — two-step confirm |
| `create_investigation(title, priority?, status?, disposition?, assignee_email?, alert_cluster_rrns?, confirm?)` | Create an investigation manually (needs a user API key per Rapid7) — two-step confirm |
| `change_investigation_aisoc_clusters(investigation_id, cluster_rrns, action, confirm?)` | Link (`add`) or unlink (`remove`) AI SOC alert clusters — two-step confirm |
| `search_idr_entities(entity_type, name?, ...)` / `get_idr_entity(entity_type, rrn)` | Users, assets, accounts, and local accounts InsightIDR knows about. User/account records are personal data. |
| `get_idr_health_metrics(resource_types?, include_epm?, problems_only?)` | Health of agents, collectors, event sources, network sensors, and other collection components |
| `list_logs(name_contains?, event_type?)` / `list_logsets()` / `inspect_log(log_id)` | Find logs (event type, products, logsets) and preview a log's 10 newest events |
| `query_logs(log_ids, statement, time_range?, from_ms?, to_ms?, per_page?, most_recent_first?, sequence_number?)` | LEQL search: exact statistics for `groupby`/`calculate`, otherwise one page of events (up to 500) with the next-page call. Fallback when the Rapid7 Platform MCP connector is not connected. Contains real personal data; see the skill's privacy note. |
| `list_saved_queries()` / `run_saved_query(saved_query_id)` | List/run saved LEQL queries |
| `create_saved_query(name, log_ids, statement, ..., confirm?)` | Create a saved query — two-step confirm required |
| `delete_saved_query(saved_query_id, confirm?)` | Delete a saved query — two-step confirm required |

Not yet covered by this skill: Pre-Computed Queries, Detection Rules management, attachments, Community Threats, AISOC clusters, deleting/updating comment visibility, setting priority/disposition without closing, single log/logset detail lookups, and log/logset/saved-query management beyond create+delete. These will be added here as the corresponding MCP tools are implemented.

### API Reference

`references/investigations-api-v2.md`/`.json` contain the official Rapid7 Investigations v2 OpenAPI spec. `references/comments-api-v1.md`/`insightidr-api-v1.json` cover Comments. `references/log-search-api.md` covers Log Search (no official OpenAPI spec exists for this one; see that file for sources). Together these cover every endpoint, parameter, and enum this server touches, including ones not yet wired up as tools. Consult these before assuming a capability doesn't exist.

The JSON copy is kept in sync with Rapid7's published spec via `make check-idr-spec` (from the repo root) — it checks weekly by default and re-downloads automatically if the spec changed (`make check-idr-spec FORCE=1` to check immediately). This is a maintainer command, run manually or on a schedule — it is not something the AI assistant runs during normal use of this skill. The condensed `.md` reference is hand-curated and is not regenerated automatically when the JSON updates.

**Maintainers: run `make check-idr-spec FORCE=1` before changing any InsightIDR server code** (`src/insightidr_manager.py`, `src/insightidr_client.py`) — see `scripts/README.md` for why.

## Example Usage

### Listing open investigations

```
You: #rapid7-insightidr Show me all open critical and high priority investigations

AI: Found 3 investigation(s):
- [CRITICAL] Suspicious Authentication - ...
    status: OPEN  assignee: Unassigned
- [HIGH] ...
...
```

### Getting investigation details

```
You: #rapid7-insightidr Give me full details on investigation <id>

AI: [returns the full investigation record and its associated alerts —
     detection rule, alert source, timestamps]
```

### Getting event-level detail on an alert

```
You: #rapid7-insightidr Who authenticated and from where in this alert?

AI: [calls get_alert_evidence on the alert id from get_investigation_details,
     then reports the relevant fields — user, source IP, location, service,
     result — rather than dumping the full raw event]
```

### Searching log data

```
You: #rapid7-insightidr Did user.name have any failed logins in the O365 logs this week?

AI: [calls list_logs to find the O365 log_id, then query_logs with a
     where(...) statement and time_range="Last 7 Days", then reports the
     relevant fields from matching events — not the full raw payload]
```

### Adding a comment

```
You: #rapid7-insightidr Add a comment: "Confirmed with the user, this login is expected."

AI: ✓ Comment added.
    Investigation: rrn:investigation:...
    Visibility: INTERNAL
    Body: Confirmed with the user, this login is expected.
```

### Assigning an investigation (safety flow)

```
You: #rapid7-insightidr Assign investigation <id> to analyst@example.com

AI: ⚠️ This will ASSIGN the following investigation to analyst@example.com.
    They will receive a notification email. No changes have been made yet.
    Title: ...
    Current assignee: Unassigned
    ...
    To proceed, call assign_investigation(..., confirm=True)

You: yes, go ahead

AI: ✓ Investigation assigned.
```

### Closing an investigation (safety flow)

```
You: #rapid7-insightidr Close investigation <id> as benign

AI: ⚠️ This will CLOSE the following investigation with disposition 'BENIGN'.
    No changes have been made yet.
    Title: ...
    ...
    To proceed, call close_investigation(..., confirm=True)

You: yes, go ahead

AI: ✓ Investigation closed.
```

## Limitations

This skill provides knowledge but cannot:
- Call the InsightIDR API itself
- Close investigations in bulk by filter (the underlying tool intentionally only closes one explicit investigation ID at a time)
- Guarantee API behavior — the Investigations v2 API is in **preview mode** and may change without notice

For actual API access, install the full package with MCP server support.

## Related Resources

- [Main Package with MCP Server](https://github.com/rozumeyroman/rapid7-bulk-export-mcp)
- [Rapid7 InsightIDR REST API Documentation](https://docs.rapid7.com/insightidr/insightidr-rest-api/)
- [Rapid7 Command Platform API Overview](https://docs.rapid7.com/insight/api-overview/)

## License

MIT License - See main package for details

## Contributing

Found an issue or have a suggestion? Please open an issue in the main repository.
