# Changelog

## Unreleased

### Added

- **Merged upstream 0.8.0 – 0.9.1** from rapid7/rapid7-bulk-export-mcp: dependency CVE fixes
  and Python 3.11+, multi-org reporting, and the Claude Code plugin layout (see below).
- **Team deployment on a Linux host over SSH** (`deploy/ssh-host/`). Claude Desktop runs the
  server through `ssh`; each user's key is pinned to an audited launcher that starts the
  container over stdio and logs every tool call with the user and source IP to journald.
  Users get no shell and no Docker access, and the shared Rapid7 key stays root-only. User
  guide for macOS and Windows: `docs/claude-desktop-ssh-host.md`.
- **Claude plugin for the SSH host** (`deploy/ssh-host/plugin/`). `build.sh <host> <login>`
  builds a personal plugin zip with the login and host built in, plus the InsightVM and
  InsightIDR skills; users upload it in Claude Desktop and restart, with no config editing
  and no manual first login (`StrictHostKeyChecking=accept-new`).
- **InsightIDR: log search reworked.** `query_logs` now returns `groupby`/`calculate`/`timeslice`
  statistics (they were silently dropped), pages events with `per_page` (up to 500), newest first,
  and ends a page with the exact call for the next one (`sequence_number`). Events print one compact
  line each. `list_logs` shows event type, products and logsets and filters by name or type; new
  `inspect_log` previews a log's 10 newest events. The skills now prefer the official Rapid7
  Platform MCP connector for log search and fall back to these tools only when it is not connected.
- **InsightIDR: investigation management tools** (Investigations v2). `set_investigation_status`
  (`INVESTIGATING`, `WAITING`, or reopen with `OPEN`), `set_investigation_priority`,
  `set_investigation_disposition`, `update_investigation` (rename / several fields in one PATCH),
  `create_investigation` (optionally from AI SOC alert clusters; Rapid7 requires a user API key)
  and `change_investigation_aisoc_clusters` (link/unlink). All preview first and need
  `confirm=True`. Bulk close and unlinking alerts stay deliberately unimplemented.
- **InsightIDR: time window and ordering for `get_investigations`.** New `start_time`,
  `end_time` and `sort` parameters. Without `start_time` the API only returns the last
  28 days, sorted by priority; the tool docstring and skill now say so. `sort` is validated
  client-side.
- **InsightIDR: `search_investigations`.** Server-side search (`POST /idr/v2/investigations/_search`)
  by title text, involved user or host, MITRE technique, detection rule, status, priority and
  source. Newest first by default.
- **InsightIDR: entity context.** `search_idr_entities` and `get_idr_entity` look up users,
  assets, accounts and local accounts (InsightIDR API v1). User and account records are flagged
  as personal data.
- **InsightIDR: `get_idr_health_metrics`.** Health of agents, collectors, event sources, network sensors
  and other collection components (`GET /idr/v2/health-metrics`), with `problems_only` and
  optional events-per-minute. Partial (`207`) results report the resource types that failed to
  load or are not licensed.

### Changed

- `close_investigation` accepts the `SECURITY_TEST` disposition (present on live investigations
  but missing from the spec), and dispositions are now case-insensitive.
- Fixed the documented investigation `source` values: the live API accepts `ALERT`, `HUNT`,
  `USER` and `AUTOMATION`; `MANUAL` (from the spec) is rejected.
- Refreshed the bundled InsightIDR v1 and v2 OpenAPI specs. Upstream added AISOC-cluster
  operations and v2 health metrics, and dropped cloud webhooks and RFI analyst endpoints from
  the public v1 spec.

## 0.9.1

### Added

- **Claude Code plugin.** `plugins/rapid7-bulk-export/` is a Claude Code plugin with the MCP
  server and the agent skill, listed in a marketplace at `.claude-plugin/marketplace.json`.
  Install it with `/plugin install rapid7-bulk-export --marketplace rapid7/rapid7-bulk-export-mcp`
  (Claude Code v2.1.275 or later).
  Set the API key and region with the plugin's **Configure options** in `/plugin`; Claude Code
  keeps the key in the system's secure credential store. The server runs with `uvx` from the wheel on the
  matching GitHub release.
- **Wheel release asset.** Each release attaches
  `rapid7_vulnerability_export-<version>-py3-none-any.whl`, with build provenance.

### Changed

- **More version checks.** `make check-version` and `make bump-version` also cover the
  Claude plugin's version and the release wheel its server runs.
- **The Kiro power moved into the plugin folder.** `plugins/rapid7-bulk-export/` now holds the
  Agent Plugins `plugin.json` and `mcp.json` beside the Claude Code files, with one copy of the
  skill and icon. Install the power from
  `https://github.com/rapid7/rapid7-bulk-export-mcp/tree/main/plugins/rapid7-bulk-export`. If you
  installed it from the repository root, remove it and install it again from this URL.
- **The Kiro power runs the server with `uvx` from the release wheel**, so it needs
  [uv](https://docs.astral.sh/uv/) and no longer needs `rapid7-mcp-server` on your `PATH`.
- **`icon-light.png` is a symlink to the plugin icon**, which was a byte-identical copy.
- **The skill README no longer downloads `SKILL.md` with `curl`.** It points to plugin updates
  and the latest release instead.
- **The Claude Code README section installs the plugin.** Manual setup stays as an
  alternative, without the `curl` skill download.

## 0.9.0

### Added

- **Multi-org reporting.** An orgs file lists several organizations, and the server
  exports each one with its own key into one database. The server uses the file that
  `RAPID7_ORGS_FILE` names, else `orgs.json` in the data directory. Each entry has a
  `label`, a `key_ref` and an optional `region`. A `key_ref` names an environment variable
  or a key store entry, never the key. With no orgs file, single-org mode is unchanged.
  See [docs/setting-up-organizations.md](docs/setting-up-organizations.md).
- **`rapid7-orgs` command.** It adds, lists, checks, removes and clears organizations, and
  has a menu. It stores keys in the macOS Keychain, Windows Credential Manager or Linux
  Secret Service. It finds the region of each key with one read-only query per region.
- **Multi-org tools.** `list_rapid7_orgs`, `open_rapid7_org_setup`,
  `start_rapid7_multi_org_export`, `check_rapid7_multi_org_export` and
  `get_rapid7_org_coverage`. An org-scoped load replaces only that organization's rows.
- **Multi-org exposure report.** `generate_rapid7_dashboard_report` writes one HTML file
  with inline SVG charts and opens it in the browser. `get_rapid7_dashboard_card` returns
  the figures behind one card from fixed SQL. The `multi_org_report` prompt builds the
  report from data already loaded. When an organization is missing, the report names it
  and leaves out the combined figures.
- **CISA KEV catalogue.** The server refreshes the catalogue after each multi-org load,
  and the report counts findings in it. A failed refresh never fails the load.
- **Organisation risk score.** After each organization's vulnerability load, the server
  stores the platform's 0 to 1000 risk score for that organization. The platform supplies
  it only where the feature is on, so "no score available from the platform" is a normal
  state. `get_rapid7_org_coverage` gives the reason for each organization with no score.
- **`compact_rapid7_database` tool.** It reclaims disk space after org-scoped refreshes.
- **`me1` and `aps2` regions.**
- **`RAPID7_API_KEY` is optional when an orgs file is in use.**

### Changed

- **Nine tools now need the write scope on the HTTP transport.** The new
  `generate_rapid7_dashboard_report`, `open_rapid7_org_setup`,
  `start_rapid7_multi_org_export`, `check_rapid7_multi_org_export` and
  `compact_rapid7_database` join the four write tools from 0.7.0. Gating is inert on stdio.
- **A region that is down fails fast.** The export names the region, and a multi-org poll
  goes ahead for the other organizations.

### Security

- **Every org key is redacted from error text, and keys stay off signed URLs.**
- **The orgs file refuses an inline `api_key`.**

## 0.8.0

### Breaking

- **Python 3.11 or newer is required.** The fixed `dnspython` and `pyarrow` releases need
  Python 3.11. The Docker image already runs Python 3.12.

### Security

- Upgraded `dnspython` to 2.9.2, `pydantic` to 2.14.4, `pyarrow` to 26.0.1 and
  `opentelemetry-api` to 1.45.2 to fix known vulnerabilities.

## 0.7.1

### Security

- Upgraded `authlib` to 1.9.1 and `joserfc` to 1.7.7 to fix JWS signature verification
  bypasses, and `fastmcp` to 3.4.10.

## 0.7.0

### Breaking

- **The HTTP transport now requires inbound authentication.** Docker and other
  `MCP_TRANSPORT=http` deployments refuse to start until `MCP_AUTH_JWKS_URI`,
  `MCP_AUTH_ISSUER` and `MCP_AUTH_AUDIENCE` are set, rather than serving vulnerability data
  to anyone who can reach the port. `docker-compose.yml` passes the three variables through.
  Stdio is unaffected.

### Added

- **Inbound authentication for remote mode.** The HTTP transport validates OIDC bearer
  tokens against any standards-compliant identity provider, configured from environment
  (`MCP_AUTH_JWKS_URI`, `MCP_AUTH_ISSUER`, `MCP_AUTH_AUDIENCE`) and read at startup with no
  image rebuild. Several issuers can be accepted at once. Stdio remains unauthenticated by
  design. See [docs/authentication.md](docs/authentication.md).
- **Read/write scope separation.** The mutating tools — `start_rapid7_export`,
  `download_rapid7_export`, `load_rapid7_parquet` and `purge_rapid7_data` — require a write
  scope (`MCP_AUTH_WRITE_SCOPE`, default `rapid7.write`) on the HTTP transport; read tools
  stay available to any authenticated caller. Gating is inert on stdio.
- **`rapid7-refresh` foreground entrypoint.** A headless console script that creates, polls,
  downloads and loads the requested exports synchronously in a single process — no background
  threads that could die mid-write — for scheduled and hosted refresh. Exits non-zero and
  names the failed windows if any window fails. In hosted mode it publishes the finished
  database to Blob Storage as a versioned artifact.
- **Data-age annotation on hosted query results.** When serving a Blob artifact, successful
  `query_rapid7` responses carry a short data-age note sourced from a load-metadata table
  inside the data database. It is fail-soft and never breaks a query. Local output is
  unchanged.
- **Optional query time limit.** `DUCKDB_QUERY_TIMEOUT_SECONDS` cancels a query that runs
  longer than the limit with an actionable message. Unset by default, so local queries run
  to completion as before; the Azure template sets 90 seconds.
- **Private hosting guide for Microsoft Copilot Studio.** See
  [docs/copilot-studio-hosting.md](docs/copilot-studio-hosting.md) for an internal-ingress
  deployment with Blob artifact storage, a scheduled refresh job, and Key Vault–backed
  secrets.

## 0.6.3

### Fixed

- **Export status and download work again.** v0.6.2 declared the export id in the
  status query as `ID!`. The Rapid7 export schema has no `ID` type, so every status and
  download call failed with `Unknown type 'ID'`. The query now uses `String!`. Export
  creation was not affected.

### Changed

- Bumped `pyjwt` 2.13.0 → 2.15.0 and `urllib3` 2.7.0 → 2.8.0.

## 0.6.1

### Changed

- **Adopted the [Agent Plugins](https://agent-plugins.org/) packaging format.** The
  repository now ships a root `plugin.json` + `mcp.json` and a `skills/rapid7-bulk-export/`
  directory. Kiro and other conformant clients install the MCP server and skill together
  as one power. The `manifest.json` (MCPB) bundle for Claude Desktop connector install is
  unchanged.
- **Removed the legacy `power-rapid7-bulk-export/` (`POWER.md`) layout**, superseded by
  the Agent Plugins format for the same client. Existing installs of the old-format power
  keep working until they are re-pulled; re-install from the repository URL to move to the
  new format.

### Added

- **`PLUGIN_DATA` support for the database location.** When `DATA_DIR` is not set, the
  server now uses the plugin host's `PLUGIN_DATA` directory (per-install, writable,
  survives updates) before falling back to `~/.rapid7_mcp`. An explicit `DATA_DIR` still
  takes precedence, so existing installs are unaffected. This also benefits MCPB installs.

### Fixed

- Reconciled the skill's tool references to the real prefixed tool names
  (`query_rapid7`, `load_rapid7_parquet`) so documentation matches the server.

## 0.6.0

### Fixed

- **Multi-month remediation exports now load every window.** Previously, requesting
  remediation data for a range longer than one month could silently load only a
  single 31-day window. The Rapid7 platform allows only one remediation export in
  flight at a time and splits a longer range into multiple exports; the tool created
  them without sequencing, so all windows collapsed onto one export ID and only one
  month's data was downloaded — and it could be any month in the requested range.

  **Impact:** if you ran a remediation export covering more than 31 days on an earlier
  version, it may have loaded only part of your range. Re-run that export on 0.6.0 to
  get the complete data.

### Changed

- Requesting a remediation range now starts a single background job that creates,
  downloads, and loads each ≤31-day window in order and appends them into one
  `vulnerability_remediation` table. `start_rapid7_export(export_type="remediation", …)`
  returns a job ID; poll it with `check_rapid7_export_status`. Partial failures are
  explicit — the job reports exactly which windows loaded and which are missing so the
  missing range can be re-run.
