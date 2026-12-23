#!/bin/sh
# Build the Claude plugin zip that connects to the SSH host and ships both skills.
#   ./build.sh                    -> rapid7-remote-plugin.zip, users type login and host
#   ./build.sh mcp.example.local  -> same, with the server address pre-filled
#   ./build.sh mcp.example.local alice
#                                 -> personal zip for one user: login and address
#                                    built in, nothing to fill in (for clients that
#                                    do not prompt for plugin options)
set -eu
cd "$(dirname "$0")"
ROOT=$(cd ../../.. && pwd)
OUT="${OUT:-$PWD/rapid7-remote-plugin${2:+-$2}.zip}"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/.claude-plugin" "$TMP/skills"
cp .claude-plugin/icon.png "$TMP/.claude-plugin/"
cp README.md "$TMP/"
cp -R "$ROOT/plugins/rapid7-bulk-export/skills/rapid7-bulk-export" "$TMP/skills/rapid7-bulk-export"
cp -R "$ROOT/rapid7-insightidr-skill" "$TMP/skills/rapid7-insightidr"
python3 - "${1:-}" "${2:-}" "$TMP" <<'PY'
import json, re, sys
host, login, out = sys.argv[1:]
if login and not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", login):
    sys.exit(f"bad login: {login}")
m = json.load(open(".claude-plugin/plugin.json"))
mcp = json.load(open(".mcp.json"))
if host:
    m["userConfig"]["host"]["default"] = host
    m["network"] = {"hosts": [host]}
if login:
    if not host:
        sys.exit("a personal build needs the host too")
    del m["userConfig"]
    args = mcp["mcpServers"]["rapid7-remote"]["args"]
    args[args.index("${user_config.login}")] = login
    args[args.index("${user_config.host}")] = host
json.dump(m, open(f"{out}/.claude-plugin/plugin.json", "w"), indent=2)
json.dump(mcp, open(f"{out}/.mcp.json", "w"), indent=2)
PY
find "$TMP" -name .DS_Store -delete
rm -f "$OUT"
(cd "$TMP" && zip -q -r -X "$OUT" .claude-plugin .mcp.json README.md skills)
echo "Built $OUT${1:+ (host: $1)}${2:+ (login: $2)}"
