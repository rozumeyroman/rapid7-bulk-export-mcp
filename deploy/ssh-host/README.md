# Shared Linux host over SSH (team deployment)

Run the server on one Linux machine and let a team use it from Claude Desktop
without opening a port and without an identity provider. Claude Desktop starts
`ssh <user>@<host>`; the user's key is pinned to an audited launcher that runs
the container over **stdio** and writes every tool call to the system journal.

```
Claude Desktop ──ssh (key pinned to one command)──▶ sudo rapid7-mcp-launch ──▶ docker run -i <image>
                                                          │
                                                          └─▶ journald: "<user>@<ip> tools/call <tool> {args}"
```

User setup (macOS and Windows): [docs/claude-desktop-ssh-host.md](../../docs/claude-desktop-ssh-host.md).

## When to use it

- A small team on the same network or VPN, all using **Claude Desktop** or **Claude Code**.
- You want one shared Rapid7 key that team members cannot read, and a record of
  who called which tool.

It does not serve claude.ai in a browser or mobile: remote connectors are reached
from Anthropic's cloud and need the HTTP transport with OIDC
([docs/authentication.md](../../docs/authentication.md)).

## Security model

| Who | Access |
|---|---|
| Administrator | Normal SSH and full sudo. Installs, updates and reads the journal. |
| Team member | SSH key restricted with `command="sudo -n /usr/local/sbin/rapid7-mcp-launch",restrict`: no shell, no port or agent forwarding, no PTY. sudo allows only the launcher. **Not** in the `docker` group. |
| Rapid7 key | `/etc/rapid7/rapid7.env`, root-only. Passed to the container with `--env-file`, never on a command line. |

Do not add team members to the `docker` group or give them other sudo rights:
either is root on the host, which lets them read the Rapid7 key and bypass the journal.

All Rapid7 actions run under the shared key. With an Organization Key, comments and
other changes show in Rapid7 as `ORG_API_KEY`; the journal is where you see which
person made them. Per-person User Keys need Platform Admin rights for Bulk Export,
which is why this setup shares one key.

## Install

Tested on Ubuntu 26.04 with Docker Engine 29. Run as an administrator with sudo.

**1. Docker Engine** from Docker's apt repository
([docs.docker.com/engine/install/ubuntu](https://docs.docker.com/engine/install/ubuntu/)):

```bash
sudo apt-get install -y docker-ce docker-ce-cli containerd.io
sudo systemctl enable --now docker
docker --version
```

**2. Image:**

```bash
sudo docker pull ghcr.io/rozumeyroman/rapid7-bulk-export-mcp:latest
```

**3. Launcher, helper and sudoers rule** (from this directory):

```bash
sudo install -m 755 -o root -g root rapid7-mcp-launch  /usr/local/sbin/rapid7-mcp-launch
sudo install -m 755 -o root -g root rapid7-mcp-adduser /usr/local/sbin/rapid7-mcp-adduser
sudo groupadd -f rapid7-mcp
sudo install -m 440 -o root -g root sudoers-rapid7-mcp /etc/sudoers.d/rapid7-mcp
sudo visudo -cf /etc/sudoers.d/rapid7-mcp     # must print "parsed OK"
```

**4. Shared settings with the Rapid7 key:**

```bash
sudo install -d -m 700 -o root -g root /etc/rapid7
sudo install -m 600 -o root -g root rapid7.env.example /etc/rapid7/rapid7.env
sudo nano /etc/rapid7/rapid7.env              # set RAPID7_API_KEY and RAPID7_REGION
```

Size `DUCKDB_MEMORY_LIMIT` to about a third of the host's RAM. Each active session
is its own container; a load of InsightVM data can peak at roughly 1.8x the limit.

**5. Check the journal is persistent** (Ubuntu default): `ls /var/log/journal`.

**6. Smoke test as the administrator:**

```bash
SSH_ORIGINAL_COMMAND=check sudo --preserve-env=SSH_ORIGINAL_COMMAND /usr/local/sbin/rapid7-mcp-launch
# rapid7-mcp: OK, user <admin>, from local
```

## Add a team member

The person sends the public half of their key (`id_ed25519.pub`) and a login name.

```bash
sudo rapid7-mcp-adduser <login> 'ssh-ed25519 AAAA... comment'
```

The helper creates the account, adds it to `rapid7-mcp`, writes a single restricted
line to `authorized_keys` and prints the key fingerprint to confirm with the person.
Only the key type and key matter: the comment at the end of the line is free text,
so replace one that is garbled (non-ASCII Windows account names) with plain ASCII.

Then build the person's **Claude plugin** and send it to them (run on any machine
with this repository checked out):

```bash
deploy/ssh-host/plugin/build.sh <host> <login>
# -> deploy/ssh-host/plugin/rapid7-remote-plugin-<login>.zip
```

The zip has their login and the host built in, so there is nothing to fill in:
Claude Desktop does not prompt for plugin options on upload. It also installs the
InsightVM and InsightIDR skills. The person uploads it as a plugin and restarts
Claude Desktop; see [docs/claude-desktop-ssh-host.md](../../docs/claude-desktop-ssh-host.md).
The plugin's SSH options accept the host key on first connection
(`StrictHostKeyChecking=accept-new`), so no manual first login is needed.

`build.sh <host>` without a login builds a generic plugin with `login` and `host`
options, for clients that prompt for them (Claude Code's `/plugin`).

The plugin does not work for the administrator's unrestricted account: without the
forced command, `ssh` would open a shell. For the administrator's own Claude Desktop,
add the server to the config by hand and name the launcher explicitly, so admin
calls are logged too:

```json
"args": ["-T", "-o", "BatchMode=yes", "<admin>@<host>", "sudo -n /usr/local/sbin/rapid7-mcp-launch"]
```

## Audit log

```bash
sudo journalctl -t rapid7-mcp --since today
sudo journalctl -t rapid7-mcp -f
sudo journalctl -t rapid7-mcp | grep ' <login>@'
sudo journalctl -t rapid7-mcp | grep -E 'close_investigation|assign_investigation|delete_saved_query'
```

Each session logs `session start`, the client name from `initialize`, one line per
`tools/call` with its arguments (truncated at 4000 characters), and
`session end rc=… calls=… duration=…`. Tool results are not logged.

To keep the trail off the host, forward `rapid7-mcp` syslog messages to your SIEM,
for example an InsightIDR collector syslog event source.

## Operations

```bash
# Update the server (users get it on their next Claude Desktop restart)
sudo docker pull ghcr.io/rozumeyroman/rapid7-bulk-export-mcp:latest

# Rotate the Rapid7 key for everyone
sudo nano /etc/rapid7/rapid7.env

# Remove a team member
sudo deluser --remove-home <login>

# Who is connected now
sudo docker ps --format '{{.RunningFor}}  {{.Label "rapid7-mcp.user"}}'
```

All sessions share the Docker volume `rapid7-data`, so InsightVM data is loaded once
for the team. Reads from several sessions work at the same time; while one session
is loading an export, another session's database query can fail with a lock error
and should be retried.
