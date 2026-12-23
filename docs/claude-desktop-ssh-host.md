# Connecting Claude Desktop to a shared server over SSH

Your administrator runs the server on a Linux host (setup:
[deploy/ssh-host](../deploy/ssh-host/README.md)). Claude Desktop starts it over
SSH, so nothing is installed on your computer except an SSH key, and you need no
Rapid7 API key of your own. Every tool call is logged on the host with your login.

Works with Claude Desktop and Claude Code. It does not work with claude.ai in a
browser or the mobile apps: they cannot start a local SSH process.

Placeholders: `<login>` is the account name your administrator gives you,
`<host>` is the server's address.

## 1. Create an SSH key and send it to the administrator

**Windows** (PowerShell; the OpenSSH client ships with Windows 10 1809+ and 11 —
if `ssh -V` fails, add it under Settings → System → Optional features → OpenSSH Client):

```powershell
ssh-keygen -t ed25519
Get-Content $env:USERPROFILE\.ssh\id_ed25519.pub
```

**macOS:**

```bash
ssh-keygen -t ed25519
cat ~/.ssh/id_ed25519.pub
```

Press Enter at the passphrase prompt to create the key without one: Claude Desktop
cannot type a passphrase. (To keep a passphrase, load the key into ssh-agent; on
Windows enable the `ssh-agent` service first.)

Send the single line from `id_ed25519.pub` to your administrator. Never send the
file without `.pub` — that is the private key.

The line has three parts separated by spaces:

```
ssh-ed25519  AAAAC3NzaC1lZDI1NTE5AAAAI...  alice@PC
   type               key                  comment
```

Only the **type** and the **key** matter, and neither may change by a single
character. The **comment** is a free-text label that SSH never checks: replace it
with anything (ASCII is easiest to read on the server) or drop it. On Windows with a
non-ASCII account name it can look garbled, e.g. `azuread\Р†РІР°РЅ@PC-NAME`;
that is harmless, but replacing it with something like `alice@PC-NAME` keeps the
server's key list readable. The key's fingerprint does not change either way.

## 2. Connect once and check access

```bash
ssh <login>@<host> check
```

Answer `yes` to the host-key question. This step is required: Claude Desktop runs
SSH non-interactively and cannot answer it. Expected output:

```
rapid7-mcp: OK, user <login>, from <your ip>
```

## 3. Add the server to Claude Desktop

Open Claude Desktop → Settings → Developer → **Edit Config** and make a backup copy
of `claude_desktop_config.json`. Where the entry goes depends on what the file
already holds:

- **Empty or just `{}`** — replace the whole content with the block below.
- **Other settings but no `"mcpServers"`** — the usual case, since Claude Desktop
  writes its own large `"preferences"` block. Leave that alone and add `"mcpServers"`
  at the **end of the file** (example after the blocks below).
- **`"mcpServers"` already present** — add `"rapid7-remote": {...}` inside it,
  separated from the other servers by a comma. Do not add a second `"mcpServers"`.

**Windows** (backslashes doubled in JSON):

```json
{
  "mcpServers": {
    "rapid7-remote": {
      "command": "C:\\Windows\\System32\\OpenSSH\\ssh.exe",
      "args": ["-T", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=30", "<login>@<host>"]
    }
  }
}
```

**macOS:**

```json
{
  "mcpServers": {
    "rapid7-remote": {
      "command": "/usr/bin/ssh",
      "args": ["-T", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=30", "<login>@<host>"]
    }
  }
}
```

No remote command is needed: the server starts the MCP launcher for your key.

**Adding to the end of an existing file.** If the file ends like this:

```json
        "version": 0
      }
    }
  }
}
```

put a **comma** after the second-to-last `}` and insert `"mcpServers"` before the
last `}` (Windows shown; on macOS use the macOS `command`):

```json
        "version": 0
      }
    }
  },
  "mcpServers": {
    "rapid7-remote": {
      "command": "C:\\Windows\\System32\\OpenSSH\\ssh.exe",
      "args": ["-T", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=30", "<login>@<host>"]
    }
  }
}
```

**Check the file is valid JSON** before restarting — one missing or extra comma and
Claude Desktop loads no servers at all:

```powershell
# Windows (PowerShell): no red error means the JSON is valid
Get-Content "$env:APPDATA\Claude\claude_desktop_config.json" -Raw | ConvertFrom-Json
```

```bash
# macOS
python3 -m json.tool ~/Library/Application\ Support/Claude/claude_desktop_config.json >/dev/null && echo OK
```

**Claude Code** instead of Claude Desktop:

```bash
claude mcp add rapid7-remote -s user -- ssh -T -o BatchMode=yes -o ServerAliveInterval=30 <login>@<host>
```

## 4. Restart and try it

Quit Claude Desktop completely (tray or menu bar icon → Quit; closing the window is
not enough) and open it again. `rapid7-remote` appears in the tools list. Try:

- "Show open InsightIDR investigations from the last 7 days"
- "Show statistics of the loaded Rapid7 vulnerability data"

## Troubleshooting

| Symptom | Fix |
|---|---|
| Password prompt or `Permission denied (publickey)` | Compare your key's fingerprint (`ssh-keygen -lf <path to id_ed25519.pub>`) with the one the administrator saw. Make sure the key has no passphrase, or that ssh-agent holds it. |
| `Host key verification failed` | Step 2 was skipped: run `ssh <login>@<host> check` and answer `yes`. |
| `sudo: a password is required` | Your account is not in the `rapid7-mcp` group: ask the administrator to re-run `rapid7-mcp-adduser`. |
| Windows: key not found (non-ASCII user folder) | Copy the key to e.g. `C:\keys\` and add `"-i", "C:\\keys\\id_ed25519"` to `args`. |
| `rapid7-remote` missing in Claude Desktop | Invalid JSON or Claude Desktop not fully restarted. Logs: `%APPDATA%\Claude\logs\mcp-server-rapid7-remote.log` (Windows), `~/Library/Logs/Claude/mcp-server-rapid7-remote.log` (macOS). |
| Rapid7 401/403 errors | The shared key is invalid or revoked: tell the administrator. |
| Timeout | You are not on the host's network: check VPN. |
