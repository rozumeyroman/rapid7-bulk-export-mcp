# Rapid7 (team server over SSH)

Connects Claude to a shared Rapid7 MCP server that your administrator runs on a
Linux host (setup: `deploy/ssh-host` in the repository). Claude starts
`ssh <login>@<host>`; the host runs the InsightVM and InsightIDR tools and logs
every tool call with your login. Nothing else is installed on this computer and
no Rapid7 API key is needed here.

Also installs two skills: InsightVM vulnerability analysis and InsightIDR
investigations.

## Before you install

1. Create an SSH key without a passphrase: `ssh-keygen -t ed25519`.
2. Send the line from `id_ed25519.pub` (never the file without `.pub`) to your
   administrator. Only the key type and key matter; the comment at the end of the
   line can be anything.
3. Get back your personal plugin zip, which has your login and the server address
   built in.

## Install

1. Upload the zip as a plugin in Claude Desktop.
2. **Quit Claude Desktop completely and start it again** (tray or menu bar icon →
   Quit; closing the window is not enough). The server starts only after a restart.
3. Open a new chat and ask, for example, "Show open InsightIDR investigations from
   the last 7 days".

The first connection remembers the server's host key automatically; a later change
of that key is refused.

## Troubleshooting

`Permission denied (publickey)`: the administrator has not added your key yet, or
your key has a passphrase. Timeout: you are not on the server's network or VPN.
