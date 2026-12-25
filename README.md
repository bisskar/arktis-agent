# Arktis Agent

Lightweight reverse-connection agent for [Arktis](https://github.com/bisskar/arktis). Connects lab hosts back to the Arktis backend via WebSocket for remote Atomic Red Team test execution, interactive terminal sessions, and AI-powered analysis.

Single binary. Zero dependencies on target.

## How It Works

```
Traditional:  Backend --SSH--> Lab Host    (requires inbound firewall rules)
Arktis Agent: Backend <--WS-- Agent        (outbound only, NAT-friendly)
```

The agent runs on your lab hosts (Windows or Linux) and maintains a persistent WebSocket connection to the Arktis backend. The backend sends commands through this connection — no inbound ports, no SSH keys, no firewall rules needed on the target.

## Quick Start

### 1. Generate a Registration Key

In Arktis, go to **Org Settings > Lab Hosts > Registration Keys** and click **Generate Key**. Select the workspace to scope the key to (or leave blank for org-wide).

### 2. Install the Agent

Every release ships with a `sha256sums.txt` checksum manifest and a
keyless [cosign](https://docs.sigstore.dev/cosign/overview/) signature
bundle. Verify before running.

> **Important:** the registration key authenticates the agent to the
> backend. Treat it like a password. The recommended install path puts
> it in a permission-locked file (`--key-file`) rather than on argv,
> where it would be visible to `ps`, `/proc/<pid>/cmdline`, and auditd.

**Linux:**

```bash
RELEASE_URL=https://github.com/bisskar/arktis-agent/releases/latest/download

# 1. Download the binary, the checksum manifest, and its signature bundle.
curl -sSL "${RELEASE_URL}/arktis-agent-linux-amd64"          -o arktis-agent
curl -sSL "${RELEASE_URL}/sha256sums.txt"                    -o sha256sums.txt
curl -sSL "${RELEASE_URL}/sha256sums.txt.cosign.bundle"      -o sha256sums.txt.cosign.bundle

# 2. Verify the checksum manifest's signature against the GitHub-issued
#    OIDC identity. Adjust the regex if you fork the repo.
cosign verify-blob \
  --bundle sha256sums.txt.cosign.bundle \
  --certificate-identity-regexp '^https://github.com/bisskar/arktis-agent/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  sha256sums.txt

# 3. Verify the binary against the signed manifest, then install.
sha256sum -c --ignore-missing sha256sums.txt
sudo install -m 0755 arktis-agent /usr/local/bin/arktis-agent

# 4. Stash the key in a 0600 file (do NOT pass it on argv).
sudo install -d -m 0700 /etc/arktis-agent
echo '<YOUR_KEY>' | sudo tee /etc/arktis-agent/key >/dev/null
sudo chmod 0600 /etc/arktis-agent/key

arktis-agent \
  --url wss://your-server.com/api/v1/agent/ws \
  --key-file /etc/arktis-agent/key
```

**Windows (PowerShell):**

```powershell
$ReleaseUrl = "https://github.com/bisskar/arktis-agent/releases/latest/download"
Invoke-WebRequest -Uri "$ReleaseUrl/arktis-agent-windows-amd64.exe"             -OutFile "arktis-agent.exe"
Invoke-WebRequest -Uri "$ReleaseUrl/sha256sums.txt"                             -OutFile "sha256sums.txt"
Invoke-WebRequest -Uri "$ReleaseUrl/sha256sums.txt.cosign.bundle"               -OutFile "sha256sums.txt.cosign.bundle"

# Verify checksum-manifest signature (requires cosign in PATH).
cosign verify-blob `
  --bundle sha256sums.txt.cosign.bundle `
  --certificate-identity-regexp '^https://github.com/bisskar/arktis-agent/' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com `
  sha256sums.txt

# Verify the binary against the manifest.
$expected = (Select-String -Path sha256sums.txt -Pattern 'arktis-agent-windows-amd64.exe').Line.Split(' ')[0]
$actual   = (Get-FileHash arktis-agent.exe -Algorithm SHA256).Hash.ToLower()
if ($expected -ne $actual) { throw "checksum mismatch" }

Move-Item -Force arktis-agent.exe "$env:ProgramFiles\arktis-agent.exe"

# Stash the key in a file ACL'd to the service account, then point the
# agent at it. ARKTIS_KEY env var (loaded from a managed secret store)
# is also fine — anything but the command line.
$keyFile = "$env:ProgramData\arktis-agent\key"
New-Item -Path "$env:ProgramData\arktis-agent" -ItemType Directory -Force | Out-Null
"<YOUR_KEY>" | Out-File -Encoding ASCII -NoNewline -FilePath $keyFile
icacls $keyFile /inheritance:r /grant:r "$env:USERNAME:(R)"

& "$env:ProgramFiles\arktis-agent.exe" `
  --url wss://your-server.com/api/v1/agent/ws `
  --key-file $keyFile
```

The agent self-registers on first connect. It will appear in your Lab Hosts list within seconds.

### 3. Run as a Service (Optional)

The agent does **not** need root / SYSTEM to run non-elevated tests. The
recommended setup runs the agent as a dedicated low-privilege user and
opts elevation in only when you actually need atomics that ship
`elevation_required=true`.

**Linux (systemd, least privilege — recommended):**

```bash
# 1. Create a dedicated user + state directory.
sudo useradd --system --home-dir /var/lib/arktis-agent --shell /usr/sbin/nologin arktis
sudo install -d -o arktis -g arktis -m 0700 /var/lib/arktis-agent

# 2. Install the verified binary as root, run as `arktis`.
sudo install -o root -g root -m 0755 arktis-agent /usr/local/bin/arktis-agent

# 3. Store the registration key in an EnvironmentFile readable only by
#    the arktis user. systemd loads ARKTIS_KEY into the service env;
#    it never appears on argv.
sudo install -d -o arktis -g arktis -m 0700 /etc/arktis-agent
echo "ARKTIS_KEY=<YOUR_KEY>" | sudo tee /etc/arktis-agent/env >/dev/null
sudo chown arktis:arktis /etc/arktis-agent/env
sudo chmod 0600 /etc/arktis-agent/env

sudo tee /etc/systemd/system/arktis-agent.service > /dev/null <<'EOF'
[Unit]
Description=Arktis Agent
After=network-online.target
Wants=network-online.target

[Service]
User=arktis
Group=arktis
EnvironmentFile=/etc/arktis-agent/env
ExecStart=/usr/local/bin/arktis-agent \
  --url wss://your-server.com/api/v1/agent/ws \
  --state-dir /var/lib/arktis-agent \
  --require-non-root \
  --audit-log /var/lib/arktis-agent/audit.log
Restart=always
RestartSec=5

# Standard hardening — fail closed on anything the agent doesn't need.
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/arktis-agent

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now arktis-agent
```

`--require-non-root` makes the agent fail fast if it ever finds itself
running as `euid=0`, so a misconfigured unit can't quietly grant the
backend root.

**Linux ("Lab mode" — when you need elevation):**

If your atomics include tests that require `sudo` (e.g. process
injection, kernel-module load), pass `--allow-elevation` and grant the
`arktis` user a *minimal* sudoers entry scoped to the agent's staged
scripts under `/var/lib/arktis-agent/scripts/`. Do not run the agent
itself as root.

```sudoers
# /etc/sudoers.d/arktis
arktis ALL=(root) NOPASSWD: /bin/bash /var/lib/arktis-agent/scripts/arktis-*.sh, \
                              /bin/sh   /var/lib/arktis-agent/scripts/arktis-*.sh
Defaults!/bin/bash, /bin/sh env_reset
```

The rule also covers scripts staged with an `arktis-run-<8 hex>` run
marker (see [Protocol](#protocol)). A marker that does not start with
`arktis-` needs its own entry.

**Windows (managed service account — recommended):**

Create a low-privilege local account (or a domain-managed service
account / gMSA) and register the scheduled task under it instead of
SYSTEM. Grant the account write access to `%ProgramData%\arktis-agent`.

```powershell
# Replace with your account; use a gMSA in domain environments.
$cred  = Get-Credential -UserName ".\arktis-svc" -Message "Service account password"

# Stash the key in a permission-locked file under ProgramData. Argv
# would otherwise expose it via Get-CimInstance Win32_Process / SACL.
$keyFile = "$env:ProgramData\arktis-agent\key"
New-Item -Path "$env:ProgramData\arktis-agent" -ItemType Directory -Force | Out-Null
"<YOUR_KEY>" | Out-File -Encoding ASCII -NoNewline -FilePath $keyFile
icacls $keyFile /inheritance:r /grant:r ($cred.UserName + ":(R)")

$action   = New-ScheduledTaskAction -Execute "$env:ProgramFiles\arktis-agent.exe" `
  -Argument "--url wss://your-server.com/api/v1/agent/ws --key-file `"$keyFile`" --require-non-root"
$trigger  = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Seconds 30)

Register-ScheduledTask -TaskName "ArktisAgent" `
  -Action $action -Trigger $trigger -Settings $settings `
  -User $cred.UserName -Password $cred.GetNetworkCredential().Password
```

**Windows ("Lab mode"):** if you genuinely need SYSTEM (atomics that
exercise kernel APIs), use `-User "SYSTEM" -RunLevel Highest` and
`--allow-elevation` — but treat that host as fully owned by the
backend.

## Features

| Feature | Description |
|---------|-------------|
| **Atomic Test Execution** | Run Atomic Red Team tests with full prerequisite, execution, and cleanup phases |
| **Interactive Terminal** | Full PTY terminal sessions via xterm.js in the browser |
| **Ad-hoc Commands** | Execute one-off commands from AI analysis suggestions |
| **Auto-reconnection** | Exponential backoff (1s to 60s) on disconnect |
| **Self-registration** | No manual host setup — agent registers itself on first connect |
| **Multi-shell** | PowerShell, cmd.exe, bash, sh with proper command wrapping |
| **OS Detection** | Automatic platform and OS family identification |

## Architecture

```
┌──────────────┐     WebSocket (outbound)     ┌──────────────────┐
│  Lab Host    │ ──────────────────────────>  │  Arktis Backend  │
│              │                              │                  │
│  arktis-     │  <── exec commands           │                  │
│  agent       │  ──> exec results            │  AgentConnection │
│              │  <── pty_open/input/resize   │  Manager         │
│              │  ──> pty_output              │                  │
│              │  <── heartbeat_ack           │                  │
│              │  ──> heartbeat (15s)         │                  │
└──────────────┘                              └──────────────────┘
```

## Protocol

Messages are JSON frames over the WebSocket; the structs in
`internal/protocol/messages.go` are the reference.

### `exec.v2`: run marker, host timestamps and PID

The agent sends `"capabilities": ["exec.v2"]` in its `register` message.
The feature is additive: a v1 backend that sends no `run_marker` gets the
same staged script names, PowerShell input and signing input as before and
can ignore the extra result fields.

| Message | Field | Meaning |
|---------|-------|---------|
| `register` | `capabilities` | Optional features of this agent. |
| `exec` | `run_marker` (optional) | Marks the host telemetry of one test run. Staged scripts are named `<marker>-*.bat` / `<marker>-*.sh`, and `# <marker>` is the first line of the PowerShell input. It is also written to the audit log. |
| `exec_result` | `started_at`, `finished_at` | Host clock, RFC 3339 with nanoseconds, UTC. |
| `exec_result` | `pid` | Process ID of the started shell (of `sudo` for an elevated Linux command). |

A marker must match `^[a-z0-9][a-z0-9-]{3,39}$`. Anything else is refused
with `exit_code=400` and stderr `invalid run_marker`, and the command does
not run. The three result fields are absent when no process was started.

When `exec` messages are signed, a non-empty marker is part of the signed
bytes: `"\nrun_marker\n" + run_marker` follows the command.
A signed command that contains the line `run_marker` between two line
breaks is refused with `exit_code=401`, because its signed bytes would be
those of a shorter command with a marker.

### PowerShell input and antivirus software

PowerShell commands go as plain text to the stdin of
`powershell.exe -NoProfile -NonInteractive -Command -`, started with a
space at the end of the command line. Without that space, AVG Antivirus
(seen with version 26.12) reads part of the input inside the 64-bit
PowerShell process, and a command longer than about 29 bytes does not run
although it returns exit code 0. PowerShell treats both forms the same.
With the space, AVG no longer reads stdin itself. Script block logging and
AMSI work inside PowerShell and do not depend on it.

### Timeouts

A command that the agent kills at its `timeout_seconds` returns
`exit_code=124` and a `[TIMEOUT]` line in stderr. A command that exits by
itself keeps its own exit code. If a background child still holds the
output open, the agent stops collecting output shortly after the time
limit; it does not kill that child.

## Configuration

| Flag | Environment Variable | Default | Description |
|------|---------------------|---------|-------------|
| `--url` | `ARKTIS_URL` | (required if `--host` not set) | Backend WebSocket URL. Must be `wss://` unless `--insecure` is set. |
| `--host` | `ARKTIS_HOST` | `` | Backend hostname. When `--url` is not set, the agent synthesizes `wss://<host>:443/api/v1/agent/ws` (prod) — port 443 is the one outbound port corporate egress is guaranteed to allow. |
| `--dev` | `ARKTIS_DEV` | `false` | Local-dev mode. With `--host`, synthesizes `ws://<host>:8000/api/v1/agent/ws` instead. Implies `--insecure`. |
| `--diagnose` | — | `false` | Run DNS → TCP → TLS → WS upgrade → register/ack checks against the configured backend, print a per-step verdict, and exit. `exit 0` healthy / `exit 1` unhealthy — automatable. |
| `--log-file` | `ARKTIS_LOG_FILE` | OS default (see below) | Path to the rotated agent log file. Pass `-` to disable file logging. Rotates at 5 MiB, keeps 5 files. |
| `--key-file` | `ARKTIS_KEY_FILE` | `` | Path to a 0600-mode file containing the registration key. **Preferred over `--key`.** |
| `--key` | `ARKTIS_KEY` | `` | Registration key. Reading via env var is fine; passing on argv (`--key`) is **deprecated** because the value leaks to `ps`/auditd. |
| `--insecure` | `ARKTIS_INSECURE` | `false` | Allow plaintext `ws://` URLs. Logs a loud warning on every connect. Local development only. |
| `--state-dir` | `ARKTIS_STATE_DIR` | `/etc/arktis-agent` (Linux) or `%ProgramData%\arktis-agent` (Windows) | Directory for persistent state. |
| `--require-non-root` | `ARKTIS_REQUIRE_NON_ROOT` | `false` | Refuse to start if running as root (Linux euid=0). Recommended for production. |
| `--allow-elevation` | `ARKTIS_ALLOW_ELEVATION` | `false` | Honour `elevation_required=true` exec messages (otherwise: refuse with `exit_code=126`). |
| `--max-exec-concurrency` | `ARKTIS_MAX_EXEC` | `8` | Max simultaneous in-flight exec commands. |
| `--max-pty-sessions` | `ARKTIS_MAX_PTY` | `4` | Max simultaneous PTY sessions. |
| `--audit-log` | `ARKTIS_AUDIT_LOG` | `` | Path to a JSON-line audit log of every exec/pty event. Empty disables auditing. |
| `--audit-log-include-command` | `ARKTIS_AUDIT_LOG_INCLUDE_COMMAND` | `false` | Include the full command body in audit records (default logs only a SHA-256 + byte count). |
| `--audit-log-chain-key` | `ARKTIS_AUDIT_LOG_CHAIN_KEY` | `` | Path to a 32-byte HMAC key. When set, every audit record carries an HMAC chained off the previous one — a tamper-evident log. The key is generated on first run if missing. |
| `--ca-cert` | `ARKTIS_CA_CERT` | (system) | Path to a PEM file used as the **only** trusted root for the backend's TLS cert. Defence-in-depth against system-CA compromise. |
| `--pin-spki` | `ARKTIS_PIN_SPKI` | `` | Hex-encoded SHA-256 of the backend's SubjectPublicKeyInfo. The dial fails if the leaf cert's SPKI hash does not match. |
| `--strict-endpoint` | `ARKTIS_STRICT_ENDPOINT` | `false` | After a successful first connect, refuse to reconnect if the backend's resolved IP changes (DNS-rebinding mitigation). |
| `--signing-pubkey-file` | `ARKTIS_SIGNING_PUBKEY_FILE` | `` | Path to a PEM-encoded Ed25519 public key. When set, every `exec`/`pty_open` is verified against `signature` + `signed_at` (±5 min skew). |
| `--require-message-signature` | `ARKTIS_REQUIRE_MESSAGE_SIGNATURE` | `false` | Reject unsigned `exec`/`pty_open` messages. Requires `--signing-pubkey-file`. |
| `--version` | — | — | Print version and exit |

`state.json` can contain the backend-issued host adoption proof as well as the
host ID. The agent writes the file with mode `0600` on Unix and a protected
SYSTEM/Administrators/service-identity DACL on Windows; protect the state
directory and do not copy the file to another host.

### Default log paths

| OS      | Path                                              |
|---------|---------------------------------------------------|
| Windows | `%ProgramData%\arktis-agent\agent.log`            |
| Linux   | `/var/log/arktis-agent/agent.log`                 |
| macOS   | `/Library/Logs/arktis-agent/agent.log`            |

Log lines are written to both this file and the agent's stderr, so
`journalctl -u arktis-agent` and "tail the file" both work. The file
rotates at 5 MiB and keeps 5 generations (`agent.log` plus
`agent.log.1` … `agent.log.4`). Pass `--log-file -` to disable the
on-disk copy entirely (`--diagnose` runs do this implicitly).

## Diagnosing connection problems

Onboarding the agent on a new host used to mean a 20-minute PowerShell
safari running manual DNS / TCP / TLS / WebSocket / auth probes. The
`--diagnose` subcommand walks the same five layers and prints a verdict:

```bash
arktis-agent --diagnose \
  --host your-server.com \
  --key-file /etc/arktis-agent/key
```

Output:

```
arktis-agent --diagnose  target=your-server.com  scheme=wss  port=443

[ OK ]  DNS          your-server.com → 203.0.113.42
[ OK ]  TCP          connected to 203.0.113.42:443 in IPv4
[ OK ]  TLS          handshake OK
[ OK ]  WS upgrade   101 Switching Protocols in 184ms
[ OK ]  Auth         register/ack round-trip OK

VERDICT: HEALTHY
```

Exit code is 0 on healthy, 1 on any failure (the final line names the
failed step). The diagnose path respects `--ca-cert` and `--pin-spki`
so the check exercises the same TLS config the live agent would use.

If TCP fails: check the host's outbound firewall and any corporate
egress proxy. Port 443 is the default precisely because corporate
egress is guaranteed to allow it — if you're on a non-default port,
expect more friction.

## Security Model

The agent is a **remote command executor**: whoever controls the
backend can run arbitrary commands on every connected host with the
agent's process privileges. The trust assumptions, in order of
strength:

1. **Backend → agent**: trusted by design. Anything the backend sends
   (an `exec` with arbitrary `command`, a `pty_open`) will run.
2. **Agent → host**: the agent only has the privileges of the user it
   runs as. **Run as a dedicated low-privilege user.** Root / SYSTEM
   should be reserved for atomics that genuinely need it (see
   "Lab mode" above).
3. **Backend identity**: verified via system-CA TLS (`wss://`) and the
   bearer key. Cert-pinning / message-signing is on the roadmap (#9).

### What runs as root vs. the agent user

| Path | Runs as |
|------|---------|
| Default `exec` (`elevation_required=false`) | The agent's own user |
| `exec` with `elevation_required=true` and `--allow-elevation` set | `sudo` (Linux) / inherited token (Windows) |
| Interactive PTY (`pty_open`) | The agent's own user |

If the agent is **not** started with `--allow-elevation`, any
`elevation_required=true` message is rejected with `exit_code=126`.

### Hardening checklist for production deployments

- [ ] Run as a dedicated user (`arktis` on Linux, `arktis-svc` or a
      gMSA on Windows). Use `--require-non-root` to fail closed.
- [ ] Verify release artifacts (`cosign verify-blob` against the
      published signature bundle) before installing.
- [ ] Use `wss://` for the backend URL, not `ws://`.
- [ ] Enable the audit log (`--audit-log /var/lib/arktis-agent/audit.log`)
      and ship it to a central SIEM.
- [ ] Set `--max-exec-concurrency` and `--max-pty-sessions` consistent
      with the host's capacity.
- [ ] Apply the sudoers fragment above instead of granting blanket
      `NOPASSWD: ALL` if you need elevation.
- [ ] Rotate the registration key on operator off-boarding.

### Built-in defences

- **Outbound only** — the agent initiates the connection. No inbound
  ports needed on the target host.
- **Key-based authentication** — agents authenticate with a
  registration key (SHA-256 hashed server-side, never stored in
  plaintext).
- **Key revocation** — revoking a key in Arktis immediately
  disconnects all agents using it.
- **Per-agent revocation** — individual hosts can be deactivated
  without affecting other agents on the same key.
- **TLS transport** — use `wss://` in production for encrypted
  communication.
- **Org/workspace scoping** — each key is bound to one organization
  and optionally one workspace. Agents cannot execute commands for
  other tenants.
- **Capacity caps** — `--max-exec-concurrency` and
  `--max-pty-sessions` (defaults 8 and 4) bound the resources a
  misbehaving / compromised backend can consume.
- **Stripped child env** — spawned shells receive a minimal
  whitelisted env; `ARKTIS_KEY`, `AWS_*`, `LD_PRELOAD`, etc. are
  never inherited.
- **Sanitised result fields** — `stdout_safe` / `stderr_safe`
  carry an escape-stripped variant of process output for
  log/SIEM ingestion that is sensitive to control bytes.

## Building from Source

Requires Go 1.22+.

```bash
# All platforms
make build-all

# Single platform
make build-linux-amd64
make build-linux-arm64
make build-windows-amd64

# Output in dist/
ls dist/
```

## Development

```bash
# Run locally. --insecure is required for ws:// URLs; production must
# use wss://. The key still travels in argv here, which is fine for
# a developer terminal but never for a service install.
go run ./cmd/arktis-agent \
  --url ws://localhost:8000/api/v1/agent/ws \
  --insecure \
  --key <KEY>

# Run tests (race detector enabled)
make test
```

## Release Process

There are two workflows in `.github/workflows/`:

| Workflow | Trigger | What it does |
|----------|---------|--------------|
| `ci.yml` | Every PR and every push to `main` | Lint, vet, test — **no binaries built, no release created** |
| `release.yml` | Only when a `v*` git tag is pushed | Builds binaries for all platforms and publishes a GitHub Release |

**Important:** merging a PR to `main` does NOT create a release. A PR merge only runs CI. You must push a version tag separately to publish binaries.

### Cutting a new release

```bash
# 1. Make sure main is green and you're on the commit you want to release
git checkout main && git pull

# 2. Tag it (use semver: MAJOR.MINOR.PATCH)
git tag v0.2.0

# 3. Push the tag — this triggers release.yml
git push origin v0.2.0
```

Within ~2 minutes the release appears at `https://github.com/bisskar/arktis-agent/releases/latest` with three assets attached:

- `arktis-agent-linux-amd64`
- `arktis-agent-linux-arm64`
- `arktis-agent-windows-amd64.exe`

The install commands in the Quick Start section above always pull `/releases/latest/download/...` so they automatically use the newest tagged version.

### If a release fails

Fix the issue on `main` (a new commit), then move the tag:

```bash
git tag -d v0.2.0                      # delete local
git push origin --delete v0.2.0        # delete remote
git tag v0.2.0 <new-commit-sha>        # retag on fixed commit
git push origin v0.2.0                 # re-trigger release.yml
```

## License

Private. Part of the Arktis platform.
