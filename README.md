# Fieldnotes

Self-hosted documentation for penetration tests and red team assessments.

Fieldnotes pulls **Cobalt Strike team server logs over SSH** and takes in **testers' terminal logs** (from the Linux `script` command). From those logs it builds two things automatically:

- **Computer objects.** One record per host, holding hostname/FQDN/domain, IP and MAC addresses, OS name/version/build/arch, open ports, the current process list (with history), installed software, Cobalt Strike sessions, and a provenance trail that ties every fact to the log line it came from.
- **An activity timeline.** Every operator action with its time, operator, host, user and process context, ATT&CK technique IDs, and command output. You can filter it, flag events for the report, add notes, and export to CSV, Markdown or JSON.

Nothing in the stack makes an outbound connection. It runs entirely inside the client's network.

```
                ┌──────────── client network ─────────────────────────────────────────┐
 testers ──upload / drop folder / curl──►  Caddy (HTTPS, internal CA)                  │
                │                              │                                       │
                │                         app (FastAPI + React UI) ◄──► PostgreSQL     │
                │                              │                          ▲            │
                │                         ./data (uploads, inbox, mirrors)│            │
                │                              │                          │            │
                │                         worker ──── parse queue ────────┘            │
                │                              └── SFTP (read-only) ──► CS team servers│
                └──────────────────────────────────────────────────────────────────────┘
```

| Layer | Choice | Why |
|---|---|---|
| Backend | Python 3.12, FastAPI, SQLAlchemy 2 | Parsing-heavy work; Python is the language most offensive teams already extend |
| Database | PostgreSQL 16 (SQLite for dev/tests) | Concurrent writers (API + worker), JSON columns |
| SSH | Paramiko SFTP | Pure Python, host-key pinning, no shell commands on the team server |
| Frontend | React 18 + TypeScript + Vite, no UI framework | Small bundle, no CDN or font downloads |
| Packaging | Docker Compose + `docker save` bundle | Carried into air-gapped networks as one tarball |

---

## Quick start (internet-connected box)

```bash
./scripts/setup.sh fieldnotes.corp.local   # writes .env with random secrets, prints the admin password
docker compose up -d --build
./scripts/doctor.sh                        # confirms everything came up
# browse to https://fieldnotes.corp.local  (Caddy's internal CA; trust it or swap in your own cert)
```

Write down the admin password `setup.sh` prints. It is read **only** when the first account is created; editing `.env` afterwards does not change any login. If you lose it, run `./scripts/reset-admin-password.sh`.

## Air-gapped deployment

On a build machine with internet access:

```bash
./scripts/build-offline-bundle.sh 1.0.0
# -> dist/fieldnotes-offline-1.0.0.tar.gz (+ .sha256)
```

Carry the tarball in. Then, on the target (Docker Engine plus the Compose plugin are the only requirements):

```bash
tar xzf fieldnotes-offline-1.0.0.tar.gz && cd fieldnotes
docker load -i images.tar.gz
./scripts/setup.sh fieldnotes.client.local
docker compose up -d
./scripts/doctor.sh
```

To use an organisation-issued certificate, mount it into the `proxy` service and change the `tls` line in `deploy/Caddyfile`. Back up with `./scripts/backup.sh`, which writes a pg_dump plus `./data`.

---

## Getting data in

### 1. Cobalt Strike team servers (automatic)

Go to **Team servers → Add**. You enter the host, an SSH user, a private key (or a password), and the logs directory (default `/opt/cobaltstrike/logs`).

- **Read-only.** The collector only lists and reads files over SFTP. It runs no commands on the team server. A dedicated account works best:
  ```bash
  useradd -m -s /usr/sbin/nologin fieldnotes            # SFTP-only is fine
  setfacl -R -m u:fieldnotes:rX /opt/cobaltstrike/logs
  setfacl -R -d -m u:fieldnotes:rX /opt/cobaltstrike/logs   # future files too
  ```
- **Host key pinning.** You can paste the server's `SHA256:` fingerprint (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). If you leave it blank, the first connection pins the key. If the key later changes, polling stops before any credentials are sent.
- **Incremental.** Each poll mirrors only new bytes to `./data/teamservers/<id>/` and parses only new entries. The last entry of a file is held back until the file stops growing, so output that is still being written is never split.
- Credentials are encrypted at rest with `FIELDNOTES_SECRET_KEY` and are never returned by the API.
- **Log timezone.** CS 4.x writes `UTC` in every log line. For older team servers, set the timezone the team server runs in.

If SSH isn't possible, zip the `logs/` folder and upload it. The folder layout (`YYMMDD/<ip>/beacon_<id>.log`) provides the year and the internal IP.

### 2. Terminal logs (end of day)

Testers record sessions with `script`. Add this to `~/.zshrc` or `~/.bashrc` (the UI shows the same snippet under **Ingest**):

```bash
if [ -z "$FIELDNOTES_LOGGING" ] && [ -t 1 ]; then
  export FIELDNOTES_LOGGING=1
  mkdir -p ~/fieldnotes-logs
  f=~/fieldnotes-logs/$(hostname)_$(date -u +%Y%m%dT%H%M%SZ)_$$.log
  exec script -q -f --log-timing "$f.timing" "$f"
fi
```

The `.timing` file gives every command an exact timestamp. Without it, Fieldnotes uses a timestamp in the prompt if there is one (e.g. `PROMPT='[%D{%Y-%m-%d %H:%M:%S}] '$PROMPT`). Failing that, it estimates from the session start, and the UI marks those times with `~`.

There are three ways to submit logs:

| Method | How |
|---|---|
| Web UI | **Ingest** page: drag and drop. `x.log` and `x.log.timing` are paired automatically. |
| Drop folder | Copy into `./data/inbox/<engagement-slug>/<operator>/`. The worker picks files up once they stop changing and moves them to `processed/`. Expose the folder over SMB or scp however you like. |
| API | `curl -H "X-API-Key: $KEY" -F files=@x.log -F files=@x.log.timing https://host/api/engagements/<id>/upload` (create the key under **Ingest**). |

Re-uploading a file that has already been ingested (same SHA-256) does nothing.

---

## How parsing works

### Terminal logs
1. Each line is replayed through a small terminal emulator. This collapses `\r`, backspaces, cursor moves, erase-line and colours into what was on screen, so typos and zsh redraws don't pollute commands.
2. Prompts are detected. Built in: Kali/Parrot two-line zsh, `user@host:path$`, `[user@host path]$`, `bash-5.2$`, `*Evil-WinRM* PS C:\>`, `PS C:\>`, `C:\Windows\system32>` (impacket), `meterpreter >`, `msf6 >`. You can add your own with `FIELDNOTES_EXTRA_PROMPT_REGEX`.
3. **Where a command ran** is tracked through connection commands: `ssh`, `evil-winrm -i`, impacket `psexec/wmiexec/smbexec/atexec/dcomexec`, including behind `proxychains`/`sudo`. A Windows-style prompt after `evil-winrm -i 10.0.0.5` is attributed to 10.0.0.5. A bash prompt with a different hostname (`deploy@web01`) after `ssh deploy@10.0.0.30` ties web01 to 10.0.0.30. Hosts listed as **operator hosts** in engagement settings are never turned into computer objects.

### Cobalt Strike logs
- `[metadata]` creates or updates the beacon session (host, user, elevated flag, process, PID, arch, OS build) and links it to a computer.
- `[input]` + `[task]` become one **command** event with the operator, the task description and ATT&CK IDs. `[output]`/`[error]` are attached to the right command. Pairing uses output fingerprints first (e.g. `ps` → "Process List"), then FIFO, and skips commands that never return output (`sleep`, `upload`, `cd`…).
- `[indicator]` → IOC event (file hashes for the report). `events.log` → initial access, operator join/leave, chat.
- Command output is run through the same extractors as terminal output. `shell`, `run`, `powershell`, `powerpick` and `execute` wrappers are stripped first.

### Extractors → computer facts

| Data | Recognised from |
|---|---|
| Hostname / domain / FQDN | `ipconfig /all`, `systeminfo`, `hostname`, `uname -a`, nmap rDNS + `smb-os-discovery`/`rdp-ntlm-info`, nxc/crackmapexec banners, CS `portscan` NetBIOS info, beacon metadata |
| IP / MAC / interfaces | `ipconfig /all`, `ip a`, `ifconfig` (old and new formats), `systeminfo`, nmap `MAC Address`, `arp -a` / `ip neigh` (enrich only, never create) |
| OS name / version / build / arch | `systeminfo`, `/etc/os-release`, `lsb_release -a`, `*-release`, `uname`, nxc, nmap, beacon metadata |
| Running processes | CS `ps`, `tasklist` (table, `/v`, `/svc`, `/fo csv`), `Get-Process`, `ps aux`, `ps -ef` |
| Installed software | `reg query …\Uninstall /s`, PowerShell `Get-ItemProperty …Uninstall\*` (table or list), `wmic product get`, `Win32_Product`, `Get-Package`, `dpkg -l`, `rpm -qa`, `apt list --installed` |
| Open ports | nmap (normal + greppable), nxc, CS `portscan` |
| Extra attributes | Hotfix KBs, DNS servers, SMB signing/SMBv1, admin access ("Pwn3d!"), boot/install time, manufacturer/model |

**Entity resolution:** a host is matched by hostname first, then MAC, then IP. A hostname-less record (e.g. from nmap) is merged automatically once a name is learned for its IP. Each field carries a confidence score, so a `systeminfo` OS string is not overwritten by an nmap guess. Manual edits always win. Computers can also be merged by hand.

### Adding a parser
Add a function in `backend/app/parsers/extractors.py`:

```python
@extractor("my-tool", "self")          # "self" = facts about the host it ran on; "network" = other hosts
def my_tool(cmd: str, out: str) -> list[Observation]:
    if "MyTool v" not in out:
        return []
    return [Observation(kind="my-tool", subject=Subject(self_host=True),
                        facts={"hostname": ..., "addresses": [{"ip": ..., "mac": ...}]},
                        confidence=70, summary="...")]
```
It is applied to both terminal and Cobalt Strike output. After a change, click **reparse** on a file to run it against existing logs.

---

## Configuration (`.env`)

| Variable | Default | |
|---|---|---|
| `FIELDNOTES_SECRET_KEY` | — | **Required.** Signs sessions and encrypts stored SSH credentials. Changing it makes stored credentials unreadable. |
| `POSTGRES_PASSWORD` | — | Set by `setup.sh` |
| `FIELDNOTES_ADMIN_USERNAME` / `_PASSWORD` | `admin` / random | Used only to create the first user |
| `FIELDNOTES_HOSTNAME` | `fieldnotes.local` | Name the TLS cert is issued for |
| `FIELDNOTES_INBOX_HOST_PATH` | `./data/inbox` | Drop-folder path shown to users |
| `FIELDNOTES_WORKER_INTERVAL` | `10` | Seconds between drop-folder scans / queue sweeps |
| `FIELDNOTES_MAX_UPLOAD_MB` | `512` | |
| `FIELDNOTES_TOKEN_TTL_MINUTES` | `720` | Web session length |
| `FIELDNOTES_TRACK_LOCAL_HOST` | `false` | Build computer objects for testers' own boxes too |
| `FIELDNOTES_EXTRA_PROMPT_REGEX` | — | One regex per line, with a `(?P<cmd>…)` group (optional `user`, `host`, `cwd`, `ts`) |

## Security notes
- Users are local accounts (bcrypt) with admin/operator roles. Every user can see every engagement, which suits one team working on one deployment. Run separate deployments per client if you need tenant separation.
- API keys are per user, stored only as SHA-256 hashes, and shown once.
- The app container runs as an unprivileged user (uid 10001). Only Caddy publishes ports.
- Ingested logs contain credentials and client data. Protect `./data`, the database volume and backups to the same standard as the evidence they are.

---

## Troubleshooting

Run this first. It checks the whole stack and explains anything wrong; `--fix` repairs what it safely can, without deleting data:

```bash
./scripts/doctor.sh          # report
./scripts/doctor.sh --fix    # repair
```

### The app container restarts in a loop (exit code 3)

`uvicorn` exits with 3 when start-up fails. `docker compose logs --tail=30 app` shows which of these it is:

| Message | Cause | Fix |
|---|---|---|
| `password authentication failed for user "fieldnotes"` | `.env` and the database disagree (see below) | `./scripts/doctor.sh --fix` |
| `Permission denied: '/data/...'` | `./data` is not owned by uid 10001 | `sudo chown -R 10001 data` |
| `connection refused` / `could not translate host name "db"` | the database was not ready yet | `docker compose up -d` again |

### "password authentication failed" after editing `.env`

PostgreSQL sets its password **once**, when its data volume is first created. Changing `POSTGRES_PASSWORD` in `.env` afterwards only makes the two disagree. To resync without losing data:

```bash
./scripts/doctor.sh --fix
```

Use `docker compose down -v` only on a deployment with nothing in it yet: `-v` deletes the database volume and everything ingested.

Related: `FIELDNOTES_SECRET_KEY` encrypts stored team-server SSH credentials. If it changes, those saved credentials cannot be decrypted and must be re-entered. `setup.sh` keeps a copy at `.env.backup`; guard it like any other engagement secret.

### The admin password from `.env` does not work

It is only used to create the very first account. Reset it directly:

```bash
./scripts/reset-admin-password.sh            # random password for 'admin'
./scripts/reset-admin-password.sh alice      # or for another user
```

### The site will not load in a browser

Work outward from the app:

```bash
docker compose exec app python -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8000/api/health').read())"
curl -k https://localhost/api/health
docker compose logs --tail=30 proxy
```

- **`SSL_INTERNAL_ERROR`, or it works by name but not by IP.** Caddy only serves the names on its site line, so there is no certificate for anything else. Add the address to `deploy/Caddyfile`:
  ```
  {$FIELDNOTES_HOSTNAME}, localhost, 10.0.0.50 {
  ```
  then `docker compose restart proxy`. Names are preferable to bare IPs; give testers a DNS record or a hosts entry.
- **The name does not resolve.** Add `<server-ip> fieldnotes.client.local` to the client's DNS or to each tester's hosts file.
- **`curl` works on the server but the browser does not.** On a tester box this is usually an intercepting proxy: if the browser points at Burp and Burp is not running, every request fails, and Firefox sends hostnames to the proxy instead of consulting `/etc/hosts`.

### Uploaded or dropped files stay "pending"

Parsing is the worker's job, not the app's.

```bash
docker compose ps                       # is 'worker' running?
docker compose logs --tail=30 worker
```

A `PermissionError` on a file under `/data/inbox` means the worker cannot read what a tester copied in — `scp` preserves the source file's mode, which is often `600`. `./scripts/doctor.sh --fix` repairs the existing files and adds a default ACL so later drops stay readable.

### Nothing appears in a computer's Processes tab

The output format was not recognised, and unmatched output is discarded silently. Test your real output against the parsers:

```bash
cd backend
python3 -c "
from app.parsers.extractors import run_extractors
out = open('/tmp/ps_sample.txt').read()
for o in run_extractors('ps', out, {'self','network'}):
    print(o.kind, o.summary)
"
```

No output confirms it. Add or adjust an extractor in `backend/app/parsers/extractors.py`, rebuild with `docker compose build app worker && docker compose up -d`, then press **reparse** on the Ingest page — existing logs are re-read, so nothing needs uploading again.

## Development

```bash
# backend
cd backend && pip install -r requirements-dev.txt
python -m pytest                      # parsers, end-to-end pipeline, SFTP collector (stub server)
FIELDNOTES_ADMIN_PASSWORD=adminadmin uvicorn app.main:app --reload     # SQLite by default
python -m app.worker                  # second terminal
python tests/make_samples.py          # regenerates the sample logs in tests/samples/

# frontend
cd frontend && npm install && npm run dev   # proxies /api to :8000
```

API docs are served at `/api/docs`.

## Known limitations / next steps
- Output pairing for Cobalt Strike tasks is heuristic when many tasks are queued before one check-in.
- Not parsed yet: `keystrokes/`, `screenshots/` and `downloads.log` (useful additions for evidence and IOC lists), and Sliver/Mythic/Havoc logs (the parsers are pure functions, so new C2 formats slot in beside `parsers/cobaltstrike.py`).
- No per-engagement access control and no SSO/LDAP yet.
- Schema migrations: tables are created on start-up. Add Alembic before changing models on a live deployment.
