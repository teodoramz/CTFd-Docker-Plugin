# Admin Guide

Operating the plugin before and during a CTF. For installation see the
[README](../README.md); for building challenges see
[CHALLENGE_AUTHORING.md](CHALLENGE_AUTHORING.md).

## Settings — `Admin → Containers → Settings`

| Setting | Meaning | Default |
|---------|---------|---------|
| Docker Connection Type | `local` (socket mount) or `ssh` (remote host; the plugin writes the key, `known_hosts` and an SSH config alias for you) | local |
| Connection Hostname | Host/IP shown to players in connection info. **Must be a different domain/IP than CTFd itself** — see the cookie-theft warning in the README | localhost |
| Container Expiration | Instance lifetime in minutes; a challenge's own **Instance lifetime** wins | 60 |
| Default Max Renewals | How many extensions a player gets; a challenge's own **Max renewals** wins | 3 |
| Renewal Length | Minutes one "Extend" adds (1–1440) | 5 |
| Port Range | Host ports allocated to instances | 30000–31000 |
| Max Concurrent Containers (per User/Team) | Per-account instance cap; the error message tells players which challenges hold their slots | 3 |
| Max Simultaneous Provisions (global) | How many containers the platform starts at once (1–1000); extra requests are answered "busy" and the challenge page waits in a queue, asking again every 3–5 s for up to two minutes. Protects the Docker host at CTF start. Counted per gunicorn worker: with 2 workers up to twice this many start at once | 4 |
| Requests per Minute per Client Address | Ceiling against abuse for start, extend, restart and stop, per action and client address (10–100000). The real limits are per user (team in team mode): 10 per minute per action, 6 restarts; "busy" answers count against neither. Keep it well above the number of players behind one school address | 300 |
| Max Memory / Max CPU | Global resource defaults (per-challenge overrides win) | 512m / 0.5 |
| Subdomain routing | Traefik-based subdomains for the http endpoints of a challenge (ssh/tcp/https endpoints keep host ports) — see [SUBDOMAIN_INFO.md](../SUBDOMAIN_INFO.md) | off |
| Discord Webhook | Receives cheat alerts, provisioning errors and infrastructure alerts; test buttons included. Must be an `https://discord.com/api/webhooks/...` URL | empty |
| Auto-ban on Flag Reuse | `off`, `submitter` or `both` — see Cheat Log below | off |
| Allow starting a challenge again after it is solved | Lets a team replay a solved challenge — see [Replays after a solve](#replays-after-a-solve) | off |

Settings apply immediately (no restart), except the Docker connection which
reconnects on save. Every value is validated before anything is stored:
hostnames must be plain hostnames or IPs (no scheme, port or path), ports
and limits must be numbers in range, and unknown keys are refused.

## Docker over SSH

The plugin talks to a remote Docker host through docker-py's SSH transport
(paramiko, `docker system dial-stdio` on the remote side). In SSH mode:

- **SSH user**: a user that may run `docker` on the remote host. A dedicated
  user is better than `root`; you can pin its key in `authorized_keys` with
  `restrict,command="docker system dial-stdio"` so the key can do nothing else.
- **Known hosts** (required): output of `ssh-keyscan -p PORT HOST`. Unknown
  host keys are rejected, never accepted on first use. For a port other than
  22 the entry must read `[HOST]:PORT`; the form tells you if it does not
  match.
- **Private key**: unencrypted ed25519, ECDSA or RSA. It is written only to
  `~/.ssh/ctfd-docker-<host>_key` of the CTFd user (mode 600), never to the
  database, so it is not part of CTFd exports/backups and the settings page
  never shows it again (only its SHA256 fingerprint). Leave the field empty
  to keep the installed key. Keys stored in the database by older versions
  are moved to disk on the first start and removed from the database.

**Keep the key across container recreation**: mount a volume on the CTFd
user's `~/.ssh` (`/home/ctfd/.ssh` in the official image, uid 1001):

```yaml
  ctfd:
    volumes:
      - ./data/ctfd-ssh:/home/ctfd/.ssh   # mkdir -p data/ctfd-ssh && chown 1001:1001 data/ctfd-ssh && chmod 700 data/ctfd-ssh
```

The SSH config and `known_hosts` are regenerated from the settings at every
start, so only the key really needs the volume. Without it, the log says
`Docker SSH key missing at ...` after a recreate: paste the key again.

**SSH sessions**: every Docker API connection is one SSH session
(`docker system dial-stdio`) on a single SSH connection. The plugin keeps at
most 6 of them and makes further calls wait for a free one, because sshd
refuses sessions beyond `MaxSessions` (default 10) with
`ChannelException(2, 'Connect failed')`. If the Docker host's sshd sets
`MaxSessions` below 7, raise it.

**Docker host outages**: if the Docker host is unreachable at startup or
drops later, the plugin keeps running and reconnects on its own (first
retry immediately, then backing off from 2 s to 60 s). Meanwhile players get
"The challenge server cannot be reached right now" (HTTP 503) instead of a
hanging request, `GET /admin/containers/api/docker/health` reports the last
error and the next retry, and one Discord
infrastructure alert is sent per 15 minutes. No CTFd restart is needed.

## Images — pull before the CTF

Instance creation **fails fast** if the image is missing on the Docker host;
nothing is pulled mid-request (a pull inside a web request would freeze
platform workers). Use the **Pull Docker Image** card on the Settings page —
the pull runs in a background thread and the card polls until done/error.
Bulk alternative: `docker pull` directly on the Docker host.

## Dashboard — `Admin → Containers → Instances`

- **Health cards**: Running now · Total instances · Errors in the last hour
  (with successful-start count) · Free ports. A red banner appears when the
  port pool drops under ~10% or errors exceed 5/hour — both mean players are
  about to have a bad time; widen the port range or check images/Docker.
- **Filters**: search by team/user/container id, filter by challenge and
  status. Auto-refreshes every 15 s.
- **Per-instance actions**: view logs, stop, delete (stop + remove the DB
  row). Bulk: select + delete.
- **Emergency Stop**: immediately stops *all* running containers (rows are
  kept as `stopped`). Use when the Docker host is melting.
- **Cleanup solved**: deletes all `solved` rows.
- The **Time** column shows the instance's renewals as `used/limit` and the
  lifetime in minutes, marked `(challenge)` when the challenge overrides the
  global setting.

### Testing a challenge (dry run)

The **Test a challenge** card provisions an instance under *your* admin
account and shows the connection info, the **generated flag** and the first
log lines, plus the lifetime and renewal limit the instance got. A
container that dies on startup makes the test fail with the reason
(capabilities, bad command, a read-only root filesystem without the tmpfs
mount the image writes to, …). The instance is a normal one — stop it
from the table below. Page auto-refresh pauses while a result is displayed.

Run a dry run for every challenge before doors open.

## Audit Log — `Admin → Containers → Audit Log`

Every plugin event, filterable by event type, severity, challenge and
account; details expand into pretty-printed JSON; **Export CSV** honours the
active filters.

Event types:

| Event | Meaning |
|-------|---------|
| `instance_created` / `instance_started` / `instance_renewed` | Lifecycle |
| `instance_stopped_<reason>` | Stop with reason: `manual`, `expired`, `solved`, `restart`, `died` (container vanished), `stale` (stuck-state recovery), `admin`, `admin_delete`, `admin_bulk_delete`, `emergency_stop` |
| `flag_submitted_correct` | Correct solve |
| `flag_reuse_detected` | **Cheat**: someone submitted another account's flag |
| `flag_of_other_account_after_solve` | A team that already solved the challenge submitted another account's flag (warning, not a cheat — see below) |

`instance_created` details include the instance's `timeout_minutes` and
`max_renewals`.

## Cheat Log — `Admin → Containers → Cheat Logs`

Fires when a random-mode flag issued to another account **for the same
challenge** is submitted (a flag of a different challenge is simply
"Incorrect", whoever it belongs to). The submitter only sees "Incorrect";
an audit entry and a Discord alert are written. Export CSV available.

What else happens depends on **Auto-ban on Flag Reuse** in Settings:

| Value | Effect |
|-------|--------|
| `off` (default) | Nothing else; review the log and ban via CTFd's admin if warranted |
| `submitter` | The submitting account is banned (in team mode: the team and all its members) |
| `both` | Submitter and flag owner are banned, as in earlier versions |

## Replays after a solve

By default a team cannot start an instance of a challenge it has solved
(HTTP 409 "Challenge already solved"). With **Allow starting a challenge
again after it is solved** on, it can, and the flag checks stay sound:

- CTFd never records a second solve or awards points again; the replay
  instance's flag is answered "Correct! but you already solved this" and
  stops the replay instance like a first solve would.
- An older flag of the same team is answered "already solved" and no longer
  stops the running replay instance.
- A solved team that submits **another** account's flag gets "Incorrect" and
  an audit entry `flag_of_other_account_after_solve` (severity warning) — no
  cheat log entry, no Discord alert, no auto-ban: the team gains nothing from
  it. This applies whether the setting is on or off.
- Another team submitting a replay instance's flag is flag sharing as usual
  (cheat log, alert, auto-ban policy).

Turning the setting off again does not stop running replay instances.

## Notifications

With a Discord webhook configured you receive:
- **Flag reuse detected** — submitter, flag owner, challenge, a `sha256:` prefix of the flag (matching the audit log; the flag itself is never sent) and the action taken
- **Container provisioning errors**
- **Infrastructure alerts** (checked every minute, max one per type per
  15 min): Docker daemon unreachable · port pool ≤ 5% free

## What runs in the background

| Job | Every | Purpose |
|-----|-------|---------|
| Expired cleanup | 1 min | Backup for the precise Redis-based expiry |
| Stale recovery | 1 min | Frees instances stuck in `pending`/`stopping` (5 min) or `provisioning` (10 min) |
| Docker reconcile | 1 min | Marks instances whose container(s) died, removes orphaned containers and per-instance networks |
| Infra check | 1 min | The Discord infrastructure alerts above |
| Old-row cleanup | 1 h | Deletes `stopped` rows >24 h and `error` rows >1 h |

With several gunicorn workers every worker schedules these jobs, but a
Redis lease per job lets one worker run it (the worker that holds the lease
keeps it; another takes over within about two minutes if it stops). Each
Redis expiry event is handled by one worker. Without Redis every worker runs
every job.

Practical consequences:
- A challenge container that crashes is detected within about two minutes
  (or instantly when the player reopens the challenge) — the player just
  fetches a new instance.
- Reconcile only marks an instance dead when two listings in a row miss its
  container(s) **and** a lookup by id confirms one is gone. A listing that
  fails (Docker or SSH error, a container removed while listing) skips the
  run with a warning in the CTFd log ("Reconcile skipped: …"); it never
  reads as "no container is alive".
- Killing containers behind the plugin's back (`docker rm -f …`) is safe;
  reconcile squares the books.

## Multiple CTFd deployments on one Docker host

Each deployment generates a persistent `deployment_id` (stamped on every
container/network as the `ctfd.deployment` label) and only ever manages its
own containers. Containers created by pre-label versions of the plugin are
treated as belonging to the local deployment.

## Troubleshooting

| Symptom | Likely cause / fix |
|---------|--------------------|
| "Docker image … is not available on the Docker host" | Pull the image (Settings → Pull Docker Image); tags are required |
| "Container failed to start: … last logs: …" | The image can't run with the challenge's hardening — usually missing capabilities (e.g. nginx needs `CHOWN,SETUID,SETGID,NET_BIND_SERVICE`), a bad command, or `Read-only file system` with a read-only root filesystem (add the directory to the tmpfs mounts). The dry run shows the same diagnostics |
| "Capabilities: not allowed: …" when saving or importing | The challenge asks for a capability outside the allowed list or a misspelt one; the message lists the allowed set — see [CHALLENGE_AUTHORING.md](CHALLENGE_AUTHORING.md#security--capabilities) |
| "Starting... you are in the queue" on the challenge page, or "The platform is starting many containers right now" | Global provision throttle engaged — expected under load; the page asks again by itself for up to two minutes. Raise *Max Simultaneous Provisions* if the Docker host has headroom |
| "Too many requests - please wait N seconds" | The player's own limit (10 per minute per action, 6 restarts) or, for a whole class behind one address, *Requests per Minute per Client Address* |
| "You have reached the maximum number of concurrent containers" | Player hit the per-account cap; the message names the blocking challenges |
| Players report dead connection info | Should self-heal ≤1 min (reconcile) or on modal reopen; if persistent, check `GET /admin/containers/api/docker/health` |
| Expiry not precise (only minute-level) | Redis keyspace notifications unavailable — ensure `--notify-keyspace-events Ex` and that `REDIS_URL` points at the DB the plugin uses; the 1-min poller still guarantees cleanup |
| Port pool exhausted | Widen the range in Settings (applies immediately) |
