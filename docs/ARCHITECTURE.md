# Architecture

How the plugin is put together, how an instance lives and dies, and which
background processes keep the platform consistent.

## Component Map

```mermaid
flowchart LR
    subgraph CTFd
        CT[ContainerChallengeType<br/>challenge type class]
        UR[routes/user.py<br/>/api/v1/containers/*]
        AR[routes/admin.py<br/>/admin/containers/*]
    end

    subgraph Services
        CS[ContainerService<br/>lifecycle orchestration]
        DS[DockerService<br/>docker-py wrapper]
        FS[FlagService<br/>generate/encrypt/hash]
        AS[AntiCheatService<br/>validation + bans]
        PM[PortManager<br/>allocation + Redis locks]
        RS[RedisExpirationService<br/>precise expiry]
        NS[NotificationService<br/>Discord webhooks]
        CP[compose_parser<br/>multi-container validation]
    end

    subgraph Infra
        D[(Docker daemon)]
        R[(Redis)]
        DB[(CTFd database)]
    end

    CT --> AS
    UR --> CS
    AR --> CS
    AR --> DS
    CS --> DS --> D
    CS --> FS
    CS --> PM --> R
    CS --> CP
    CS --> NS
    RS --> R
    RS --> CS
    CS --> DB
```

## Data Model

| Model | Table | Purpose |
|-------|-------|---------|
| `ContainerChallenge` | `container_challenge` (joined inheritance from `challenges`) | Challenge config: image or `compose_yaml`, ports (`port_spec` = canonical `label:port:protocol` list; `internal_ports` / `internal_port` mirror its numbers for older code), `ssh_username`, command, capabilities, flag pattern, scoring, per-challenge resource overrides, lifetime overrides (`timeout_minutes`, `max_renewals`; NULL/0 = global), `read_only_rootfs`, `tmpfs` (canonical `"/tmp:size=16m, /run"`) |
| `ContainerInstance` | `container_instances` | One row per spawned instance: owner account, container id(s), published ports, connection info (incl. the player `endpoints` list), flag (encrypted + hashed), status, expiry |
| `ContainerFlag` | `container_flags` | Per-instance flag hash for anti-cheat (random flag mode only); unique `flag_hash` |
| `ContainerFlagAttempt` | `container_flag_attempts` | Every submission attempt, incl. cheat flagging |
| `ContainerAuditLog` | `container_audit_logs` | Full event trail (lifecycle, submissions, cheat detections). Entries outlive their instance: code that deletes instance rows calls `ContainerAuditLog.detach()` first (tables of older versions still have `ON DELETE CASCADE`) |
| `ContainerConfig` | `container_config` | Key-value plugin settings |

Schema upgrades on existing databases are handled by `_ensure_schema()` in
`__init__.py` — `create_all()` cannot ALTER existing tables, so new columns
are added explicitly (idempotent, runs at every plugin load).

Pure logic (port specs, compose parsing, flag patterns and verdicts,
settings validation, port selection, backoff) lives in `utils/`, which
imports nothing from CTFd, Flask, SQLAlchemy or docker, so `tests/` can test
it without a CTFd install.

## Instance Lifecycle

```mermaid
stateDiagram-v2
    [*] --> pending: create_instance()
    pending --> provisioning: DB record committed
    provisioning --> running: container(s) up + startup verified
    provisioning --> error: image missing / crash on start
    pending --> error: stuck past its expiry (recover_stale)
    pending --> stopping: stop during the start
    provisioning --> stopping: stop during the start / stuck 10 min
    running --> stopping: Terminate, Restart, expiry, correct flag, died, admin
    error --> stopping: stop requested
    stopping --> stopped: containers removed
    stopping --> solved: stop after a correct flag
    stopping --> error: docker stop failed
    error --> [*]: cleanup_old (1h)
    stopped --> [*]: cleanup_old (24h)
```

Notes:
- `running` is only entered after **startup verification**: the container is
  watched for ~5s; `exited`/`dead`/`removing` (auto_remove race) counts as a
  failed start and surfaces the last log lines in the error.
- A failed `docker stop` never fakes success — the instance goes to `error`
  and the reconcile job retries cleanup, so containers are never silently
  orphaned as "stopped".
- Every status change is a compare-and-set update (`UPDATE … WHERE id = ?
  AND status IN (…)`, rules in `utils/lifecycle.py`), so the database
  decides between two requests, two workers or a request and a job. A stop
  claims the instance (`stopping`, `stopped_at` = when the stop began) and
  only that stop removes containers, releases ports, invalidates the flag
  and logs; a second stop returns at once. A start turns `running` only
  while the row is still `provisioning`: after a stop during the start it
  removes what it created and answers 409 `stopped`.
- An admin delete is a stop followed by the deletion of the row
  (`ContainerService.delete_instance`). It waits for a stop another request
  has begun and keeps the row when the container could not be stopped.
- Starts of one account run one at a time (Redis lock
  `containers:start_lock:<account>`, a lock inside the worker without
  Redis). After taking the lock the start reads in a new transaction: under
  MariaDB/MySQL REPEATABLE READ an earlier snapshot would not show the
  instance another request started meanwhile.

## Provisioning Flow

1. **Guards**: challenge exists, not already solved (unless the setting
   `allow_start_after_solve` is on, `utils/access.py`), Docker host
   reachable (503 otherwise). Then, under the account's start lock: the
   live instance of the challenge is returned if there is one, the
   per-account concurrent limit (player routes; not the admin dry run), and
   the **global provisioning throttle** (a counter per worker,
   `max_concurrent_provisions`, default 4), which answers "busy" before any
   row is created. `expires_at` is start + the challenge's lifetime
   (`utils/lifetime.py`: its own value when set, else `default_timeout`).
2. **Flag**: generated (`FlagService`), encrypted on the instance, hashed for
   lookup; random-mode flags also get a `ContainerFlag` row for anti-cheat.
3. **Ports**: allocated from the configured range; a short Redis lock (120 s)
   covers the window between allocation and DB commit; long-term ownership is
   derived from active instance rows.
4. **Container(s)**:
   - *Single-image mode*: one container on the shared `ctfd-isolated`
     network (ICC disabled — instances cannot reach each other), or the
     Traefik network (`subdomain_network`, default `ctfd-challenges`, created
     if missing) when subdomain routing is enabled and the challenge has an
     http endpoint.
   - *Compose mode*: a **dedicated bridge network** `ctfd-inst-<uuid8>` is
     created; services start in `depends_on` order, each with a network
     alias equal to its service name (service discovery via Docker DNS).
   - All containers: `auto_remove`, `cap_drop=ALL` (+ `cap_add` from the
     allowed list, `utils/caps.py`), `no-new-privileges`, memory/CPU/PIDs
     limits, `read_only` + `tmpfs` when the challenge sets them
     (`utils/rootfs.py`), `FLAG` env, `{FLAG}` substitution in
     command/environment, management labels.

Challenge fields are validated when a challenge is saved (`create()` /
`update()` of the challenge type, reached by the admin forms, the CSV import
and the API): ports, flag pattern, compose file, capabilities, lifetime
values and tmpfs mounts. A refused value raises CTFd's
`ChallengeCreateException` / `ChallengeUpdateException` with the reason
(invalid ports: an HTTP 400 in the same format) and nothing is stored.
5. **Verification** then `running` + Redis expiration key. After the start
   lock is released the row is read once more: stopped or deleted meanwhile
   → 409 `stopped`.

Images are **never pulled during provisioning** — docker-py would block a
web worker for minutes. Missing images fail fast (503 `image_missing` for
the player, `utils/errors.py`); admins pull via the
settings page (background thread + status polling).

### Container labels

| Label | Meaning |
|-------|---------|
| `ctfd.managed=true`, `ctfd.plugin=containers` | Created by this plugin |
| `ctfd.deployment` | ID of this CTFd deployment (multi-CTFd on one Docker host) |
| `ctfd.instance_uuid` | Owning instance |
| `ctfd.challenge_id` / `ctfd.account_id` | Ownership metadata |
| `ctfd.expires_at` | Expiry (Unix time) at creation |
| `ctfd.service` | Compose service name (compose mode only) |
| `traefik.*` | Router and service per http endpoint (subdomain routing only, see [SUBDOMAIN_INFO.md](../SUBDOMAIN_INFO.md)) |

`list_managed_containers()` filters on `ctfd.managed` **and** the deployment
ID, so reconciliation can never touch another deployment's containers. It
is one API call (sparse summaries; docker-py would otherwise inspect every
container and fail when one is removed meanwhile) and returns `None`, not
an empty list, when the listing fails.
Per-instance networks carry the same labels.

## Expiration — two independent paths

1. **Redis keyspace notifications** (precise): a `container:expire:<uuid>`
   key with TTL is set at start; a listener thread subscribed to
   `__keyevent@<db>__:expired` stops the instance the second the key expires.
   Renewals extend the TTL (and the DB expiry) additively, up to the
   challenge's `max_renewals` (else the global one); a missing key is
   recreated. The listener reconnects (2 s to 60 s backoff) when Redis
   goes away.
2. **APScheduler backup poller** (1 min): catches anything the listener
   missed (Redis restart, missed event, listener down).

## Background jobs (APScheduler)

| Job | Interval | What it does |
|-----|----------|--------------|
| `cleanup_expired` | 1 min | Stops instances whose `expires_at` passed (Redis backup path) |
| `recover_stale` | 1 min | Marks `pending` rows older than 5 min whose expiry has passed as `error`; stops instances stuck in `provisioning` for more than 10 min (reason `stale`); retries a stop that began more than 5 min ago and is still `stopping` (never one in progress) |
| `reconcile_docker` | 1 min | DB ⇄ Docker sync: instances with missing containers → `died`; orphaned containers/networks → removed. Compose instances count **all** services — one dead service marks the whole instance died. A failed listing skips the run; an instance is `died` only after two listings in a row miss it and a lookup by id confirms it (`utils/reconcile.py`) |
| `infra_check` | 1 min | Discord alerts: Docker unreachable, port pool ≤5% free, at least 5 ports (15-min cooldown per alert type) |
| `cleanup_old` | 1 h | Deletes `stopped` rows stopped more than 24h ago and `error` rows created more than 1h ago (`solved` rows are kept) |

Every gunicorn worker schedules the jobs; a Redis lease per job
(`containers:job:<id>`, `utils/joblock.py`) lets one worker run it, and the
expiry listener claims each expired key (`containers:expiry_claim:<uuid>`)
so one worker handles it. The provisioning throttle and the infra alert
cooldowns stay per worker.

The user-facing `info` endpoint additionally self-heals on read: if the DB
says `running` but Docker definitively reports the container gone, the
instance is closed immediately so the player can fetch a fresh one.

## Flags & Anti-Cheat

- **Static mode**: flag is `prefix + suffix`, compared directly.
- **Random mode**: `prefix + random + fingerprint + suffix`, where the total
  random section is **exactly `random_flag_length` characters**; the last
  `min(8, N//2)` of them are an HMAC fingerprint of `(account, challenge)` —
  deterministic per account, so two accounts can never draw the same flag
  (a collision would otherwise trip the anti-cheat against an innocent team).
- CTFd calls the challenge type's `attempt()` for every submission, also
  from accounts that already solved the challenge (it then answers
  "… but you already solved this" and never records a second solve).
- Validation (`AntiCheatService.check_flag`, verdicts in
  `utils/flag_check.py`) hashes the submission and looks it up in
  `container_flags`:
  - owner's own active flag → solve; the instance that flag belongs to is
    stopped. Only this verdict stops an instance, so an "already solved"
    answer for an older flag does not stop a running replay instance
  - another account's flag for the same challenge → **cheat**: audit entry +
    Discord alert (without the flag); bans only if `cheat_autoban` is
    `submitter` or `both`
  - another account's flag submitted by an account that already solved the
    challenge → "Incorrect" and an audit warning
    (`flag_of_other_account_after_solve`), not a cheat: the account gains
    nothing from it
  - any flag of a different challenge → "Incorrect" (lookup is scoped to the
    submitted challenge)
  - invalidated flag (expired instance) → "This flag has expired"
- On non-solved stops the temporary flag is invalidated (kept, so a late
  submission gets "This flag has expired" and a shared old flag is still
  detected); a fresh instance (or Restart) always issues a new flag.

## Frontend integration

- `assets/view.{html,js}` — challenge modal: Fetch/Extend/Restart/Terminate,
  connection rendering (single/multi-port, subdomain URLs), copy-to-clipboard,
  expiry ticker, Extend button with the extensions left. Reads the state
  again after a correct or already solved flag. Emits
  `containers:changed` on state changes.
- `assets/board.js` — injected globally (`register_plugin_script`); colors
  challenge tiles that have an active instance (`/api/v1/containers/running`),
  refreshed every 20s and instantly via `containers:changed`.
- `assets/create.{html,js}` / `update.{html,js}` — admin challenge forms,
  incl. flag-pattern preview, capabilities grid (exactly the allowed list),
  resource limits, lifetime overrides (global values as placeholders),
  read-only root filesystem and tmpfs, compose textarea.
