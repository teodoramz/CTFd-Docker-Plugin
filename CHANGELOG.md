# Changelog

## Unreleased (feature-labelled-ports-and-fixes)

### Added
- **Labelled ports**: a challenge lists its ports as `label:port:protocol`
  (`terminal:7681:http, ssh:22:ssh, web:80:http`; protocols http, https,
  ssh, tcp). Players get one row per endpoint in that order: an "open" link
  for http/https, a copyable `ssh user@host -p PORT` for ssh, `nc host port`
  for tcp. The player API returns them as `connection.endpoints`. New
  per-challenge **SSH username** (default `ctf`). Bare `80,22` and single
  ports keep working and get default labels; compose `ports:` entries can be
  labelled too; with subdomain routing only http endpoints get a subdomain.
  New columns `port_spec` and `ssh_username` are added to existing databases
  at startup. Forms, CSV import, CSV template, admin instance table and dry
  run show the labelled endpoints.
- **Renewal length** setting (`renew_extension_minutes`, default 5)
- Flag patterns are validated on the server (`utils/flag_pattern.py`): one
  `<ran_N>` token, N 8-128, no empty static flag; the CSV import sends the
  raw pattern
- Unit tests (`tests/`, pure Python, run in CI) and the integration checks
  used against a real CTFd (`tests/integration/`)

### Fixed
- A random flag issued for one challenge was accepted on another challenge
  of the same account; the flag lookup is now scoped to the challenge
- `/restart` ignored the concurrent-container limit
- Hidden challenges and challenges with unsolved prerequisites could be
  started, restarted and renewed through the container API
- Docker host restarts or network drops required a CTFd restart; the plugin
  now reconnects with backoff and players get a clear 503 meanwhile
- Docker over SSH failed with `ChannelException(2, 'Connect failed')` after a
  few different API calls (docker-py opened more SSH sessions than sshd's
  `MaxSessions`); sessions are now pooled and capped
- Redis expiry listener died on the first Redis error; it now reconnects,
  and a renewal recreates a missing expiry key
- Port locks were held for their whole TTL after provisioning; they are now
  released on success and on failure, and ports are picked in random order
- The challenge edit form changed static flags containing `"`, `&`, `<` or
  `>` into HTML entities when saved
- Audit entries written after the instance commit were lost; pruning old
  instances no longer deletes their audit rows
- A zero instance timeout expired instances immediately; renewal limit
  answers 409
- Image list failed when another workload removed an image concurrently
- Container names derived from challenge names Docker refuses

### Security
- The player challenge payload no longer contains image, compose file,
  capabilities, limits, ports or other admin-only fields
- The Docker SSH private key is kept only on disk (mode 600), never in the
  database, settings page, config API or CTFd export; keys stored by older
  versions are moved on first start. Settings are validated (hostnames,
  ports, SSH user, known_hosts entries, webhook URL) before anything is
  saved; host keys are never accepted on first use
- Auto-ban on flag reuse is opt-in (default: log, audit, alert only);
  Discord alerts carry a flag fingerprint, not the flag
- Static flags are compared in constant time
- `SYS_MODULE` and `SYS_TIME` removed from the capability whitelist
- Player and admin pages build dynamic text with `textContent`

### Changed
- `requirements.txt`: upper bounds; `cryptography`, `requests` and the
  unused `openpyxl` removed (CTFd ships the first two); `pyyaml` added
- The unused Excel import endpoint was removed
- Subdomain network defaults to `ctfd-challenges` and is created when
  missing

## Previous unreleased work (feature-solve-bugs-and-import)

### Added
- **Docker-compose support for multi-container challenges**: safe compose
  subset (`image`, `command`, `environment`, `ports`, `cap_add`,
  `depends_on`), dedicated per-instance network with service-name DNS,
  dependency-ordered startup, FLAG injection in every service, full cleanup
  of containers + network on stop; UI textarea, CSV column and schema
  auto-migration included
- **Player Restart button**: stops the current instance and provisions a
  fresh one with a new flag (`POST /api/v1/containers/restart`)
- **Challenge board indicator**: tiles with a running instance get a teal
  outline + pulsing dot (`/api/v1/containers/running` + globally injected
  `board.js`), updated instantly on start/stop
- **Copy-to-clipboard** buttons for all connection commands (with plain-http
  fallback)
- **Admin challenge dry run**: spin up a test instance from the dashboard and
  see connection info, the generated flag and first log lines
- **Admin image pull**: non-blocking background pull with status polling from
  the Settings page
- **Audit Log admin page**: filterable event browser with expandable JSON
  details
- **CSV exports** for the audit log (filter-aware) and the cheat log
- **Dashboard health cards**: running/total instances, provisioning errors in
  the last hour, free ports; warning banners on critical thresholds
- **Discord infrastructure alerts**: Docker daemon down, port pool nearly
  exhausted — max one alert per type per 15 minutes
- **Global provisioning throttle** (`max_concurrent_provisions`, default 4):
  protects the Docker host from start-of-CTF stampedes
- **Per-challenge resource limits**: memory/CPU/PIDs overrides in the forms
  and CSV import (empty = global defaults)
- **Startup verification**: containers are watched ~5 s after start; ones
  that exit immediately fail provisioning with their last log lines instead
  of being shown to players
- **Self-healing**: every minute the plugin reconciles DB ⇄ Docker (dead
  containers → instance closed; orphaned containers/networks → removed;
  instances stuck in `pending`/`stopping`/`provisioning` → recovered); the
  info endpoint additionally self-heals on read
- **Per-deployment container label**: multiple CTFd instances can safely
  share one Docker host
- **CSV import**: `capabilities`, `drop_all_caps`, `no_new_privileges`,
  `internal_ports`, `memory_limit`, `cpu_limit`, `compose_yaml` columns;
  RFC 4180 parser (quoted commas/newlines)
- Documentation set: architecture, admin guide, challenge authoring guide,
  API reference, changelog

### Fixed
- **Random flag length**: `<ran_N>` now yields exactly N characters — the
  anti-collision fingerprint is embedded inside the requested length
  (previously appended, so `<ran_8>` silently produced 16 chars)
- **Renew truncation**: extending now adds 5 minutes to the remaining time
  instead of resetting expiry to now+5
- **auto_remove race**: stopping a container that Docker was already removing
  no longer marks the instance as `error`
- **Startup verification race**: `removing` state now counts as a failed
  start; observation window widened 2 s → 5 s
- **Failed stops** no longer fake success and orphan running containers
- **Container name collisions** on retry/leftovers (names now include the
  instance UUID)
- **Platform freezes**: images are no longer pulled inside web requests
  (fail fast + admin pull); Redis expiration listener no longer hard-codes
  DB 0
- `notify_error` TypeError (missing `title`) that masked real provisioning
  errors when a webhook was configured
- Challenge update form silently resetting capabilities to defaults;
  clearing capabilities/limits/compose is now possible
- `create()` type conversions (numeric/boolean form fields)
- Port lock TTL 5 s → 60 s (covers the whole provisioning window)
- Audit log details rendering (compact badges + expandable pretty JSON)
- Concurrent-limit error now names the challenges holding the slots
- Schema auto-migration targets the actual model tables
  (`container_challenge`, not `challenges`)

### Security
- Capability whitelist enforced server-side; `no-new-privileges` and
  drop-all-caps defaults per challenge
- Compose definitions reject `volumes`, `privileged`, `network_mode`,
  `build` and any other unsupported key at save time
- Per-instance networks isolate compose instances of different accounts
