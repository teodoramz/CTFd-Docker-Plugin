# Changelog

## v2.1.6

### Fixed
- **Challenge window after a solve**: the ended instance (link, expiry,
  Extend, Restart, Terminate) stayed on screen until the window was opened
  again. The window now asks for the instance state after a flag was answered
  "correct" or "already solved"
- **Audit entries of deleted instances**: on databases created by an older
  version, deleting an instance (*Terminate & Delete*, *Delete Selected*,
  `cleanup-solved`) or its challenge deleted its audit entries too. They are
  now detached first and stay, without a schema change. An entry written just
  after its instance was deleted is kept as well
- **Stop or delete just as a start finishes**: the player could get a 200
  with an address that no longer worked. The start now looks at the instance
  once more before it answers, and answers 409 `stopped`

## v2.1.5

### Fixed
- **Missing image**: a start whose image is not on the Docker host answered
  the generic 500. Players now get 503 `image_missing` ("This challenge is
  not available right now. Please tell an organiser."), which the challenge
  page shows and does not retry. The image name stays in the CTFd log, the
  Discord alert and the new audit entry `instance_start_failed`, which every
  failed start now writes
- **Team mode, user without a team**: all player routes answer 403 "You must
  be on a team to use challenge instances" instead of 500
- **Cheat log names**: the page looked the account ids up among the users
  first, so in team mode it could name the wrong team. Submitter and flag
  owner are now teams in team mode and users in user mode; the API
  (`account_name`, `flag_owner_account_name`) and the CSV export (two new
  last columns) carry the names too
- **Status codes**: the admin dry run answers "busy" and "Docker unreachable"
  with 503 like the player route (other refusals with their own status too),
  500 only for a start that failed; an invalid port spec in a challenge
  create or update answers 400 instead of 500, with the same message
- **Error texts**: `/info`, `/stop` and `/running` no longer return the text
  of an unexpected error; it is in the CTFd log only
- **Admin delete** (*Terminate & Delete*, *Delete Selected*): an instance that
  was still starting was deleted without a stop, its container was left to
  the reconcile job and the player got a server error. Deleting now stops
  the instance first in every state, waits for a stop in progress, and keeps
  the row (with an error) when the container could not be stopped

## v2.1.4

### Fixed
- **Audit Log layout**: the table was wider than its card; IP addresses
  wrapped one character per line and the Details column ran out of the
  card. The table now fits the card: long event names wrap after an
  underscore, the IP stays on one line, the Details column takes a fixed
  share and wraps or scrolls the expanded entry inside it, and a table that
  is still too wide (narrow windows) scrolls inside the card
- **Settings help for Max Renewals** said each extension adds 5 minutes; it
  now refers to the Renewal Length setting
- **Settings help for subdomain routing** said challenges with connection
  type "http", "https" or "web" get a subdomain; only `http` endpoints of
  single-image challenges do (`https`, `ssh`, `tcp` and compose challenges
  keep host:port), and the help and examples now say so
- **Port total on the settings page** was one short: the range includes
  both ends (30000–31000 is 1001 ports)

## v2.1.3

### Fixed
- **Two instances from one account**: two "Fetch Instance" clicks at the
  same moment (one challenge or two, or two restarts), in one worker or
  two, could both start an instance. With MariaDB/MySQL the second request
  kept the snapshot it read before it waited for the account's start lock
  and did not see the first instance. The checks now run in a new
  transaction after the lock is taken, and without Redis a lock inside the
  worker is used. The second request gets the instance the first one
  started (`existing`), or the limit message for another challenge
- **Stop while an instance is starting**: Terminate, Restart or an expiry
  during provisioning answered success and invalidated the flag, then the
  start marked the instance running anyway (live container, dead flag); an
  early stop could also let the reconcile job remove the new container and
  fail the start with an error. Status changes are now compare-and-set
  updates: a stop claims the instance (`stopping`) and wins, the start
  then removes the container(s) and ports it created and answers 409
  `stopped` ("stopped before it finished starting"). Terminate and Restart
  also act on an instance that is still `pending`
- **Stops run once**: a second stop of an instance that is being stopped
  (double click, the expiry job) no longer stops, releases and logs it
  again, and the stale-stop job retries a stop only when it began more
  than five minutes ago (it went by the instance's age, so a stop in
  progress got a second `stale` stop). The flag is invalidated in the same
  commit as the final status
- **Challenge window**: closing a challenge while its instance started and
  opening another one showed Extend/Restart/Terminate (and the late answer)
  for the wrong challenge, and the previous challenge's expiry timer kept
  running. Every answer, poll and timer now belongs to the challenge it was
  made for and is dropped or cancelled once that challenge is closed or
  another one opens. An instance another tab is still starting shows
  "Starting..." until it runs

## v2.1.2

### Fixed
- **Running instances removed by the reconcile job**: when a container
  disappeared while the job listed them (a player's stop, an expiry, an
  admin bulk stop), docker-py's listing failed with NotFound, the failure
  read as "no containers" and every running instance older than a minute
  was stopped as `died`. The listing is now one API call (sparse summaries,
  `ignore_removed=True`), a failed listing returns `None` and the run is
  skipped with a warning, and an instance is only marked dead when two
  listings in a row miss its container(s) and a lookup by id confirms one
  is gone (a crashed container is now noticed within about two minutes;
  the info endpoint still notices at once). Rows of every active state are
  read in one query after the listing, so an instance that turns from
  `provisioning` to `running` meanwhile no longer looks orphaned. A failed
  network listing skips only the network cleanup
- **Several gunicorn workers**: every worker ran every background job and
  handled every expiry event. Each job now runs in one worker at a time
  (Redis lease that the running worker renews; another takes over when it
  stops) and each expiry is handled once. Without Redis every worker still
  runs every job

### Changed
- **Rate limits per account**: start, extend, stop (10 per minute) and
  restart (6 per minute) count per user, or per team in team mode, instead
  of per client address, so a class behind one school address no longer
  shares one budget. Anonymous requests count per address. New setting
  **Requests per Minute per Client Address** (`rate_limit_per_address`,
  default 300, 10-100000, per action) caps one address against abuse.
  Fixed one-minute windows; a refused request gets `Retry-After`. "Busy"
  and "Docker unreachable" answers (503) count against neither limit
- **Start queue**: while all provisioning slots are busy, Fetch Instance
  (and Restart) shows "Starting... you are in the queue" and asks again by
  itself every 3-5 s (the server's `Retry-After` plus a little jitter) for
  up to two minutes; any other answer ends the wait. Opening a challenge
  still shows the button at once, without a loading indicator
- 503 answers carry `Retry-After` (busy: 3 s, Docker unreachable: 30 s) and
  a `code` (`busy`, `docker_unavailable`); 429 answers carry `Retry-After`

## v2.1.1

### Changed
- **No loading indicator when a challenge opens**: the Fetch Instance button
  is there at once and the instance check runs in the background; if the
  challenge already has an instance its connection info replaces the button.
  A press on Fetch while the limit is reached still names the running
  instance.

## v2.1.0

First release of this fork since `v1.0.0`. The number continues the
upstream `v2.0.x` line this fork is built on (it contains upstream
`v2.0.3`). Upstream's later tag `2.1.0` (without `v`) is an unrelated
rewrite and not part of this plugin; this fork's tags start with `v`, which
the release workflow builds on.

### Added
- **Per-challenge instance lifetime**: a challenge's own `timeout_minutes`
  and `max_renewals` win over the global Container Timeout and Max Renewals
  (empty or 0 = global; 1-10080 minutes, 1-1000 renewals, validated when
  saved). Used for the expiry of new instances, renewals, the player
  countdown, the admin instance table ("n/m renewals, X min (challenge)")
  and dry run, the APIs and the CSV import/export. New "Instance Lifetime"
  section in the create/edit forms with the global values as placeholders.
  The player API returns `renewals_left` and `timeout_minutes`; the Extend
  button shows the extensions left and is disabled at the limit
- **Read-only root filesystem** per challenge (`read_only_rootfs`, off by
  default) and **tmpfs mounts** (`tmpfs`, e.g. `/tmp:size=16m, /run`;
  absolute paths outside `/proc`, `/sys`, `/dev`, options `size`, `mode`,
  `uid`, `gid`, `nr_inodes`, `rw`/`ro`, `exec`/`noexec`, `nosuid`, `nodev`,
  at most 10), passed to Docker for single-image and every compose service.
  Columns are added to existing databases at startup
- Setting **Allow starting a challenge again after it is solved**
  (`allow_start_after_solve`, off by default = the previous refusal)
- **Challenge CSV export** (`/admin/containers/export-challenges`, linked
  from the Import page) in the import format; the import and template gain
  `pids_limit`, `timeout_minutes`, `max_renewals`, `read_only_rootfs` and
  `tmpfs` columns
- Integration check `check_per_challenge_limits.py`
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

### Changed
- Capabilities are checked when a challenge is saved (forms, CSV import,
  API, compose `cap_add`): an unknown name or one outside the allowed list
  (`AUDIT_WRITE, CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, KILL, NET_ADMIN,
  NET_BIND_SERVICE, NET_RAW, SETGID, SETUID, SYS_ADMIN, SYS_CHROOT,
  SYS_PTRACE`) is refused with the reason instead of being dropped silently
  at container start. `cap_` prefixes, lower case and comma/semicolon/space
  separators are accepted; the stored value is normalised. Values saved by
  older versions are still filtered at start
- With replays allowed, only a fresh correct flag stops an instance; an
  "already solved" answer for an older flag no longer stops the running
  replay instance
- `requirements.txt`: upper bounds; `cryptography`, `requests` and the
  unused `openpyxl` removed (CTFd ships the first two); `pyyaml` added
- The unused Excel import endpoint was removed
- Subdomain network defaults to `ctfd-challenges` and is created when
  missing

### Fixed
- The create form never wired its security checkboxes (the script is
  loaded after `DOMContentLoaded`), so ticked capabilities were not saved
- The edit form could overwrite a challenge's saved capabilities with the
  SSH defaults; the `KILL` capability was missing from the checkbox grid
- A solved account submitting another account's flag (possible when CTFd
  lets solved accounts submit) was reported as flag sharing; it is now
  "Incorrect" with an audit warning `flag_of_other_account_after_solve`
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
- Capability whitelist enforced server-side; `no-new-privileges` and
  drop-all-caps defaults per challenge
- Compose definitions reject `volumes`, `privileged`, `network_mode`,
  `build` and any other unsupported key at save time
- Per-instance networks isolate compose instances of different accounts

### Upgrade notes
- `timeout_minutes` and `max_renewals` of a challenge were stored but
  ignored by earlier versions. Challenges that already carry a value (for
  example set through the API by a sync tool) use it after the upgrade:
  check the Time column of the dashboard or the CSV export.
- The capability check applies when a challenge is next saved; fix any
  refused capability then (the message lists the allowed set).

## v1.0.0 (2026-07-16)

First release of the fork: per-challenge Linux capabilities (drop all,
re-add from a whitelist, `no-new-privileges`), CI and release pipelines,
CTFd backup import fix (`SafeDateTime`), dynamic scoring field mapping.
