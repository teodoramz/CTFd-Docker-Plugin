# API Reference

All endpoints use the CTFd session cookie for authentication. Every `POST`
additionally requires the CSRF header:

```
CSRF-Token: <value of init.csrfNonce>
```

Errors are returned as `{"error": "<message>"}` with an appropriate HTTP
status unless noted otherwise.

## Player API — `/api/v1/containers`

All player endpoints require a logged-in user (`@authed_only`), the CTF to be
running (`@during_ctf_time_only`) and a verified email when verification is
enabled; `GET /running` only requires the login. In team mode the user must
belong to a team (a user without one gets a `403`, "You must be on a team
to use challenge instances", on every player route); instances are owned by
the **account** (team in team mode, user otherwise).

Rate limits count per account (team in team mode, user otherwise), so
players behind one address do not share them; anonymous requests count per
address. Each `POST` route also has a per-address ceiling against abuse
(setting *Requests per Minute per Client Address*, default 300 per minute
per route). Windows are fixed (one minute from the first request). A
refused request gets `429` with `{"error": "Too many requests - please wait
N seconds and try again.", "message": "<same text>", "code": "rate_limited"}`
and a `Retry-After: N` header. `503` answers with a `Retry-After` (busy,
Docker host unreachable) are not counted; `image_missing` is.

### `POST /request` — fetch (or reuse) an instance
Rate limit: 10/min per account. Body: `{"challenge_id": <int>}`

Returns the existing instance if one is already running, otherwise creates
one (subject to the per-account concurrent limit and the global provisioning
throttle). Starts of one account run one at a time: a request that arrives
while another start of the same challenge is in progress waits for it (up to
30 s) and gets that instance (`existing`); one for another challenge gets the
limit message once the first instance runs.

```json
{
  "status": "created | existing",
  "instance_uuid": "…",
  "connection": {
    "endpoints": [                     // one per port, in the admin's order
      {"label": "web", "protocol": "http", "host": "10.0.0.5", "port": 30001,
       "url": "http://10.0.0.5:30001/"},
      {"label": "ssh", "protocol": "ssh", "host": "10.0.0.5", "port": 30002,
       "command": "ssh ctf@10.0.0.5 -p 30002"},
      {"label": "debug", "protocol": "tcp", "host": "10.0.0.5", "port": 30003,
       "command": "nc 10.0.0.5 30003"}
    ],
    "info": "…",                        // the challenge's connection info text
    // older fields, kept for existing clients:
    "host": "…", "port": 30001,
    "ports": {"80": 30001},            // or {"web:80": 30001} in compose mode (service:port)
    "type": "http",                    // "url_list" with subdomain routing
    "urls": [{"port": 80, "url": "https://…"}]   // subdomain routing only
  },
  "expires_at": 1784184569000,          // ms epoch
  "renewal_count": 0,
  "max_renewals": 3,                    // the challenge's own value, else the global one
  "renewals_left": 3,
  "renew_minutes": 5,
  "timeout_minutes": 60                 // lifetime of a new instance (challenge, else global)
}
```

`/info`, `/renew` and `/restart` return the same lifetime fields.

`endpoints` entries: `label` (underscores shown as spaces), `protocol`
(`http`, `https`, `ssh`, `tcp`), `host`, `port`, and `url` for http/https or
`command` for ssh/tcp. With subdomain routing an http endpoint has the
subdomain as `host`, port 443 and `url` `https://<subdomain>/`. Instances
created before labelled ports get their endpoints derived from the
challenge's ports.

Errors (JSON `{"error": "…"}`, the message is meant for the player):

| Status | When |
|--------|------|
| 400 | `challenge_id` missing (all `POST` routes) |
| 404 | Unknown, hidden or not-yet-visible challenge (also for `/restart` and `/renew`) |
| 403 | Team mode and the user is not on a team (all player routes); prerequisites of the challenge not solved; concurrent-container limit reached (the message names the blocking challenges) |
| 409 | Challenge already solved (unless *Allow starting a challenge again after it is solved* is on); renewal limit reached (`"Maximum renewals (1) reached"`); the instance was stopped or deleted (Terminate, Restart, expiry, an admin) before the start was answered: `"code": "stopped"`, nothing of it is left running |
| 429 | Another start for the same account was still in progress after waiting 30 s for it (`Retry-After: 3`, no `code`); rate limit (`"code": "rate_limited"`, `Retry-After` = seconds left in the window) |
| 503 | Global provisioning throttle saturated: `"code": "busy"`, `Retry-After: 3` — ask again then (the challenge page does so by itself for up to two minutes); Docker host unreachable ("The challenge server cannot be reached right now"): `"code": "docker_unavailable"`, `Retry-After: 30`; the challenge's image is missing on the Docker host ("This challenge is not available right now. Please tell an organiser."): `"code": "image_missing"`, no `Retry-After` — asking again does not help, and the challenge page does not |
| 500 | Anything else, including a container that dies right after start. Every player route answers with a generic message (`"Could not start the container - please try again, or contact an admin if it keeps failing."`, "renew", "restart", "stop", … for the others); the reason is in the CTFd log and, for a failed start (a missing image too), the audit entry `instance_start_failed` and the provisioning-error alert |

### `GET /info/<challenge_id>` — current instance state
Not rate-limited. Returns `{"status": "not_found"}` when the account has no
running or provisioning instance of the challenge (also after stopping one
that has expired or whose container is gone), otherwise the same shape as
`/request` with `"status": "running" | "provisioning"`. It does not check the
challenge's visibility (it only ever returns the account's own instance);
an unexpected failure is a `500` with a generic message.

### `POST /renew` — extend expiry
Rate limit: 10/min per account. Body: `{"challenge_id": <int>}`

Adds the configured renewal length (setting `renew_extension_minutes`,
default 5 minutes) **on top of the remaining time**, up to `max_renewals`
(the challenge's own value, else the global setting). Returns
`{"success": true, "expires_at": <ms>, "renewal_count": <int>,
"renewals_left": <int>, "max_renewals": <int>, "renew_minutes": <int>,
"timeout_minutes": <int>}`; 404 `"No running container found"` without a
running instance, 409 once no renewal is left.

### `POST /stop` — terminate the instance
Rate limit: 10/min per account. Body: `{"challenge_id": <int>}`

Acts on the account's newest instance of the challenge in state `running`,
`pending`, `provisioning`, `stopping` or `error`; the challenge's visibility
is not checked, so an instance of a challenge hidden meanwhile can still be
stopped. Idempotent: returns `{"success": true, "status": "already_stopped"}`
when there is nothing to stop, and `{"success": true}` when another request
is stopping the instance right now (it is stopped once). Stopping an
instance that is still starting wins: the start ends with 409
`"code": "stopped"`. A failed stop is a `500` (`"Failed to stop container"`
or a generic message).

### `POST /restart` — fresh instance, fresh flag
Rate limit: 6/min per account. Body: `{"challenge_id": <int>}`

Checks first that the account may start the challenge (409 when it is
solved and replays are off; nothing is stopped then), stops the current
instance (its flag stops validating) and provisions a new one. Counts
against the concurrent-container limit like `/request`. Response has the
`/request` shape with `"status": "restarted"`.

### `GET /running` — challenges with an active instance
Used by the board indicator. Returns `{"challenge_ids": [3, 7]}`: challenges
with a running or provisioning instance that has not expired.

## Admin API — `/admin/containers`

All endpoints require an admin session (`@admins_only`).

### Pages (HTML)

| Route | Page |
|-------|------|
| `GET /dashboard` | Instances dashboard (health cards, filters, dry-run card) |
| `GET /settings` | Plugin settings + image pull card |
| `GET /cheats` | Cheat log |
| `GET /audit` | Audit log (filters: `event_type`, `severity`, `account_id`, `challenge_id`, `page`) |
| `GET /import` | CSV import page |

### Instances

| Endpoint | Description |
|----------|-------------|
| `GET /api/instances` | List instances, newest first. Query: `status`, `challenge_id`, `account_id`, `limit` (default 100, at most 500). Returns `{"instances": [...]}` with `id`, `uuid`, `challenge_id`, `challenge_name`, `account_id`, `container_id`, `port`, `ports` and `endpoints` (same shape as the player API), `status`, `created_at`, `expires_at`, `stopped_at`, `renewal_count`, and the challenge's effective `max_renewals` and `timeout_minutes` |
| `POST /api/instances/<id>/stop` | Stop one instance and keep the row (audit reason `admin`) |
| `DELETE /api/instances/<id>` | Stop the instance, then delete the DB row — the dashboard's *Terminate & Delete*. Works in every state: a start in progress is stopped (the player gets 409 `stopped`, its container and ports are removed), a stop in progress is waited for (up to 20 s). `500` with the row kept when the container could not be stopped |
| `GET /api/instances/<id>/logs` | Last 500 container log lines: `{"logs": "…"}`; 404 without a container id |
| `POST /api/bulk-delete` | Body `{"instance_ids": [..]}` — the same for many; returns `{"success": true, "deleted": N}`. When some could not be stopped the others are still deleted and the answer is a `500` with `error` (naming them) and `deleted` |
| `POST /api/bulk/emergency-stop` | Stop **all** running/provisioning instances; returns `{"success": true, "stopped": N}` |
| `POST /api/bulk/cleanup-solved` | Delete all `solved` rows. No button on the dashboard on purpose: the database deletes the flag records of those instances with them, so a solved flag passed to another account is afterwards only "Incorrect" — no cheat log entry, no alert. Use it after the event |
| `POST /api/cleanup/expired` | Trigger the expired-instance sweep now |
| `POST /api/cleanup/old` | Trigger the old-row cleanup now |

### Challenge testing (dry run)

`POST /api/challenges/<challenge_id>/test` — provisions an instance under the
admin's own account (not counted against the concurrent-container limit; if
the admin already has a live instance of the challenge, that one is
returned) and returns:

```json
{
  "success": true,
  "instance_uuid": "…",
  "connection": {"endpoints": [ … ], "host": "…", "port": 30001, "ports": {…}},
  "expires_at": "2026-07-16T08:00:00",
  "timeout_minutes": 60,     // effective lifetime and renewal limit
  "max_renewals": 3,
  "flag": "CTF{…}",          // decrypted - admin only
  "logs": "first log lines"  // last 20 lines one second after the start
}
```
Refusals answer like the player's `/request`, with the same `code` and
`Retry-After`: `503` for busy provisioning slots (`busy`) and an unreachable
Docker host (`docker_unavailable`), `409` for a challenge the admin's account
has solved, and so on. A start that fails is a `500` with the reason in
`error` (missing image with its name, container that dies right after
start, …). In team mode the admin must be on a team (`400` otherwise).

### Docker & images

| Endpoint | Description |
|----------|-------------|
| `GET /api/docker/health` | `{"connected": true, "docker_version", "api_version", "server_info": {…}, "socket"}`; while disconnected `{"connected": false, "error", "last_error", "retry_in_seconds", "socket"}` |
| `GET /api/images` | Image tags available on the Docker host: `{"images": [...]}` (`503` while the host is unreachable) |
| `POST /api/images/pull` | Body `{"image": "name:tag"}` — starts a **background** pull; returns `{"success": true, "status": "pulling", …}`. Untagged references pull `:latest`. `400` without an image name or while Docker is not connected |
| `GET /api/images/pull-status?image=…` | `{"status": "pulling" \| "done" \| "error" \| "unknown", "detail": "…", "started_at": "…"}` |

### Configuration

| Endpoint | Description |
|----------|-------------|
| `GET /api/config` | Plugin settings as `{"config": {key: value}, "ssh_key": {…}}`; secrets are masked and the SSH key is described only by its fingerprint |
| `POST /api/config` | Update settings (JSON object of key/values). Every value is validated and unknown keys are refused (`400` with the reason, nothing saved). `ssh_key_content` is written to disk only. Reconnects when the Docker connection changed; the answer includes `docker_connected` / `docker_error` |

### Monitoring & exports

| Endpoint | Description |
|----------|-------------|
| `GET /api/stats` | Counters: `total_instances`, `running`, `stopped`, `solved`, `error`, `total_attempts`, `cheat_attempts`, `docker_connected` |
| `GET /api/cheats` | Recent cheat attempts: `{"cheats": [...]}` with `account_id` / `account_name` (who submitted) and `flag_owner_account_id` / `flag_owner_account_name`: teams in team mode, users otherwise; a name is `null` when the account is gone. Query: `limit` (default 100, at most 500) |
| `GET /audit/export` | Audit log as CSV — honours the same filters as the audit page (≤10 000 rows) |
| `GET /cheats/export` | Cheat log as CSV (≤10 000 rows); the last two columns are the names of the submitting account and the flag owner (a name that starts like a spreadsheet formula gets a leading `'`) |
| `POST /api/notifications/test` | Body `{"type": "connection" \| "demo_cheat" \| "demo_error", "url": "…"}` — test the Discord webhook |

### Import

| Endpoint | Description |
|----------|-------------|
| `GET /download-template` | CSV template with example rows |
| `GET /export-challenges` | All container challenges as CSV in the import format (re-importable) |

Challenge fields of the `container` type accepted by CTFd's
`POST /api/v1/challenges` and `PATCH /api/v1/challenges/<id>`: besides the
usual CTFd fields, `image`, `port_spec` (labelled ports, e.g.
`"web:80:http, ssh:22:ssh"`; the legacy `internal_port` / `internal_ports`
are accepted too), `ssh_username`, `command`, `connection_type`,
`connection_info`, `compose_yaml`, `flag_pattern` (or `flag_mode`,
`flag_prefix`, `flag_suffix`, `random_flag_length`), `capabilities`,
`drop_all_caps`, `no_new_privileges`, `memory_limit`, `cpu_limit`,
`pids_limit`, `timeout_minutes` and `max_renewals` (empty, `null` or `0` =
global setting; 1–10080 minutes and 1–1000 renewals), `read_only_rootfs`
(boolean), `tmpfs` (`"/tmp:size=16m, /run"`, empty = none), and the dynamic
scoring fields. Invalid ports, SSH username, flag pattern, compose file,
capabilities, lifetime values or tmpfs mounts are refused with CTFd's error
format, e.g.
`{"success": false, "errors": {"": ["Ports: Label \"web\" is used twice"]}}`.
Nothing is saved. Invalid ports answer HTTP 400; the others 500, which is
what CTFd itself answers for a refused create or update.

The admin view of a challenge (`GET /api/v1/challenges/<id>` as admin) also
returns `read_only_rootfs`, `tmpfs`, `effective_timeout_minutes` and
`effective_max_renewals`; these and the other hardening fields are removed
from the player view.
