# Challenge Authoring Guide

How to build container challenges — single-image or multi-container — with
correct flags, hardening and limits.

## Two modes

| | Single image | Compose (multi-container) |
|-|--------------|---------------------------|
| Definition | Image + labelled ports + optional command | `Docker Compose` field (subset, see below) |
| Networking | Shared `ctfd-isolated` network, instances can't see each other | Dedicated per-instance network, services reach each other by name |
| Use when | One process serves the challenge | Web + DB, service + bot, etc. |

## Creating a challenge (UI)

`Admin → Challenges → Create Challenge → type: container`

1. **Basics** — name, category, description, state.
2. **Docker** — **Image**, picked from the images present on the Docker host
   (pull a missing one first, Settings → Pull Docker Image); **Connect
   type**, the default protocol for ports written without one; **Ports**
   (see [Labelled ports](#labelled-ports)); **SSH Username** for ssh ports;
   optional command (supports the `{FLAG}` placeholder). Or fill
   **Docker Compose** instead (ignores image and ports above).
3. **Resource Limits (optional)** — memory (`512m`, `1g`), CPU (`0.5`),
   PIDs. Empty = the global defaults from Settings.
4. **Instance Lifetime (optional)** — see [Instance lifetime](#instance-lifetime).
5. **Security & Privileges** — capabilities, no-new-privileges, read-only
   root filesystem and tmpfs mounts, see below.
6. **Flag pattern** — see below.
7. **Scoring** — standard (fixed) or dynamic:
   - linear: `value = initial − decay × solves`
   - logarithmic: parabolic decay with a `minimum` floor.

## Labelled ports

The **Ports** field lists what the container exposes, comma-separated, each
entry `label:port:protocol`:

```
terminal:7681:http, ssh:22:ssh, web:80:http
```

Players see one row per entry, **in this order**:

| Protocol | Player sees |
|----------|-------------|
| `http` | `http://HOST:PORT/` link (opens in a new tab) |
| `https` | `https://HOST:PORT/` link (`:443` omitted) |
| `ssh` | `ssh USER@HOST -p PORT` to copy; USER is the challenge's **SSH Username** (default `ctf`) |
| `tcp` (`nc` accepted) | `nc HOST PORT` to copy |

Rules:
- **Labels**: 1–20 characters, letters, digits, `_` and `-`, starting with a
  letter or digit; spaces are stored as `_` and `_` is shown as a space
  (`web_shell` reads "web shell"). Labels and ports must be unique.
- At most 8 ports per challenge.
- **Short forms** still work: `80`, `80:http`, `web:80`, and the older
  `80,22`. A missing protocol comes from the port when several are listed
  (22 → ssh, 80 → http, 443 → https), otherwise from the challenge's
  connect type; a missing label is the protocol's name (`web` for
  http/https), or `web_8080` style when several would clash.
- Existing challenges keep working unchanged: their `internal_port` /
  `internal_ports` are read as a port list and labelled with these defaults.
- With [subdomain routing](../SUBDOMAIN_INFO.md) on, `http` endpoints get a
  subdomain URL; ssh/tcp/https endpoints keep a host port.
- Invalid lists are refused when saving, with the reason (e.g.
  `Ports: "web:80:ftp": unknown protocol "ftp" (use http, https, ssh, tcp)`).

## Instance lifetime

By default every instance lives for the global **Default Container Timeout**
and can be extended **Default Max Renewals** times (Settings). A challenge
can set its own in the **Instance Lifetime** section:

| Field | Meaning | Empty or 0 |
|-------|---------|------------|
| Lifetime (minutes) | minutes from start to automatic stop, 1–10080 | global Default Container Timeout |
| Max Renewals | how often a player may press "Extend", 1–1000 | global Default Max Renewals |

The challenge's values are used everywhere: the expiry of new instances, the
"Extend" button (it shows the extensions left and is disabled at the limit),
the player's countdown, the admin instance table and dry run, the API and the
CSV import/export. Each extension adds the global **Renewal Length**. Running
instances keep the expiry they were started with; a changed lifetime applies
to the next start. Because 0 means "global", a challenge cannot forbid
renewals while the global setting allows them.

## Flag pattern

| Pattern | Result |
|---------|--------|
| `CTF{my_static_flag}` | Same flag for everyone (static mode) |
| `CTF{web_<ran_8>}` | `<ran_N>` → **exactly N** random characters (8–128), unique per account |

The pattern is checked when the challenge is saved: exactly one `<ran_N>`
token, N from 8 to 128, no empty static flag, no line breaks.

Random-mode details that matter:
- The flag reaches the container as the `FLAG` environment variable, and any
  `{FLAG}` placeholder in the command/environment is substituted. **Your
  image must place `$FLAG` somewhere the player can capture it.**
- Part of the N characters (half, max 8) is a per-account fingerprint, so two
  teams can never draw the same flag — that would falsely trigger the
  anti-cheat. That is why N must be at least 8.
- Restarting an instance generates a **new** flag; the old one stops
  validating.
- Submitting another team's flag is logged as cheating and alerted; banning
  is opt-in (Settings → Auto-ban on Flag Reuse, off by default).
- With **Allow starting a challenge again after it is solved** (Settings, off
  by default) a team can start a solved challenge again to replay it. Its
  flags are answered "already solved": no second solve and no points. A
  solved team that submits another team's flag gets "Incorrect" and an audit
  entry (`flag_of_other_account_after_solve`), not a cheat alert; another
  team submitting the replay flag is still caught as flag sharing.

## Security & capabilities

Every container starts with **all capabilities dropped** and
**no-new-privileges** (both toggleable per challenge, keep them on). Add back
only what the image needs, from this list (the only ones accepted):

```
AUDIT_WRITE, CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, KILL, NET_ADMIN,
NET_BIND_SERVICE, NET_RAW, SETGID, SETUID, SYS_ADMIN, SYS_CHROOT,
SYS_PTRACE
```

The list is written comma, semicolon or space separated; case and a `CAP_`
prefix do not matter (`cap_chown` = `CHOWN`). It is checked when the
challenge is saved — in the admin forms, the CSV import, the API and the
`cap_add` of every compose service — and a challenge with an unknown name
(a typo such as `SETUDI`) or a capability outside the list is refused with
the reason, e.g. `Capabilities: not allowed: SYS_MODULE. Allowed: AUDIT_WRITE,
CHOWN, ...`. Nothing is dropped silently any more; challenges saved by older
versions are still filtered at start and the dropped names logged.

Not grantable, because they act on the Docker host itself or break the
isolation: `SYS_MODULE` (kernel modules), `SYS_TIME` (the host clock is not
namespaced), `SYS_RAWIO`, `SYS_BOOT`, `MAC_ADMIN`, `MAC_OVERRIDE`, `BPF`,
`PERFMON`, `SYSLOG`, `ALL`, and the rest of the Linux capabilities not listed
above (`FOWNER`, `FSETID`, `MKNOD`, `SETFCAP`, `SETPCAP`, ...). Turning **drop
all capabilities** off gives the image Docker's default set instead (which
includes some of those) — keep it on. Avoid `SYS_ADMIN` unless the challenge
cannot work without it. Typical sets:

| Image type | Capabilities |
|------------|-------------|
| nginx / most web servers running as root | `CHOWN,SETUID,SETGID,NET_BIND_SERVICE` |
| OpenSSH server | `CHOWN,SETUID,SETGID,SYS_CHROOT,AUDIT_WRITE` |
| Static binary on port >1024, non-root user | none |

If your container **exits immediately** at start, missing capabilities are
the first thing to check — the dry-run error shows the container's last log
lines (e.g. nginx: `chown(...) failed (1: Operation not permitted)`).

### Read-only root filesystem and tmpfs

**Read-only root filesystem** (off by default) mounts the image read-only:
players cannot change the challenge's files, drop tools into `/usr/bin` or
break the instance for the next restart. Most images still need a few
writable directories; list them in **tmpfs mounts**, comma separated, each
`path[:options]`:

```
/tmp:size=16m, /run, /var/cache/nginx:size=16m,mode=1777
```

- Paths are absolute and may not be `/` or under `/proc`, `/sys`, `/dev`;
  at most 10 mounts.
- Options: `size`, `mode`, `uid`, `gid`, `nr_inodes`, and the flags `rw`,
  `ro`, `exec`, `noexec`, `nosuid`, `nodev` (`suid` and `dev` are refused).
  Without `size` the kernel default (half of the host's RAM) applies;
  tmpfs content counts against the container's memory limit. Giving a
  `size` is recommended.
- Docker mounts every tmpfs `noexec,nosuid,nodev` unless told otherwise:
  add `exec` (e.g. `/tmp:size=16m,exec`) when the challenge must run
  programs from it.
- tmpfs mounts also work without a read-only root filesystem.
- In compose challenges both settings apply to **every** service.

A tmpfs starts empty and hides what the image has at that path (OpenSSH,
for example, needs `/run/sshd`: create it in the entrypoint when `/run` is a
tmpfs). Typical for nginx: `/tmp, /var/cache/nginx, /run`. Writes outside
the tmpfs mounts fail with `Read-only file system`; the dry run shows such
errors in the logs.

## Multi-container challenges (compose)

Paste into the **Docker Compose** field:

```yaml
services:
  web:
    image: mychal-web:latest
    ports: ["web:80:http"]        # published to the player (labelled)
    depends_on: [db]
    cap_add: [CHOWN, SETUID, SETGID, NET_BIND_SERVICE]
    environment:
      DB_HOST: db                 # service-name DNS
      APP_FLAG: "{FLAG}"          # substituted per instance
  db:
    image: mariadb:10.11
    environment:
      MYSQL_ROOT_PASSWORD: secret
```

Rules (enforced at save time, with readable errors):
- Allowed service keys: `image` (tagged, required), `command`,
  `environment` (list or mapping), `ports`, `cap_add`, `depends_on`.
  **Everything else is rejected** — `volumes`, `privileged`,
  `network_mode`, `build`, … cannot be used.
- Max **5 services**; at least one must publish a port (`ports:` — the host
  side of `"8080:80"` is ignored, the plugin allocates real host ports).
- Port entries are classic (`"80"`, `"8080:80"`) or labelled like the Ports
  field (`"ssh:22:ssh"`). Unlabelled ports are labelled after their service
  (`app`, or `app_8080` when the service has several). Labels must be unique
  across all services; players see the ports in the order of the file.
- `depends_on` controls start order; cycles are rejected.

Per instance the plugin creates a dedicated network (`ctfd-inst-<id>`),
starts services in order with the same hardening/limits as single-image
challenges, injects `FLAG` into **every** service, and removes everything
(containers + network) on stop/expire/solve. Instances of different teams
are fully isolated from each other. Players get one row per port, like
single-image challenges.

> Note: subdomain (Traefik) routing applies to single-image web challenges
> only — compose instances are always exposed as host:port.

## CSV bulk import

`Admin → Containers → Import` (template downloadable on the page). The
same page exports every existing container challenge in this format
(`/admin/containers/export-challenges`); the file imports again as it is.
Each row goes through the same checks as the admin form, so a refused row
shows the same message.

| Column | Notes | Default |
|--------|-------|---------|
| `name`, `category` | required | — |
| `image` | required unless `compose_yaml` is set; must already be on the Docker host (without a tag Docker uses `:latest`) | — |
| `description` | | empty |
| `port_spec` | labelled ports, quoted: `"terminal:7681:http, ssh:22:ssh"`; older files with `internal_port` / `internal_ports` still import | 22 |
| `ssh_username` | user in the players' ssh command | ctf |
| `command` | supports `{FLAG}` | empty |
| `connection_type` / `connection_info` | `http`/`tcp`/`ssh`/… + free text | ssh / empty |
| `capabilities` | quoted, comma or semicolon separated; a row with an unknown or forbidden capability is refused | empty |
| `drop_all_caps` / `no_new_privileges` | `true`/`false` | true |
| `memory_limit` / `cpu_limit` / `pids_limit` | per-challenge overrides | global / global / 100 |
| `timeout_minutes` / `max_renewals` | per-challenge lifetime; empty or 0 = global | global |
| `read_only_rootfs` | `true`/`false` | false |
| `tmpfs` | quoted, `"/tmp:size=16m, /run"` | empty |
| `compose_yaml` | quoted multi-line YAML (the importer handles newlines inside quotes) | empty |
| `flag_pattern` | `CTF{static}` or `CTF{x_<ran_12>}`; required, validated by the server | — |
| `scoring_type` | `standard` or `dynamic` | standard |
| `value` | standard mode points | 100 |
| `initial` / `decay` / `minimum` / `decay_function` | dynamic mode | 500/20/100/logarithmic |
| `state` | `visible` / `hidden` | visible |

## Test before the CTF

For every challenge run a **dry run** (`Admin → Containers → Instances →
Test a challenge`): you get the connection info, the generated flag and the
first log lines — or a precise failure reason. Then actually connect and
capture the flag once yourself.

## Common pitfalls

- **Image without a tag** → a single-image challenge uses `:latest`, which
  must then be the tag on the Docker host; compose services are refused
  without a tag. Give a tag.
- **Image not pulled on the Docker host** → instance fails fast (players
  read "This challenge is not available right now. Please tell an
  organiser.", the dry run shows the image name); pull via Settings →
  Pull Docker Image.
- **Container exits at start** → usually capabilities (see above) or a
  command that terminates; the dry run shows the logs.
- **Flag not in the container** → the plugin only *delivers* `$FLAG`; the
  image must write/serve it (e.g. entrypoint `echo $FLAG > /flag.txt`).
- **Compose service can't reach its sibling** → use the *service name* as
  hostname (`db`), not `localhost`.
- **Web challenge on port 80 as root** → needs `NET_BIND_SERVICE` (binding
  <1024 with capabilities dropped fails even as root).
- **Read-only root filesystem and the container exits** → a directory it
  writes to is missing from the tmpfs mounts (look for `Read-only file
  system` in the dry-run logs).
