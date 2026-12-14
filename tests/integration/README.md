# Integration checks against a real CTFd

These scripts drive a running CTFd (3.8.9) with the plugin over plain HTTP,
the way a browser would. They are not collected by pytest (`python -m pytest
tests` runs only the unit tests). Nothing in here holds credentials: every
password, key and host address is read from `secrets/` next to `scripts/`.

## Layout

| Path | What it is |
|------|------------|
| `stack/` | Compose project `plugindev`: CTFd 3.8.9 on port 8100, MariaDB, Redis with `--notify-keyspace-events Ex`, the plugin bind-mounted from `./plugin`, `./data/ctfd-ssh` mounted on `/home/ctfd/.ssh`. `init-env.sh` generates `.env` and `secrets/admin.env` with random values. |
| `images/multiport/` | Test challenge image: busybox httpd on 80 (serves `/flag`), OpenSSH on 22 (user `ctf`, password `ctf`). |
| `docker-host/` | For SSH mode: `setup-b.sh <pubkey> <ctfd-host-ip>` creates user `plugindev` on the Docker host whose key may only run `docker system dial-stdio`, through `docker-proxy.py` (a socket proxy; stopping its systemd unit simulates a Docker outage without touching the real daemon). |
| `scripts/` | The checks. `ctfdlib.py` is a small CTFd session client. |

## Setup

1. Copy `stack/` to the CTFd host, copy the plugin into `stack/plugin/`,
   run `./init-env.sh`, then `docker compose up -d --build`.
2. Put the scripts in `stack/scripts/` and run `python3 setup_ctfd.py`
   (setup wizard, admin, players in `secrets/players.env`).
3. Build `images/multiport` as `plugindev/multiport:1` on every Docker host.
4. Create `secrets/hosts.env` with `A_HOST=<CTFd host IP>`,
   `B_HOST=<remote Docker host IP>`, `B_USER=<login on B>` and
   `B_PASSWORD=<its sudo password>` (lab hosts only), plus
   `secrets/b-docker-key` (private key for `plugindev`) and
   `secrets/b-known_hosts` (`ssh-keyscan B_HOST`).
5. `python3 configure_mode.py local` or `python3 configure_mode.py ssh`.

## Checks

| Script | Shows |
|--------|-------|
| `seed_pre_change.py` | Run against the previous plugin version: creates legacy challenges so the schema migration can be checked after upgrading. |
| `repro_flag_bug.py` | A random flag of one challenge must not be accepted on another. |
| `check_flags.py`, `quick_autoban.py`, `quick_expired_flag.py` | Flag verdicts, reuse logging, opt-in auto-ban, expired flags. |
| `quick_restart_limit.py`, `quick_hidden.py`, `quick_payload.py` | Restart respects the concurrent limit; hidden/locked challenges cannot be started; the player payload has no admin fields. |
| `check_ssh_secrets.py` | The SSH key is not shown in the settings page, the config API or a CTFd export. |
| `check_docker_outage.py proxy\|partition` | Docker host outage gives players a 503 quickly and recovers without restarting CTFd. |
| `burst_docker_calls.py` | Many parallel Docker calls over SSH stay below sshd's session limit. |
| `check_labelled_ports.py` | Port spec validation, endpoints in admin order, http and ssh endpoints reachable, legacy challenges get labels. |
| `check_compose_subdomain.py` | Labelled ports in a compose challenge; subdomain routing gives only http endpoints a subdomain. |
| `check_expiry.py` | An expired instance is stopped and its container removed. |
| `check_per_challenge_limits.py` | A challenge's own lifetime and renewal limit beat the global ones (3-minute instance expires); read-only root filesystem with tmpfs mounts (nginx); invalid capabilities, lifetimes and tmpfs mounts refused; `allow_start_after_solve` off and on without a second solve or false cheat entries. Needs `nginx:1.27-alpine` on the Docker host. |
| `check_load_fixes.py` | Findings of the 50-student load test: per-account rate limits from one address and the per-address ceiling, "busy" answers (503, `Retry-After`) not counted, reconcile leaves running instances alone while others stop and start, and marks an instance whose container was removed (`docker rm -f`) stopped within about two minutes. |
