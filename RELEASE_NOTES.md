Changes since v1.0.0 of this fork of [phannhat17/CTFd-Docker-Plugin](https://github.com/phannhat17/CTFd-Docker-Plugin). The full list is in [CHANGELOG.md](CHANGELOG.md).

## Highlights

- **Per-challenge instance lifetime**: a challenge can set its own lifetime (minutes) and renewal limit; empty or 0 uses the global settings. Applies to expiry, the Extend button (shows the extensions left), the player countdown, the admin views, the APIs and the CSV import/export.
- **Read-only root filesystem** per challenge, with **tmpfs mounts** for the directories the image writes to (e.g. `/tmp:size=16m, /run`).
- **Capabilities are checked when a challenge is saved**: an unknown or not allowed capability is refused with the reason (forms, CSV import, API, compose `cap_add`) instead of being dropped at container start.
- **Allow starting a challenge again after it is solved** (setting, off by default): replays never score twice and do not raise false cheat alerts.
- **Labelled ports** (`terminal:7681:http, ssh:22:ssh, web:80:http`): one row per endpoint for players, with links and ready-to-copy `ssh` / `nc` commands.
- **Docker-compose challenges** (safe subset, per-instance network), player **Restart**, board indicator, admin **dry run**, audit log page, CSV exports, health cards and Discord infrastructure alerts.
- **Challenge CSV export** in the import format.
- Many fixes: flags accepted on the wrong challenge, hidden or locked challenges startable through the API, Docker over SSH session exhaustion, reconnects after Docker or Redis outages, port locks, form bugs. The Docker SSH key is no longer stored in the database.

## Since v2.1.0

- **v2.1.1**: the "Fetch Instance" button is shown at once when a challenge opens, without a loading indicator.
- **v2.1.2**: the reconcile job no longer removes running instances after a failed or partial container listing; the request limit counts per account (with a separate ceiling per address), so a classroom behind one address is not throttled; a busy start answers `busy` with `Retry-After` and the page retries by itself; each background job runs once when CTFd has several workers.
- **v2.1.3**: two starts at the same moment from one account give one instance; a stop during start-up wins and leaves no container behind; a stop runs once; the challenge window no longer shows another challenge's controls.
- **v2.1.4**: the audit log table fits its card (IP on one line, details wrapped inside their column); the settings help for Max Renewals and subdomain routing matches what the plugin does; the port total counts both ends of the range.
- **v2.1.5**: a missing image and a user without a team get a clear answer instead of a server error; the cheat log names teams in team mode; admin deletes stop an instance that is still starting and leave no container; status codes and error texts tidied up.
- **v2.1.6**: the challenge window drops the ended instance right after a correct flag; audit entries stay when an instance or its challenge is deleted, also on older databases; a start whose instance was stopped or deleted at the last moment answers `stopped` instead of a dead address.

## Upgrade notes

- New database columns are added automatically at startup.
- `timeout_minutes` / `max_renewals` stored on a challenge were ignored by earlier versions and are used now; check the dashboard Time column or the CSV export after upgrading.
- Auto-ban on flag reuse is opt-in (default: log, audit and alert only).
- A challenge with a capability outside the allowed list must be fixed when it is next saved; the error lists the allowed set.

## Installation

1. Download `containers.zip` below and extract it into `CTFd/plugins/`
2. Mount the Docker socket into the CTFd container, or configure Docker over SSH (see README)
3. Enable Redis keyspace notifications: `redis-server --notify-keyspace-events Ex`
4. Configure the plugin under **Admin → Containers → Settings**
