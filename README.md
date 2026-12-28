# CTFd Docker Container Challenge Plugin

A comprehensive CTFd plugin that enables dynamic Docker container challenges with advanced features including anti-cheat detection, automatic flag generation, dynamic scoring, and bulk import capabilities.

## Documentation

| Document | Contents |
|----------|----------|
| [Admin Guide](./docs/ADMIN_GUIDE.md) | Settings reference, dashboard, dry runs, audit/cheat logs, alerts, operations runbook, troubleshooting |
| [Challenge Authoring](./docs/CHALLENGE_AUTHORING.md) | Building challenges: flags, capabilities, resource limits, compose, CSV import, pitfalls |
| [Architecture](./docs/ARCHITECTURE.md) | Components, data model, instance lifecycle, background jobs, anti-cheat internals |
| [API Reference](./docs/API.md) | Player + admin endpoints |
| [Subdomain Routing](./SUBDOMAIN_INFO.md) | Traefik + Cloudflare Tunnel setup for per-challenge subdomains |
| [Changelog](./CHANGELOG.md) | What changed |

## Features

### Container Management
- **Dynamic Container Spawning**: Each team/user gets their own isolated Docker container
- **Multi-Container Challenges (docker-compose)**: Define several services per challenge (e.g. web + database); each instance gets a dedicated network with service-name DNS
- **Automatic Lifecycle Management**: Containers auto-expire after a configurable timeout (global, or per challenge with its own renewal limit)
- **Startup Verification**: A container that crashes right after start fails provisioning with its log lines instead of being shown to the player
- **Self-Healing**: Every minute the plugin reconciles the database with Docker — dead containers are cleaned up, orphaned containers are removed, stuck instances are recovered
- **Player Controls**: Fetch / Extend / **Restart** / Terminate buttons on the challenge page, with copy-to-clipboard for connection commands
- **Board Indicator**: Challenge tiles with a running instance get a colored outline + pulsing dot on the challenges page
- **Resource Control**: Global limits for CPU and memory with optional **per-challenge overrides**, and a per-challenge process limit (default 100)
- **Provisioning Throttle**: Caps how many containers start simultaneously (protects the Docker host from start-of-CTF stampedes)
- **Labelled Ports**: One challenge can expose several ports, each with a label and a protocol (`terminal:7681:http, ssh:22:ssh, web:80:http`); players get one row per endpoint, in the order the admin wrote them: the URL as a link for http/https, a copyable `ssh user@host -p PORT` for ssh, `nc host port` for tcp
- **Port Management**: Automatic port allocation (random order, so a freed port is not handed out again right away) with Redis locking
- **Custom Naming**: Containers named as `challengename_accountid_uuid8` (first 8 characters of the instance UUID) for easy identification
- **Multi-Deployment Safe**: Every container is stamped with a deployment ID, so multiple CTFd instances can share one Docker host
- **Subdomain routing**: Generate a subdomain for each http endpoint of a challenge (ssh/tcp endpoints stay on host:port). Read more [here](./SUBDOMAIN_INFO.md)

### Security
- **Capabilities Control**: Drop all Docker capabilities by default, add back only allowed ones per challenge (anything else is refused when saving); optional read-only root filesystem with tmpfs mounts
- **no-new-privileges**: Enabled by default per challenge
- **Network Isolation**: Hybrid strategy (see Security Considerations below)

### Anti-Cheat System
- **Flag Reuse Detection**: Automatically detects when teams share flags (per challenge: a flag pasted into the wrong challenge is just "Incorrect")
- **Optional Auto-Ban**: Off by default (log, audit and alert only); can ban the submitter, or the submitter and the flag owner
- **Audit Logging**: Complete trail of all container and flag activities, browsable in the admin panel with filters and CSV export
- **Cheat Dashboard**: Admin view of all detected cheating attempts, with CSV export

### Scoring Options
- **Standard Scoring**: Fixed points per challenge
- **Dynamic Scoring**: Points decay as more teams solve
  - Linear decay: `value = initial - (decay × solves)`
  - Logarithmic decay: Parabolic curve with minimum floor

### Flag Generation
- **Static Flags**: Same flag for all teams (e.g., `CTF{static_flag}`)
- **Random Flags**: Unique per-team flags with pattern (e.g., `CTF{this_is_the_flag_<ran_8>}` -> `CTF{this_is_the_flag_xxxxxxxx}`)
  - `<ran_N>` produces **exactly N** random characters (N from 8 to 128); an anti-collision fingerprint is embedded inside the requested length so two accounts can never receive the same flag
  - Patterns are validated when the challenge is saved (one `<ran_N>` token, no empty static flag, no line breaks)
- **Automatic Preview**: Real-time flag pattern preview during challenge creation

### Bulk Import
- **CSV Import**: Import multiple challenges at once, including capabilities and resource limits
- **Format Validation**: Automatic parsing (RFC 4180, quoted commas supported) and error reporting
- **Progress Tracking**: Real-time feedback during import

### Admin Tooling
- **Health Dashboard**: Running/total instances, provisioning errors in the last hour, free ports — with warning banners on critical thresholds
- **Challenge Dry Run**: Test any challenge from the dashboard — spins up an instance and shows connection info, the generated flag and first log lines
- **Image Pull**: Pull Docker images from the settings page without blocking the platform (background pull with status polling)
- **Audit Log**: Filterable event browser (lifecycle, flag submissions, cheat detections) with expandable JSON details
- **Discord Alerts**: Webhook notifications for cheat detections, provisioning errors and infrastructure problems (Docker down, port pool nearly exhausted) with anti-spam cooldowns

### Performance
- **Redis-Based Expiration**: Precise container killing (0-second accuracy)
- **Non-Blocking Operations**: Image pulls run in background threads; missing images fail fast instead of blocking web workers
- **Efficient Port Management**: Thread-safe port allocation
- **Several gunicorn workers**: each background job runs in one worker at a time (Redis lease) and each expiry is handled once
- **Database Optimization**: Indexed queries for fast lookups

## Installation

1. **Download the latest release:**

Download the latest release from [here](https://github.com/teodoramz/CTFd-Docker-Plugin/releases/latest) and extract it to the `plugins` directory of your CTFd installation.

Remember to rename the extracted folder to `containers`.

![](./image-readme/install.png)

2. **Configure Docker socket access:** (Only for local docker)
```yaml
# In docker-compose.yml
  ctfd:
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
```

3. **Enable Redis keyspace notifications:**
```yaml
# In docker-compose.yml
   cache:
      command: redis-server --notify-keyspace-events Ex --appendonly yes
```

4. **Install the plugin's Python requirements** (`requirements.txt`: docker, paramiko, apscheduler, pyyaml). CTFd's image installs plugin requirements only when the image is built, so rebuild (`docker compose up -d --build` with the plugin in `CTFd/plugins/containers`) or run `pip install -r CTFd/plugins/containers/requirements.txt` in the CTFd container.

5. **Docker over SSH only:** mount a volume on the CTFd user's `~/.ssh` so the private key survives container recreation (the key is kept on disk, never in the database or in CTFd exports):
```yaml
  ctfd:
    volumes:
      - ./data/ctfd-ssh:/home/ctfd/.ssh   # chown 1001:1001, chmod 700
```
See [Docker over SSH](./docs/ADMIN_GUIDE.md#docker-over-ssh) in the Admin Guide.

## Security Considerations

### ⚠️ CRITICAL: Cookie Theft Prevention - Reported by [j0r1an](https://jorianwoltjer.com/)

**DO NOT host challenges on the same domain as your CTFd platform.**

#### Vulnerable Configuration ❌
```
CTFd Platform:        ctf.example.com
Challenge Containers: ctf.example.com:30000, ctf.example.com:30001, etc.
```

**Why this is dangerous:**
- Browsers send cookies to ALL ports on the same domain
- If any challenge has an RCE vulnerability, attacker controls that port
- Attacker can steal CTFd session cookies from victims who visit the malicious challenge
- Result: Complete account takeover via session hijacking

#### Secure Configuration ✅
```
CTFd Platform:        ctf.example.com
Challenge Containers: challenges.example.com:30000  (separate subdomain)
                      OR 203.0.113.10:30000         (separate IP)
                      OR challenges-ctf.org:30000   (separate domain)
```

**Why this is secure:**
- Cookies are NOT shared between different domains/subdomains
- Even with RCE, attacker cannot access CTFd session cookies
- Users remain protected from session hijacking

### 🛡️ Container Network Isolation (Hybrid Strategy)

This plugin implements a **Hybrid Network Isolation** strategy to balance security and functionality:

1.  **Host:Port Challenges (Web/TCP)**:
    *   **Network**: `ctfd-isolated`
    *   **Isolation**: **Strict** (`com.docker.network.bridge.enable_icc=false`)
    *   **Effect**: Containers are isolated at Layer 2. They cannot communicate with each other (no ping, no connect). They can still access the internet via the gateway.

2.  **Subdomain Routing (Only affect Web Challenges)**:
    *   **Network**: `ctfd-challenges` (or configured value)
    *   **Isolation**: **Standard** (`enable_icc=true`)
    *   **Effect**: Web challenge containers share a network to allow the Traefik reverse proxy to route traffic. Sibling isolation is *not* enforced at the Docker network level (Traefik requirement).

3.  **Infrastructure Protection**:
    *   The CTFd main container is NOT attached to `ctfd-isolated`.
    *   It generally should not be attached to `ctfd-challenges` either (except for specific specialized setups, but `internal` network is preferred for DB access).
    *   Challenge containers cannot access the CTFd database or Redis directly.

### 🔒 Container Hardening (per challenge)

Every challenge container starts with:
- **All capabilities dropped** (`cap_drop=ALL`) — re-add only what the image needs, from a server-side whitelist
- **no-new-privileges** security option
- **Memory / CPU limits** (global defaults, per-challenge overrides) and a **PIDs limit** (per challenge, default 100)
- Optional **read-only root filesystem** with **tmpfs mounts** for the directories the image writes to (e.g. `/tmp:size=16m, /run`)

Typical SSH challenge capabilities: `CHOWN,SETUID,SETGID,SYS_CHROOT,AUDIT_WRITE`. Allowed: `AUDIT_WRITE, CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, KILL, NET_ADMIN, NET_BIND_SERVICE, NET_RAW, SETGID, SETUID, SYS_ADMIN, SYS_CHROOT, SYS_PTRACE`. A challenge asking for anything else (a typo, `SYS_MODULE`, `ALL`, ...) is refused when it is saved — in the forms, the CSV import, the API and compose `cap_add` — with the reason. See [Security & capabilities](./docs/CHALLENGE_AUTHORING.md#security--capabilities).

## Configuration

Access admin panel: **Admin → Plugins → Containers → Settings**

![](./image-readme/settings.png)

### Global Settings
- **Docker Connection Type**:
   - Local Docker: Auto connect with `unix://var/run/docker.sock` (needs the socket volume from step 2 of the Installation section)
   - Remote SSH: set hostname, port, SSH user, private key and the remote server's known_hosts entry (`ssh-keyscan -p PORT host`)
   ![](./image-readme/sshconfig.png)
- **Connection Hostname (for users)**: **CRITICAL - Set to separate domain/IP** (see Security above)
- **Default Container Timeout**: Minutes before auto-expiration (default: 60); a challenge can set its own
- **Default Max Renewals**: How many times users can extend (default: 3); a challenge can set its own
- **Renewal Length**: Minutes one "Extend" adds (default: 5)
- **Allow starting a challenge again after it is solved** (default: off): lets a team replay a solved challenge; its flags then answer "already solved" (no second solve, no points, no false cheat alerts)
- **Port Configuration**: first and last host port for instances (default: 30000–31000)
- **Max Concurrent Containers (per User/Team)**: default 3
- **Max Simultaneous Provisions (global)**: how many containers the platform starts at once (default: 4, 1-1000); extra requests are answered "busy" and the challenge page waits in a queue ("Starting... you are in the queue"), asking again every few seconds for up to two minutes
- **Requests per Minute per Client Address** (default: 300, 10-100000): ceiling against abuse for starting, extending, restarting and stopping instances, per action and client address. The real limits are per user (team in team mode): 10 starts, extensions and stops and 6 restarts per minute, so a class behind one school address is not throttled as a whole. "Busy" answers count against neither
- **Max Memory / Max CPUs per Container** (global defaults, can be overridden per challenge): `512m` and `0.5` cores
- **Auto-ban on Flag Reuse** (default: off): see [Cheat Log](./docs/ADMIN_GUIDE.md#cheat-log--admin--containers--cheat-logs)
- **Discord Webhook URL**: alerts for cheat detections, provisioning errors and infrastructure problems
- **Subdomain Routing (Traefik)** (default: off): see [Subdomain Routing](./SUBDOMAIN_INFO.md)

### Pulling Images

Challenge images must be present on the Docker host **before** instances can start (images are deliberately not pulled during instance creation — a pull inside a web request would freeze the platform). Use the **Pull Docker Image** card on the Settings page: the pull runs in the background and the page polls its status.

![ss_1](./image-readme/ss_1.png)

## Creating Challenges

### Via Admin UI
![alt text](./image-readme/create.png)

1. **Go to:** Admin → Challenges → Create Challenge → Container
2. **Fill in basic info:**
   - Name, Category, Description
   - State (visible/hidden)

3. **Configure Docker:**
   - **Image**: chosen from the images present on the Docker host (pull missing ones first, see above)
   - **Connect type**: the protocol used for ports written without one
   - **Ports**: what the container exposes, as a comma-separated list of `label:port:protocol`, e.g. `terminal:7681:http, ssh:22:ssh, web:80:http`. Protocols: `http`, `https`, `ssh`, `tcp`. Labels are short (up to 20 characters; underscores are shown as spaces). The older forms still work: `80`, `80,22`, `80:http` or `web:80` (missing parts default from the port and the connect type). See [Labelled ports](./docs/CHALLENGE_AUTHORING.md#labelled-ports)
   - **SSH Username**: user shown in the `ssh user@host -p PORT` command of ssh ports (default `ctf`)
   - **Command**: Optional startup command
![alt text](./image-readme/docker.png)

4. **Resource Limits (optional):** per-challenge Memory / CPU overrides — leave empty to use the global defaults — and Max Processes (PIDs, default 100)

5. **Instance Lifetime (optional):** per-challenge lifetime in minutes and max renewals — empty or 0 = the global settings (shown as placeholders). See [Instance lifetime](./docs/CHALLENGE_AUTHORING.md#instance-lifetime)

6. **Security & Privileges:** drop-all-capabilities toggle, capabilities to re-add (from the allowed list), no-new-privileges toggle, read-only root filesystem and tmpfs mounts
![](./image-readme/create-limits.png)

7. **Set Flag Pattern:**
   - Static: `CTF{my_static_flag}`
   - Random: `CTF{prefix_<ran_16>_suffix}`: `<ran_N>` generates exactly N random characters
![](./image-readme/flag.png)

8. **Choose Scoring:**
   - **Standard**: Fixed points
   - **Dynamic**: Initial value, decay rate, minimum value, decay function
![alt text](./image-readme/score.png)

### Multi-Container Challenges (docker-compose)

For challenges that need several containers (e.g. a web app + its database), fill the **Docker Compose** field instead of the single Image/Port fields. A safe subset of compose is supported:

```yaml
services:
  web:
    image: mychal-web:latest
    ports: ["web:80:http"]   # labelled like the Ports field; "80" works too
    depends_on: [db]
    cap_add: [CHOWN, SETUID, SETGID, NET_BIND_SERVICE]
    environment:
      DB_HOST: db            # services reach each other by service name
      APP_FLAG: "{FLAG}"     # {FLAG} is substituted everywhere
  db:
    image: mariadb:10.11
    environment:
      MYSQL_ROOT_PASSWORD: secret
```

How it works per instance:
- A **dedicated bridge network** is created (`ctfd-inst-<uuid>`); services resolve each other by name; instances of different teams cannot reach each other
- Services start in **dependency order** (`depends_on`), each with the standard hardening (drop-all capabilities + per-service `cap_add` from the allowed list, no-new-privileges, memory/CPU/PIDs limits, and the challenge's read-only root filesystem and tmpfs mounts when set)
- The `FLAG` environment variable is injected into **every** service, and `{FLAG}` placeholders in commands/environment are substituted
- Only container ports listed under `ports:` are published (host side is allocated automatically); at least one service must publish a port. Entries are classic (`"80"`, `"8080:80"`, host side ignored) or labelled (`"ssh:22:ssh"`); unlabelled ports are labelled after their service. Labels must be unique across services. Compose endpoints are always published host ports (no subdomain routing)
- On stop/expire/solve, **all** service containers and the instance network are removed; the reconcile job cleans up any leftovers

**Supported service keys**: `image` (tagged, required), `command`, `environment`, `ports`, `cap_add`, `depends_on` — anything else (`volumes`, `privileged`, `network_mode`, `build`, ...) is rejected at save time. Max 5 services.

The CSV import also accepts a `compose_yaml` column (quote the multi-line YAML); `image` may then be left empty.

### Via CSV Import

1. **Go to:** Admin → Containers → Import

![alt text](./image-readme/import.png)

2. **Prepare CSV file** with these columns:

#### Example CSV

```csv
name,category,description,image,port_spec,ssh_username,command,connection_type,connection_info,capabilities,drop_all_caps,no_new_privileges,memory_limit,cpu_limit,pids_limit,timeout_minutes,max_renewals,read_only_rootfs,tmpfs,flag_pattern,scoring_type,value,initial,decay,minimum,decay_function,state,compose_yaml
Web Challenge,Web,Find the flag in web app,nginx:latest,web:80:http,,,http,Access via browser,"CHOWN,SETUID,SETGID,NET_BIND_SERVICE",true,true,,,,30,,true,"/tmp:size=16m, /var/cache/nginx:size=16m, /run",CTF{web_<ran_8>},dynamic,,500,25,100,logarithmic,visible,
Simple Challenge,Misc,Easy one,alpine:latest,service:1337:tcp,,,tcp,Just connect,,true,true,,,,,,false,,CTF{static_flag},standard,50,,,,standard,visible,
Web Terminal Lab,Pwn,Terminal and SSH,mylab:1.0,"terminal:7681:http, ssh:22:ssh, web:80:http",student,,http,user student pass student,"CHOWN,SETUID,SETGID,SYS_CHROOT,AUDIT_WRITE",true,true,1g,1.0,,90,5,false,,CTF{<ran_16>},dynamic,,500,20,100,logarithmic,visible,
```

**Optional columns** (defaults apply when left empty):

| Column | Description | Default |
|--------|-------------|---------|
| `capabilities` | Comma- or semicolon-separated Linux capabilities to add back (e.g. `"CHOWN,SETUID,SETGID"`). Quote the value if you use commas. A row with an unknown or not allowed capability is refused with the reason. | empty |
| `drop_all_caps` | `true`/`false` — drop all default Docker capabilities | `true` |
| `no_new_privileges` | `true`/`false` — set the `no-new-privileges` security option | `true` |
| `port_spec` | Labelled ports, e.g. `"terminal:7681:http, ssh:22:ssh"`. Quote the value (it contains commas). Older files with `internal_port` / `internal_ports` (`"80,22"`) columns still import. | `22` |
| `ssh_username` | User in the ssh command shown to players | `ctf` |
| `memory_limit` | Per-challenge memory override (e.g. `1g`, `256m`) | global setting |
| `cpu_limit` | Per-challenge CPU override (e.g. `1.0`) | global setting |
| `pids_limit` | Per-challenge process limit | 100 |
| `timeout_minutes` | Instance lifetime in minutes (1–10080); empty or 0 = global | global setting |
| `max_renewals` | How often a player may extend (1–1000); empty or 0 = global | global setting |
| `read_only_rootfs` | `true`/`false` — mount the image read-only | `false` |
| `tmpfs` | Writable tmpfs mounts, quoted: `"/tmp:size=16m, /run"` | empty |
| `compose_yaml` | Multi-container definition (quoted multi-line YAML) | empty |

**⚠️ IMPORTANT:** the Docker image must already be pulled on the Docker host — images are not pulled automatically at instance start (use the Pull Docker Image card in Settings); until then players read "This challenge is not available right now. Please tell an organiser." Give the tag the image has there; without one Docker uses `:latest` (compose services must have a tag).

3. **Upload CSV** and wait for import to complete: each row is created in turn, with a progress bar
4. **Check results**: a refused row is listed with its number and the reason, the other rows are created; when every row succeeds the page moves on to Admin → Challenges after 3 seconds

A downloadable template is available on the Import page, and a ready-to-edit `sample_import.csv` ships with the plugin. The Import page also exports all existing container challenges in this format (`/admin/containers/export-challenges`), ready to import into another CTFd.

### Testing a Challenge (Dry Run)

Before the CTF starts, validate every challenge from **Admin → Containers → Instances**: pick a challenge in the **Test a challenge** card and hit *Run test*. You get the connection info, the generated flag and the first log lines; if the container dies on startup, the test fails with the reason. The test instance runs under your admin account and can be stopped from the instance table.

![ss_2](./image-readme/ss_2.png)

## User Experience

### Requesting Container

1. User clicks **"Fetch Instance"** button on challenge page

![](./image-readme/user.png)

2. Container spawns within seconds. When the platform is already starting many instances, the page shows "Starting... you are in the queue" and asks again by itself every few seconds (up to two minutes)
3. One row per endpoint, in the order the admin listed the ports, each with its label and a copy-to-clipboard button:
   - http/https: link that opens in a new tab
   - ssh: `ssh user@host -p PORT`
   - tcp: `nc host port`

![](./image-readme/http.png)
![](./image-readme/tcp.png)

4. On the challenges board, tiles with a running instance are outlined with a pulsing indicator so players always know where their containers are:

![ss_3](./image-readme/ss_3.png)

### Container Lifecycle

- **Initial Timeout**: The challenge's own lifetime, else the global Default Container Timeout (default: 60 minutes)
- **Extend**: Users can extend by the configured renewal length (default 5 minutes), added on top of the remaining time, up to the challenge's max renewals (else the global limit); the button shows how many extensions are left
- **Restart**: Stops the current instance and provisions a fresh one with a **new flag**
- **Auto-Expire**: Container killed exactly at expiration time
- **Auto-Stop**: Container killed when flag submitted correctly
- **Crash Recovery**: If a challenge container dies, the platform notices (within about two minutes, or instantly when the player reopens the challenge) and lets the player fetch a new instance

### Flag Submission

- **Static Flags**: Same for all teams
- **Random Flags**: Unique per team, auto-generated
- **Anti-Cheat**: Submitting another team's flag is logged, audited and alerted; banning is opt-in (Settings → Auto-ban on flag reuse)
- **Replays**: Solved challenges cannot be started again unless *Allow starting a challenge again after it is solved* is on; replay flags never score twice, and a solved team submitting someone else's flag is answered "Incorrect" and audited, not reported as a cheat

## Admin Dashboard

Access: **Admin → Containers → Instances**

![alt text](./image-readme/instances.png)

### Features
- **Health Cards**: Running now / total instances / provisioning errors in the last hour / free ports, with warning banners on low ports or high error rate

![ss_4](./image-readme/ss_4.png)

- **Filters**: search by team/user name or container id, challenge, status (shows running instances until another status is picked)
- **Auto-Reload**: Dashboard refreshes every 15 seconds
- **Manual Refresh**: Button to force immediate update
- **Challenge Dry Run**: test any challenge and see its flag/logs (see Creating Challenges above)
- **Container Info**:
  - Challenge name and short container id
  - Team/User (clickable links)
  - Status
  - Created and expiry time, renewals used and the lifetime
  - Endpoints (label, protocol, host port)
  - Action: *Terminate & Delete* (running and provisioning rows)
- **Bulk actions**: *Delete Selected* (stop + delete the ticked rows, also ones still starting) and *Emergency Stop* (stop every running or provisioning instance, rows kept). Logs and a stop that keeps the row are in the [admin API](./docs/API.md#instances)

### Cheat Detection

![alt text](./image-readme/cheats.png)

Access: **Admin → Containers → Cheat Logs**

Shows all detected flag-sharing attempts with:
- Timestamp
- Challenge name
- Flag hash
- Original owner and second submitter (the team in team mode, the user otherwise)
- **Refresh** and **Export CSV** buttons

The submitter only sees "Incorrect". Whether an account is banned depends on *Auto-ban on Flag Reuse* in Settings; the audit entry records the policy and any banned accounts.

### Audit Log

Access: **Admin → Containers → Audit Log**

Every event the plugin records — instance lifecycle (created/started/renewed/stopped with reason), flag submissions, cheat detections — browsable with filters (event type, severity, challenge, account), expandable JSON details and CSV export that honours the active filters.

![ss_5](./image-readme/ss_5.png)

## Roadmap

- [x] Support multiple port mapping per image
- [x] Discord webhook notifications
- [x] Per-challenge resource limits
- [x] Challenge dry-run testing from admin
- [x] Audit log browser + CSV exports
- [x] Health dashboard & infrastructure alerts
- [x] Support docker compose file for challenge creation (multi-container challenges)
- [x] Labelled ports (`label:port:protocol`) with per-endpoint player rows
- [x] Per-challenge instance lifetime and renewals, read-only root filesystem with tmpfs mounts
- [ ] Prometheus metrics endpoint
- [ ] Multi-host Docker backend (spread instances across several daemons)

## License

See LICENSE file.
