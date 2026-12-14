"""
Docker Service - Manage Docker containers
"""
import docker
import requests
import logging
import os
import socket
import threading
from datetime import datetime
from typing import Optional, Dict, Any
from urllib.parse import urlparse

from ..utils.backoff import Backoff
from ..utils.caps import filter_caps
from ..utils.errors import DockerUnavailable
from ..utils.reconcile import container_labels, owned_containers

logger = logging.getLogger(__name__)

#: Over SSH every pooled HTTP connection of docker-py is one SSH session
#: running "docker system dial-stdio", and sshd refuses more than
#: MaxSessions (default 10) per connection with
#: "ChannelException(2, 'Connect failed')". docker-py keeps a separate
#: connection pool per request URL (up to 25 pools), so idle sessions pile
#: up past that limit after a few different calls. The SSH client therefore
#: gets one shared, bounded pool; extra calls wait for a free session.
SSH_MAX_SESSIONS = 6
#: How long a call may wait for a free SSH session before failing.
SSH_POOL_WAIT = 60


def _share_ssh_pool(client):
    """Route every request of an ssh:// client through one bounded pool."""
    try:
        api = client.api
        adapter = api.get_adapter(api.base_url)
        original = adapter.get_connection
    except Exception as e:  # docker-py internals changed: keep its default
        logger.warning(f"Cannot limit Docker SSH sessions: {e}")
        return

    def get_connection(url, proxies=None):
        pool = original(api.base_url, proxies)
        if not getattr(pool, '_ctfd_shared', False):
            pool.block = True
            get_conn = pool._get_conn
            pool._get_conn = lambda timeout=None: get_conn(SSH_POOL_WAIT if timeout is None else timeout)
            pool._ctfd_shared = True
        return pool

    adapter.get_connection = get_connection


class DockerService:
    """
    Service to interact with Docker daemon
    """
    
    #: Read timeout for API calls (seconds)
    API_TIMEOUT = 30
    #: How long the reachability probe may take before a reconnect attempt
    #: is abandoned. Without it, a firewalled host makes paramiko wait for
    #: the kernel's TCP connect timeout (minutes) inside a web request.
    PROBE_TIMEOUT = 5
    #: Timeout of the health ping. Kept short so a host that silently drops
    #: packets is noticed in seconds, not after the full API timeout.
    PING_TIMEOUT = 5

    def __init__(self, base_url='unix://var/run/docker.sock', deployment_id=None):
        """
        Initialize Docker client

        Args:
            base_url: Docker daemon URL
                     - Unix socket: 'unix://var/run/docker.sock' (default)
                     - TCP: 'tcp://192.168.1.100:2376'
                     - SSH: 'ssh://user@host:port' or 'ssh://user@host' (default port 22)
            deployment_id: Unique ID of this CTFd deployment. Stamped on every
                     container so multiple CTFd instances can safely share one
                     Docker host without touching each other's containers.

        The connection is lazy and self-healing: if the Docker host is down
        at startup, or the connection drops later, is_connected() reconnects
        on its own with exponential backoff (2 s doubling to 60 s), so the
        plugin recovers without restarting CTFd. Callers in between fail
        fast instead of waiting for timeouts.
        """
        self.base_url = base_url
        self.deployment_id = deployment_id
        self.client = None
        self.last_error = None
        self._backoff = Backoff(initial=2, maximum=60)
        self._reconnect_lock = threading.Lock()
        # Pull-status registry: image name -> {'status', 'detail', 'started_at'}
        # Guarded by _pull_lock because pulls run in background threads.
        self._pull_status = {}
        self._pull_lock = threading.Lock()
        with self._reconnect_lock:
            self._connect()

    def _probe(self):
        """
        Cheap reachability check before docker-py (and paramiko) get involved.
        Raises OSError when the daemon endpoint cannot be reached.
        """
        url = urlparse(self.base_url)
        if url.scheme in ('unix', 'npipe', ''):
            path = self.base_url.split('://', 1)[-1]
            if not path.startswith('/'):
                path = '/' + path
            if url.scheme == 'unix' and not os.path.exists(path):
                raise OSError(f"Docker socket {path} does not exist")
            return
        host, port = url.hostname, url.port
        if url.scheme == 'ssh':
            # The plugin connects through an alias written to ~/.ssh/config
            # (HostName/Port live there), exactly as docker-py resolves it.
            config_path = os.path.expanduser('~/.ssh/config')
            if os.path.exists(config_path):
                import paramiko
                conf = paramiko.SSHConfig()
                with open(config_path) as f:
                    conf.parse(f)
                host_config = conf.lookup(host)
                host = host_config.get('hostname', host)
                if port is None and host_config.get('port'):
                    port = int(host_config['port'])
            port = port or 22
        elif port is None:
            port = 2376 if url.scheme == 'https' else 2375
        sock = socket.create_connection((host, port), timeout=self.PROBE_TIMEOUT)
        sock.close()

    def _connect(self) -> bool:
        """
        (Re)create the Docker client. Never raises: on failure the client
        stays None, the error is kept in last_error and the next attempt is
        scheduled by the backoff. Callers hold _reconnect_lock.
        """
        old, self.client = self.client, None
        if old is not None:
            try:
                old.close()
            except Exception:
                pass

        try:
            self._probe()
            if self.base_url.startswith('ssh://'):
                logger.info(f"Attempting SSH connection to Docker: {self.base_url}")
            # docker-py handles ssh:// URLs itself (keys and host aliases come
            # from ~/.ssh), and unix:// / tcp:// directly.
            if self.base_url.startswith('ssh://'):
                client = docker.DockerClient(base_url=self.base_url, timeout=self.API_TIMEOUT,
                                             max_pool_size=SSH_MAX_SESSIONS)
                _share_ssh_pool(client)
            else:
                client = docker.DockerClient(base_url=self.base_url, timeout=self.API_TIMEOUT)
            self._ping(client)
            self.client = client
            self.last_error = None
            self._backoff.succeeded()
            logger.info(f"Connected to Docker daemon at {self.base_url}")
            return True
        except Exception as e:
            self.last_error = str(e) or e.__class__.__name__
            delay = self._backoff.failed()
            logger.warning(
                f"Cannot reach Docker at {self.base_url}: {self.last_error} "
                f"(next reconnect attempt in {delay:.0f}s)"
            )
            return False

    def reconnect(self, base_url: Optional[str] = None) -> bool:
        """Reconnect now, ignoring the backoff (admin saved new settings)."""
        with self._reconnect_lock:
            if base_url:
                self.base_url = base_url
            self._backoff.succeeded()
            return self._connect()

    def _try_reconnect(self) -> bool:
        """Reconnect if the backoff allows it and nobody else is already trying."""
        if not self._backoff.ready():
            return False
        if not self._reconnect_lock.acquire(blocking=False):
            return False
        try:
            if self.client is not None:
                return True  # another thread reconnected meanwhile
            return self._connect()
        finally:
            self._reconnect_lock.release()

    def _mark_lost(self, client, error):
        """Forget a client whose connection failed (only if it is still current)."""
        if self.client is client and client is not None:
            logger.warning(f"Docker connection to {self.base_url} lost: {error}")
            self.client = None
            self.last_error = str(error) or error.__class__.__name__
            try:
                client.close()
            except Exception:
                pass

    def _ping(self, client):
        """GET /_ping with a short timeout (client.ping() would use API_TIMEOUT)."""
        api = client.api
        try:
            response = api._get(api._url('/_ping'), timeout=self.PING_TIMEOUT)
        except AttributeError:  # private API changed: fall back to the public one
            return client.ping()
        return api._result(response) == 'OK'

    def is_connected(self) -> bool:
        """
        True when the Docker daemon answers. A failed ping drops the cached
        client (docker-py would otherwise keep reusing a dead SSH transport)
        and a reconnect is attempted right away, then with backoff.
        """
        client = self.client
        if client is not None:
            try:
                if self._ping(client):
                    return True
                raise ConnectionError('unexpected /_ping answer')
            except Exception as e:
                self._mark_lost(client, e)
        return self._try_reconnect()

    def _connected_client(self):
        """
        The live client, or None when Docker cannot be reached. Methods keep
        the returned object instead of reading self.client again, because a
        concurrent failure may reset self.client to None at any moment.
        """
        return self.client if self.is_connected() else None

    def unavailable_error(self) -> DockerUnavailable:
        """Player-facing error while the Docker host cannot be reached"""
        return DockerUnavailable(
            "The challenge server cannot be reached right now - "
            "please try again in a minute."
        )
    
    def create_container(
        self,
        image: str,
        internal_port: int = None,
        host_port: int = None,
        ports: Dict[str, int] = None,  # New: {'80': 30001, '22': 30002}
        command: str = None,
        environment: Dict[str, str] = None,
        memory_limit: str = "512m",
        cpu_limit: float = 0.5,
        pids_limit: int = 100,
        labels: Dict[str, str] = None,
        name: str = None,
        network: str = None,  # Network to connect for Traefik routing
        use_traefik: bool = False,  # Legacy: with internal_port/host_port, don't publish
        cap_add=None, cap_drop=None, security_opt=None,
        network_aliases: list = None,  # DNS aliases on the network (compose service names)
        read_only: bool = False,  # read-only root filesystem
        tmpfs: Dict[str, str] = None  # {'/tmp': 'size=16m', '/run': ''}
    ) -> Dict[str, Any]:
        """
        Create and start a container
        
        Args:
            image: Docker image name
            internal_port: Port inside container
            host_port: Port on host to expose (ignored if use_traefik=True)
            command: Command to run
            environment: Environment variables
            memory_limit: Memory limit (e.g., "512m", "1g")
            cpu_limit: CPU limit (0.5 = 50% of one core)
            pids_limit: Max number of processes
            labels: Labels for the container
            name: Container name (optional)
            network: Docker network to connect (for Traefik routing)
            use_traefik: Legacy single-port mode only: do not publish host_port
            cap_add: List of capabilities to add (e.g., ['NET_ADMIN'])
            cap_drop: List of capabilities to drop (e.g., ['ALL'])
            security_opt: List of security options (e.g., ['no-new-privileges'])
            read_only: Mount the container's root filesystem read-only
            tmpfs: tmpfs mounts {path: options} (writable paths in memory)
        
        Returns:
            {
                'container_id': str,
                'status': str,
                'port': int
            }
        """
        client = self._connected_client()
        if client is None:
            raise self.unavailable_error()

        try:
            # Fail fast if the image is not present on the Docker host.
            # docker-py's containers.run() would otherwise pull it inside the
            # web request, blocking a worker for minutes and freezing the platform.
            client.images.get(image)

            # ==========================================
            # SECURITY: CAPABILITIES WHITELIST FILTER
            # ==========================================
            # (see utils/caps.py for what is allowed and why)
            allowed_caps, dropped_caps = filter_caps(cap_add)
            for cap in dropped_caps:
                logger.warning(f"SECURITY ALERT: Dropped unauthorized Docker capability -> {cap}")
            safe_cap_add = allowed_caps or None
            # ==========================================

            # CPU quota calculation
            cpu_period = 100000  # Docker default
            cpu_quota = int(cpu_limit * cpu_period)
            
            # Labels for management
            container_labels = labels or {}
            container_labels.update({
                'ctfd.managed': 'true',
                'ctfd.plugin': 'containers'
            })
            if self.deployment_id:
                container_labels['ctfd.deployment'] = self.deployment_id
            
            # Published ports: {'80': 30001, '22': 30002} -> {'80/tcp': 30001, ...}.
            # In subdomain mode the caller leaves the Traefik-routed (http)
            # ports out of the map and still publishes ssh/tcp ones.
            ports_config = None
            if ports:
                ports_config = {f'{internal}/tcp': external for internal, external in ports.items()}
            elif ports is None and internal_port and host_port and not use_traefik:
                # Legacy single port mode
                ports_config = {f'{internal_port}/tcp': host_port}
            # else: internal-only container (compose helper service, or all
            # endpoints routed by Traefik) - no published ports

            # Network configuration
            network_arg = network if network else 'bridge'
            # If network is provided, network_mode should be None (or handled by network arg)
            # docker-py run() takes 'network' to connect to a specific network
            
            # Create container
            container = client.containers.run(
                image=image,
                name=name,
                command=command,
                detach=True,
                auto_remove=True,  # Auto remove when container stops/fails
                ports=ports_config,
                environment=environment or {},
                mem_limit=memory_limit,
                cpu_quota=cpu_quota,
                cpu_period=cpu_period,
                pids_limit=pids_limit,
                labels=container_labels,
                network=network_arg,
                # Security options
                cap_drop=cap_drop,  # Drop all capabilities
                cap_add=safe_cap_add,  # Add back minimal caps
                security_opt=security_opt,  # e.g., ['no-new-privileges']
                read_only=bool(read_only),
                tmpfs=tmpfs or None
            )
            
            # Register DNS aliases (compose service names) on the network.
            # containers.run() cannot set aliases directly, so re-attach.
            if network and network_aliases:
                try:
                    net = client.networks.get(network)
                    net.disconnect(container)
                    net.connect(container, aliases=network_aliases)
                except Exception as e:
                    logger.warning(f"Failed to set network aliases {network_aliases}: {e}")

            # No need to manually connect if network arg is used
            logger.info(f"Created container {container.id[:12]} from image {image}")

            return {
                'container_id': container.id,
                'status': container.status,
                'port': host_port
            }
            
        except docker.errors.ImageNotFound:
            logger.error(f"Docker image not found: {image}")
            raise Exception(
                f"Docker image '{image}' is not available on the Docker host. "
                f"Pull it first (docker pull {image})"
            )
        except docker.errors.APIError as e:
            logger.error(f"Docker API error: {e}")
            raise Exception(f"Failed to create container: {e}")
        except (requests.exceptions.ConnectionError, ConnectionError, EOFError, OSError) as e:
            # The connection died mid-call (host rebooted, SSH dropped)
            self._mark_lost(client, e)
            raise self.unavailable_error()
        except Exception as e:
            logger.error(f"Unexpected error creating container: {e}")
            raise
    
    def stop_container(self, container_id: str) -> bool:
        """
        Stop and remove a container
        
        Args:
            container_id: Container ID
        
        Returns:
            True if successful, False otherwise
        """
        client = self._connected_client()
        if client is None:
            logger.warning("Docker not connected, cannot stop container")
            return False

        try:
            container = client.containers.get(container_id)
        except docker.errors.NotFound:
            logger.info(f"Container {container_id[:12]} not found (already removed)")
            return True
        except Exception as e:
            logger.error(f"Error looking up container {container_id[:12]}: {e}")
            return False

        try:
            container.stop(timeout=3)
        except docker.errors.NotFound:
            return True
        except docker.errors.APIError as e:
            # Containers run with auto_remove=True are removed by the daemon as
            # soon as they stop, so 404/409 here means the stop already happened.
            if e.status_code in (404, 409):
                logger.info(f"Container {container_id[:12]} already stopped/being removed")
                return True
            logger.error(f"Error stopping container {container_id[:12]}: {e}")
            return False
        except Exception as e:
            logger.error(f"Error stopping container {container_id[:12]}: {e}")
            return False

        # auto_remove handles removal; explicit remove is a fallback and racing
        # with the daemon's own removal is expected.
        try:
            container.remove(force=True)
        except (docker.errors.NotFound, docker.errors.APIError):
            pass
        except Exception as e:
            logger.warning(f"Error removing container {container_id[:12]}: {e}")

        logger.info(f"Stopped and removed container {container_id[:12]}")
        return True

    def verify_container_startup(self, container_id: str, wait_seconds: float = 5.0, interval: float = 0.5):
        """
        Verify a freshly started container stays up for a short window.

        Catches images/commands that exit immediately (bad entrypoint, missing
        binary, crash on start) BEFORE the user is shown connection info.

        Args:
            container_id: Container ID
            wait_seconds: Observation window
            interval: Poll interval

        Returns:
            (ok: bool, detail: str) - detail contains the last log lines when
            the container died and they could still be read
        """
        client = self._connected_client()
        if client is None:
            return True, 'docker unreachable - verification skipped'

        import time
        deadline = time.time() + wait_seconds

        while True:
            try:
                container = client.containers.get(container_id)
            except docker.errors.NotFound:
                # auto_remove already deleted it - it exited right after start
                return False, 'container exited immediately and was auto-removed (check image entrypoint/command)'
            except Exception as e:
                logger.warning(f"Startup verification skipped for {container_id[:12]}: {e}")
                return True, f'verification skipped: {e}'

            # 'removing' means it already exited and auto_remove is deleting it
            if container.status in ('exited', 'dead', 'removing'):
                logs = ''
                try:
                    logs = container.logs(tail=20).decode('utf-8', errors='ignore').strip()
                except Exception:
                    pass
                detail = f"container status '{container.status}'"
                if logs:
                    detail += f", last logs: {logs}"
                return False, detail

            if time.time() >= deadline:
                return True, container.status

            time.sleep(interval)

    def verify_containers_startup(self, container_ids: list, wait_seconds: float = 5.0, interval: float = 0.5):
        """
        Verify a group of freshly started containers (compose instance) all
        stay up for a short window. Polls the whole group each interval.

        Returns:
            (ok: bool, detail: str)
        """
        client = self._connected_client()
        if client is None:
            return True, 'docker unreachable - verification skipped'

        import time
        deadline = time.time() + wait_seconds

        while True:
            for cid in container_ids:
                try:
                    container = client.containers.get(cid)
                except docker.errors.NotFound:
                    return False, f'container {cid[:12]} exited immediately and was auto-removed'
                except Exception as e:
                    logger.warning(f"Group startup verification skipped: {e}")
                    return True, f'verification skipped: {e}'

                if container.status in ('exited', 'dead', 'removing'):
                    logs = ''
                    try:
                        logs = container.logs(tail=20).decode('utf-8', errors='ignore').strip()
                    except Exception:
                        pass
                    detail = f"container {cid[:12]} status '{container.status}'"
                    if logs:
                        detail += f", last logs: {logs}"
                    return False, detail

            if time.time() >= deadline:
                return True, 'running'

            time.sleep(interval)

    def list_managed_networks(self):
        """
        Per-instance networks created by this plugin (label-filtered), or
        None when they could not be listed (callers skip their work then).
        """
        client = self._connected_client()
        if client is None:
            return None
        try:
            networks = client.networks.list(filters={'label': 'ctfd.managed=true'})
        except Exception as e:
            logger.warning(f"Listing networks failed: {e}")
            return None
        return [
            n for n in networks
            if (n.attrs.get('Labels') or {}).get('ctfd.instance_uuid')
            and (not self.deployment_id
                 or (n.attrs.get('Labels') or {}).get('ctfd.deployment') in (None, '', self.deployment_id))
        ]

    def container_exists(self, container_id: str) -> Optional[bool]:
        """
        Check if a container still exists on the Docker host

        Returns:
            True if it exists, False if it is gone,
            None if Docker is unreachable (unknown - do not act on it)
        """
        client = self._connected_client()
        if client is None:
            return None

        try:
            client.containers.get(container_id)
            return True
        except docker.errors.NotFound:
            return False
        except Exception as e:
            logger.error(f"Error checking container {container_id[:12]}: {e}")
            return None
    
    def get_container_status(self, container_id: str) -> Optional[str]:
        """
        Get container status
        
        Returns:
            Status string ('running', 'exited', etc.) or None if not found
        """
        client = self._connected_client()
        if client is None:
            return None
        
        try:
            container = client.containers.get(container_id)
            return container.status
        except docker.errors.NotFound:
            return None
        except Exception as e:
            logger.error(f"Error getting container status: {e}")
            return None
    
    def is_container_running(self, container_id: str) -> bool:
        """Check if container is running"""
        status = self.get_container_status(container_id)
        return status == 'running'
    
    def list_managed_containers(self):
        """
        All containers of this deployment managed by this plugin.

        Returns:
            List of (sparse) container models, or None when the listing
            failed or Docker is unreachable. None never means "no
            containers": callers must skip what they wanted to do with the
            list. Read labels with utils.reconcile.container_labels().

        One API call: the summaries already carry id, state and labels.
        docker-py would otherwise inspect every container in turn, and a
        container removed in between (a player's stop, an expiry) made the
        whole call fail with NotFound. ignore_removed keeps that harmless
        should inspecting ever be turned back on.
        """
        client = self._connected_client()
        if client is None:
            return None

        try:
            containers = client.containers.list(
                all=True,
                filters={'label': 'ctfd.managed=true'},
                sparse=True,
                ignore_removed=True,
            )
        except (requests.exceptions.ConnectionError, ConnectionError, EOFError, OSError) as e:
            self._mark_lost(client, e)
            logger.warning(f"Listing containers failed: {e}")
            return None
        except Exception as e:
            logger.warning(f"Listing containers failed: {e}")
            return None
        # Only containers belonging to THIS deployment. Containers without
        # the label are legacy ones created before the label existed -
        # treat them as ours (pre-label behavior assumed a single deployment).
        return owned_containers(containers, self.deployment_id)
    
    def list_images(self):
        """
        Tags of the images on the Docker host, sorted.

        One API call: docker-py's images.list() inspects every image
        separately, which is slow over SSH and fails when another workload
        removes an image in between.
        """
        client = self._connected_client()
        if client is None:
            raise self.unavailable_error()

        try:
            summaries = client.api.images()
        except Exception as e:
            logger.error(f"Failed to list images: {e}")
            raise Exception(f"Failed to list Docker images: {e}")
        tags = set()
        for summary in summaries or []:
            for tag in summary.get('RepoTags') or []:
                if tag and tag != '<none>:<none>':
                    tags.add(tag)
        return sorted(tags)

    def pull_image_async(self, image: str) -> dict:
        """
        Pull a Docker image in a background thread (non-blocking).

        Pulling inside a web request would block a gunicorn worker for
        minutes, so the pull runs in a daemon thread and its progress is
        tracked in self._pull_status (poll it via get_pull_status()).

        Args:
            image: Image name, e.g. 'nginx:latest' or 'nginx'

        Returns:
            The status entry for this image:
            {'status': 'pulling'|'done'|'error', 'detail': str, 'started_at': str}
        """
        client = self._connected_client()
        if client is None:
            raise Exception("Docker is not connected")

        with self._pull_lock:
            existing = self._pull_status.get(image)
            if existing and existing['status'] == 'pulling':
                # A pull for this image is already in progress - don't start another
                return dict(existing)

            entry = {
                'status': 'pulling',
                'detail': '',
                'started_at': datetime.utcnow().isoformat()
            }
            self._pull_status[image] = entry

        def _do_pull():
            try:
                # If the image reference has no tag (no ':' after the last '/'),
                # pull 'latest' explicitly - otherwise docker pulls ALL tags.
                if ':' in image.rsplit('/', 1)[-1]:
                    pulled = client.images.pull(image)
                else:
                    pulled = client.images.pull(image, tag='latest')
                with self._pull_lock:
                    self._pull_status[image] = {
                        'status': 'done',
                        'detail': getattr(pulled, 'id', str(pulled)),
                        'started_at': entry['started_at']
                    }
                logger.info(f"Pulled image {image}")
            except Exception as e:
                with self._pull_lock:
                    self._pull_status[image] = {
                        'status': 'error',
                        'detail': str(e),
                        'started_at': entry['started_at']
                    }
                logger.error(f"Failed to pull image {image}: {e}")

        thread = threading.Thread(target=_do_pull, daemon=True, name=f'image-pull-{image}')
        thread.start()

        return dict(entry)

    def get_pull_status(self, image: str) -> Optional[dict]:
        """
        Get the pull status for an image

        Returns:
            A copy of the status entry, or None if no pull was started
        """
        with self._pull_lock:
            entry = self._pull_status.get(image)
            return dict(entry) if entry else None


    def get_container_logs(self, container_id: str, tail: int = 100) -> Optional[str]:
        """
        Get container logs
        
        Args:
            container_id: Container ID
            tail: Number of lines to return
        
        Returns:
            Logs as string or None
        """
        client = self._connected_client()
        if client is None:
            return None
        
        try:
            container = client.containers.get(container_id)
            logs = container.logs(tail=tail).decode('utf-8', errors='ignore')
            return logs
        except Exception as e:
            logger.error(f"Error getting container logs: {e}")
            return None
    
    def cleanup_expired_containers(self, instance_uuids: list):
        """
        Cleanup containers không còn trong database
        
        Args:
            instance_uuids: List of valid instance UUIDs from database
        """
        client = self._connected_client()
        if client is None:
            return
        
        try:
            containers = self.list_managed_containers()
            if containers is None:
                logger.warning("Orphan cleanup skipped: listing the containers failed")
                return
            for container in containers:
                instance_uuid = container_labels(container).get('ctfd.instance_uuid')
                if instance_uuid and instance_uuid not in instance_uuids:
                    logger.info(f"Cleaning up orphaned container {container.id[:12]}")
                    try:
                        container.stop(timeout=5)
                        container.remove()
                    except:
                        pass
        except Exception as e:
            logger.error(f"Error during cleanup: {e}")

    def create_network(self, name: str, internal: bool = False, driver: str = 'bridge',
                       options: Dict[str, str] = None, labels: Dict[str, str] = None) -> bool:
        """
        Create a Docker network

        Args:
            name: Network name
            internal: If True, restrict external access
            driver: Network driver (default: bridge)
            options: Driver options (e.g. {'com.docker.network.bridge.enable_icc': 'false'})
            labels: Extra labels (merged over the management labels)

        Returns:
            True if created or already exists, False on error
        """
        client = self._connected_client()
        if client is None:
            return False

        try:
            # Check if exists
            try:
                client.networks.get(name)
                return True
            except docker.errors.NotFound:
                pass

            network_labels = {'ctfd.managed': 'true'}
            if self.deployment_id:
                network_labels['ctfd.deployment'] = self.deployment_id
            if labels:
                network_labels.update(labels)

            client.networks.create(
                name=name,
                driver=driver,
                internal=internal,
                options=options,
                check_duplicate=True,
                labels=network_labels
            )
            logger.info(f"Created network {name}")
            return True
        except Exception as e:
            logger.error(f"Failed to create network {name}: {e}")
            return False

    def remove_network(self, name: str) -> bool:
        """
        Remove a Docker network
        
        Args:
            name: Network name
        
        Returns:
            True if removed or not found, False on error
        """
        client = self._connected_client()
        if client is None:
            return False
            
        try:
            network = client.networks.get(name)
            network.remove()
            logger.info(f"Removed network {name}")
            return True
        except docker.errors.NotFound:
            return True
        except Exception as e:
            # Often fails if network is in use, which is expected during race conditions
            logger.warning(f"Failed to remove network {name} (might be in use): {e}")
            return False
