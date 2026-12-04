"""
Container Service - Business logic for container lifecycle
"""
import logging
import time
import uuid as uuid_module
from contextlib import contextmanager
from datetime import datetime, timedelta
from flask import request
from CTFd.models import db
from CTFd.utils import get_config
from ..models.instance import ContainerInstance
from ..models.challenge import ContainerChallenge
from ..models.audit import ContainerAuditLog
from .docker_service import DockerService
from .flag_service import FlagService
from .port_manager import PortManager
from ..utils.errors import (
    AlreadySolved, ChallengeUnavailable, ContainerLimitReached,
    DockerUnavailable, ProvisioningBusy, RenewalLimitReached, StartInProgress,
)
from ..utils.access import may_start
from ..utils.caps import split_caps
from ..utils.lifetime import renewals_left
from ..utils.limits import limit_message, parse_limit
from ..utils.naming import container_base_name
from ..utils.ports import endpoint_view, label_slug, ports_map_key

logger = logging.getLogger(__name__)


class NonRetryableProvisionError(Exception):
    """
    Provisioning failure that will not succeed on retry
    (e.g. the container exits immediately after start).
    """


class ContainerService:
    """
    Service to manage container lifecycle
    """
    
    def __init__(self, docker_service: DockerService, flag_service: FlagService, port_manager: PortManager, notification_service=None):
        self.docker = docker_service
        self.flag_service = flag_service
        self.port_manager = port_manager
        self.notification_service = notification_service
        self._cleanup_running = False  # Prevent overlapping cleanup jobs
        # Global provisioning throttle: bounds how many containers this worker
        # provisions at once, so a stampede of "Fetch Instance" clicks at CTF
        # start cannot overwhelm the Docker host.
        import threading
        self._provision_lock = threading.Lock()
        self._provisions_in_flight = 0

    def _acquire_provision_slot(self) -> bool:
        from ..models.config import ContainerConfig
        try:
            limit = int(ContainerConfig.get('max_concurrent_provisions', 4))
        except (TypeError, ValueError):
            limit = 4
        with self._provision_lock:
            if self._provisions_in_flight >= limit:
                return False
            self._provisions_in_flight += 1
            return True

    def _release_provision_slot(self):
        with self._provision_lock:
            if self._provisions_in_flight > 0:
                self._provisions_in_flight -= 1
    
    def check_can_start(self, challenge, account_id: int):
        """
        Raise when the account may not start an instance of this challenge:
        a solved challenge cannot be started again unless the global setting
        allow_start_after_solve is on (replay for learning events).
        """
        from CTFd.models import Solves
        from ..models.config import ContainerConfig
        already_solved = Solves.query.filter_by(
            challenge_id=challenge.id,
            account_id=account_id
        ).first() is not None
        if not may_start(already_solved, ContainerConfig.get('allow_start_after_solve', 'false')):
            raise AlreadySolved("Challenge already solved - cannot create new instance")

    def get_active_instance(self, challenge_id: int, account_id: int):
        """The account's live (running/provisioning, not expired) instance of a challenge"""
        return ContainerInstance.query.filter_by(
            challenge_id=challenge_id,
            account_id=account_id
        ).filter(
            ContainerInstance.status.in_(['running', 'provisioning']),
            ContainerInstance.expires_at > datetime.utcnow()
        ).order_by(ContainerInstance.created_at.desc()).first()

    def check_concurrent_limit(self, account_id: int):
        """Raise ContainerLimitReached when the account runs its maximum of instances"""
        from ..models.config import ContainerConfig
        max_containers = parse_limit(ContainerConfig.get('container_max_concurrent_count', 3))

        active = ContainerInstance.query.filter_by(
            account_id=account_id
        ).filter(
            ContainerInstance.status.in_(['running', 'provisioning']),
            ContainerInstance.expires_at > datetime.utcnow()
        ).order_by(ContainerInstance.created_at.desc()).all()

        names = []
        for inst in active:
            if inst.challenge and getattr(inst.challenge, 'name', None):
                names.append(inst.challenge.name)
            else:
                names.append(f'Challenge #{inst.challenge_id}')

        message = limit_message(names, max_containers)
        if message:
            raise ContainerLimitReached(message)

    @contextmanager
    def _account_start_lock(self, account_id: int, ttl: int = 120, wait: float = 15.0):
        """
        Serialize instance starts per account (Redis SET NX), so two parallel
        requests cannot both pass the concurrent-limit check. Without Redis the
        lock is skipped (single-worker deployments).
        """
        redis = self.port_manager.get_redis_client() if self.port_manager else None
        if redis is None:
            yield
            return

        key = f"containers:start_lock:{account_id}"
        token = uuid_module.uuid4().hex
        deadline = time.time() + wait
        while True:
            try:
                acquired = redis.set(key, token, nx=True, ex=ttl)
            except Exception as e:
                logger.warning(f"Start lock unavailable ({e}), continuing without it")
                yield
                return
            if acquired:
                break
            if time.time() >= deadline:
                raise StartInProgress(
                    "Another container is being started for your account - "
                    "please try again in a few seconds"
                )
            time.sleep(0.25)

        try:
            yield
        finally:
            try:
                current = redis.get(key)
                if current in (token, token.encode()):
                    redis.delete(key)
            except Exception:
                pass

    def create_instance(self, challenge_id: int, account_id: int, user_id: int,
                        enforce_limit: bool = True) -> ContainerInstance:
        """
        Create new container instance
        
        Args:
            challenge_id: Challenge ID
            account_id: Team ID (team mode) or User ID (user mode)
            user_id: Actual user ID creating container
            enforce_limit: apply the per-account concurrent-instance limit
                (every player path does; the admin dry run does not)
        
        Returns:
            ContainerInstance object
        
        Raises:
            ContainerError subclasses for expected refusals, Exception otherwise
        """
        # 1. Validate challenge exists
        challenge = ContainerChallenge.query.get(challenge_id)
        if not challenge:
            raise ChallengeUnavailable("Challenge not found")
        
        # 2. Check if already solved (prevent creating instance after solve)
        self.check_can_start(challenge, account_id)

        # Fail fast (and clearly) while the Docker host is unreachable,
        # before any instance/flag rows are created. This also triggers the
        # lazy reconnect once the backoff allows it.
        if not self.docker.is_connected():
            raise self.docker.unavailable_error()

        with self._account_start_lock(account_id):
            # 3. Already has a live instance of this challenge -> reuse it
            existing = self.get_active_instance(challenge_id, account_id)
            if existing:
                logger.info(f"Account {account_id} already has an active instance for challenge {challenge_id}")
                return existing

            # 4. Per-account concurrent limit, checked under the account lock
            if enforce_limit:
                self.check_concurrent_limit(account_id)

            # Global provisioning throttle (checked before creating any DB records)
            if not self._acquire_provision_slot():
                raise ProvisioningBusy(
                    "The platform is starting many containers right now - "
                    "please try again in a few seconds"
                )
            try:
                return self._create_instance_inner(challenge_id, account_id, user_id, challenge)
            finally:
                self._release_provision_slot()

    def _create_instance_inner(self, challenge_id: int, account_id: int, user_id: int, challenge) -> ContainerInstance:
        """Body of create_instance, executed while holding a provision slot"""
        
        # Stop any expired instance still marked running
        expired = ContainerInstance.query.filter_by(
            challenge_id=challenge_id,
            account_id=account_id,
            status='running'
        ).filter(ContainerInstance.expires_at <= datetime.utcnow()).all()
        for old in expired:
            logger.info(f"Stopping expired instance {old.uuid}")
            self.stop_instance(old, user_id, reason='expired')
        
        # 5. Create instance record (status=pending)
        # Expiry: the challenge's own timeout when set, else the global one.
        # The Redis key, the Docker label and the 1-minute sweep all follow
        # this expires_at.
        timeout_minutes = challenge.get_timeout_minutes()
        expires_at = datetime.utcnow() + timedelta(minutes=timeout_minutes)
        
        # Generate flag
        flag_plaintext = self.flag_service.generate_unique_flag(challenge, account_id=account_id)
        flag_encrypted = self.flag_service.encrypt_flag(flag_plaintext)
        flag_hash = self.flag_service.hash_flag(flag_plaintext)
        
        instance = ContainerInstance(
            challenge_id=challenge_id,
            account_id=account_id,
            flag_encrypted=flag_encrypted,
            flag_hash=flag_hash,
            status='pending',
            expires_at=expires_at
        )
        
        db.session.add(instance)
        db.session.flush()  # Get instance ID
        
        # 6. Create flag record (only for random flag mode - anti-cheat tracking)
        if challenge.flag_mode == 'random':
            self.flag_service.create_flag_record(instance, challenge, account_id, flag_plaintext)
        
        # 7. Audit log (committed with the instance just below)
        self._create_audit_log(
            'instance_created',
            commit=False,
            instance_id=instance.id,
            challenge_id=challenge_id,
            account_id=account_id,
            user_id=user_id,
            details={'expires_at': expires_at.isoformat(), 'timeout_minutes': timeout_minutes,
                     'max_renewals': challenge.get_max_renewals()}
        )
        
        db.session.commit()
        
        # 8. Provision container (async)
        try:
            self._provision_container(instance, challenge, flag_plaintext)
        except Exception as e:
            logger.error(f"Failed to provision container: {e}")
            instance.status = 'error'
            instance.extra_data = {'error': str(e)}
            db.session.commit()
            raise
        
        return instance
    
    def _provision_container(self, instance: ContainerInstance, challenge: ContainerChallenge, flag: str):
        """
        Provision Docker container
        
        Args:
            instance: ContainerInstance object
            challenge: ContainerChallenge object
            flag: Plain text flag
        """
        import uuid as uuid_module
        
        # Update status
        instance.status = 'provisioning'
        db.session.commit()
        
        try:
            # Multi-container (compose) challenges take a dedicated path
            if challenge.is_compose():
                self._provision_compose(instance, challenge, flag)
                return

            # Get config
            from ..models.config import ContainerConfig

            # Check if subdomain routing is enabled
            subdomain_enabled = ContainerConfig.get('subdomain_enabled', 'false').lower() == 'true'
            subdomain_base_domain = ContainerConfig.get('subdomain_base_domain', '')
            subdomain_network = ContainerConfig.get('subdomain_network', 'ctfd-challenges')
            
            # Labelled endpoints, in admin order
            endpoints = challenge.get_endpoints()
            ssh_username = challenge.get_ssh_username()

            # Subdomain routing applies to http endpoints only; ssh/tcp/https
            # endpoints keep a published host port (host:port) either way.
            routed = []
            if subdomain_enabled and subdomain_base_domain:
                routed = [e for e in endpoints if e['protocol'] == 'http']
            use_subdomain = bool(routed)
            published = [e for e in endpoints if e not in routed]
            
            # Retry loop for race conditions (max 5 retries)
            max_retries = 5
            import time
            
            for attempt in range(max_retries):
                allocated = []
                try:
                    # 1. Allocate host ports for the published endpoints
                    if published:
                        allocated = self.port_manager.allocate_ports(len(published))
                    ports_map = {ports_map_key(e): ext for e, ext in zip(published, allocated)}
                    # First published port: legacy "port" field for older clients
                    host_port = allocated[0] if allocated else None

                    # 2. Get connection host
                    connection_host = ContainerConfig.get('connection_host', 'localhost')

                    # 3. Determine Network
                    # HYBRID STRATEGY:
                    # - Subdomain: shared network (ICC on) so Traefik can route
                    # - Port mode: shared 'ctfd-isolated' (ICC=False) for strict isolation
                    target_network = subdomain_network if use_subdomain else 'ctfd-isolated'
                    
                    if use_subdomain:
                        # Traefik joins this network (docker-compose.*.yml);
                        # create it if the admin has not, so the first
                        # subdomain instance does not fail on a missing network
                        self.docker.create_network(name=subdomain_network, driver='bridge')
                    else:
                        # Ensure isolated network exists with ICC=False
                        self.docker.create_network(
                            name='ctfd-isolated',
                            internal=False, # Must be false to allow internet access
                            driver='bridge',
                            options={'com.docker.network.bridge.enable_icc': 'false'}
                        )
                    
                    # 3. Subdomains: the first http endpoint gets c-<hex>, the
                    # others c-<hex>-<label> (one DNS level, as Cloudflare's
                    # free certificates require)
                    subdomain = None
                    full_hostname = None
                    routed_hosts = {}
                    if use_subdomain:
                        subdomain = f"c-{uuid_module.uuid4().hex[:16]}"
                        for i, e in enumerate(routed):
                            name = subdomain if i == 0 else f"{subdomain}-{label_slug(e['label'])}"
                            routed_hosts[e['label']] = f"{name}.{subdomain_base_domain}"
                        full_hostname = routed_hosts[routed[0]['label']]
                        logger.info(f"Generated subdomain: {full_hostname}")
                    
                    # 4. Create Docker container
                    # Generate container name: challengename_accountid
                    safe_name = container_base_name(challenge.name)
                    # Include the instance UUID so retries / leftover containers
                    # never collide on the container name (409 name conflict)
                    container_name = f"{safe_name}_{instance.account_id}_{instance.uuid[:8]}"
                    
                    # Replace {FLAG} placeholder in command if present
                    command = challenge.command if challenge.command else None
                    if command and '{FLAG}' in command:
                        command = command.replace('{FLAG}', flag)
                    
                    # Base labels
                    labels = {
                        'ctfd.instance_uuid': instance.uuid,
                        'ctfd.challenge_id': str(challenge.id),
                        'ctfd.account_id': str(instance.account_id),
                        'ctfd.expires_at': str(instance.expires_at.timestamp())
                    }
                    
                    # Traefik router + service per routed (http) endpoint
                    if use_subdomain:
                        labels.update({
                            'traefik.enable': 'true',
                            'traefik.docker.network': subdomain_network,
                        })
                        for e in routed:
                            router_name = f"ctfd-{instance.uuid[:8]}-{label_slug(e['label'])}"
                            service_name = f"{router_name}-service"
                            labels.update({
                                f'traefik.http.routers.{router_name}.rule': f"Host(`{routed_hosts[e['label']]}`)",
                                f'traefik.http.routers.{router_name}.entrypoints': 'web',
                                f'traefik.http.routers.{router_name}.service': service_name,
                                f'traefik.http.services.{service_name}.loadbalancer.server.port': str(e['port']),
                            })

                    # Validated when saved; filtered again in create_container
                    cap_list = split_caps(challenge.capabilities)

                    security_options = []
                    if getattr(challenge, 'no_new_privileges', True):
                        security_options.append('no-new-privileges:true')

                    # Read-only root filesystem + tmpfs (validated when saved;
                    # a bad stored value fails here without retrying)
                    read_only, tmpfs = self._rootfs_options(challenge)

                    result = self.docker.create_container(
                        image=challenge.image,
                        ports=ports_map,
                        command=command,
                        environment={'FLAG': flag},
                        memory_limit=challenge.get_memory_limit(),
                        cpu_limit=challenge.get_cpu_limit(),
                        pids_limit=challenge.pids_limit,
                        name=container_name,
                        labels=labels,
                        network=target_network,
                        
                        cap_add=cap_list if cap_list else None,
                        cap_drop=['ALL'] if getattr(challenge, 'drop_all_caps', True) else None,
                        security_opt=security_options if security_options else None,
                        read_only=read_only,
                        tmpfs=tmpfs
                    )
                    
                    # Verify the container actually stays up before exposing
                    # connection info to the user. A container that dies right
                    # away (bad command/entrypoint) fails here with its logs.
                    ok, detail = self.docker.verify_container_startup(result['container_id'])
                    if not ok:
                        raise NonRetryableProvisionError(
                            f"Container failed to start: {detail}"
                        )

                    # 5. Update instance: endpoints are built once, here, in
                    # admin order (a list: JSON objects lose key order)
                    instance.container_id = result['container_id']
                    instance.connection_port = host_port
                    instance.connection_ports = ports_map
                    endpoint_views = []
                    for e in endpoints:
                        if e in routed:
                            endpoint_views.append(endpoint_view(
                                e, connection_host, None, subdomain_host=routed_hosts[e['label']]))
                        else:
                            endpoint_views.append(endpoint_view(
                                e, connection_host, ports_map[ports_map_key(e)], ssh_username))

                    instance.connection_host = connection_host if published else full_hostname
                    instance.connection_info = {
                        'type': challenge.container_connection_type,
                        'info': challenge.container_connection_info,
                        'endpoints': endpoint_views,
                    }
                    if use_subdomain:
                        # Older clients read the routed URLs from here
                        instance.connection_info.update({
                            'type': 'url_list',
                            'subdomain': subdomain,
                            'urls': [{'port': e['port'], 'url': f"https://{routed_hosts[e['label']]}"}
                                     for e in routed],
                        })
                    
                    instance.status = 'running'
                    instance.started_at = datetime.utcnow()
                    
                    db.session.commit()
                    
                    # 6. Schedule expiration in Redis (for accurate killing)
                    try:
                        from .. import redis_expiration_service
                        if redis_expiration_service:
                            expires_in_seconds = int((instance.expires_at - datetime.utcnow()).total_seconds())
                            redis_expiration_service.schedule_expiration(
                                instance.uuid,
                                expires_in_seconds
                            )
                    except Exception as e:
                        logger.warning(f"Failed to schedule Redis expiration: {e}")
                    
                    logger.info(f"Provisioned container {result['container_id'][:12]} for instance {instance.uuid}")
                    if use_subdomain:
                        logger.info(f"Subdomain routing: https://{subdomain}.{subdomain_base_domain}")
                    
                    # Audit log
                    self._create_audit_log(
                        'instance_started',
                        instance_id=instance.id,
                        challenge_id=challenge.id,
                        account_id=instance.account_id,
                        details={
                            'container_id': result['container_id'],
                            'port': host_port,
                            'ports': ports_map,
                            'subdomain': subdomain if use_subdomain else None
                        }
                    )
                    
                    # The instance row now holds the ports: drop the locks
                    self.port_manager.release_ports(allocated)

                    # Success: break loop
                    break
                    
                except (NonRetryableProvisionError, DockerUnavailable):
                    # Retrying cannot help (the container itself is broken, or
                    # the Docker host is gone) - propagate to the outer handler.
                    self.port_manager.release_ports(allocated)
                    raise
                except Exception as e:
                    # Free this attempt's ports (a retry draws new ones)
                    self.port_manager.release_ports(allocated)
                    logger.warning(f"Attempt {attempt+1}/{max_retries} failed: {e}")
                    # If this was the last attempt, re-raise the exception
                    if attempt == max_retries - 1:
                        logger.error(f"Error provisioning container after {max_retries} attempts: {e}")
                        instance.status = 'error'
                        instance.extra_data = {'error': str(e)}
                        db.session.commit()
                        raise
                    
                    # Wait before retrying (exponential backoff not really needed here, just jitter)
                    import random
                    time.sleep(0.1 + random.random() * 0.2)

            
        except Exception as e:
            logger.error(f"Error provisioning container: {e}")
            
            # Send notification (an unreachable Docker host is reported by the
            # rate-limited infrastructure alert instead, not once per click)
            if self.notification_service and not isinstance(e, DockerUnavailable):
                 self.notification_service.notify_error("Container Provisioning", str(e))

            instance.status = 'error'
            instance.extra_data = {'error': str(e)}
            db.session.commit()
            raise
    
    def _provision_compose(self, instance: ContainerInstance, challenge: ContainerChallenge, flag: str):
        """
        Provision a multi-container (compose) instance:
        - dedicated bridge network per instance (services reach each other by name)
        - services started in dependency order
        - published ports allocated from the port manager
        - FLAG env + {FLAG} substitution in every service
        """
        from ..models.config import ContainerConfig
        from ..utils.compose import compose_endpoints, get_entry_service, parse_compose

        services = parse_compose(challenge.compose_yaml)
        entry = get_entry_service(services)
        endpoints = compose_endpoints(services, challenge.container_connection_type)
        # Read-only root filesystem and tmpfs apply to every service (checked
        # before anything is created on the Docker host)
        read_only, tmpfs = self._rootfs_options(challenge)

        network_name = f"ctfd-inst-{instance.uuid[:8]}"
        if not self.docker.create_network(
            name=network_name,
            driver='bridge',
            labels={'ctfd.instance_uuid': instance.uuid}
        ):
            raise Exception(f"Failed to create instance network {network_name}")

        # Allocate host ports for every endpoint (labelled or not), in the
        # order of the compose file. connection_ports keys are 'service:port'
        # (two services may both use 80).
        allocated = self.port_manager.allocate_ports(len(endpoints))
        ports_map = {}
        per_service_ports = {}
        for endpoint, host_port in zip(endpoints, allocated):
            ports_map[ports_map_key(endpoint)] = host_port
            per_service_ports.setdefault(endpoint['service'], {})[str(endpoint['port'])] = host_port

        safe_name = container_base_name(challenge.name)

        security_options = []
        if getattr(challenge, 'no_new_privileges', True):
            security_options.append('no-new-privileges:true')

        container_ids = []
        entry_container_id = None
        try:
            for svc in services:
                env = {k: v.replace('{FLAG}', flag) for k, v in svc['environment'].items()}
                env['FLAG'] = flag

                command = svc['command']
                if isinstance(command, str) and '{FLAG}' in command:
                    command = command.replace('{FLAG}', flag)

                labels = {
                    'ctfd.instance_uuid': instance.uuid,
                    'ctfd.challenge_id': str(challenge.id),
                    'ctfd.account_id': str(instance.account_id),
                    'ctfd.expires_at': str(instance.expires_at.timestamp()),
                    'ctfd.service': svc['name'],
                }

                result = self.docker.create_container(
                    image=svc['image'],
                    ports=per_service_ports.get(svc['name']),
                    command=command,
                    environment=env,
                    memory_limit=challenge.get_memory_limit(),
                    cpu_limit=challenge.get_cpu_limit(),
                    pids_limit=challenge.pids_limit,
                    name=f"{safe_name}_{instance.account_id}_{instance.uuid[:8]}_{svc['name']}",
                    labels=labels,
                    network=network_name,
                    network_aliases=[svc['name']],
                    cap_add=svc['cap_add'] or None,
                    cap_drop=['ALL'] if getattr(challenge, 'drop_all_caps', True) else None,
                    security_opt=security_options if security_options else None,
                    read_only=read_only,
                    tmpfs=tmpfs
                )
                container_ids.append(result['container_id'])
                if svc['name'] == entry['name']:
                    entry_container_id = result['container_id']

            ok, detail = self.docker.verify_containers_startup(container_ids)
            if not ok:
                raise NonRetryableProvisionError(f"Compose service failed to start: {detail}")

        except Exception:
            # Roll back the partial deployment: containers + network + ports
            for cid in container_ids:
                try:
                    self.docker.stop_container(cid)
                except Exception:
                    pass
            self.docker.remove_network(network_name)
            self.port_manager.release_ports(allocated)
            raise

        # Success: update instance
        instance.container_id = entry_container_id
        instance.container_ids = container_ids
        connection_host = ContainerConfig.get('connection_host', 'localhost')
        ssh_username = challenge.get_ssh_username()
        instance.connection_host = connection_host
        instance.connection_port = ports_map[f"{entry['name']}:{entry['ports'][0]}"]
        instance.connection_ports = ports_map
        instance.connection_info = {
            'type': challenge.container_connection_type,
            'info': challenge.container_connection_info,
            'endpoints': [endpoint_view(e, connection_host, ports_map[ports_map_key(e)], ssh_username)
                          for e in endpoints],
        }
        instance.status = 'running'
        instance.started_at = datetime.utcnow()
        db.session.commit()
        self.port_manager.release_ports(allocated)

        # Schedule expiration in Redis (for accurate killing)
        try:
            from .. import redis_expiration_service
            if redis_expiration_service:
                expires_in_seconds = int((instance.expires_at - datetime.utcnow()).total_seconds())
                redis_expiration_service.schedule_expiration(instance.uuid, expires_in_seconds)
        except Exception as e:
            logger.warning(f"Failed to schedule Redis expiration: {e}")

        logger.info(
            f"Provisioned compose instance {instance.uuid} "
            f"({len(container_ids)} services on {network_name})"
        )

        self._create_audit_log(
            'instance_started',
            instance_id=instance.id,
            challenge_id=challenge.id,
            account_id=instance.account_id,
            details={
                'compose': True,
                'services': [s['name'] for s in services],
                'ports': ports_map,
                'network': network_name
            }
        )
        db.session.commit()

    @staticmethod
    def _rootfs_options(challenge):
        """
        (read_only, tmpfs dict or None) for create_container. A tmpfs list
        that does not validate (stored by hand or before validation existed)
        fails provisioning with the reason instead of starting the container
        without it.
        """
        from ..utils.rootfs import TmpfsError
        try:
            tmpfs = challenge.get_tmpfs()
        except TmpfsError as e:
            raise NonRetryableProvisionError(f"Invalid tmpfs setting: {e}")
        return challenge.get_read_only_rootfs(), (tmpfs or None)

    def renew_instance(self, instance: ContainerInstance, user_id: int) -> ContainerInstance:
        """
        Renew (extend) container expiration
        
        Args:
            instance: ContainerInstance object
            user_id: User requesting renewal
        
        Returns:
            Updated instance
        """
        challenge = ContainerChallenge.query.get(instance.challenge_id)

        # Check renewal limit (the challenge's own value, else the global one)
        max_renewals = challenge.get_max_renewals()
        if renewals_left(instance.renewal_count, max_renewals) < 1:
            raise RenewalLimitReached(f"Maximum renewals ({max_renewals}) reached")
        
        # Extend expiration by the configured amount (default 5 minutes)
        extend_minutes = challenge.get_renew_minutes()
        instance.extend_expiration(extend_minutes)
        instance.last_accessed_at = datetime.utcnow()
        
        db.session.commit()
        
        # Extend Redis TTL
        try:
            from .. import redis_expiration_service
            if redis_expiration_service:
                redis_expiration_service.extend_expiration(
                    instance.uuid,
                    extend_minutes * 60
                )
        except Exception as e:
            logger.warning(f"Failed to extend Redis expiration: {e}")
        
        # Audit log
        self._create_audit_log(
            'instance_renewed',
            instance_id=instance.id,
            challenge_id=instance.challenge_id,
            account_id=instance.account_id,
            user_id=user_id,
            details={
                'new_expires_at': instance.expires_at.isoformat(),
                'renewal_count': instance.renewal_count
            }
        )
        
        logger.info(f"Renewed instance {instance.uuid} (renewal {instance.renewal_count})")
        
        return instance
    
    def stop_instance(self, instance: ContainerInstance, user_id: int, reason='manual') -> bool:
        """
        Stop container instance
        
        Args:
            instance: ContainerInstance object
            user_id: User stopping the container
            reason: Reason for stopping ('manual', 'expired', 'solved')
        
        Returns:
            True if successful
        """
        active_states = ('running', 'provisioning', 'stopping', 'error')
        terminal_states = ('stopped', 'solved')

        # Idempotent stop: treat already-terminal instances as success.
        if instance.status in terminal_states:
            return True
        if instance.status not in active_states:
            return False

        if instance.status != 'stopping':
            instance.status = 'stopping'
            db.session.commit()
        
        # Cancel Redis expiration
        try:
            from .. import redis_expiration_service
            if redis_expiration_service:
                redis_expiration_service.cancel_expiration(instance.uuid)
        except Exception as e:
            logger.warning(f"Failed to cancel Redis expiration: {e}")
        
        try:
            # Stop Docker container(s). stop_container() returns True when the
            # container was stopped OR is already gone; False means it is
            # likely still running - do NOT mark the instance stopped then,
            # otherwise the container is orphaned and keeps running.
            if instance.container_ids:
                # Compose instance: stop every service, then remove its network
                failed = [
                    cid for cid in instance.container_ids
                    if not self.docker.stop_container(cid)
                ]
                if failed:
                    raise Exception(
                        "Docker failed to stop containers: "
                        + ', '.join(c[:12] for c in failed)
                    )
                # auto_remove may still be detaching containers; if removal
                # fails now, the reconcile job cleans the network up later
                self.docker.remove_network(f"ctfd-inst-{instance.uuid[:8]}")
            elif instance.container_id:
                if not self.docker.stop_container(instance.container_id):
                    raise Exception(
                        f"Docker failed to stop container {instance.container_id[:12]}"
                    )

            # Release port back to pool
            if instance.connection_port:
                self.port_manager.release_port(instance.connection_port)
                logger.info(f"Released port {instance.connection_port}")
            
            if instance.connection_ports:
                for int_p, ext_p in instance.connection_ports.items():
                    self.port_manager.release_port(ext_p)
            
            # Update instance based on reason
            if reason == 'solved':
                instance.status = 'solved'
                instance.solved_at = datetime.utcnow()
            else:
                instance.status = 'stopped'
            
            instance.stopped_at = datetime.utcnow()
            
            # Random flags of an instance that stopped unsolved are
            # invalidated, not deleted: a late submission then gets "This
            # flag has expired" instead of "Incorrect", and an old flag
            # passed to another account is still recognised as reuse. A new
            # instance always gets a fresh flag (generate_unique_flag).
            if reason != 'solved':
                from ..models.flag import ContainerFlag
                for flag in ContainerFlag.query.filter_by(instance_id=instance.id,
                                                          flag_status='temporary').all():
                    flag.invalidate()
                    logger.info(f"Invalidated temporary flag for instance {instance.uuid}")
            
            db.session.commit()
            
            # Audit log
            self._create_audit_log(
                f'instance_stopped_{reason}',
                instance_id=instance.id,
                challenge_id=instance.challenge_id,
                account_id=instance.account_id,
                user_id=user_id,
                details={'reason': reason}
            )
            
            logger.info(f"Stopped instance {instance.uuid} (reason: {reason})")
            
            return True
            
        except Exception as e:
            logger.error(f"Error stopping instance: {e}")
            instance.status = 'error'
            instance.extra_data = {'error': str(e)}
            db.session.commit()
            return False
    
    def cleanup_expired_instances(self):
        """
        Background job: Cleanup expired instances
        
        Optimized for high volume (100+ containers):
        - Prevent overlapping runs
        - Batch processing (max 50 per run)
        - Timeout per container
        - Continue on error
        """
        # Prevent overlapping cleanup jobs
        if self._cleanup_running:
            logger.warning("Cleanup job already running, skipping this run")
            return
        
        self._cleanup_running = True
        
        try:
            # Get expired instances (limit to 50 per run to prevent overload)
            expired = ContainerInstance.query.filter(
                ContainerInstance.status.in_(['running', 'provisioning']),
                ContainerInstance.expires_at < datetime.utcnow()
            ).limit(50).all()
            
            if not expired:
                return
            
            logger.warning(f"⚠️ [APSCHEDULER CLEANUP] Found {len(expired)} expired instances (Redis backup cleanup)")
            
            cleaned = 0
            failed = 0
            
            for instance in expired:
                try:
                    logger.warning(f"🟡 [APSCHEDULER KILL] Cleaning up expired instance {instance.uuid}")
                    success = self.stop_instance(instance, user_id=None, reason='expired')
                    if success:
                        cleaned += 1
                    else:
                        failed += 1
                except Exception as e:
                    logger.error(f"Error cleaning up instance {instance.uuid}: {e}")
                    failed += 1
            
            logger.info(f"Cleanup completed: {cleaned} cleaned, {failed} failed")

        finally:
            self._cleanup_running = False

    def recover_stale_instances(self):
        """
        Background job: recover instances stuck in transient states
        ('pending', 'stopping'), e.g. after a crash/restart mid-operation.
        These otherwise stay stuck forever and keep their ports reserved.
        """
        cutoff = datetime.utcnow() - timedelta(minutes=5)
        stale = ContainerInstance.query.filter(
            ContainerInstance.status.in_(['pending', 'stopping']),
            ContainerInstance.created_at < cutoff
        ).limit(50).all()

        for instance in stale:
            try:
                if instance.status == 'stopping':
                    logger.warning(f"Retrying stop for instance {instance.uuid} stuck in 'stopping'")
                    self.stop_instance(instance, user_id=None, reason='stale')
                elif instance.is_expired():
                    logger.warning(f"Marking instance {instance.uuid} stuck in 'pending' as error")
                    instance.status = 'error'
                    instance.extra_data = {'error': 'stuck in pending state'}
                    db.session.commit()
            except Exception as e:
                logger.error(f"Failed to recover stale instance {instance.uuid}: {e}")
                db.session.rollback()

        # Instances stuck in 'provisioning' (e.g. CTFd crashed mid-provision)
        # hold a user slot for the rest of their lifetime - fail them after
        # 10 minutes (real provisioning takes seconds).
        stuck_provisioning = ContainerInstance.query.filter(
            ContainerInstance.status == 'provisioning',
            ContainerInstance.created_at < datetime.utcnow() - timedelta(minutes=10)
        ).limit(50).all()

        for instance in stuck_provisioning:
            try:
                logger.warning(f"Failing instance {instance.uuid} stuck in 'provisioning'")
                self.stop_instance(instance, user_id=None, reason='stale')
            except Exception as e:
                logger.error(f"Failed to recover stuck provisioning {instance.uuid}: {e}")
                db.session.rollback()

    def reconcile_with_docker(self):
        """
        Background job: sync database state with Docker reality.

        - Instances marked 'running' whose container died/vanished are marked
          stopped, so users see "no active instance" instead of a dead
          connection and can immediately request a new one.
        - Docker containers whose instance is no longer active are removed
          (orphans left behind by failed stops or manual DB edits).
        """
        if not self.docker or not self.docker.is_connected():
            return

        try:
            containers = self.docker.list_managed_containers()
        except Exception as e:
            logger.error(f"Reconcile: failed to list containers: {e}")
            return

        live_counts = {}
        for container in containers:
            container_uuid = container.labels.get('ctfd.instance_uuid')
            if container_uuid:
                live_counts[container_uuid] = live_counts.get(container_uuid, 0) + 1

        # 1. Running instances with missing containers -> mark stopped.
        # For compose instances a single dead service breaks the challenge,
        # so anything less than the full set counts as died.
        running = ContainerInstance.query.filter(
            ContainerInstance.status == 'running'
        ).all()

        # Grace period so we never kill an instance whose container was
        # created after our container listing above (startup race).
        grace = datetime.utcnow() - timedelta(seconds=60)

        active_uuids = set()
        for instance in running:
            active_uuids.add(instance.uuid)
            expected = len(instance.container_ids) if instance.container_ids else 1
            if (live_counts.get(instance.uuid, 0) < expected
                    and instance.started_at
                    and instance.started_at < grace):
                logger.warning(f"Container(s) for instance {instance.uuid} died unexpectedly - marking stopped")
                try:
                    self.stop_instance(instance, user_id=None, reason='died')
                except Exception as e:
                    logger.error(f"Failed to mark dead instance {instance.uuid}: {e}")

        # Provisioning/stopping instances are also "active" - don't touch their containers
        transitional = ContainerInstance.query.filter(
            ContainerInstance.status.in_(['pending', 'provisioning', 'stopping'])
        ).all()
        for instance in transitional:
            active_uuids.add(instance.uuid)

        # 2. Containers with no active instance -> orphans, remove them
        for container in containers:
            container_uuid = container.labels.get('ctfd.instance_uuid')
            if container_uuid and container_uuid not in active_uuids:
                logger.warning(f"Removing orphaned container {container.id[:12]} (instance {container_uuid})")
                try:
                    container.stop(timeout=3)
                except Exception:
                    pass
                try:
                    container.remove(force=True)
                except Exception:
                    pass

        # 3. Per-instance (compose) networks with no active instance -> remove
        for network in self.docker.list_managed_networks():
            network_uuid = network.attrs.get('Labels', {}).get('ctfd.instance_uuid')
            if network_uuid and network_uuid not in active_uuids:
                try:
                    network.remove()
                    logger.info(f"Removed orphaned network {network.name}")
                except Exception:
                    # Still has containers attached (being removed) - next run
                    pass

    def cleanup_old_instances(self):
        """
        Background job: Delete old stopped/error instances
        """
        instances = ContainerInstance.query.filter(
            ContainerInstance.status.in_(['stopped', 'error'])
        ).all()
        
        for instance in instances:
            if instance.should_cleanup():
                logger.info(f"Deleting old instance {instance.uuid}")
                try:
                    # Delete associated flags if invalidated
                    from ..models.flag import ContainerFlag
                    ContainerFlag.query.filter_by(
                        instance_id=instance.id,
                        flag_status='invalidated'
                    ).delete()
                    # Keep the audit trail: detach entries instead of letting the
                    # foreign key cascade delete them with the instance
                    ContainerAuditLog.query.filter_by(instance_id=instance.id).update(
                        {'instance_id': None}, synchronize_session=False)
                    
                    db.session.delete(instance)
                    db.session.commit()
                except Exception as e:
                    logger.error(f"Error deleting instance: {e}")
                    db.session.rollback()
    
    def check_infrastructure(self):
        """
        Background job: alert admins (Discord webhook) on critical
        infrastructure problems. Deduplicated via notify_infra cooldowns.
        """
        if not self.notification_service:
            return

        # 1. Docker daemon unreachable
        if not self.docker or not self.docker.is_connected():
            self.notification_service.notify_infra(
                'docker_down',
                '🔴 Docker Unreachable',
                'The Docker daemon is not responding - no new challenge instances can start. '
                'The plugin keeps reconnecting on its own.',
                fields=[{'name': 'Socket', 'value': str(getattr(self.docker, 'base_url', 'unknown')), 'inline': True},
                        {'name': 'Last error', 'value': str(getattr(self.docker, 'last_error', '') or 'unknown')[:200], 'inline': False}]
            )
            return

        # 2. Port pool nearly exhausted
        try:
            free = self.port_manager.get_available_count()
            start, end = self.port_manager._get_port_range()
            total = end - start + 1
            if free <= max(5, int(total * 0.05)):
                self.notification_service.notify_infra(
                    'ports_low',
                    '🟠 Port Pool Nearly Exhausted',
                    f'Only {free} of {total} challenge ports are free. '
                    'New instances will fail once the pool is empty - consider widening the port range.',
                    fields=[{'name': 'Free', 'value': str(free), 'inline': True},
                            {'name': 'Range', 'value': f'{start}-{end}', 'inline': True}]
                )
        except Exception as e:
            logger.warning(f"Infra check (ports) failed: {e}")

    def _create_audit_log(self, event_type, commit=True, **kwargs):
        """
        Create audit log entry. Committed right away by default: several
        callers add the entry after their own last commit, and an entry that
        is only added to the session is lost when the request ends.
        """
        log = ContainerAuditLog(
            event_type=event_type,
            ip_address=request.remote_addr if request else None,
            user_agent=request.headers.get('User-Agent') if request else None,
            **kwargs
        )
        db.session.add(log)
        if commit:
            try:
                db.session.commit()
            except Exception as e:
                db.session.rollback()
                logger.warning(f"Could not write audit entry {event_type}: {e}")
