"""
Container Service - Business logic for container lifecycle
"""
import logging
import time
import uuid as uuid_module
from contextlib import contextmanager
from datetime import datetime, timedelta
from flask import request
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError, InvalidRequestError
from sqlalchemy.orm.attributes import set_committed_value
from CTFd.models import db
from CTFd.utils import get_config
from ..models.instance import ContainerInstance
from ..models.challenge import ContainerChallenge
from ..models.audit import ContainerAuditLog
from .docker_service import DockerService
from .flag_service import FlagService
from .port_manager import PortManager
from ..utils.errors import (
    AlreadySolved, ChallengeUnavailable, ContainerError, ContainerLimitReached,
    DockerUnavailable, ImageNotAvailable, ProvisioningBusy, RenewalLimitReached,
    StartInProgress, StoppedDuringStart,
)
from ..utils.access import may_start
from ..utils.caps import split_caps
from ..utils.lifecycle import (
    FINAL_STATES, STOP_TAKEOVER_AFTER, STOPPABLE_STATES, LocalLocks, stop_interrupted,
)
from ..utils.lifetime import renewals_left
from ..utils.limits import limit_message, parse_limit
from ..utils.naming import container_base_name
from ..utils.ports import endpoint_view, label_slug, ports_map_key
from ..utils.reconcile import ACTIVE_STATES, MissingTracker, reconcile

logger = logging.getLogger(__name__)

STOPPED_DURING_START = ("This instance was stopped before it finished starting. "
                        "Start it again if you still need it.")

#: How long an admin delete waits for a stop another request has begun
DELETE_WAIT_SECONDS = 20.0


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
        # Running instances missing from the last container listings: one
        # missing observation is never enough to remove an instance
        self._missing_tracker = MissingTracker()
        # Global provisioning throttle: bounds how many containers this worker
        # provisions at once, so a stampede of "Fetch Instance" clicks at CTF
        # start cannot overwhelm the Docker host.
        import threading
        self._provision_lock = threading.Lock()
        self._provisions_in_flight = 0
        # Per-account start lock inside this worker, used when Redis is unavailable
        self._local_locks = LocalLocks()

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
    def _account_start_lock(self, account_id: int, ttl: int = 120, wait: float = 30.0):
        """
        Serialize instance starts per account, so two parallel requests cannot
        both pass the existing-instance and concurrent-limit checks: a Redis
        lock (SET NX) that every worker shares, or, when Redis is unavailable,
        a lock inside this worker (gevent runs one worker's requests
        concurrently too). Several workers need Redis.

        The lock is held until the start has finished (running or failed),
        about the provisioning time; a second start waits up to ``wait``
        seconds and then answers "start in progress".
        """
        redis = self.port_manager.get_redis_client() if self.port_manager else None
        key = f"containers:start_lock:{account_id}"
        token = uuid_module.uuid4().hex
        deadline = time.time() + wait
        in_progress = StartInProgress(
            "Another container is being started for your account - "
            "please try again in a few seconds"
        )

        while redis is not None:
            try:
                acquired = redis.set(key, token, nx=True, ex=ttl)
            except Exception as e:
                logger.warning(f"Start lock unavailable ({e}); using a lock inside this worker")
                redis = None
                break
            if acquired:
                break
            if time.time() >= deadline:
                raise in_progress
            time.sleep(0.25)

        if redis is None:
            local = self._local_locks.acquire(key, deadline - time.time())
            if local is None:
                raise in_progress
            try:
                yield
            finally:
                self._local_locks.release(local)
            return

        try:
            yield
        finally:
            try:
                current = redis.get(key)
                if current in (token, token.encode()):
                    redis.delete(key)
            except Exception:
                pass

    @staticmethod
    def _fresh_read():
        """
        End the request's transaction, so the next query starts a new one.

        MariaDB/MySQL (REPEATABLE READ, CTFd's default) answer every read of a
        transaction from the snapshot taken at its first read; SQLite in WAL
        mode does the same. A request that read anything before waiting for
        the start lock would otherwise not see the instance another request
        (or worker) committed while it waited, and start a second one.
        """
        db.session.commit()

    def create_instance(self, challenge_id: int, account_id: int, user_id: int,
                        enforce_limit: bool = True) -> ContainerInstance:
        """
        The account's live instance of the challenge: a new one, or the one
        that already runs (see start_instance).
        """
        instance, _ = self.start_instance(challenge_id, account_id, user_id, enforce_limit)
        return instance

    def start_instance(self, challenge_id: int, account_id: int, user_id: int,
                       enforce_limit: bool = True):
        """
        Start an instance, or return the live one the account already has
        for this challenge.

        Args:
            challenge_id: Challenge ID
            account_id: Team ID (team mode) or User ID (user mode)
            user_id: Actual user ID creating container
            enforce_limit: apply the per-account concurrent-instance limit
                (every player path does; the admin dry run does not)

        Returns:
            (ContainerInstance, created): created is False when an instance
            that already ran (or another request just started) is returned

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
            # Everything below must see the starts that finished while this
            # request waited for the lock: read from a new transaction
            self._fresh_read()

            # 3. Already has a live instance of this challenge -> reuse it
            existing = self.get_active_instance(challenge_id, account_id)
            if existing:
                logger.info(f"Account {account_id} already has an active instance for challenge {challenge_id}")
                return existing, False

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
                instance = self._create_instance_inner(challenge_id, account_id, user_id, challenge)
            finally:
                self._release_provision_slot()

        self._confirm_running(instance)
        return instance, True

    # ------------------------------------------------------------------
    # Status changes (rules: utils/lifecycle.py)

    def _set_status(self, instance: ContainerInstance, from_states, to_state, condition=None, **values) -> bool:
        """
        Compare-and-set: UPDATE the row to ``to_state`` (plus ``values``) only
        while its status is one of ``from_states``. True when this call made
        the change. The database evaluates the condition on the latest
        committed row under a row lock, whatever this request read before,
        so of two requests or workers acting at once exactly one wins.
        Commits, then reloads the instance from the database.
        """
        values['status'] = to_state
        query = ContainerInstance.query.filter(
            ContainerInstance.id == instance.id,
            ContainerInstance.status.in_(tuple(from_states)),
        )
        if condition is not None:
            query = query.filter(condition)
        loaded = self._loaded_values(instance)
        try:
            changed = query.update(values, synchronize_session=False)
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise
        self._reload(instance, loaded)
        return changed == 1

    @staticmethod
    def _loaded_values(instance: ContainerInstance) -> dict:
        """The column values loaded now (a commit drops them from the instance)."""
        return {attr.key: instance.__dict__[attr.key]
                for attr in inspect(ContainerInstance).column_attrs if attr.key in instance.__dict__}

    @staticmethod
    def _reload(instance: ContainerInstance, loaded: dict):
        """
        Read the row again (a new transaction: commit came first). When an
        admin deleted it meanwhile, the instance keeps the values loaded
        before the commit, detached from the session: the start or stop that
        still works on it needs them to clean up.
        """
        try:
            db.session.refresh(instance)
        except InvalidRequestError:
            if instance in db.session:
                db.session.expunge(instance)
            for key, value in loaded.items():
                set_committed_value(instance, key, value)
        except Exception as e:
            logger.warning(f"Could not read an instance again: {e}")

    @staticmethod
    def _stored_status(instance_id: int):
        """The row's status now (a new transaction); None when it is deleted."""
        db.session.commit()
        return db.session.query(ContainerInstance.status).filter(
            ContainerInstance.id == instance_id).scalar()

    def _still_provisioning(self, instance: ContainerInstance) -> bool:
        """Is the row still 'provisioning'? (fresh read: no stop arrived)"""
        instance_id, loaded = instance.id, self._loaded_values(instance)
        status = self._stored_status(instance_id)
        self._reload(instance, loaded)
        return status == 'provisioning'

    @staticmethod
    def _confirm_running(instance: ContainerInstance):
        """
        Last look before a start is answered: a stop or an admin delete may
        have ended the instance after it was marked 'running'. The container
        belongs to that stop then (the row had its id), so there is nothing
        to undo here. Reads the row again in a new transaction; the answer is
        built from the values read.
        """
        db.session.commit()
        try:
            db.session.refresh(instance)
        except InvalidRequestError:  # the row is deleted
            raise StoppedDuringStart(STOPPED_DURING_START) from None
        if instance.status != 'running':
            raise StoppedDuringStart(STOPPED_DURING_START)

    def _discard_container(self, container_id):
        """Remove a container a failed or stopped start created (best effort)."""
        if not container_id:
            return
        try:
            if not self.docker.stop_container(container_id):
                logger.warning(f"Could not remove container {container_id[:12]} of a start that did "
                               f"not finish; the reconcile job removes it")
        except Exception as e:
            logger.warning(f"Could not remove container {container_id[:12]}: {e}")

    def _mark_failed(self, instance: ContainerInstance, error) -> bool:
        """
        'error' for a start that failed - unless a stop claimed the instance
        meanwhile (then the stop's outcome stands). True when marked.
        """
        try:
            return self._set_status(instance, ('pending', 'provisioning'), 'error',
                                    extra_data={'error': str(error)})
        except Exception as e:
            logger.error(f"Could not mark instance {instance.uuid} failed: {e}")
            return False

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

        # 8. Provision container
        try:
            self._provision_container(instance, challenge, flag_plaintext)
        except ContainerError:
            raise
        except Exception as e:
            logger.error(f"Failed to provision container: {e}")
            self._mark_failed(instance, e)
            raise

        return instance

    def _provision_container(self, instance: ContainerInstance, challenge: ContainerChallenge, flag: str):
        """
        Provision Docker container

        The instance becomes 'running' only if it is still 'provisioning' by
        then: a stop that arrived during the start wins, and the start removes
        the container and ports it created (StoppedDuringStart).

        Args:
            instance: ContainerInstance object
            challenge: ContainerChallenge object
            flag: Plain text flag
        """
        import uuid as uuid_module

        # Update status (a stop may already have claimed the new row)
        if not self._set_status(instance, ('pending',), 'provisioning'):
            raise StoppedDuringStart(STOPPED_DURING_START)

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
                container_id = None
                try:
                    # A stop that arrived during a failed attempt ends the start
                    if attempt > 0 and not self._still_provisioning(instance):
                        raise StoppedDuringStart(STOPPED_DURING_START)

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
                    container_id = result['container_id']

                    # Verify the container actually stays up before exposing
                    # connection info to the user. A container that dies right
                    # away (bad command/entrypoint) fails here with its logs.
                    ok, detail = self.docker.verify_container_startup(container_id)
                    if not ok:
                        raise NonRetryableProvisionError(
                            f"Container failed to start: {detail}"
                        )

                    # 5. Update instance: endpoints are built once, here, in
                    # admin order (a list: JSON objects lose key order)
                    endpoint_views = []
                    for e in endpoints:
                        if e in routed:
                            endpoint_views.append(endpoint_view(
                                e, connection_host, None, subdomain_host=routed_hosts[e['label']]))
                        else:
                            endpoint_views.append(endpoint_view(
                                e, connection_host, ports_map[ports_map_key(e)], ssh_username))

                    connection_info = {
                        'type': challenge.container_connection_type,
                        'info': challenge.container_connection_info,
                        'endpoints': endpoint_views,
                    }
                    if use_subdomain:
                        # Older clients read the routed URLs from here
                        connection_info.update({
                            'type': 'url_list',
                            'subdomain': subdomain,
                            'urls': [{'port': e['port'], 'url': f"https://{routed_hosts[e['label']]}"}
                                     for e in routed],
                        })

                    # Running only if no stop claimed the instance meanwhile;
                    # otherwise the handler below removes the container
                    if not self._set_status(
                            instance, ('provisioning',), 'running',
                            container_id=container_id,
                            connection_port=host_port,
                            connection_ports=ports_map,
                            connection_host=connection_host if published else full_hostname,
                            connection_info=connection_info,
                            started_at=datetime.utcnow()):
                        raise StoppedDuringStart(STOPPED_DURING_START)

                    # Success: the row owns the container now
                    break
                    
                except (NonRetryableProvisionError, ImageNotAvailable, DockerUnavailable,
                        StoppedDuringStart):
                    # Retrying cannot help (the container itself is broken, its
                    # image is missing, the Docker host is gone, or the
                    # instance was stopped) - undo
                    # this attempt and propagate to the outer handler.
                    self._discard_container(container_id)
                    self.port_manager.release_ports(allocated)
                    raise
                except Exception as e:
                    # Undo this attempt (a retry draws new ports)
                    self._discard_container(container_id)
                    self.port_manager.release_ports(allocated)
                    logger.warning(f"Attempt {attempt+1}/{max_retries} failed: {e}")
                    # If this was the last attempt, re-raise the exception
                    if attempt == max_retries - 1:
                        logger.error(f"Error provisioning container after {max_retries} attempts: {e}")
                        raise

                    # Wait before retrying (exponential backoff not really needed here, just jitter)
                    import random
                    time.sleep(0.1 + random.random() * 0.2)


        except StoppedDuringStart:
            logger.info(f"Instance {instance.uuid} was stopped while it was starting; "
                        f"its container and ports were removed")
            raise
        except Exception as e:
            if not self._mark_failed(instance, e):
                # A stop claimed the instance meanwhile (it may also be why the
                # start failed, e.g. the reconcile job removed the container
                # of the stopped instance): the stop's outcome stands.
                logger.info(f"Instance {instance.uuid} was stopped while it was starting ({e})")
                raise StoppedDuringStart(STOPPED_DURING_START) from e

            logger.error(f"Error provisioning container: {e}")
            self._create_audit_log(
                'instance_start_failed',
                instance_id=instance.id,
                challenge_id=instance.challenge_id,
                account_id=instance.account_id,
                details={'error': str(e)},
                severity='error',
            )

            # Send notification (an unreachable Docker host is reported by the
            # rate-limited infrastructure alert instead, not once per click)
            if self.notification_service and not isinstance(e, DockerUnavailable):
                 self.notification_service.notify_error("Container Provisioning", str(e))
            raise

        # The instance runs: nothing below may undo it (failures only log)
        logger.info(f"Provisioned container {container_id[:12]} for instance {instance.uuid}")
        if use_subdomain:
            logger.info(f"Subdomain routing: https://{subdomain}.{subdomain_base_domain}")
        self._after_start(instance, challenge, allocated, {
            'container_id': container_id,
            'port': host_port,
            'ports': ports_map,
            'subdomain': subdomain if use_subdomain else None
        })

    def _after_start(self, instance: ContainerInstance, challenge: ContainerChallenge, allocated, details):
        """Expiry key, audit entry and port locks of an instance that now runs."""
        # Schedule expiration in Redis (for accurate killing)
        try:
            from .. import redis_expiration_service
            if redis_expiration_service:
                expires_in_seconds = int((instance.expires_at - datetime.utcnow()).total_seconds())
                redis_expiration_service.schedule_expiration(instance.uuid, expires_in_seconds)
        except Exception as e:
            logger.warning(f"Failed to schedule Redis expiration: {e}")

        try:
            self._create_audit_log(
                'instance_started',
                instance_id=instance.id,
                challenge_id=challenge.id,
                account_id=instance.account_id,
                details=details,
            )
        except Exception as e:
            db.session.rollback()
            logger.warning(f"Could not write the start audit entry of {instance.uuid}: {e}")

        # The instance row now holds the ports: drop the locks
        try:
            self.port_manager.release_ports(allocated)
        except Exception as e:
            logger.warning(f"Could not release port locks {allocated}: {e}")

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

            # Running only if no stop claimed the instance meanwhile
            connection_host = ContainerConfig.get('connection_host', 'localhost')
            ssh_username = challenge.get_ssh_username()
            if not self._set_status(
                    instance, ('provisioning',), 'running',
                    container_id=entry_container_id,
                    container_ids=container_ids,
                    connection_host=connection_host,
                    connection_port=ports_map[f"{entry['name']}:{entry['ports'][0]}"],
                    connection_ports=ports_map,
                    connection_info={
                        'type': challenge.container_connection_type,
                        'info': challenge.container_connection_info,
                        'endpoints': [endpoint_view(e, connection_host, ports_map[ports_map_key(e)], ssh_username)
                                      for e in endpoints],
                    },
                    started_at=datetime.utcnow()):
                raise StoppedDuringStart(STOPPED_DURING_START)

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

        logger.info(
            f"Provisioned compose instance {instance.uuid} "
            f"({len(container_ids)} services on {network_name})"
        )
        self._after_start(instance, challenge, allocated, {
            'compose': True,
            'services': [s['name'] for s in services],
            'ports': ports_map,
            'network': network_name
        })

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
    
    def _claim_stop(self, instance: ContainerInstance, now: datetime) -> bool:
        """
        Make this request the one that stops the instance: running /
        provisioning / pending / error -> stopping (stopped_at = when the stop
        began). A stop that has been 'stopping' for STOP_TAKEOVER_AFTER was
        interrupted and may be taken over; one in progress never is.
        """
        from sqlalchemy import and_, or_
        if self._set_status(instance, STOPPABLE_STATES, 'stopping', stopped_at=now):
            return True
        if not stop_interrupted(instance, now):
            return False
        cutoff = now - STOP_TAKEOVER_AFTER
        return self._set_status(
            instance, ('stopping',), 'stopping',
            condition=or_(ContainerInstance.stopped_at <= cutoff,
                          and_(ContainerInstance.stopped_at.is_(None), ContainerInstance.created_at <= cutoff)),
            stopped_at=now)

    def stop_instance(self, instance: ContainerInstance, user_id: int, reason='manual') -> bool:
        """
        Stop container instance
        
        Only one stop acts on an instance: the one that claims it (see
        utils/lifecycle.py). Any other stop of the same instance - a double
        click, the expiry job, a stop while another one runs - returns True
        at once without stopping, releasing or logging anything twice. A stop
        of an instance that is still starting wins: the start removes what it
        created.

        Args:
            instance: ContainerInstance object
            user_id: User stopping the container
            reason: Reason for stopping ('manual', 'expired', 'solved')
        
        Returns:
            True if the instance is stopped (or being stopped by another request)
        """
        if not self._claim_stop(instance, datetime.utcnow()):
            # Already stopped, or another request is stopping it right now
            if instance.status in FINAL_STATES or instance.status == 'stopping':
                return True
            logger.warning(f"Cannot stop instance {instance.uuid} in state {instance.status}")
            return False

        instance_uuid = instance.uuid  # for the log, even if the row is deleted meanwhile

        # The row was read again by the claim: container ids and ports written
        # by a start that finished first are visible here. A start still in
        # progress has none yet; it removes its own container and ports.
        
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
            
            # Random flags of an instance that stopped unsolved are
            # invalidated, not deleted: a late submission then gets "This
            # flag has expired" instead of "Incorrect", and an old flag
            # passed to another account is still recognised as reuse. A new
            # instance always gets a fresh flag (generate_unique_flag).
            # Committed together with the final status just below.
            if reason != 'solved':
                from ..models.flag import ContainerFlag
                for flag in ContainerFlag.query.filter_by(instance_id=instance.id,
                                                          flag_status='temporary').all():
                    flag.invalidate()
                    logger.info(f"Invalidated temporary flag for instance {instance.uuid}")

            # Update instance based on reason
            now = datetime.utcnow()
            if reason == 'solved':
                self._set_status(instance, ('stopping',), 'solved', solved_at=now, stopped_at=now)
            else:
                self._set_status(instance, ('stopping',), 'stopped', stopped_at=now)
            
            # Audit log
            self._create_audit_log(
                f'instance_stopped_{reason}',
                instance_id=instance.id,
                challenge_id=instance.challenge_id,
                account_id=instance.account_id,
                user_id=user_id,
                details={'reason': reason}
            )
            
            logger.info(f"Stopped instance {instance_uuid} (reason: {reason})")
            
            return True
            
        except Exception as e:
            logger.error(f"Error stopping instance: {e}")
            db.session.rollback()
            try:
                self._set_status(instance, ('stopping',), 'error', extra_data={'error': str(e)})
            except Exception as e2:
                logger.error(f"Could not mark instance {instance_uuid} failed: {e2}")
            return False

    @staticmethod
    def delete_deadline() -> float:
        """Until when a delete that starts now waits for other requests' stops."""
        return time.time() + DELETE_WAIT_SECONDS

    def delete_instance(self, instance: ContainerInstance, user_id: int, reason: str, deadline: float = None) -> bool:
        """
        Delete the instance's row, after stopping the instance like any other
        stop (stop_instance): a start in progress loses and removes its own
        container and ports, a stop another request has begun is waited for
        until ``deadline`` (time.time(); default DELETE_WAIT_SECONDS from
        now). An 'error' row that still has a container (a stop that failed)
        is stopped too.

        Returns:
            True when the row is gone; False when the container could not be
            stopped - the row stays then, so nothing is left running unseen.
        """
        if deadline is None:
            deadline = self.delete_deadline()
        instance_id, instance_uuid = instance.id, instance.uuid
        owns_container = bool(instance.container_id or instance.container_ids)

        if instance.status in ACTIVE_STATES or (instance.status == 'error' and owns_container):
            stopped = self.stop_instance(instance, user_id, reason=reason)
            status = self._stored_status(instance_id)
            while status == 'stopping' and time.time() < deadline:
                time.sleep(0.25)
                status = self._stored_status(instance_id)
            if status is None:
                return True  # deleted by another request
            if status not in FINAL_STATES:
                logger.warning(f"Instance {instance_uuid} is not deleted: it could not be stopped "
                               f"(stop: {stopped}, state: {status})")
                return False

        self._delete_final_row(instance_id)
        return self._stored_status(instance_id) is None

    @staticmethod
    def _delete_final_row(instance_id: int):
        """
        Delete the row if it is in a final state (never one that a stop is
        working on) and keep its audit entries, in one transaction. The row
        lock comes first, so its state cannot change in between.
        """
        row = ContainerInstance.query.filter(
            ContainerInstance.id == instance_id,
            ContainerInstance.status.in_(FINAL_STATES + ('error',)),
        )
        try:
            if row.with_entities(ContainerInstance.id).with_for_update().first():
                ContainerAuditLog.detach([instance_id])
                row.delete(synchronize_session=False)
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise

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

        A stop is retried only when it began STOP_TAKEOVER_AFTER ago
        (``stopped_at`` is set when a stop begins; rows from older versions
        fall back to ``created_at``), never while it is still running.
        """
        from sqlalchemy import and_, or_
        now = datetime.utcnow()
        cutoff = now - STOP_TAKEOVER_AFTER
        stale = ContainerInstance.query.filter(or_(
            and_(ContainerInstance.status == 'pending', ContainerInstance.created_at < cutoff),
            and_(ContainerInstance.status == 'stopping',
                 or_(ContainerInstance.stopped_at < cutoff,
                     and_(ContainerInstance.stopped_at.is_(None), ContainerInstance.created_at < cutoff))),
        )).limit(50).all()

        for instance in stale:
            try:
                if instance.status == 'stopping':
                    logger.warning(f"Retrying stop for instance {instance.uuid} stuck in 'stopping'")
                    self.stop_instance(instance, user_id=None, reason='stale')
                elif instance.is_expired():
                    logger.warning(f"Marking instance {instance.uuid} stuck in 'pending' as error")
                    self._set_status(instance, ('pending',), 'error',
                                     extra_data={'error': 'stuck in pending state'})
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

        A failed listing skips the run, and an instance is only marked dead
        after two listings in a row miss it and a lookup by id confirms it
        (rules and tests: utils/reconcile.py).
        """
        if not self.docker or not self.docker.is_connected():
            return

        # Docker first, then the database: every container in the listing
        # already has its instance row when the rows are read
        listing = self.docker.list_managed_containers()
        if listing is None:
            logger.warning("Reconcile skipped: listing the Docker containers failed; "
                           "no instance is touched this run")
            return
        networks = self.docker.list_managed_networks()

        # One query for every active state, so an instance that turns from
        # 'provisioning' to 'running' meanwhile cannot fall between two queries
        instances = ContainerInstance.query.filter(
            ContainerInstance.status.in_(ACTIVE_STATES)
        ).all()

        def remove_container(container):
            try:
                container.stop(timeout=3)
            except Exception:
                pass
            try:
                container.remove(force=True)
            except Exception:
                pass

        def remove_network(network):
            network.remove()
            logger.info(f"Removed orphaned network {network.name}")

        reconcile(
            listing, instances, self._missing_tracker,
            container_exists=self.docker.container_exists,
            mark_dead=lambda instance: self.stop_instance(instance, user_id=None, reason='died'),
            remove_container=remove_container,
            now=datetime.utcnow(),
            networks=networks,
            remove_network=remove_network,
            log=logger,
        )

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
                    # Keep the audit trail (old tables cascade the delete)
                    ContainerAuditLog.detach([instance.id])
                    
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
        is only added to the session is lost when the request ends. When the
        instance row was deleted meanwhile, the entry is written without the
        reference to it.
        """
        def add(**values):
            db.session.add(ContainerAuditLog(
                event_type=event_type,
                ip_address=request.remote_addr if request else None,
                user_agent=request.headers.get('User-Agent') if request else None,
                **values
            ))

        add(**kwargs)
        if commit:
            try:
                try:
                    db.session.commit()
                except IntegrityError:
                    if kwargs.get('instance_id') is None:
                        raise
                    db.session.rollback()
                    add(**dict(kwargs, instance_id=None))
                    db.session.commit()
            except Exception as e:
                db.session.rollback()
                logger.warning(f"Could not write audit entry {event_type}: {e}")
