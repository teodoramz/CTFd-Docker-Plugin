"""
Container Challenge Plugin

Spawn Docker containers cho challenges với anti-cheat system
"""
import math
import os
import logging
from flask import Flask
from werkzeug.exceptions import BadRequest
from CTFd.plugins import register_plugin_assets_directory, register_plugin_script
from CTFd.plugins.challenges import CHALLENGE_CLASSES, BaseChallenge
from CTFd.models import db, Solves
from CTFd.utils.modes import get_model
from CTFd.utils.user import get_current_user
from CTFd.utils import get_config

try:  # CTFd >= 3.7.7: shown to the admin as a form error
    from CTFd.exceptions.challenges import ChallengeCreateException, ChallengeUpdateException
except ImportError:  # older CTFd: still refuses the request, with a 500
    class ChallengeCreateException(Exception):
        pass

    class ChallengeUpdateException(Exception):
        pass

# Import models
from .models import (
    ContainerChallenge,
    ContainerInstance,
    ContainerFlag,
    ContainerFlagAttempt,
    ContainerAuditLog,
    ContainerConfig
)

# Import services
from .services import (
    DockerService,
    FlagService,
    ContainerService,
    AntiCheatService,
    PortManager,
    NotificationService
)

# Import routes
from .routes import user_bp, admin_bp
from .utils.ports import PortSpecError, challenge_port_fields
from .utils.flag_pattern import FlagPatternError, flag_fields
from .utils.lifetime import clean_lifetime_fields
from .utils.rootfs import clean_rootfs_fields
from .utils.caps import CapabilityError, caps_text
from .utils.flag_check import CORRECT as FLAG_CORRECT
from .routes.user import set_services as set_user_services
from .routes.admin import set_services as set_admin_services

logger = logging.getLogger(__name__)


def _refused(message):
    """
    HTTP 400 in CTFd's error format, for challenge create/update. CTFd answers
    ChallengeCreateException / ChallengeUpdateException with a 500; its API
    (flask-restx) sends the ``data`` of an HTTP exception as the body.
    """
    error = BadRequest(message)
    error.data = {'success': False, 'errors': {'': [message]}}
    return error


class ContainerChallengeType(BaseChallenge):
    """
    Container Challenge Type for CTFd
    
    Spawns Docker containers cho players với:
    - Random hoặc static flags
    - Auto-expiration
    - Anti-cheat detection
    - Resource limits
    """
    id = "container"
    name = "container"
    templates = {
        "create": "/plugins/containers/assets/create.html",
        "update": "/plugins/containers/assets/update.html",
        "view": "/plugins/containers/assets/view.html",
    }
    scripts = {
        "create": "/plugins/containers/assets/create.js",
        "update": "/plugins/containers/assets/update.js",
        "view": "/plugins/containers/assets/view.js",
    }
    route = "/plugins/containers/assets/"
    blueprint = None
    challenge_model = ContainerChallenge
    
    @classmethod
    def create(cls, request):
        """
        Override create to handle field name mapping
        """
        from CTFd.models import db
        
        data = request.form or request.get_json()
        
        # Field mapping from UI to DB attributes
        field_mapping = {
            'initial': 'container_initial',
            'minimum': 'container_minimum',
            'decay': 'container_decay',
            'connection_type': 'container_connection_type',
            'connection_info': 'container_connection_info',
        }
        
        # Fields to exclude (UI-only fields)
        exclude_fields = {'scoring_type'}
        
        # Map field names and exclude UI-only fields
        mapped_data = {}
        for key, value in data.items():
            if key in exclude_fields:
                continue
            mapped_key = field_mapping.get(key, key)
            mapped_data[mapped_key] = value
        
        # Convert types for specific fields (Security Capabilities)
        if 'drop_all_caps' in mapped_data:
            mapped_data['drop_all_caps'] = str(mapped_data['drop_all_caps']).lower() in ['true', '1', 'yes']
        if 'no_new_privileges' in mapped_data:
            mapped_data['no_new_privileges'] = str(mapped_data['no_new_privileges']).lower() in ['true', '1', 'yes']

        # Ports and SSH user are validated separately (labelled ports)
        port_input = {k: mapped_data.pop(k) for k in ('port_spec', 'internal_ports', 'internal_port')
                      if k in mapped_data}
        ssh_username = mapped_data.pop('ssh_username', None)

        # Flag: "flag_pattern" or the four stored-form fields, checked up front
        try:
            flags = flag_fields(mapped_data, {'flag_mode': 'static', 'flag_prefix': 'CTF{',
                                              'flag_suffix': '}', 'random_flag_length': 16})
        except FlagPatternError as e:
            raise ChallengeCreateException(f'Flag: {e}')
        mapped_data.pop('flag_pattern', None)
        if flags is None:
            raise ChallengeCreateException('Flag: a flag pattern is required, e.g. CTF{<ran_16>}')
        mapped_data.update(flags)

        # Lifetime overrides: empty/0 = global setting
        try:
            mapped_data.update(clean_lifetime_fields(mapped_data))
        except ValueError as e:
            raise ChallengeCreateException(str(e))

        # Read-only root filesystem and tmpfs mounts
        try:
            mapped_data.update(clean_rootfs_fields(mapped_data))
        except ValueError as e:
            raise ChallengeCreateException(str(e))

        # Capabilities: unknown or forbidden ones are refused now, not at start
        if 'capabilities' in mapped_data:
            try:
                mapped_data['capabilities'] = caps_text(mapped_data['capabilities'])
            except CapabilityError as e:
                raise ChallengeCreateException(str(e))

        # Convert numeric fields (forms send strings; empty means "use default")
        int_fields = ('container_initial', 'container_minimum', 'container_decay',
                      'random_flag_length', 'pids_limit', 'value')
        for key in int_fields:
            if key in mapped_data:
                if mapped_data[key] in ('', None):
                    mapped_data.pop(key)
                else:
                    mapped_data[key] = int(mapped_data[key])
        if 'cpu_limit' in mapped_data:
            if mapped_data['cpu_limit'] in ('', None):
                mapped_data.pop('cpu_limit')
            else:
                mapped_data['cpu_limit'] = float(mapped_data['cpu_limit'])

        mapped_data['ssh_username'] = _clean_ssh_username(ssh_username, ChallengeCreateException)
        connection_type = mapped_data.get('container_connection_type', 'ssh')

        # Multi-container mode: validate compose and derive fallback fields
        compose_yaml = str(mapped_data.get('compose_yaml') or '').strip()
        if compose_yaml:
            from .utils.compose import ComposeValidationError, compose_endpoints, get_entry_service, parse_compose
            try:
                services = parse_compose(compose_yaml)
                compose_endpoints(services, connection_type)  # labels must be unique
            except ComposeValidationError as e:
                raise ChallengeCreateException(f'Docker Compose: {e}')
            entry = get_entry_service(services)
            # image/internal_port are informational in compose mode (ports
            # are labelled in the compose file) - fill them from the entry
            # service so NOT NULL constraints hold
            if not mapped_data.get('image'):
                mapped_data['image'] = entry['image']
            mapped_data['internal_port'] = entry['ports'][0]
            mapped_data['compose_yaml'] = compose_yaml
        else:
            mapped_data.pop('compose_yaml', None)
            # Labelled ports: "label:port:protocol, ..." (legacy "80,22" too)
            try:
                fields = challenge_port_fields(port_input or {'internal_port': 22}, connection_type)
            except PortSpecError as e:
                raise _refused(f'Ports: {e}')
            mapped_data.update(fields)
        # ==========================================
        
        # Create challenge with mapped data
        challenge = cls.challenge_model(**mapped_data)
        
        # Set initial value
        if 'container_initial' in mapped_data:
            challenge.value = mapped_data['container_initial']
        elif 'initial' in data:
            challenge.value = data['initial']
        
        db.session.add(challenge)
        db.session.commit()
        
        # Create a dummy flag to prevent CTFd from showing "Missing Flags" warning
        # The actual flag validation happens in the solve() method
        from CTFd.models import Flags
        dummy_flag = Flags(
            challenge_id=challenge.id,
            type='static',
            content='[Container flag - auto-generated per instance]',
            data=''
        )
        db.session.add(dummy_flag)
        db.session.commit()
        
        return challenge
    
    @classmethod
    def read(cls, challenge):
        """
        Read challenge data for the frontend.

        CTFd serves this to players at GET /api/v1/challenges/<id>, so the
        container settings (image, compose YAML, capabilities, limits, ...)
        are only included for admins, who need them in the update form.
        """
        from CTFd.utils.user import is_admin
        from .utils.payload import challenge_payload

        base = super().read(challenge)
        lifetime = challenge.get_lifetime_summary()
        container = {
            "image": challenge.image,
            "internal_port": challenge.internal_port,
            "internal_ports": challenge.internal_ports,
            "port_spec": challenge.port_spec,
            "ssh_username": challenge.ssh_username,
            "command": challenge.command,
            "compose_yaml": challenge.compose_yaml,
            "connection_type": challenge.container_connection_type,
            "connection_info": challenge.container_connection_info,
            # Stored overrides (None = global setting) and what applies now
            "timeout_minutes": challenge.timeout_minutes,
            "max_renewals": challenge.max_renewals,
            "effective_timeout_minutes": lifetime["timeout_minutes"],
            "effective_max_renewals": lifetime["max_renewals"],
            "flag_mode": challenge.flag_mode,
            "flag_prefix": challenge.flag_prefix,
            "flag_suffix": challenge.flag_suffix,
            "random_flag_length": challenge.random_flag_length,
            # Security capabilities (needed so the update form reflects saved values)
            "capabilities": challenge.capabilities,
            "drop_all_caps": challenge.drop_all_caps,
            "no_new_privileges": challenge.no_new_privileges,
            "pids_limit": challenge.pids_limit,
            "read_only_rootfs": bool(challenge.read_only_rootfs),
            "tmpfs": challenge.tmpfs or "",
            # Per-challenge resource overrides (empty = global config)
            "memory_limit": challenge.memory_limit,
            "cpu_limit": challenge.cpu_limit,
            # Dynamic scoring
            "initial": challenge.container_initial,
            "minimum": challenge.container_minimum,
            "decay": challenge.container_decay,
        }
        return challenge_payload(base, container, admin=is_admin())
    
    @classmethod
    def update(cls, challenge, request):
        """
        Update challenge data
        
        Args:
            challenge: ContainerChallenge object
            request: Flask request object
        
        Returns:
            Updated challenge
        """
        data = dict(request.form or request.get_json())

        connection_type = data.get('connection_type') or challenge.container_connection_type
        compose_yaml = (str(data['compose_yaml']).strip() if 'compose_yaml' in data
                        else (challenge.compose_yaml or '').strip())

        # Ports and SSH user: validated here, not by the generic loop below
        port_input = {k: data.pop(k) for k in ('port_spec', 'internal_ports', 'internal_port')
                      if k in data}
        if 'ssh_username' in data:
            challenge.ssh_username = _clean_ssh_username(data.pop('ssh_username'), ChallengeUpdateException)

        # Flag settings: validated together, then applied
        try:
            flags = flag_fields(data, {'flag_mode': challenge.flag_mode,
                                       'flag_prefix': challenge.flag_prefix,
                                       'flag_suffix': challenge.flag_suffix,
                                       'random_flag_length': challenge.random_flag_length})
        except FlagPatternError as e:
            raise ChallengeUpdateException(f'Flag: {e}')
        for key in ('flag_pattern', 'flag_mode', 'flag_prefix', 'flag_suffix', 'random_flag_length'):
            data.pop(key, None)
        for key, value in (flags or {}).items():
            setattr(challenge, key, value)

        # Lifetime overrides: validated; empty/0 clears back to the global setting
        try:
            lifetime = clean_lifetime_fields(data)
        except ValueError as e:
            raise ChallengeUpdateException(str(e))
        for key, value in lifetime.items():
            data.pop(key, None)
            setattr(challenge, key, value)

        # Read-only root filesystem and tmpfs (empty tmpfs clears the list)
        try:
            rootfs = clean_rootfs_fields(data)
        except ValueError as e:
            raise ChallengeUpdateException(str(e))
        for key, value in rootfs.items():
            data.pop(key, None)
            setattr(challenge, key, value)

        # Capabilities: unknown or forbidden ones are refused now, not at start
        if 'capabilities' in data:
            try:
                data['capabilities'] = caps_text(data['capabilities'])
            except CapabilityError as e:
                raise ChallengeUpdateException(str(e))

        if compose_yaml:
            # Multi-container mode: validate the compose definition up front
            from .utils.compose import ComposeValidationError, compose_endpoints, get_entry_service, parse_compose
            try:
                services = parse_compose(compose_yaml)
                compose_endpoints(services, connection_type)
            except ComposeValidationError as e:
                raise ChallengeUpdateException(f'Docker Compose: {e}')
            challenge.internal_port = get_entry_service(services)['ports'][0]
        elif port_input or 'compose_yaml' in data or 'connection_type' in data:
            # Recompute (also when compose was just cleared, or when a legacy
            # challenge without port_spec changes its connection type)
            source = port_input or {'port_spec': challenge.port_spec,
                                    'internal_ports': challenge.internal_ports,
                                    'internal_port': challenge.internal_port}
            try:
                fields = challenge_port_fields(source, connection_type,
                                               current_internal_port=challenge.internal_port)
            except PortSpecError as e:
                raise _refused(f'Ports: {e}')
            for key, value in (fields or {}).items():
                setattr(challenge, key, value)

        # Field mapping from UI to DB attributes
        # Note: Some fields have `name=` in column definition for backward compatibility
        field_mapping = {
            'initial': 'container_initial',
            'minimum': 'container_minimum',
            'decay': 'container_decay',
            'connection_type': 'container_connection_type',
            'connection_info': 'container_connection_info',
        }
        
        # Fields to exclude (UI-only fields)
        exclude_fields = {'scoring_type'}
        
        for attr, value in data.items():
            # Skip UI-only fields
            if attr in exclude_fields:
                continue
            
            # Skip if empty, except fields where empty is a valid value
            # (e.g. clearing all extra capabilities must be possible)
            clearable = ('capabilities', 'command', 'container_connection_info')
            # Empty means "unset" for these (resource overrides fall back to
            # global config; clearing compose returns to single-image mode)
            nullable = ('memory_limit', 'cpu_limit', 'compose_yaml')
            db_attr_early = field_mapping.get(attr, attr)
            if value == '':
                if db_attr_early in nullable:
                    setattr(challenge, db_attr_early, None)
                    continue
                if db_attr_early not in clearable:
                    continue
            
            # Map field name to actual attribute
            db_attr = field_mapping.get(attr, attr)
            
            # Convert types
            if db_attr in ('container_initial', 'container_minimum', 'container_decay'):
                value = int(value)
            elif db_attr in ('cpu_limit',):
                value = float(value)
            elif db_attr in ('random_flag_length', 'pids_limit'):
                value = int(value)
            # Security capabilities should be stored as booleans
            elif db_attr in ('drop_all_caps', 'no_new_privileges'):
                value = str(value).lower() in ['true', '1', 'yes']
            
            setattr(challenge, db_attr, value)
        
        # Set initial value
        if 'initial' in data or 'container_initial' in data:
            challenge.value = challenge.container_initial
        
        # Ensure dummy flag exists to prevent "Missing Flags" warning
        from CTFd.models import Flags, db
        existing_flags = Flags.query.filter_by(challenge_id=challenge.id).count()
        if existing_flags == 0:
            dummy_flag = Flags(
                challenge_id=challenge.id,
                type='static',
                content='[Container flag - auto-generated per instance]',
                data=''
            )
            db.session.add(dummy_flag)
        
        db.session.commit()
        
        return challenge
    
    @classmethod
    def delete(cls, challenge):
        """
        Delete the challenge. The database deletes its instance rows with it
        (foreign key); their audit entries are detached first and stay.
        """
        ContainerAuditLog.detach(
            db.session.query(ContainerInstance.id).filter_by(challenge_id=challenge.id))
        super().delete(challenge)

    @classmethod
    def solve(cls, user, team, challenge, request):
        """
        Called when solve is created
        
        Args:
            user: User object
            team: Team object
            challenge: Challenge object
            request: Flask request
        """
        super().solve(user, team, challenge, request)
        
        # Only recalculate value for dynamic challenges
        # Dynamic challenges have container_decay set
        if challenge.container_decay and challenge.container_decay > 0:
            cls.calculate_value(challenge)
    
    @classmethod
    def attempt(cls, challenge, request):
        """
        Validate flag submission
        
        Args:
            challenge: ContainerChallenge object
            request: Flask request with submission
        
        Returns:
            (is_correct: bool, message: str)
        """
        # Get current user
        user = get_current_user()
        if not user:
            return False, "You must be logged in"
        
        # Get account ID based on mode
        mode = get_config('user_mode')
        is_team_mode = (mode == 'teams')
        
        if is_team_mode:
            if not user.team_id:
                return False, "You must be on a team"
            account_id = user.team_id
        else:
            account_id = user.id
        
        # Get submitted flag
        data = request.form or request.get_json()
        submitted_flag = data.get("submission", "").strip()
        
        if not submitted_flag:
            return False, "No flag provided"
        
        # Use anticheat service to validate
        from . import anticheat_service
        import logging
        logger = logging.getLogger(__name__)
        
        result = anticheat_service.check_flag(
            challenge_id=challenge.id,
            account_id=account_id,
            user_id=user.id,
            submitted_flag=submitted_flag
        )
        is_correct, message = result.is_correct, result.message

        logger.info(f"Flag validation result: is_correct={is_correct}, kind={result.kind}, "
                    f"is_cheating={result.is_cheating}")

        # A fresh correct flag stops the instance it belongs to. A flag that
        # was already submitted ("Already solved") stops nothing: with
        # allow_start_after_solve the account may be replaying the challenge
        # in a new instance, which an old flag must not tear down.
        if is_correct and result.kind == FLAG_CORRECT:
            logger.info(f"Correct flag submitted for challenge {challenge.id} by account {account_id}")
            instance = None
            if result.instance_id:
                instance = ContainerInstance.query.filter(
                    ContainerInstance.id == result.instance_id,
                    ContainerInstance.status.in_(['running', 'provisioning'])
                ).first()
            if instance is None and result.instance_id is None:
                # Static flag: the account's running instance of this challenge
                instance = ContainerInstance.query.filter_by(
                    challenge_id=challenge.id,
                    account_id=account_id,
                    status='running'
                ).first()

            if instance:
                logger.info(f"Stopping instance {instance.uuid} after successful solve")
                from . import container_service
                try:
                    container_service.stop_instance(instance, user.id, reason='solved')
                    logger.info(f"Successfully stopped instance {instance.uuid}")
                except Exception as e:
                    logger.error(f"Failed to stop instance {instance.uuid}: {e}", exc_info=True)
            else:
                logger.warning(f"No running instance found for challenge {challenge.id}, account {account_id}")
        
        return is_correct, message
    
    @classmethod
    def calculate_value(cls, challenge):
        """
        Calculate dynamic challenge value based on solves
        Supports both linear and logarithmic decay functions
        
        Only applies to dynamic challenges (where container_decay > 0)
        
        Args:
            challenge: ContainerChallenge object
        
        Returns:
            Updated challenge
        """
        # Skip if not a dynamic challenge
        if not challenge.container_decay or challenge.container_decay == 0:
            return challenge
        
        # Skip if missing required dynamic fields
        if not challenge.container_initial or not challenge.container_minimum:
            return challenge
        
        Model = get_model()
        
        solve_count = (
            Solves.query.join(Model, Solves.account_id == Model.id)
            .filter(
                Solves.challenge_id == challenge.id,
                Model.hidden == False,
                Model.banned == False,
            )
            .count()
        )
        
        # Subtract 1 so first solver gets max points
        if solve_count != 0:
            solve_count -= 1
        
        # Get decay function (default to logarithmic for backward compatibility)
        decay_func = getattr(challenge, 'decay_function', 'logarithmic')
        
        if decay_func == 'linear':
            # Linear decay formula
            value = challenge.container_initial - (challenge.container_decay * solve_count)
        else:
            # Logarithmic (parabolic) decay formula
            # Handle division by zero
            decay = challenge.container_decay if challenge.container_decay > 0 else 1
            
            value = (
                ((challenge.container_minimum - challenge.container_initial) / (decay ** 2))
                * (solve_count ** 2)
            ) + challenge.container_initial
        
        value = math.ceil(value)
        
        if value < challenge.container_minimum:
            value = challenge.container_minimum
        
        challenge.value = value
        db.session.commit()
        
        return challenge


def _clean_ssh_username(value, exception_class):
    """Per-challenge SSH user for ssh endpoints; empty means the default ("ctf")."""
    from .utils.validation import validate_ssh_user
    value = str(value or '').strip()
    if not value:
        return None
    try:
        return validate_ssh_user(value)
    except ValueError as e:
        raise exception_class(f'SSH username: {e}')


# Global service instances
docker_service = None
flag_service = None
container_service = None
anticheat_service = None
port_manager = None
redis_expiration_service = None
notification_service = None


def _restore_ssh_files():
    """
    Recreate the files docker-py needs for SSH mode from the stored settings.

    The private key itself is only kept on disk (~/.ssh of the CTFd user,
    which should be a volume). Keys stored in the database by older versions
    are moved to disk once and removed from the database, so they no longer
    end up in CTFd exports.
    """
    from .utils import ssh_files
    from .utils.settings import ssh_settings
    from .utils.validation import validate_private_key

    try:
        cfg = ContainerConfig.get_all()
        hostname = (cfg.get('ssh_hostname') or '').strip()
        legacy_key = (cfg.get('ssh_key_content') or '').strip()

        if legacy_key and hostname:
            path = ssh_files.key_path(ssh_files.host_alias(hostname))
            if not os.path.exists(path):
                ssh_files.write_key(path, validate_private_key(legacy_key))
            ContainerConfig.delete('ssh_key_content')
            logger.warning(f"Moved the Docker SSH key from the database to {path}")

        if cfg.get('docker_type') != 'ssh' or not hostname:
            return

        host, port, user, known_hosts = ssh_settings(cfg)
        alias, path = ssh_files.install(host, port, user, known_hosts)
        expected = f'ssh://{alias}'
        if cfg.get('docker_socket') != expected:
            ContainerConfig.set('docker_socket', expected)
        logger.info(f"SSH config for Docker host {host}:{port} written (key {path})")
    except FileNotFoundError as e:
        logger.error(
            f"Docker SSH key missing at {e}. Mount a persistent volume on the CTFd "
            f"user's ~/.ssh (/home/ctfd/.ssh) or paste the key again in "
            f"Admin > Containers > Settings."
        )
    except Exception as e:
        logger.error(f"Could not prepare SSH files for the Docker host: {e}")


def load(app: Flask):
    """
    Plugin entry point
    
    Args:
        app: Flask app instance
    """
    global docker_service, flag_service, container_service, anticheat_service, port_manager, redis_expiration_service, notification_service
    
    logger.info("Loading Container Challenge Plugin")
    
    # Create database tables
    app.db.create_all()

    # Add columns that create_all() cannot add to pre-existing tables
    _ensure_schema()

    # Initialize default config
    _initialize_default_config()

    # Rewrite ~/.ssh/config + known_hosts for SSH mode (fresh container)
    _restore_ssh_files()
    
    # Initialize services
    try:
        # Docker service - Try to initialize but don't fail if socket unavailable
        docker_socket = ContainerConfig.get('docker_socket', 'unix://var/run/docker.sock')
        
        # docker-py handles SSH URLs directly
        docker_service = DockerService(
            base_url=docker_socket,
            deployment_id=ContainerConfig.get('deployment_id')
        )
        
        # Test connection but don't fail plugin load if unavailable
        if docker_service.is_connected():
            logger.info(f"Docker service initialized and connected: {docker_socket}")
        else:
            logger.warning(f"Docker service initialized but not connected: {docker_socket}")
            logger.warning("Plugin loaded successfully. Configure Docker in Admin → Containers → Settings")
    except Exception as e:
        logger.warning(f"Docker service initialization failed: {e}")
        logger.warning("Plugin loaded successfully. Configure Docker in Admin → Containers → Settings")
        # Create a dummy docker service that will fail gracefully
        try:
            docker_service = DockerService(
                base_url=docker_socket if 'docker_socket' in locals() else 'unix://var/run/docker.sock',
                deployment_id=ContainerConfig.get('deployment_id')
            )
        except:
            docker_service = None
    
    # Flag service
    flag_service = FlagService()
    logger.info("Flag service initialized")
    
    # Port manager
    port_start = int(ContainerConfig.get('port_range_start', 30000))
    port_end = int(ContainerConfig.get('port_range_end', 31000))
    port_manager = PortManager(port_start, port_end)
    logger.info(f"Port manager initialized: {port_start}-{port_end}")

    # Notification service
    notification_service = NotificationService()
    logger.info("Notification service initialized")
    
    # Container service
    if docker_service:
        container_service = ContainerService(docker_service, flag_service, port_manager, notification_service)
        logger.info("Container service initialized")
    else:
        logger.warning("Container service not initialized (Docker unavailable)")
    
    # Anticheat service
    anticheat_service = AntiCheatService(flag_service, notification_service)
    logger.info("Anticheat service initialized")
    
    # Redis expiration service (for accurate container killing)
    from .services import RedisExpirationService
    redis_expiration_service = RedisExpirationService(
        app=app,
        container_service_getter=lambda: container_service
    )
    redis_expiration_service.start_listener()
    logger.info("Redis expiration service initialized and listener started")
    
    # Register challenge type
    CHALLENGE_CLASSES["container"] = ContainerChallengeType
    logger.info("Registered container challenge type")
    
    # Register plugin assets
    register_plugin_assets_directory(
        app, base_path="/plugins/containers/assets/"
    )

    # Global script: colors challenge-board tiles that have a running instance
    register_plugin_script('/plugins/containers/assets/board.js')
    
    # Register template folder
    from jinja2 import FileSystemLoader, ChoiceLoader
    from os import path
    plugin_dir = path.dirname(__file__)
    template_folder = path.join(plugin_dir, 'templates')
    
    # Add plugin templates to Jinja loader
    if isinstance(app.jinja_loader, ChoiceLoader):
        loaders = list(app.jinja_loader.loaders)
        loaders.insert(0, FileSystemLoader(template_folder))
        app.jinja_loader = ChoiceLoader(loaders)
    else:
        app.jinja_loader = ChoiceLoader([
            FileSystemLoader(template_folder),
            app.jinja_loader
        ])
    logger.info(f"Registered template folder: {template_folder}")
    
    # Inject services into routes
    set_user_services(container_service, flag_service, anticheat_service)
    set_admin_services(docker_service, container_service, anticheat_service, flag_service)
    
    # Register blueprints
    app.register_blueprint(user_bp)
    app.register_blueprint(admin_bp)
    logger.info("Registered blueprints")
    
    # Setup background jobs
    _setup_background_jobs(app)
    
    logger.info("Container Challenge Plugin loaded successfully")


def _ensure_schema():
    """
    Lightweight auto-migration: create_all() does not ALTER existing tables,
    so plugin upgrades on a live database need explicit ADD COLUMN calls.
    """
    from sqlalchemy import inspect, text

    # Resolve table names from the models (ContainerChallenge maps to its own
    # joined-inheritance table, not to 'challenges')
    needed = {
        ContainerChallenge.__table__.name: {
            'compose_yaml': 'TEXT',
            'port_spec': 'TEXT',
            'ssh_username': 'VARCHAR(64)',
            # Present since the first version; listed so a table created by
            # an older fork without them still gets them
            'timeout_minutes': 'INTEGER',
            'max_renewals': 'INTEGER',
            # NULL on existing rows reads as "off"
            'read_only_rootfs': 'BOOLEAN',
            'tmpfs': 'TEXT',
        },
        ContainerInstance.__table__.name: {'container_ids': 'JSON'},
    }

    try:
        inspector = inspect(db.engine)
        for table, columns in needed.items():
            existing = {c['name'] for c in inspector.get_columns(table)}
            for column, col_type in columns.items():
                if column not in existing:
                    db.session.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}"))
                    db.session.commit()
                    logger.info(f"Schema migration: added {table}.{column}")
    except Exception as e:
        db.session.rollback()
        logger.error(f"Schema auto-migration failed: {e}")


def _initialize_default_config():
    """Initialize default configuration if not exists"""
    defaults = {
        'docker_socket': 'unix://var/run/docker.sock',
        'connection_host': 'localhost',
        'port_range_start': '30000',
        'port_range_end': '31000',
        'default_timeout': '60',
        'max_renewals': '3',
        'renew_extension_minutes': '5',
        'allow_start_after_solve': 'false',
        'max_memory': '512m',
        'max_cpu': '0.5',
    }
    
    for key, value in defaults.items():
        if ContainerConfig.get(key) is None:
            ContainerConfig.set(key, value)
            logger.info(f"Set default config: {key}={value}")

    # Unique ID of this deployment, generated once. Stamped on every container
    # so multiple CTFd instances can share one Docker host safely.
    if ContainerConfig.get('deployment_id') is None:
        import uuid
        deployment_id = uuid.uuid4().hex[:12]
        ContainerConfig.set('deployment_id', deployment_id)
        logger.info(f"Generated deployment ID: {deployment_id}")


def _setup_background_jobs(app):
    """
    Schedule the background jobs (APScheduler, one scheduler per worker).

    With several gunicorn workers each worker loads the plugin and starts
    its own scheduler; a Redis lease per job lets only one worker run it
    (utils/joblock.py). Without Redis every worker runs every job.
    """
    try:
        from apscheduler.schedulers.background import BackgroundScheduler
        from .services.redis_service import raw_redis_client
        from .utils.joblock import JobLease, lease_ttl

        if not container_service:
            logger.warning("Background jobs not scheduled (container service unavailable)")
            return

        scheduler = BackgroundScheduler()
        lease = JobLease(raw_redis_client)

        def add_job(job_id, func, seconds):
            ttl = lease_ttl(seconds)

            def run():
                if not lease.acquire(job_id, ttl):
                    logger.debug(f"Job {job_id} runs in another worker")
                    return
                _run_with_app_context(app, func)

            scheduler.add_job(func=run, trigger="interval", seconds=seconds, id=job_id)

        # Expired instances: backup for the Redis-based expiry
        add_job('cleanup_expired', container_service.cleanup_expired_instances, 60)
        # Recover stuck instances, sync DB with Docker, infrastructure alerts
        add_job('recover_stale', container_service.recover_stale_instances, 60)
        add_job('reconcile_docker', container_service.reconcile_with_docker, 60)
        add_job('infra_check', container_service.check_infrastructure, 60)
        logger.info("Scheduled: cleanup_expired_instances + recover_stale_instances + "
                    "reconcile_with_docker + check_infrastructure (every 1 minute)")
        # Old stopped/error rows
        add_job('cleanup_old', container_service.cleanup_old_instances, 3600)
        logger.info("Scheduled: cleanup_old_instances (every 1 hour)")

        scheduler.start()

        # Shutdown scheduler on app exit
        import atexit
        atexit.register(lambda: scheduler.shutdown())

    except ImportError:
        logger.warning("APScheduler not installed, background jobs disabled")
    except Exception as e:
        logger.error(f"Failed to setup background jobs: {e}")


def _run_with_app_context(app, func):
    """Run function with app context"""
    with app.app_context():
        try:
            func()
        except Exception as e:
            logger.error(f"Error in background job: {e}")
