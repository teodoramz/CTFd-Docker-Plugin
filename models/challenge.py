"""
Container Challenge Model
"""
from CTFd.models import db, Challenges


class ContainerChallenge(Challenges):
    """
    Container challenge type - spawns Docker container for each team/user
    """
    __mapper_args__ = {"polymorphic_identity": "container"}
    __table_args__ = {'extend_existing': True}
    
    id = db.Column(
        db.Integer, 
        db.ForeignKey("challenges.id", ondelete="CASCADE"), 
        primary_key=True
    )
    
    # Docker configuration
    image = db.Column(db.String(255), nullable=False)
    internal_port = db.Column(db.Integer, nullable=False, default=22)
    internal_ports = db.Column(db.Text, default="")  # Comma separated list of ports: "80,22"
    command = db.Column(db.Text, default="")

    # Labelled ports, canonical "label:port:protocol, ..." (utils/ports.py).
    # internal_ports/internal_port are kept as numbers-only mirrors of it.
    # NULL on challenges created before labelled ports: derived from the
    # legacy columns then.
    port_spec = db.Column(db.Text, nullable=True)
    # User shown in the ssh command of ssh endpoints (NULL = "ctf")
    ssh_username = db.Column(db.String(64), nullable=True)

    # Multi-container mode: docker-compose subset (see services/compose_parser.py).
    # When set, it takes precedence over image/internal_port(s)/command.
    compose_yaml = db.Column(db.Text, nullable=True)

    def is_compose(self):
        """Challenge uses the multi-container (compose) mode"""
        return bool(self.compose_yaml and self.compose_yaml.strip())

    def get_endpoints(self):
        """
        Labelled endpoints in admin order: [{'label', 'port', 'protocol'}]
        (plus 'service' in compose mode). Raises PortSpecError /
        ComposeValidationError on invalid stored data.
        """
        from ..utils.ports import challenge_endpoints
        if self.is_compose():
            from ..utils.compose import compose_endpoints, parse_compose
            return compose_endpoints(parse_compose(self.compose_yaml), self.container_connection_type)
        return challenge_endpoints(self.port_spec, self.internal_ports, self.internal_port,
                                   self.container_connection_type)

    def get_ssh_username(self):
        from ..utils.ports import DEFAULT_SSH_USERNAME
        return (self.ssh_username or '').strip() or DEFAULT_SSH_USERNAME

    capabilities = db.Column(db.Text, default="")
    drop_all_caps = db.Column(db.Boolean, default=True)
    no_new_privileges = db.Column(db.Boolean, default=True)
    
    # Connection info for users
    container_connection_type = db.Column(
        db.String(20), 
        default="ssh",
        name="connection_type"
    )  # ssh, http, nc, custom
    container_connection_info = db.Column(
        db.Text, 
        default="",
        name="connection_info"
    )  # Extra info to display
    
    # Resource limits - per-challenge override; empty/NULL falls back to
    # the global config values (Admin -> Containers -> Settings)
    memory_limit = db.Column(db.String(20), nullable=True)
    cpu_limit = db.Column(db.Float, nullable=True)
    pids_limit = db.Column(db.Integer, default=100)
    
    # Container lifecycle: per-challenge overrides of the global settings
    # default_timeout / max_renewals. NULL or 0 = use the global value
    # (utils/lifetime.py).
    timeout_minutes = db.Column(db.Integer, nullable=True)
    max_renewals = db.Column(db.Integer, nullable=True)

    # Read-only root filesystem (NULL on older rows = off) and tmpfs mounts
    # for the paths the image must write to, canonical "/tmp:size=16m, /run"
    # (utils/rootfs.py). tmpfs applies with or without read_only_rootfs.
    read_only_rootfs = db.Column(db.Boolean, default=False)
    tmpfs = db.Column(db.Text, nullable=True)

    def get_read_only_rootfs(self):
        return bool(self.read_only_rootfs)

    def get_tmpfs(self):
        """tmpfs mounts as {path: options} for docker-py ({} when none)"""
        from ..utils.rootfs import tmpfs_mounts
        return tmpfs_mounts(self.tmpfs)

    def get_timeout_minutes(self):
        """
        Instance lifetime in minutes: the challenge's own timeout when set,
        else the global setting. There is no "never expires": values below 1
        (older versions documented 0 as infinite, but it made instances
        expire immediately) fall back to the global value, then to 60.
        """
        from ..models.config import ContainerConfig
        from ..utils.lifetime import effective_timeout
        return effective_timeout(self.timeout_minutes, ContainerConfig.get('default_timeout', '60'))

    def get_renew_minutes(self):
        """Minutes one renewal adds (global setting, 1-1440, default 5)"""
        from ..models.config import ContainerConfig
        from ..utils.lifetime import renew_minutes
        return renew_minutes(ContainerConfig.get('renew_extension_minutes', '5'))

    def get_max_renewals(self):
        """Renewals allowed: the challenge's own value when set, else the global setting"""
        from ..models.config import ContainerConfig
        from ..utils.lifetime import effective_max_renewals
        return effective_max_renewals(self.max_renewals, ContainerConfig.get('max_renewals', '3'))

    def get_lifetime_summary(self):
        """Effective lifetime/renewals and whether each comes from the challenge or the global setting"""
        from ..models.config import ContainerConfig
        from ..utils.lifetime import lifetime_summary
        return lifetime_summary(self.timeout_minutes, self.max_renewals,
                                ContainerConfig.get('default_timeout', '60'),
                                ContainerConfig.get('max_renewals', '3'))
    
    def get_memory_limit(self):
        """Get memory limit: per-challenge override, else global config"""
        if self.memory_limit:
            return self.memory_limit
        from ..models.config import ContainerConfig
        return ContainerConfig.get('max_memory', '512m')

    def get_cpu_limit(self):
        """Get CPU limit: per-challenge override, else global config"""
        if self.cpu_limit:
            return float(self.cpu_limit)
        from ..models.config import ContainerConfig
        return float(ContainerConfig.get('max_cpu', '0.5'))
    
    # Flag configuration
    flag_mode = db.Column(
        db.String(20), 
        default="random"
    )  # "random" or "static"
    flag_prefix = db.Column(db.String(1024), default="CTF{")
    flag_suffix = db.Column(db.String(1024), default="}")
    random_flag_length = db.Column(db.Integer, default=16)
    
    # Dynamic scoring (like CTFd dynamic challenges)
    container_initial = db.Column(db.Integer, default=500, name="initial")
    container_minimum = db.Column(db.Integer, default=100, name="minimum")
    container_decay = db.Column(db.Integer, default=20, name="decay")
    decay_function = db.Column(db.String(32), default="logarithmic")  # linear or logarithmic
    
    
    @property
    def container_initial(self):
        return self.initial

    @container_initial.setter
    def container_initial(self, value):
        self.initial = value

    @property
    def container_decay(self):
        return self.decay

    @container_decay.setter
    def container_decay(self, value):
        self.decay = value

    @property
    def container_minimum(self):
        return self.minimum

    @container_minimum.setter
    def container_minimum(self, value):
        self.minimum = value

    @property
    def decay_function(self):
        return getattr(self, 'function', 'logarithmic')

    @decay_function.setter
    def decay_function(self, value):
        self.function = value

    def __init__(self, *args, **kwargs):
        super(ContainerChallenge, self).__init__(**kwargs)
        # Set initial value
        if "container_initial" in kwargs:
            self.value = kwargs["container_initial"]
        elif "initial" in kwargs:
            self.value = kwargs["initial"]
