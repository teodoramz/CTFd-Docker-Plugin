"""
What ContainerChallengeType.read() returns to whom.

CTFd serves read() to players at GET /api/v1/challenges/<id>. Container
settings (image names, compose YAML with its environment, capabilities,
limits, command lines, flag settings) are for admins only; the player view
gets its connection details from /api/v1/containers/* once an instance runs.
"""

#: Keys that must never reach a non-admin.
ADMIN_ONLY_FIELDS = frozenset({
    'image', 'internal_port', 'internal_ports', 'port_spec', 'ssh_username',
    'command', 'compose_yaml', 'connection_type',
    'capabilities', 'drop_all_caps', 'no_new_privileges',
    'pids_limit', 'memory_limit', 'cpu_limit', 'read_only_rootfs', 'tmpfs',
    'timeout_minutes', 'max_renewals', 'effective_timeout_minutes', 'effective_max_renewals',
    'flag_mode', 'flag_prefix', 'flag_suffix', 'random_flag_length',
})


def challenge_payload(base: dict, container: dict, admin: bool) -> dict:
    """
    Args:
        base: CTFd's own read() fields for the challenge
        container: the container-specific fields (admin form values)
        admin: whether the caller is an admin
    """
    data = dict(base)
    if admin:
        data.update(container)
        return data
    for key in ADMIN_ONLY_FIELDS:
        data.pop(key, None)
    return data
