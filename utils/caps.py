"""
Linux capabilities a challenge may add back (all are dropped by default).

Not allowed, because they act on the Docker host itself rather than on the
container: SYS_MODULE (load kernel modules) and SYS_TIME (set the host
clock; time is not namespaced). SYS_ADMIN stays available for the few
challenges that need it, but is flagged as dangerous in the admin UI.
"""

ALLOWED_CAPS = frozenset({
    'CHOWN', 'SETUID', 'SETGID', 'SYS_CHROOT', 'AUDIT_WRITE',
    'DAC_READ_SEARCH', 'DAC_OVERRIDE', 'NET_ADMIN', 'NET_RAW',
    'NET_BIND_SERVICE', 'SYS_PTRACE', 'KILL', 'SYS_ADMIN',
})


def filter_caps(requested):
    """
    Returns (allowed, dropped), both upper-cased, order kept, duplicates
    removed. A leading ``CAP_`` is accepted.
    """
    allowed, dropped = [], []
    for cap in requested or []:
        name = str(cap).strip().upper()
        if name.startswith('CAP_'):
            name = name[4:]
        if not name or name in allowed or name in dropped:
            continue
        (allowed if name in ALLOWED_CAPS else dropped).append(name)
    return allowed, dropped
