"""
Linux capabilities a challenge may add back (all are dropped by default).

Every container starts with ``cap_drop=ALL``; a challenge lists the
capabilities its image needs and only those in ALLOWED_CAPS are accepted.
The list is checked when a challenge is saved (admin forms, CSV import,
API, compose ``cap_add``), so a typo or a forbidden capability is an error
for the admin then, not a container that fails later. At start the list is
filtered once more (filter_caps) for rows saved before this check existed.

Not allowed, because they act on the Docker host itself rather than on the
container, or break out of it: SYS_MODULE (load kernel modules), SYS_TIME
(set the host clock; time is not namespaced), SYS_RAWIO, SYS_BOOT, MAC_*,
BPF, PERFMON and the rest of FORBIDDEN_CAPS. SYS_ADMIN stays available for
the few challenges that need it, but is flagged as dangerous in the admin UI.
"""

ALLOWED_CAPS = frozenset({
    'CHOWN', 'SETUID', 'SETGID', 'SYS_CHROOT', 'AUDIT_WRITE',
    'DAC_READ_SEARCH', 'DAC_OVERRIDE', 'NET_ADMIN', 'NET_RAW',
    'NET_BIND_SERVICE', 'SYS_PTRACE', 'KILL', 'SYS_ADMIN',
})

#: Every capability name of Linux (capabilities(7)), as Docker spells them.
LINUX_CAPS = frozenset({
    'AUDIT_CONTROL', 'AUDIT_READ', 'AUDIT_WRITE', 'BLOCK_SUSPEND', 'BPF',
    'CHECKPOINT_RESTORE', 'CHOWN', 'DAC_OVERRIDE', 'DAC_READ_SEARCH', 'FOWNER',
    'FSETID', 'IPC_LOCK', 'IPC_OWNER', 'KILL', 'LEASE', 'LINUX_IMMUTABLE',
    'MAC_ADMIN', 'MAC_OVERRIDE', 'MKNOD', 'NET_ADMIN', 'NET_BIND_SERVICE',
    'NET_BROADCAST', 'NET_RAW', 'PERFMON', 'SETFCAP', 'SETGID', 'SETPCAP',
    'SETUID', 'SYS_ADMIN', 'SYS_BOOT', 'SYS_CHROOT', 'SYS_MODULE', 'SYS_NICE',
    'SYS_PACCT', 'SYS_PTRACE', 'SYS_RAWIO', 'SYS_RESOURCE', 'SYS_TIME',
    'SYS_TTY_CONFIG', 'SYSLOG', 'WAKE_ALARM',
})

#: Real capabilities a challenge may not request
FORBIDDEN_CAPS = LINUX_CAPS - ALLOWED_CAPS

#: Accepted in the capabilities field: commas, semicolons or white space
_SEPARATORS = (',', ';', '\n', '\t', ' ')


class CapabilityError(ValueError):
    """Unknown or forbidden capability; the message is meant for the admin."""


def _name(cap) -> str:
    name = str(cap).strip().upper()
    if name.startswith('CAP_'):
        name = name[4:]
    return name


def split_caps(value) -> list:
    """
    Capability names from a list or a "CHOWN, SETUID; cap_kill" string:
    upper-cased, ``CAP_`` prefix removed, empty entries and duplicates
    dropped, order kept.
    """
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        pieces = list(value)
    else:
        text = str(value)
        for sep in _SEPARATORS[1:]:
            text = text.replace(sep, ',')
        pieces = text.split(',')
    names = []
    for piece in pieces:
        name = _name(piece)
        if name and name not in names:
            names.append(name)
    return names


def allowed_list() -> str:
    return ', '.join(sorted(ALLOWED_CAPS))


def validate_caps(value) -> list:
    """
    The requested capabilities, normalised (see split_caps). Raises
    CapabilityError naming every refused entry and listing what is allowed.
    """
    names = split_caps(value)
    unknown = [n for n in names if n not in LINUX_CAPS and n != 'ALL']
    forbidden = [n for n in names if n in FORBIDDEN_CAPS or n == 'ALL']
    problems = []
    if forbidden:
        problems.append('not allowed: ' + ', '.join(forbidden))
    if unknown:
        problems.append('not a Linux capability: ' + ', '.join(unknown))
    if problems:
        raise CapabilityError(
            f"Capabilities: {'; '.join(problems)}. Allowed: {allowed_list()}"
        )
    return names


def caps_text(value) -> str:
    """Validated canonical form stored in the challenge ("CHOWN,SETUID")."""
    return ','.join(validate_caps(value))


def filter_caps(requested):
    """
    Returns (allowed, dropped), both upper-cased, order kept, duplicates
    removed. A leading ``CAP_`` is accepted. Used at container start as a
    last line of defence for values stored before validation existed.
    """
    allowed, dropped = [], []
    for cap in requested or []:
        name = _name(cap)
        if not name or name in allowed or name in dropped:
            continue
        (allowed if name in ALLOWED_CAPS else dropped).append(name)
    return allowed, dropped
