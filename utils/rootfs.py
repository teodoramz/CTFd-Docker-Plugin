"""
Read-only root filesystem and tmpfs mounts.

A challenge may run with a read-only root filesystem (``read_only_rootfs``);
the paths its image must still write to are listed as tmpfs mounts, written
like Docker's ``--tmpfs``, comma separated:

    /tmp:size=16m, /run, /var/cache/nginx:size=8m,mode=1777

Each entry is an absolute path, optionally followed by ``:`` and mount
options. Options are themselves comma separated, so a new entry starts at
every piece that begins with ``/``. Newlines and ``;`` also separate entries.

Allowed options: ``size`` (bytes with k/m/g), ``mode`` (octal), ``uid``,
``gid``, ``nr_inodes`` and the flags ``rw``, ``ro``, ``exec``, ``noexec``,
``nosuid``, ``nodev``. Docker mounts every tmpfs ``noexec,nosuid,nodev``
unless an option says otherwise; ``suid`` and ``dev`` are refused. Data in
a tmpfs is kept in memory and counts toward the container's memory limit.
"""
import posixpath
import re

MAX_ENTRIES = 10
MAX_PATH = 200
MAX_TEXT = 2000

_PATH = re.compile(r'^/[A-Za-z0-9._/-]*$')
_SIZE = re.compile(r'^\d+[kmg]?$')
_MODE = re.compile(r'^[0-7]{3,4}$')
_NUMBER = re.compile(r'^\d{1,10}$')

FLAGS = ('rw', 'ro', 'exec', 'noexec', 'nosuid', 'nodev')
VALUE_OPTIONS = {
    'size': _SIZE,
    'mode': _MODE,
    'uid': _NUMBER,
    'gid': _NUMBER,
    'nr_inodes': re.compile(r'^\d+[kmg]?$'),
}
#: Paths Docker or the kernel own; a tmpfs there breaks the container or hides
#: what the runtime set up
FORBIDDEN_ROOTS = ('/proc', '/sys', '/dev')


class TmpfsError(ValueError):
    """Invalid tmpfs list; the message is meant for the admin."""


def _split(text):
    """Entries as raw strings ("/tmp:size=16m,mode=1777")."""
    entries = []
    for chunk in re.split(r'[\n;]', text):
        for piece in chunk.split(','):
            piece = piece.strip()
            if not piece:
                continue
            if piece.startswith('/') or not entries:
                entries.append(piece)
            else:
                entries[-1] += ',' + piece
    return entries


def _check_path(path, entry):
    if not _PATH.match(path):
        raise TmpfsError(f'tmpfs "{entry}": the path must be absolute and use only letters, digits, '
                         f'".", "_", "-" and "/"')
    if len(path) > MAX_PATH:
        raise TmpfsError(f'tmpfs "{entry}": the path is too long')
    clean = posixpath.normpath(path)
    if path == '/':
        raise TmpfsError('tmpfs on "/" is not allowed (turn the read-only root filesystem off instead)')
    if '//' in path or clean != path.rstrip('/') or '..' in path.split('/'):
        raise TmpfsError(f'tmpfs "{entry}": write the path without "..", "." or "//"')
    for root in FORBIDDEN_ROOTS:
        if clean == root or clean.startswith(root + '/'):
            raise TmpfsError(f'tmpfs on {clean} is not allowed ({root} belongs to the container runtime)')
    return clean


def _check_options(text, entry):
    options = []
    seen = set()
    for raw in text.split(','):
        option = raw.strip().lower()
        if not option:
            continue
        key, _, value = option.partition('=')
        if value:
            pattern = VALUE_OPTIONS.get(key)
            if pattern is None:
                raise TmpfsError(f'tmpfs "{entry}": unknown option "{key}" '
                                 f'(allowed: {", ".join(sorted(VALUE_OPTIONS))}, {", ".join(FLAGS)})')
            if not pattern.match(value):
                raise TmpfsError(f'tmpfs "{entry}": bad value for {key} ("{value}")')
        elif key not in FLAGS:
            if key in VALUE_OPTIONS:
                raise TmpfsError(f'tmpfs "{entry}": {key} needs a value, e.g. size=16m')
            raise TmpfsError(f'tmpfs "{entry}": option "{key}" is not allowed '
                             f'(allowed: {", ".join(sorted(VALUE_OPTIONS))}, {", ".join(FLAGS)})')
        if key in seen:
            raise TmpfsError(f'tmpfs "{entry}": option "{key}" is given twice')
        seen.add(key)
        options.append(f'{key}={value}' if value else key)
    return ','.join(options)


def parse_tmpfs(text) -> list:
    """
    [(path, options)] in the order given. Empty text gives [].
    Raises TmpfsError with a message for the admin.
    """
    if text is None:
        return []
    if not isinstance(text, str):
        if isinstance(text, (list, tuple)):
            text = ', '.join(str(t) for t in text)
        else:
            raise TmpfsError('tmpfs must be text such as "/tmp:size=16m, /run"')
    text = text.strip()
    if not text:
        return []
    if len(text) > MAX_TEXT:
        raise TmpfsError('tmpfs list is too long')
    mounts = []
    paths = set()
    for entry in _split(text):
        if not entry.startswith('/'):
            raise TmpfsError(f'tmpfs "{entry}": each entry starts with an absolute path, e.g. /tmp:size=16m')
        path, _, options = entry.partition(':')
        path = _check_path(path, entry)
        if path in paths:
            raise TmpfsError(f'tmpfs path {path} is listed twice')
        paths.add(path)
        mounts.append((path, _check_options(options, entry)))
    if len(mounts) > MAX_ENTRIES:
        raise TmpfsError(f'at most {MAX_ENTRIES} tmpfs mounts')
    return mounts


def format_tmpfs(mounts) -> str:
    """Canonical text stored in the challenge ("/tmp:size=16m, /run")."""
    return ', '.join(f'{path}:{options}' if options else path for path, options in mounts)


def normalize_tmpfs(text):
    """Validated canonical text, or None when there is nothing to mount."""
    return format_tmpfs(parse_tmpfs(text)) or None


def tmpfs_mounts(text) -> dict:
    """{path: options} as docker-py's ``tmpfs=`` argument wants it."""
    return {path: options for path, options in parse_tmpfs(text)}


def parse_bool(value, default=False) -> bool:
    """Form/CSV/JSON boolean ("true", "1", "yes", "on", True); empty gives the default."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if not text:
        return default
    if text in ('true', '1', 'yes', 'on'):
        return True
    if text in ('false', '0', 'no', 'off'):
        return False
    raise ValueError(f'"{value}" is not true or false')


def clean_rootfs_fields(data: dict) -> dict:
    """
    Validate ``read_only_rootfs`` / ``tmpfs`` present in ``data``. Returns
    only the keys that were present, cleaned. Raises ValueError.
    """
    out = {}
    if 'read_only_rootfs' in data:
        try:
            out['read_only_rootfs'] = parse_bool(data['read_only_rootfs'])
        except ValueError as e:
            raise ValueError(f'Read-only root filesystem: {e}')
    if 'tmpfs' in data:
        out['tmpfs'] = normalize_tmpfs(data['tmpfs'])
    return out
