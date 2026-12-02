"""
Files the SSH transport of docker-py needs, kept in ~/.ssh of the CTFd user.

docker-py (paramiko) reads ~/.ssh/config and ~/.ssh/known_hosts, so those
two files live there. The private key lives next to them and nowhere else:
it is not stored in the database, which keeps it out of CTFd exports and
backups. Mount a volume on the CTFd user's ~/.ssh (``/home/ctfd/.ssh`` in
the official image) so the key survives container recreation; config and
known_hosts are rewritten from the plugin settings at every start anyway.

All values passed in here must already be validated (utils/validation.py).
"""
import os
import re
import tempfile

BEGIN = '# CTFd Docker Plugin - Auto-generated'


def ssh_dir() -> str:
    return os.path.expanduser('~/.ssh')


def host_alias(hostname: str) -> str:
    return 'ctfd-docker-' + re.sub(r'[^a-zA-Z0-9.-]', '_', hostname)


def key_path(alias: str, directory=None) -> str:
    return os.path.join(directory or ssh_dir(), f'{alias}_key')


def _atomic_write(path, content, mode):
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix='.tmp-')
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_key(path, key_text):
    """Write the private key with mode 600 (directory 700)."""
    _atomic_write(path, key_text, 0o600)
    os.chmod(os.path.dirname(path), 0o700)


def config_block(alias, hostname, port, user, identity_file, known_hosts_file) -> str:
    return (
        f'{BEGIN}\n'
        f'Host {alias}\n'
        f'    HostName {hostname}\n'
        f'    User {user}\n'
        f'    Port {int(port)}\n'
        f'    IdentityFile {identity_file}\n'
        f'    IdentitiesOnly yes\n'
        f'    StrictHostKeyChecking yes\n'
        f'    UserKnownHostsFile {known_hosts_file}\n'
    )


def merge_config(existing: str, alias: str, block: str) -> str:
    """Replace the ``Host <alias>`` section (and our marker comment) in an ssh config."""
    out, skipping = [], False
    for line in existing.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith('host ') or stripped.lower().startswith('match '):
            skipping = stripped.split()[1:] == [alias]
        if skipping or stripped == BEGIN:
            continue
        out.append(line)
    while out and not out[-1].strip():
        out.pop()
    text = '\n'.join(out)
    return (text + '\n\n' if text else '') + block


def merge_known_hosts(existing: str, hostname: str, port: int, new_lines) -> str:
    """Drop previous entries for host:port, then append the new ones."""
    if int(port) == 22:
        targets = {hostname, f'[{hostname}]:22'}
    else:
        targets = {f'[{hostname}]:{port}'}
    kept = []
    for line in existing.splitlines():
        fields = line.split()
        if fields and not line.lstrip().startswith('#') and targets & set(fields[0].split(',')):
            continue
        if line.strip():
            kept.append(line)
    return '\n'.join(kept + list(new_lines)) + '\n'


def install(hostname, port, user, known_hosts_lines, key_text=None, directory=None):
    """
    Write config + known_hosts for the Docker host, and the key if given.

    Returns (alias, key_path). Raises FileNotFoundError when no key is given
    and none is installed yet.
    """
    directory = directory or ssh_dir()
    os.makedirs(directory, mode=0o700, exist_ok=True)
    alias = host_alias(hostname)
    kpath = key_path(alias, directory)
    if key_text:
        write_key(kpath, key_text)
    elif not os.path.exists(kpath):
        raise FileNotFoundError(kpath)

    kh_path = os.path.join(directory, 'known_hosts')
    existing = open(kh_path).read() if os.path.exists(kh_path) else ''
    _atomic_write(kh_path, merge_known_hosts(existing, hostname, port, known_hosts_lines), 0o644)

    cfg_path = os.path.join(directory, 'config')
    existing = open(cfg_path).read() if os.path.exists(cfg_path) else ''
    block = config_block(alias, hostname, port, user, kpath, kh_path)
    _atomic_write(cfg_path, merge_config(existing, alias, block), 0o600)
    return alias, kpath
