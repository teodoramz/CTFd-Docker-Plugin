"""
Validation of admin settings.

Several of these values end up in files that other programs parse (the SSH
client config, known_hosts) or in links shown to players, so anything with
whitespace, newlines or shell/URL syntax is refused instead of being written
through. Every function returns the normalised value or raises ValueError
with a message meant for the admin.
"""
import base64
import binascii
import ipaddress
import re

_LABEL = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$')
_SSH_USER = re.compile(r'^[A-Za-z_][A-Za-z0-9_.-]{0,31}$')
_DOCKER_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$')
_MEMORY = re.compile(r'^\d+(?:\.\d+)?[bkmgBKMG]?$')

KNOWN_HOST_KEY_TYPES = frozenset({
    'ssh-ed25519', 'ssh-rsa', 'ssh-dss',
    'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521',
    'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com',
})


def validate_host(value, field='Hostname', allow_empty=False) -> str:
    """A DNS name or an IPv4/IPv6 address, without scheme, port or path."""
    value = (value or '').strip()
    if not value:
        if allow_empty:
            return ''
        raise ValueError(f'{field} is required')
    try:
        return str(ipaddress.ip_address(value.strip('[]')))
    except ValueError:
        pass
    if len(value) > 253 or not all(_LABEL.match(part) for part in value.split('.')):
        raise ValueError(
            f'{field} must be a hostname or IP address only (no http://, port, '
            f'path or spaces), got "{value[:80]}"'
        )
    return value


def validate_port(value, field='Port', minimum=1, maximum=65535) -> int:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError(f'{field} must be a number')
    if not minimum <= port <= maximum:
        raise ValueError(f'{field} must be between {minimum} and {maximum}')
    return port


def validate_int(value, field, minimum=None, maximum=None) -> int:
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError(f'{field} must be a whole number')
    if minimum is not None and number < minimum:
        raise ValueError(f'{field} must be at least {minimum}')
    if maximum is not None and number > maximum:
        raise ValueError(f'{field} must be at most {maximum}')
    return number


def validate_ssh_user(value) -> str:
    value = (value or '').strip()
    if not _SSH_USER.match(value):
        raise ValueError(
            'SSH user must be a plain user name (letters, digits, "_", ".", "-", '
            'not starting with a digit or "-")'
        )
    return value


def validate_private_key(text) -> str:
    """
    An unencrypted private key in PEM/OpenSSH format. Returns it with Unix
    line endings and a trailing newline (OpenSSH refuses keys without one).
    """
    text = (text or '').replace('\r\n', '\n').replace('\r', '\n').strip()
    if not text:
        raise ValueError('SSH private key is empty')
    lines = text.split('\n')
    if not (lines[0].startswith('-----BEGIN ') and lines[0].endswith('PRIVATE KEY-----')
            and lines[-1].startswith('-----END ') and lines[-1].endswith('PRIVATE KEY-----')):
        raise ValueError(
            'SSH private key must be the full key file, from "-----BEGIN ... PRIVATE KEY-----" '
            'to "-----END ... PRIVATE KEY-----"'
        )
    if 'ENCRYPTED' in text:
        raise ValueError('SSH private key must not be passphrase-protected')
    return text + '\n'


def _host_patterns_for(hostname, port):
    if int(port) == 22:
        return {hostname, f'[{hostname}]:22'}
    return {f'[{hostname}]:{port}'}


def validate_known_hosts(text, hostname, port=22) -> list:
    """
    known_hosts lines for the Docker host, e.g. the output of
    ``ssh-keyscan -p PORT HOST``. Every line must be a host key for that
    exact host and port (``[host]:port`` when the port is not 22) or a
    hashed entry. Returns the cleaned lines.
    """
    patterns = _host_patterns_for(hostname, port)
    lines = []
    for raw in (text or '').replace('\r', '\n').split('\n'):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split()
        if len(parts) < 3:
            raise ValueError(f'Known hosts line is incomplete: "{line[:60]}"')
        hosts, key_type, key = parts[0], parts[1], parts[2]
        if hosts.startswith('@'):
            raise ValueError('Known hosts markers (@cert-authority, @revoked) are not supported')
        if key_type not in KNOWN_HOST_KEY_TYPES:
            raise ValueError(f'Unknown host key type "{key_type[:40]}"')
        try:
            base64.b64decode(key, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError('Known hosts key is not valid base64')
        if not hosts.startswith('|1|') and not patterns & set(hosts.split(',')):
            want = ' or '.join(sorted(patterns))
            raise ValueError(
                f'Known hosts entry is for "{hosts[:60]}" but the plugin connects to {want}. '
                f'Use: ssh-keyscan -p {port} {hostname}'
            )
        lines.append(f'{hosts} {key_type} {key}')
    if not lines:
        raise ValueError(f'Known hosts entry is required. Get it with: ssh-keyscan -p {port} {hostname}')
    return lines


def validate_memory(value) -> str:
    value = (value or '').strip()
    if not _MEMORY.match(value):
        raise ValueError('Memory limit must look like 512m, 1g or 1073741824')
    return value.lower()


def validate_cpu(value) -> str:
    try:
        cpu = float(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError('CPU limit must be a number, e.g. 0.5')
    if cpu <= 0 or cpu > 1024:
        raise ValueError('CPU limit must be greater than 0')
    return str(cpu)


def validate_docker_name(value, field='Docker network') -> str:
    value = (value or '').strip()
    if not _DOCKER_NAME.match(value):
        raise ValueError(f'{field} name may only contain letters, digits, "_", "." and "-"')
    return value


def validate_discord_webhook(value) -> str:
    """Empty (disabled) or an https Discord webhook URL."""
    value = (value or '').strip()
    if not value:
        return ''
    if not re.match(
        r'^https://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[A-Za-z0-9_-]+$',
        value,
    ):
        raise ValueError('Discord webhook URL must look like https://discord.com/api/webhooks/<id>/<token>')
    return value
