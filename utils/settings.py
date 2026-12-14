"""
Validation of the plugin settings form (POST /admin/containers/api/config).

Only known keys are accepted, every value is checked before anything is
saved, and partial updates are allowed: keys that are not sent keep their
stored value. The SSH private key is not a setting: it is written to disk by
the route and never stored in the database.
"""
from . import validation as v
from .cheat_policy import validate_policy
from .ratelimit import MAX_ADDRESS_LIMIT, MIN_ADDRESS_LIMIT


def _bool(value, field):
    text = str(value).strip().lower()
    if text in ('true', 'on', '1', 'yes'):
        return 'true'
    if text in ('false', 'off', '0', 'no', ''):
        return 'false'
    raise ValueError(f'{field} must be true or false')


def _docker_type(value, field):
    value = str(value).strip().lower()
    if value not in ('local', 'ssh'):
        raise ValueError('Docker connection type must be "local" or "ssh"')
    return value


#: key -> (label, validator(value, label) -> str)
FIELDS = {
    'docker_type': ('Docker connection type', _docker_type),
    'ssh_hostname': ('SSH hostname', lambda x, f: v.validate_host(x, f, allow_empty=True)),
    'ssh_port': ('SSH port', lambda x, f: str(v.validate_port(x or 22, f))),
    'ssh_user': ('SSH user', lambda x, f: v.validate_ssh_user(x or 'root')),
    'ssh_known_hosts': ('Known hosts', lambda x, f: (x or '').strip()),
    'connection_host': ('Connection hostname', lambda x, f: v.validate_host(x, f, allow_empty=True)),
    'default_timeout': ('Default timeout', lambda x, f: str(v.validate_int(x, f, 1, 7 * 24 * 60))),
    'max_renewals': ('Max renewals', lambda x, f: str(v.validate_int(x, f, 0, 1000))),
    'renew_extension_minutes': ('Renewal length', lambda x, f: str(v.validate_int(x, f, 1, 24 * 60))),
    'max_memory': ('Memory limit', lambda x, f: v.validate_memory(x)),
    'max_cpu': ('CPU limit', lambda x, f: v.validate_cpu(x)),
    'port_range_start': ('Port range start', lambda x, f: str(v.validate_port(x, f, 1024))),
    'port_range_end': ('Port range end', lambda x, f: str(v.validate_port(x, f, 1024))),
    'subdomain_enabled': ('Subdomain routing', _bool),
    'subdomain_base_domain': ('Subdomain base domain',
                              lambda x, f: v.validate_host(x, f, allow_empty=True)),
    'subdomain_network': ('Subdomain network', lambda x, f: v.validate_docker_name(x, f)),
    'container_max_concurrent_count': ('Max concurrent containers',
                                       lambda x, f: str(v.validate_int(x, f, 1, 1000))),
    'max_concurrent_provisions': ('Max simultaneous provisions',
                                  lambda x, f: str(v.validate_int(x, f, 1, 1000))),
    'rate_limit_per_address': ('Requests per minute per client address',
                               lambda x, f: str(v.validate_int(x, f, MIN_ADDRESS_LIMIT,
                                                               MAX_ADDRESS_LIMIT))),
    'container_discord_webhook_url': ('Discord webhook', lambda x, f: v.validate_discord_webhook(x)),
    'cheat_autoban': ('Auto-ban on flag reuse', lambda x, f: validate_policy(x)),
    'allow_start_after_solve': ('Start after solve', _bool),
}

#: Sent by the settings form but handled outside the key/value store.
NOT_STORED = frozenset({'ssh_key_content'})

SSH_KEYS = frozenset({'docker_type', 'ssh_hostname', 'ssh_port', 'ssh_user',
                      'ssh_known_hosts', 'ssh_key_content'})


def clean_settings(data: dict, current: dict) -> dict:
    """
    Args:
        data: submitted values
        current: stored settings (ContainerConfig.get_all())

    Returns:
        the cleaned values to store (only keys present in ``data``)

    Raises:
        ValueError: unknown key or invalid value (nothing should be saved)
    """
    if not isinstance(data, dict):
        raise ValueError('Expected a JSON object')
    unknown = sorted(k for k in data if k not in FIELDS and k not in NOT_STORED)
    if unknown:
        raise ValueError('Unknown setting(s): ' + ', '.join(unknown[:10]))

    cleaned = {}
    for key, value in data.items():
        if key in NOT_STORED:
            continue
        label, check = FIELDS[key]
        cleaned[key] = check('' if value is None else value, label)

    merged = dict(current or {})
    merged.update(cleaned)

    start = int(merged.get('port_range_start') or 30000)
    end = int(merged.get('port_range_end') or 31000)
    if start > end:
        raise ValueError('Port range start must not be above the port range end')

    if merged.get('subdomain_enabled') == 'true' and not merged.get('subdomain_base_domain'):
        raise ValueError('Subdomain routing needs a base domain')

    if merged.get('docker_type') == 'ssh' and SSH_KEYS & set(data):
        if not merged.get('ssh_hostname'):
            raise ValueError('SSH hostname is required')
        port = int(merged.get('ssh_port') or 22)
        v.validate_ssh_user(merged.get('ssh_user') or '')
        lines = v.validate_known_hosts(merged.get('ssh_known_hosts'), merged['ssh_hostname'], port)
        if 'ssh_known_hosts' in cleaned or 'ssh_hostname' in cleaned or 'ssh_port' in cleaned:
            cleaned['ssh_known_hosts'] = '\n'.join(lines)
    return cleaned


def ssh_settings(merged: dict):
    """(hostname, port, user, known_hosts_lines) from stored settings."""
    hostname = merged['ssh_hostname']
    port = int(merged.get('ssh_port') or 22)
    return (hostname, port, merged.get('ssh_user') or 'root',
            v.validate_known_hosts(merged.get('ssh_known_hosts'), hostname, port))
