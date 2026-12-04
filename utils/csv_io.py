"""
CSV columns of the challenge import (Admin -> Containers -> Import), the
downloadable template and the export of existing container challenges.

The import itself runs in the browser (templates/container_import.html) and
sends every row to CTFd's challenge API, so the server-side checks of
ContainerChallengeType.create() apply to imported rows too. An exported file
can be imported again as it is.
"""

HEADERS = [
    'name', 'category', 'description', 'image', 'port_spec', 'ssh_username',
    'command', 'connection_type', 'connection_info',
    'capabilities', 'drop_all_caps', 'no_new_privileges',
    'memory_limit', 'cpu_limit', 'pids_limit',
    'timeout_minutes', 'max_renewals', 'read_only_rootfs', 'tmpfs',
    'flag_pattern', 'scoring_type', 'value',
    'initial', 'decay', 'minimum', 'decay_function', 'state',
    'compose_yaml',
]


def _text(value) -> str:
    return '' if value is None else str(value)


def _bool(value) -> str:
    return 'true' if value else 'false'


def _number(value) -> str:
    """Numbers without a trailing '.0' for whole floats; empty for None/0-less."""
    if value is None or value == '':
        return ''
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def export_row(c: dict) -> dict:
    """
    One CSV row from a challenge's stored fields (keys as in the model:
    port_spec, flag_pattern, decay, ...). Overrides that fall back to the
    global settings (lifetime, renewals, memory, CPU) are left empty.
    """
    dynamic = bool(c.get('decay'))
    return {
        'name': _text(c.get('name')),
        'category': _text(c.get('category')),
        'description': _text(c.get('description')),
        'image': _text(c.get('image')),
        'port_spec': _text(c.get('port_spec')),
        'ssh_username': _text(c.get('ssh_username')),
        'command': _text(c.get('command')),
        'connection_type': _text(c.get('connection_type')),
        'connection_info': _text(c.get('connection_info')),
        'capabilities': _text(c.get('capabilities')),
        'drop_all_caps': _bool(c.get('drop_all_caps', True) is not False),
        'no_new_privileges': _bool(c.get('no_new_privileges', True) is not False),
        'memory_limit': _text(c.get('memory_limit')),
        'cpu_limit': _number(c.get('cpu_limit')),
        'pids_limit': _number(c.get('pids_limit')),
        'timeout_minutes': _number(c.get('timeout_minutes') or None),
        'max_renewals': _number(c.get('max_renewals') or None),
        'read_only_rootfs': _bool(c.get('read_only_rootfs')),
        'tmpfs': _text(c.get('tmpfs')),
        'flag_pattern': _text(c.get('flag_pattern')),
        'scoring_type': 'dynamic' if dynamic else 'standard',
        'value': '' if dynamic else _number(c.get('value')),
        'initial': _number(c.get('initial')) if dynamic else '',
        'decay': _number(c.get('decay')) if dynamic else '',
        'minimum': _number(c.get('minimum')) if dynamic else '',
        'decay_function': _text(c.get('decay_function')) if dynamic else '',
        'state': _text(c.get('state') or 'visible'),
        'compose_yaml': _text(c.get('compose_yaml')),
    }


def template_rows() -> list:
    """Example rows of the downloadable template."""
    base = {h: '' for h in HEADERS}
    base.update({'drop_all_caps': 'true', 'no_new_privileges': 'true', 'read_only_rootfs': 'false',
                 'state': 'visible'})
    return [
        dict(base, name='Web Challenge Example', category='Web', description='Find the flag',
             image='nginx:latest', port_spec='web:80:http', connection_type='http',
             connection_info='Access via browser',
             capabilities='CHOWN,SETUID,SETGID,NET_BIND_SERVICE',
             read_only_rootfs='true', tmpfs='/tmp:size=16m, /var/cache/nginx:size=16m, /run',
             timeout_minutes='30', flag_pattern='CTF{static_flag}',
             scoring_type='standard', value='100'),
        dict(base, name='SSH Challenge Example', category='Pwn', description='SSH and find flag',
             image='ubuntu:20.04', port_spec='ssh:22:ssh', ssh_username='ctf',
             command='/usr/sbin/sshd -D', connection_type='ssh', connection_info='password: ctf',
             capabilities='CHOWN,SETUID,SETGID,SYS_CHROOT,AUDIT_WRITE',
             memory_limit='1g', cpu_limit='1.0', flag_pattern='CTF{<ran_16>}',
             scoring_type='dynamic', initial='500', decay='20', minimum='100',
             decay_function='logarithmic'),
        dict(base, name='Web Terminal Example', category='Linux',
             description='Browser terminal, SSH and a web app in one instance',
             image='example/multi:latest', port_spec='terminal:7681:http, ssh:22:ssh, web:80:http',
             ssh_username='student', connection_type='http', connection_info='password: student',
             capabilities='CHOWN,SETUID,SETGID,SYS_CHROOT,AUDIT_WRITE,NET_BIND_SERVICE',
             timeout_minutes='90', max_renewals='5',
             flag_pattern='CTF{<ran_16>}', scoring_type='standard', value='200'),
    ]
