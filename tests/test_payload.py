from utils.payload import ADMIN_ONLY_FIELDS, challenge_payload

BASE = {'id': 3, 'name': 'Web', 'value': 100, 'description': 'd', 'category': 'Web',
        'state': 'visible', 'type': 'container', 'connection_info': None}
CONTAINER = {'image': 'secret/image:1', 'compose_yaml': 'services: {db: {environment: {PW: x}}}',
             'capabilities': 'NET_ADMIN', 'memory_limit': '1g', 'cpu_limit': 1.0,
             'pids_limit': 100, 'internal_ports': '80,22', 'port_spec': 'web:80:http',
             'command': 'run --flag {FLAG}', 'flag_prefix': 'CTF{', 'connection_info': 'user ctf',
             'timeout_minutes': 3, 'max_renewals': None,
             'effective_timeout_minutes': 3, 'effective_max_renewals': 3}


def test_players_get_no_admin_fields():
    data = challenge_payload(BASE, CONTAINER, admin=False)
    assert not ADMIN_ONLY_FIELDS & set(data)
    assert data['name'] == 'Web'
    assert 'secret/image' not in repr(data)
    assert 'services:' not in repr(data)


def test_player_payload_strips_admin_keys_even_from_base():
    data = challenge_payload(dict(BASE, image='leaky:1'), {}, admin=False)
    assert 'image' not in data


def test_admins_get_everything():
    data = challenge_payload(BASE, CONTAINER, admin=True)
    assert data['image'] == 'secret/image:1'
    assert data['compose_yaml'].startswith('services')
    assert data['connection_info'] == 'user ctf'


def test_lifetime_settings_are_admin_only():
    data = challenge_payload(BASE, CONTAINER, admin=False)
    for key in ('timeout_minutes', 'max_renewals', 'effective_timeout_minutes', 'effective_max_renewals'):
        assert key not in data
    admin = challenge_payload(BASE, CONTAINER, admin=True)
    assert admin['timeout_minutes'] == 3 and admin['effective_max_renewals'] == 3
