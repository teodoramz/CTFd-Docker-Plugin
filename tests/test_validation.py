import pytest

from utils import validation as v

KEY = ('-----BEGIN OPENSSH PRIVATE KEY-----\n'
       'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n'
       '-----END OPENSSH PRIVATE KEY-----')
HOSTKEY = 'AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'


@pytest.mark.parametrize('value', ['10.0.0.5', 'docker.example.com', 'host-1', '::1', 'fe80::1'])
def test_hosts_accepted(value):
    assert v.validate_host(value) == value


@pytest.mark.parametrize('value', [
    'http://example.com', 'example.com:8080', 'example.com/path', 'a b',
    'host\n    ProxyCommand touch /tmp/pwned', '-oProxyCommand=x', 'exa_mple.com', 'x' * 300,
])
def test_hosts_refused(value):
    with pytest.raises(ValueError):
        v.validate_host(value)


def test_empty_host():
    assert v.validate_host('', allow_empty=True) == ''
    with pytest.raises(ValueError):
        v.validate_host('')


def test_ports():
    assert v.validate_port('2222') == 2222
    for bad in ('0', '70000', 'x', '22\nProxyCommand y', None):
        with pytest.raises(ValueError):
            v.validate_port(bad)


def test_ssh_user():
    assert v.validate_ssh_user('docker-ops') == 'docker-ops'
    for bad in ('', 'root\n  ProxyCommand x', 'a b', '-oX', '1abc', 'x' * 40):
        with pytest.raises(ValueError):
            v.validate_ssh_user(bad)


def test_private_key_normalised():
    out = v.validate_private_key(KEY.replace('\n', '\r\n') + '\r\n')
    assert out.endswith('-----\n') and '\r' not in out


def test_private_key_refused():
    for bad in ('', 'ssh-ed25519 AAAA... public key', KEY.replace('BEGIN', 'START'),
                KEY.replace('b3Bl', 'Proc-Type: 4,ENCRYPTED\nb3Bl')):
        with pytest.raises(ValueError):
            v.validate_private_key(bad)


def test_known_hosts_port_22():
    lines = v.validate_known_hosts(f'# comment\n10.0.0.5 ssh-ed25519 {HOSTKEY}\n\n', '10.0.0.5', 22)
    assert lines == [f'10.0.0.5 ssh-ed25519 {HOSTKEY}']


def test_known_hosts_other_port_needs_bracket_form():
    with pytest.raises(ValueError, match='ssh-keyscan -p 2222'):
        v.validate_known_hosts(f'10.0.0.5 ssh-ed25519 {HOSTKEY}', '10.0.0.5', 2222)
    assert v.validate_known_hosts(f'[10.0.0.5]:2222 ssh-ed25519 {HOSTKEY}', '10.0.0.5', 2222)


def test_known_hosts_refused():
    for bad in ('', f'other.host ssh-ed25519 {HOSTKEY}', '10.0.0.5 ssh-ed25519',
                '10.0.0.5 weird-type AAAA', '10.0.0.5 ssh-ed25519 not*base64',
                f'@cert-authority 10.0.0.5 ssh-ed25519 {HOSTKEY}'):
        with pytest.raises(ValueError):
            v.validate_known_hosts(bad, '10.0.0.5', 22)


def test_known_hosts_hashed_entries_allowed():
    assert v.validate_known_hosts(f'|1|abc=|def= ssh-ed25519 {HOSTKEY}', '10.0.0.5', 22)


def test_resource_values():
    assert v.validate_memory('512M') == '512m'
    assert v.validate_cpu('0.5') == '0.5'
    for bad in ('lots', '-1g', ''):
        with pytest.raises(ValueError):
            v.validate_memory(bad)
    for bad in ('0', 'x', '-1'):
        with pytest.raises(ValueError):
            v.validate_cpu(bad)


def test_discord_webhook():
    assert v.validate_discord_webhook('') == ''
    ok = 'https://discord.com/api/webhooks/123/abc_DEF-9'
    assert v.validate_discord_webhook(ok) == ok
    for bad in ('http://discord.com/api/webhooks/1/a', 'https://evil.example/api/webhooks/1/a',
                'https://discord.com.evil.example/api/webhooks/1/a', 'https://169.254.169.254/'):
        with pytest.raises(ValueError):
            v.validate_discord_webhook(bad)
