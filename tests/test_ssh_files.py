import os
import stat

import pytest

from utils import ssh_files

KEY = '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n'


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def test_install_writes_key_config_and_known_hosts(tmp_path):
    d = tmp_path / 'ssh'
    alias, kpath = ssh_files.install('10.0.0.5', 2222, 'docker', ['[10.0.0.5]:2222 ssh-ed25519 AAAA'],
                                     key_text=KEY, directory=str(d))
    assert alias == 'ctfd-docker-10.0.0.5'
    assert open(kpath).read() == KEY
    assert mode(kpath) == 0o600 and mode(d) == 0o700
    cfg = (d / 'config').read_text()
    assert 'Host ctfd-docker-10.0.0.5\n' in cfg and 'Port 2222' in cfg and 'User docker' in cfg
    assert f'IdentityFile {kpath}' in cfg
    assert (d / 'known_hosts').read_text() == '[10.0.0.5]:2222 ssh-ed25519 AAAA\n'


def test_install_without_key_keeps_existing_key(tmp_path):
    d = str(tmp_path)
    ssh_files.install('h1', 22, 'u', ['h1 ssh-ed25519 AAAA'], key_text=KEY, directory=d)
    _, kpath = ssh_files.install('h1', 22, 'u2', ['h1 ssh-ed25519 BBBB'], directory=d)
    assert open(kpath).read() == KEY
    cfg = open(os.path.join(d, 'config')).read()
    assert cfg.count('Host ctfd-docker-h1') == 1 and 'User u2' in cfg
    assert open(os.path.join(d, 'known_hosts')).read() == 'h1 ssh-ed25519 BBBB\n'


def test_install_without_any_key_fails(tmp_path):
    with pytest.raises(FileNotFoundError):
        ssh_files.install('h1', 22, 'u', ['h1 ssh-ed25519 AAAA'], directory=str(tmp_path))


def test_merge_config_keeps_other_hosts():
    existing = 'Host other\n    HostName 1.2.3.4\n\n# CTFd Docker Plugin - Auto-generated\nHost ctfd-docker-h1\n    User old\n'
    out = ssh_files.merge_config(existing, 'ctfd-docker-h1', 'Host ctfd-docker-h1\n    User new\n')
    assert 'Host other\n    HostName 1.2.3.4' in out
    assert 'User old' not in out and 'User new' in out


def test_merge_known_hosts_only_replaces_same_host_and_port():
    existing = 'h1 ssh-rsa OLD\nh10 ssh-rsa KEEP\n[h1]:2222 ssh-rsa KEEP2\n'
    out = ssh_files.merge_known_hosts(existing, 'h1', 22, ['h1 ssh-ed25519 NEW'])
    assert out.splitlines() == ['h10 ssh-rsa KEEP', '[h1]:2222 ssh-rsa KEEP2', 'h1 ssh-ed25519 NEW']
