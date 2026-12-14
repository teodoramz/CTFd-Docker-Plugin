import pytest

from utils.settings import clean_settings

HOSTKEY = 'AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
CURRENT = {'docker_type': 'local', 'port_range_start': '30000', 'port_range_end': '31000'}


def test_partial_update_only_returns_sent_keys():
    out = clean_settings({'container_max_concurrent_count': '2'}, CURRENT)
    assert out == {'container_max_concurrent_count': '2'}


def test_unknown_keys_refused():
    with pytest.raises(ValueError, match='flag_encryption_key'):
        clean_settings({'flag_encryption_key': 'x'}, CURRENT)
    with pytest.raises(ValueError, match='docker_socket'):
        clean_settings({'docker_socket': 'tcp://evil:2375'}, CURRENT)


def test_ssh_key_is_never_returned_for_storage():
    out = clean_settings({'ssh_key_content': '-----BEGIN...', 'max_renewals': '1'}, CURRENT)
    assert 'ssh_key_content' not in out


def test_port_range_order():
    with pytest.raises(ValueError, match='Port range'):
        clean_settings({'port_range_start': '32000', 'port_range_end': '31000'}, CURRENT)
    with pytest.raises(ValueError):
        clean_settings({'port_range_start': '80'}, CURRENT)


def test_ssh_requires_host_and_matching_known_hosts():
    base = {'docker_type': 'ssh', 'ssh_hostname': '10.0.0.9', 'ssh_port': '22', 'ssh_user': 'docker'}
    with pytest.raises(ValueError, match='Known hosts'):
        clean_settings(dict(base, ssh_known_hosts=''), CURRENT)
    with pytest.raises(ValueError, match='SSH hostname is required'):
        clean_settings(dict(base, ssh_hostname='', ssh_known_hosts='x'), CURRENT)
    out = clean_settings(dict(base, ssh_known_hosts=f'10.0.0.9 ssh-ed25519 {HOSTKEY}\n'), CURRENT)
    assert out['ssh_known_hosts'] == f'10.0.0.9 ssh-ed25519 {HOSTKEY}'
    assert out['docker_type'] == 'ssh'


def test_config_injection_refused():
    with pytest.raises(ValueError):
        clean_settings({'docker_type': 'ssh', 'ssh_hostname': 'h\nProxyCommand id'}, CURRENT)
    with pytest.raises(ValueError):
        clean_settings({'ssh_user': 'root\nProxyCommand id'}, CURRENT)
    with pytest.raises(ValueError):
        clean_settings({'connection_host': 'evil.example/"><script>'}, CURRENT)


def test_booleans_and_subdomain():
    assert clean_settings({'subdomain_enabled': 'on', 'subdomain_base_domain': 'ctf.example.com'},
                          CURRENT)['subdomain_enabled'] == 'true'
    with pytest.raises(ValueError, match='base domain'):
        clean_settings({'subdomain_enabled': 'true'}, CURRENT)


def test_cheat_autoban_setting():
    assert clean_settings({'cheat_autoban': 'Both'}, CURRENT) == {'cheat_autoban': 'both'}
    with pytest.raises(ValueError):
        clean_settings({'cheat_autoban': 'yes'}, CURRENT)


def test_timeout_zero_is_refused():
    # "0 = never" used to make instances expire immediately
    with pytest.raises(ValueError, match='at least 1'):
        clean_settings({'default_timeout': '0'}, CURRENT)
    assert clean_settings({'default_timeout': '45'}, CURRENT) == {'default_timeout': '45'}


def test_renewal_length_setting():
    assert clean_settings({'renew_extension_minutes': '10'}, CURRENT) == {'renew_extension_minutes': '10'}
    for bad in ('0', '1441', 'x'):
        with pytest.raises(ValueError):
            clean_settings({'renew_extension_minutes': bad}, CURRENT)


def test_allow_start_after_solve_setting():
    assert clean_settings({'allow_start_after_solve': 'on'}, CURRENT) == {'allow_start_after_solve': 'true'}
    assert clean_settings({'allow_start_after_solve': 'false'}, CURRENT) == {'allow_start_after_solve': 'false'}
    with pytest.raises(ValueError):
        clean_settings({'allow_start_after_solve': 'sometimes'}, CURRENT)


def test_max_concurrent_provisions_allows_eight():
    assert clean_settings({'max_concurrent_provisions': '8'}, CURRENT) == {'max_concurrent_provisions': '8'}
    for bad in ('0', '1001', 'many'):
        with pytest.raises(ValueError):
            clean_settings({'max_concurrent_provisions': bad}, CURRENT)


def test_rate_limit_per_address_setting():
    assert clean_settings({'rate_limit_per_address': '300'}, CURRENT) == {'rate_limit_per_address': '300'}
    assert clean_settings({'rate_limit_per_address': ' 1000 '}, CURRENT) == {'rate_limit_per_address': '1000'}
    for bad in ('9', '100001', '', 'lots', '-5'):
        with pytest.raises(ValueError, match='per client address'):
            clean_settings({'rate_limit_per_address': bad}, CURRENT)
