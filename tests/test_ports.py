import pytest

from utils.ports import (
    MAX_ENDPOINTS, PortSpecError, challenge_endpoints, endpoint_view, format_port_spec,
    label_slug, label_text, parse_port_spec, port_numbers,
)


def eps(text, ct='ssh'):
    return [(e['label'], e['port'], e['protocol']) for e in parse_port_spec(text, ct)]


def test_full_form_keeps_admin_order():
    assert eps('terminal:7681:http, ssh:22:ssh, web:80:http') == [
        ('terminal', 7681, 'http'), ('ssh', 22, 'ssh'), ('web', 80, 'http')]


def test_legacy_bare_ports_get_protocols_from_well_known_ports():
    # Old "80,22" on an ssh challenge used to render two ssh commands
    assert eps('80,22', 'ssh') == [('web', 80, 'http'), ('ssh', 22, 'ssh')]
    assert eps('80,22', 'http') == [('web', 80, 'http'), ('ssh', 22, 'ssh')]


def test_single_legacy_port_follows_connection_type():
    assert eps('22', 'ssh') == [('ssh', 22, 'ssh')]
    assert eps('80', 'http') == [('web', 80, 'http')]
    assert eps('80', 'web') == [('web', 80, 'http')]
    assert eps('1337', 'nc') == [('tcp', 1337, 'tcp')]
    assert eps('8443', 'url') == [('web', 8443, 'https')]
    assert eps('9999', 'custom') == [('tcp', 9999, 'tcp')]


def test_unknown_ports_in_lists_follow_connection_type_and_get_numbered_labels():
    assert eps('8080,9090', 'http') == [('web_8080', 8080, 'http'), ('web_9090', 9090, 'http')]
    assert eps('1337,1338', 'tcp') == [('tcp_1337', 1337, 'tcp'), ('tcp_1338', 1338, 'tcp')]


def test_short_forms():
    assert eps('80:http') == [('web', 80, 'http')]
    assert eps('api:8000') == [('api', 8000, 'ssh')]          # protocol from connection type
    assert eps('api:8000', 'http') == [('api', 8000, 'http')]
    assert eps('5000:nc') == [('tcp', 5000, 'tcp')]


def test_default_label_does_not_clash_with_explicit_one():
    assert eps('web:80:http, 8080:http') == [('web', 80, 'http'), ('web_8080', 8080, 'http')]


def test_labels_with_spaces_and_underscores():
    out = eps('web shell:7681:http, root_ssh:22:ssh')
    assert out == [('web_shell', 7681, 'http'), ('root_ssh', 22, 'ssh')]
    assert label_text('web_shell') == 'web shell'
    assert label_slug('Web_Shell') == 'web-shell'


def test_whitespace_and_empty_entries_are_ignored():
    assert eps('  web : 80 : HTTP ,, ssh:22:ssh , ') == [('web', 80, 'http'), ('ssh', 22, 'ssh')]
    assert eps('web:80:http\nssh:22:ssh') == [('web', 80, 'http'), ('ssh', 22, 'ssh')]


@pytest.mark.parametrize('text, message', [
    ('', 'At least one port'),
    (' , ', 'At least one port'),
    ('web:0:http', '1 to 65535'),
    ('web:65536:http', '1 to 65535'),
    ('web:abc:http', '1 to 65535'),
    ('web:80:ftp', 'unknown protocol'),
    ('80,80', 'listed twice'),
    ('web:80:http, web:81:http', 'used twice'),
    ('Web:80:http, web:81:http', 'used twice'),
    ('a_b:80:http, a-b:81:http', 'used twice'),
    ('-web:80:http', 'label'),
    ('w/eb:80:http', 'label'),
    ('averyveryverylonglabel1:80:http', 'label'),
    ('web:80:http:extra', 'expected label:port:protocol'),
    ('80:http:x', 'expected label:port:protocol'),
    ('web', 'expected label:port:protocol'),
])
def test_invalid_specs(text, message):
    with pytest.raises(PortSpecError, match=message):
        parse_port_spec(text, 'ssh')


def test_too_many_endpoints():
    ok = ','.join(str(1000 + i) for i in range(MAX_ENDPOINTS))
    assert len(parse_port_spec(ok, 'tcp')) == MAX_ENDPOINTS
    with pytest.raises(PortSpecError, match='At most'):
        parse_port_spec(ok + ',2000', 'tcp')


def test_canonical_form_and_numbers_mirror():
    endpoints = parse_port_spec('terminal:7681:http, 22, web:80', 'http')
    assert format_port_spec(endpoints) == 'terminal:7681:http, ssh:22:ssh, web:80:http'
    assert port_numbers(endpoints) == '7681,22,80'
    # canonical text parses back to the same endpoints
    assert parse_port_spec(format_port_spec(endpoints), 'tcp') == endpoints


def test_challenge_endpoints_precedence():
    assert challenge_endpoints('web:80:http', '22', 22, 'ssh')[0]['label'] == 'web'
    assert [e['port'] for e in challenge_endpoints(None, '80,22', 80, 'ssh')] == [80, 22]
    assert challenge_endpoints('', '', 2222, 'ssh') == [{'label': 'ssh', 'port': 2222, 'protocol': 'ssh'}]
    assert challenge_endpoints(None, None, None, 'ssh')[0]['port'] == 22


def test_endpoint_views():
    host = '10.100.6.159'
    web = {'label': 'web_shell', 'port': 80, 'protocol': 'http'}
    assert endpoint_view(web, host, 33000) == {
        'label': 'web shell', 'protocol': 'http', 'host': host, 'port': 33000,
        'url': 'http://10.100.6.159:33000/'}
    ssh = {'label': 'ssh', 'port': 22, 'protocol': 'ssh'}
    assert endpoint_view(ssh, host, 33001)['command'] == 'ssh ctf@10.100.6.159 -p 33001'
    assert endpoint_view(ssh, host, 33001, ssh_username='student')['command'] == 'ssh student@10.100.6.159 -p 33001'
    tcp = {'label': 'tcp', 'port': 1337, 'protocol': 'tcp'}
    assert endpoint_view(tcp, host, 33002)['command'] == 'nc 10.100.6.159 33002'
    tls = {'label': 'web', 'port': 8443, 'protocol': 'https'}
    assert endpoint_view(tls, host, 33003)['url'] == 'https://10.100.6.159:33003/'
    assert endpoint_view(tls, host, 443)['url'] == 'https://10.100.6.159/'
    assert endpoint_view(web, '::1', 33000)['url'] == 'http://[::1]:33000/'


def test_subdomain_endpoint_view():
    web = {'label': 'web', 'port': 80, 'protocol': 'http'}
    view = endpoint_view(web, '10.0.0.1', None, subdomain_host='c-abc.ctf.example.com')
    assert view == {'label': 'web', 'protocol': 'http', 'host': 'c-abc.ctf.example.com',
                    'port': 443, 'url': 'https://c-abc.ctf.example.com/'}
    assert 'command' not in view


def test_endpoints_from_legacy_ports_map():
    from utils.ports import endpoints_from_ports_map
    endpoints = parse_port_spec('80,22', 'ssh')
    views = endpoints_from_ports_map(endpoints, {'22': 32001, '80': 32000}, '10.0.0.1')
    # admin order, not the numeric key order the dict had
    assert [(v['label'], v['port']) for v in views] == [('web', 32000), ('ssh', 32001)]
    assert views[1]['command'] == 'ssh ctf@10.0.0.1 -p 32001'
    assert endpoints_from_ports_map(endpoints, {'80': 32000}, '10.0.0.1') is None
    assert endpoints_from_ports_map(endpoints, None, '10.0.0.1') is None


def test_challenge_port_fields():
    from utils.ports import challenge_port_fields
    assert challenge_port_fields({'name': 'x'}, 'ssh') is None
    out = challenge_port_fields({'port_spec': 'terminal:7681:http, ssh:22:ssh'}, 'ssh')
    assert out == {'port_spec': 'terminal:7681:http, ssh:22:ssh', 'internal_ports': '7681,22',
                   'internal_port': 7681}
    # legacy API / CSV fields
    out = challenge_port_fields({'internal_ports': '80,22', 'internal_port': '80'}, 'ssh')
    assert out['port_spec'] == 'web:80:http, ssh:22:ssh' and out['internal_port'] == 80
    out = challenge_port_fields({'internal_port': 1337}, 'tcp')
    assert out == {'port_spec': 'tcp:1337:tcp', 'internal_ports': '1337', 'internal_port': 1337}
    # the old form copied "web:80:http" into internal_port and crashed on int()
    out = challenge_port_fields({'port_spec': '', 'internal_ports': 'web:80:http', 'internal_port': 'web:80:http'}, 'ssh')
    assert out['internal_port'] == 80
    # everything cleared: keep the current port
    assert challenge_port_fields({'port_spec': ''}, 'ssh', current_internal_port=22)['port_spec'] == 'ssh:22:ssh'
    with pytest.raises(PortSpecError):
        challenge_port_fields({'port_spec': ''}, 'ssh')
    with pytest.raises(PortSpecError):
        challenge_port_fields({'port_spec': 'web:80:gopher'}, 'ssh')


def test_connection_payload():
    from utils.ports import connection_payload
    eps = [{'label': 'web', 'protocol': 'http', 'host': 'h', 'port': 1, 'url': 'http://h:1/'}]
    out = connection_payload('h', 1, {'80': 1}, {'type': 'http', 'info': 'hi', 'endpoints': eps})
    assert out['endpoints'] == eps and out['info'] == 'hi' and out['ports'] == {'80': 1}
    assert connection_payload('h', 1, None, None)['endpoints'] is None
