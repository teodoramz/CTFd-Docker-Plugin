import pytest

from utils.compose import ComposeValidationError, compose_endpoints, get_entry_service, parse_compose

LABELLED = """
services:
  app:
    image: example/app:1
    ports: ["web:80:http", "terminal:7681:http"]
    depends_on: [db]
  db:
    image: mariadb:10.11
    environment: {MARIADB_ROOT_PASSWORD: x}
  shell:
    image: example/shell:1
    ports: ["ssh:22:ssh"]
"""


def eps(yaml_text, ct='ssh'):
    return [(e['service'], e['label'], e['port'], e['protocol'])
            for e in compose_endpoints(parse_compose(yaml_text), ct)]


def test_labelled_ports_in_yaml_order():
    assert eps(LABELLED) == [
        ('app', 'web', 80, 'http'), ('app', 'terminal', 7681, 'http'), ('shell', 'ssh', 22, 'ssh')]


def test_start_order_still_puts_dependencies_first():
    services = parse_compose(LABELLED)
    assert [s['name'] for s in services] == ['db', 'shell', 'app']
    assert get_entry_service(services)['name'] == 'app'
    assert services[2]['ports'] == [80, 7681]


def test_classic_ports_still_work_and_get_service_labels():
    text = """
services:
  web:
    image: nginx:1.27
    ports: [80, "8080:8000", "127.0.0.1:9000:9001/tcp"]
  api:
    image: example/api:1
    ports: ["5000"]
"""
    assert eps(text, 'http') == [
        ('web', 'web_80', 80, 'http'), ('web', 'web_8000', 8000, 'http'),
        ('web', 'web_9001', 9001, 'http'), ('api', 'api', 5000, 'http')]


def test_same_port_in_two_services_is_fine_but_labels_must_differ():
    text = """
services:
  a: {image: "x/a:1", ports: ["web:80:http"]}
  b: {image: "x/b:1", ports: ["web:80:http"]}
"""
    with pytest.raises(ComposeValidationError, match='used twice'):
        compose_endpoints(parse_compose(text))
    ok = text.replace('["web:80:http"]}\n', '["admin:80:http"]}\n', 1)
    assert len(compose_endpoints(parse_compose(ok))) == 2


@pytest.mark.parametrize('ports, message', [
    ('["web:80:ftp"]', 'unknown protocol'),
    ('["web:99999:http"]', '1 to 65535'),
    ('["80", "80"]', 'listed twice'),
    ('"80"', 'must be a list'),
])
def test_invalid_ports(ports, message):
    text = f"services:\n  a:\n    image: x/a:1\n    ports: {ports}\n"
    with pytest.raises(ComposeValidationError, match=message):
        parse_compose(text)


def test_still_rejects_dangerous_keys():
    with pytest.raises(ComposeValidationError, match='unsupported keys'):
        parse_compose("services:\n  a:\n    image: x/a:1\n    privileged: true\n    ports: [80]\n")
