import re

from utils.naming import container_base_name

DOCKER_NAME = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]*$')


def test_plain_names():
    assert container_base_name('Web 101') == 'web-101'
    assert container_base_name('SQLi: Login!') == 'sqli-login'


def test_names_that_used_to_break_docker():
    for name in ('-leading dash', '!!!', 'Ünïcödé', '', None, '   '):
        slug = container_base_name(name)
        assert DOCKER_NAME.match(slug + '_1_abcd1234'), (name, slug)


def test_length_is_bounded():
    assert len(container_base_name('x' * 300)) == 40
