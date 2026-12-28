"""
An invalid port spec is refused with HTTP 400 when a challenge is created or
updated. CTFd answers its own ChallengeCreateException /
ChallengeUpdateException with 500, so the plugin raises a werkzeug
BadRequest whose ``data`` flask-restx (CTFd's API) sends as the body: CTFd's
error format, which the admin forms and the CSV import read.
"""
from types import SimpleNamespace

import pytest

pytest.importorskip('flask')
pytest.importorskip('flask_sqlalchemy')
pytest.importorskip('cryptography')

import ctfd_stub as stub  # noqa: E402
from werkzeug.exceptions import BadRequest  # noqa: E402

BAD_PORTS = 'web:80:http, web:81:http'


@pytest.fixture
def world(tmp_path):
    return stub.make_world(tmp_path, snapshot=False)


def json_request(**data):
    return SimpleNamespace(form=None, get_json=lambda: data)


def refused(info):
    assert info.value.code == 400
    assert info.value.data['success'] is False
    messages = info.value.data['errors']['']
    assert len(messages) == 1
    assert messages[0].startswith('Ports: ') and 'web' in messages[0]


def test_create_with_an_invalid_port_spec_answers_400(world):
    plugin = stub.plugin_init()

    def create():
        with pytest.raises(BadRequest) as info:
            plugin.ContainerChallengeType.create(json_request(
                name='New', category='Web', image='example/image:1', port_spec=BAD_PORTS,
                connection_type='http', flag_pattern='CTF{<ran_16>}'))
        refused(info)
        assert world.m.models.ContainerChallenge.query.filter_by(name='New').count() == 0
    stub.in_app(world, create)


def test_update_with_an_invalid_port_spec_answers_400_and_saves_nothing(world):
    plugin = stub.plugin_init()
    Challenge = world.m.models.ContainerChallenge

    def update():
        with pytest.raises(BadRequest) as info:
            plugin.ContainerChallengeType.update(Challenge.query.get(1), json_request(
                name='Renamed', port_spec=BAD_PORTS))
        refused(info)
    stub.in_app(world, update)

    def stored():
        c = Challenge.query.get(1)
        return c.name, c.port_spec
    assert stub.in_app(world, stored) == ('Log Hunter', 'terminal:7681:http, ssh:22:ssh')
