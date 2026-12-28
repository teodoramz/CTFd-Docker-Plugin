"""
What a player is told when a start cannot work, through the real player
blueprint on a real database (see ctfd_stub):

- the challenge image is missing on the Docker host: 503 "image_missing"
  with a message for the player (no image name); the image name goes to the
  log, the audit entry and the Discord alert. Not retried, and it counts
  against the rate limit like any answer that is not "busy";
- team mode, a user without a team: 403 on every player route;
- an unexpected error on /info, /stop, /running: a generic message, the
  details only in the log.
"""
import logging
import sys

import pytest

pytest.importorskip('flask')
pytest.importorskip('flask_sqlalchemy')
pytest.importorskip('cryptography')

import ctfd_stub as stub  # noqa: E402
from fake_docker import FakeClient, FakeDockerHost, docker_service_for, load_plugin_module  # noqa: E402

USER = 7
IMAGE = 'example/image:1'  # every challenge of the test world uses it


@pytest.fixture
def world(tmp_path):
    return stub.make_world(tmp_path, snapshot=False)


def request(world, challenge_id=1, user=USER, team=None):
    return stub.call(world, 'POST', '/api/v1/containers/request', user=user, team=team,
                     body={'challenge_id': challenge_id})


def audit_events(world, event_type):
    def q():
        return [a.details for a in world.Audit.query.filter_by(event_type=event_type).all()]
    return stub.in_app(world, q)


def error_of(world, uuid):
    def q():
        return (world.Instance.query.filter_by(uuid=uuid).one().extra_data or {}).get('error')
    return stub.in_app(world, q)


# ---------------------------------------------------------------------------
# Missing image


def test_missing_image_gets_its_own_answer_without_the_image_name(world):
    world.docker.missing_images.add(IMAGE)
    r = request(world)
    body = r.get_json()
    assert r.status_code == 503
    assert body['code'] == 'image_missing'
    assert body['error'] == world.m.errors.IMAGE_MISSING_MESSAGE
    assert 'organiser' in body['error']
    assert IMAGE not in r.get_data(as_text=True)
    # Waiting does not help: no Retry-After, the page does not ask again
    assert r.headers.get('Retry-After') is None


def test_missing_image_reason_stays_with_the_organisers(world, caplog):
    world.docker.missing_images.add(IMAGE)
    with caplog.at_level(logging.ERROR):
        assert request(world).status_code == 503
    rows = stub.rows(world)
    assert len(rows) == 1, rows
    uuid, status, _, container = rows[0]
    assert status == 'error' and container is None
    assert IMAGE in error_of(world, uuid)
    assert any(IMAGE in record.getMessage() for record in caplog.records)
    assert len(world.notifications.errors) == 1 and IMAGE in world.notifications.errors[0][1]
    failed = audit_events(world, 'instance_start_failed')
    assert len(failed) == 1 and IMAGE in failed[0]['error']
    # Nothing created, nothing held
    assert world.docker.live() == {}
    assert stub.port_locks(world) == []


def test_missing_image_is_not_retried_by_the_start(world):
    world.docker.missing_images.add(IMAGE)
    calls = []
    original = world.docker.create_container

    def counting(**kwargs):
        calls.append(kwargs['image'])
        return original(**kwargs)
    world.docker.create_container = counting
    request(world)
    assert calls == [IMAGE]


def test_missing_image_counts_against_the_rate_limit(world):
    world.docker.missing_images.add(IMAGE)
    answers = [request(world).status_code for _ in range(11)]
    assert answers[:10] == [503] * 10
    assert answers[10] == 429


def test_busy_is_still_not_counted_against_the_rate_limit(world):
    world.service._provisions_in_flight = 100
    answers = [request(world).status_code for _ in range(12)]
    assert answers == [503] * 12


def test_container_that_dies_right_after_start_is_still_a_generic_error(world):
    def dies(cid):
        with world.docker.lock:
            world.docker.containers.pop(cid, None)
    world.docker.verify_hook = dies
    r = request(world)
    assert r.status_code == 500
    assert 'code' not in r.get_json()
    assert r.get_json()['error'].startswith('Could not start the container')


def test_docker_service_reports_a_missing_image_with_its_name():
    host = FakeDockerHost()
    service = docker_service_for(host)
    errors = load_plugin_module('utils.errors')
    docker_errors = sys.modules['docker'].errors

    class Images:
        def get(self, name):
            raise docker_errors.ImageNotFound(f'No such image: {name}')
    service.client = FakeClient(host)
    service.client.images = Images()
    with pytest.raises(errors.ImageNotAvailable) as info:
        service.create_container(image='example/missing:2', ports={'80': 30001})
    assert info.value.image == 'example/missing:2'
    assert 'example/missing:2' in str(info.value)
    assert not isinstance(info.value, errors.ContainerError)  # never shown to a player as is


# ---------------------------------------------------------------------------
# Team mode, user without a team


PLAYER_ROUTES = [
    ('POST', '/api/v1/containers/request'),
    ('POST', '/api/v1/containers/restart'),
    ('POST', '/api/v1/containers/renew'),
    ('POST', '/api/v1/containers/stop'),
    ('GET', '/api/v1/containers/info/1'),
    ('GET', '/api/v1/containers/running'),
]


@pytest.mark.parametrize('method,path', PLAYER_ROUTES, ids=[p for _, p in PLAYER_ROUTES])
def test_user_without_a_team_is_refused_with_403(tmp_path, method, path):
    world = stub.make_world(tmp_path, snapshot=False, config={'user_mode': 'teams'})
    r = stub.call(world, method, path, user=USER, body={'challenge_id': 1})
    assert r.status_code == 403, r.get_json()
    assert r.get_json()['error'].startswith('You must be on a team')
    assert stub.rows(world) == []


def test_user_on_a_team_starts_for_the_team(tmp_path):
    world = stub.make_world(tmp_path, snapshot=False, config={'user_mode': 'teams'})
    r = request(world, user=USER, team=3)
    assert r.status_code == 200, r.get_json()
    assert stub.rows(world, account_id=3)


# ---------------------------------------------------------------------------
# Unexpected errors: generic message, details only in the log


@pytest.mark.parametrize('method,path', [
    ('GET', '/api/v1/containers/info/1'),
    ('POST', '/api/v1/containers/stop'),
    ('GET', '/api/v1/containers/running'),
], ids=['info', 'stop', 'running'])
def test_unexpected_errors_do_not_reach_the_player(world, monkeypatch, caplog, method, path):
    secret = 'OperationalError: (1045) password=hunter2 on db.internal'

    def broken():
        raise RuntimeError(secret)
    monkeypatch.setattr(world.m.user_routes, 'get_account_id', broken)
    with caplog.at_level(logging.ERROR):
        r = stub.call(world, method, path, user=USER, body={'challenge_id': 1})
    assert r.status_code == 500
    text = r.get_data(as_text=True)
    assert 'hunter2' not in text and 'OperationalError' not in text
    assert r.get_json()['error'].startswith('Could not ')
    assert any('hunter2' in (record.getMessage() + str(record.exc_info)) for record in caplog.records)
