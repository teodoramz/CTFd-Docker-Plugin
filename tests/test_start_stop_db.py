"""
Starts and stops racing each other, on a real database with two (or three)
concurrent requests - the churn test findings of v2.1.2:

A. Two simultaneous "Fetch Instance" (same challenge, two challenges, two
   restarts) both started an instance. The second request read the
   database before it waited for the account's start lock; with MariaDB's
   REPEATABLE READ it kept that snapshot and did not see the instance the
   first one had just started.
B. Terminate / Restart / expiry while an instance was starting answered
   success and invalidated the flag, then the start marked it running
   anyway: a live container with a dead flag.
   Also: a stop in progress got a second "stale" stop from the background
   job, and a double click stopped (and logged) twice.

The requests go through the real blueprint and ContainerService; Docker is
a recorder (ctfd_stub.LifecycleDocker). ``snapshot=True`` gives SQLite the
read behaviour of MariaDB under REPEATABLE READ (see ctfd_stub).
"""
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta

import pytest

pytest.importorskip('flask')
pytest.importorskip('flask_sqlalchemy')
pytest.importorskip('cryptography')

import ctfd_stub as stub  # noqa: E402

USER = 7


@pytest.fixture
def world(tmp_path):
    return stub.make_world(tmp_path, snapshot=False)


@pytest.fixture
def snapshot_world(tmp_path):
    return stub.make_world(tmp_path, snapshot=True)


def request(world, challenge_id, user=USER):
    return stub.post(world, user, '/api/v1/containers/request', {'challenge_id': challenge_id})


def stop(world, challenge_id, user=USER):
    return stub.post(world, user, '/api/v1/containers/stop', {'challenge_id': challenge_id})


def restart(world, challenge_id, user=USER):
    return stub.post(world, user, '/api/v1/containers/restart', {'challenge_id': challenge_id})


def wait_for(predicate, timeout=10, what='condition'):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError(f'timed out waiting for {what}')


def live_rows(world):
    return [r for r in stub.rows(world) if r[1] in ('pending', 'provisioning', 'running')]


def status_of(world, uuid):
    return [r[1] for r in stub.rows(world) if r[0] == uuid][0]


def only_row(world):
    rows = stub.rows(world)
    assert len(rows) == 1, rows
    return rows[0]


class Gate:
    """Pauses the thread that reaches it until the test opens it."""

    def __init__(self):
        self.reached = threading.Event()
        self.opened = threading.Event()

    def __call__(self, *args):
        self.reached.set()
        assert self.opened.wait(20), 'gate never opened'

    def open(self):
        self.opened.set()


def pause_start_before_provisioning(world):
    """Gate between the new row (committed 'pending') and its provisioning."""
    gate = Gate()
    original = world.service._provision_container

    def paused(*args, **kwargs):
        gate()
        return original(*args, **kwargs)
    world.service._provision_container = paused
    return gate


def pause_start_in_verification(world, only_first=True):
    """Gate after the container was created, before the instance is marked running."""
    gate = Gate()
    calls = []

    def hook(cid):
        calls.append(cid)
        if not only_first or len(calls) == 1:
            gate()
    world.docker.verify_hook = hook
    return gate


def both_read_before_either_locks(world, parties=2):
    """
    Every request has read the database (in snapshot mode: taken its
    snapshot) before any of them gets the account's start lock.
    """
    barrier = threading.Barrier(parties, timeout=20)
    original = world.service._account_start_lock

    @contextmanager
    def lock(account_id, **kwargs):
        barrier.wait()
        with original(account_id, **kwargs):
            yield
    world.service._account_start_lock = lock


def assert_clean(world, live_expected=0):
    """No container without a live row, no live row without its container, no port lock left."""
    live = live_rows(world)
    containers = world.docker.live()
    assert len(live) == live_expected, live
    assert sorted(r[3] for r in live) == sorted(containers), (live, containers)
    for uuid, status, _, cid in live:
        assert status == 'running'
    assert stub.port_locks(world) == []


# ---------------------------------------------------------------------------
# A. Two starts at the same moment


@pytest.mark.parametrize('snapshot', [True, False], ids=['repeatable-read', 'sqlite-default'])
def test_two_fetches_of_one_challenge_get_one_instance(tmp_path, snapshot):
    world = stub.make_world(tmp_path, snapshot=snapshot)
    both_read_before_either_locks(world)
    first = stub.Runner(world, request, world, 1, name='first')
    second = stub.Runner(world, request, world, 1, name='second')
    first.start()
    second.start()
    (s1, b1), e1 = first.outcome()
    (s2, b2), e2 = second.outcome()
    assert e1 is None and e2 is None
    assert (s1, s2) == (200, 200), (b1, b2)
    assert b1['instance_uuid'] == b2['instance_uuid']
    assert sorted([b1['status'], b2['status']]) == ['created', 'existing']
    # Both answers carry the connection of the running instance
    assert b1['connection'] == b2['connection'] and b1['connection']['port']
    assert len(world.docker.created) == 1
    assert_clean(world, live_expected=1)


@pytest.mark.parametrize('snapshot', [True, False], ids=['repeatable-read', 'sqlite-default'])
def test_two_fetches_of_two_challenges_respect_the_limit(tmp_path, snapshot):
    world = stub.make_world(tmp_path, snapshot=snapshot)
    both_read_before_either_locks(world)
    first = stub.Runner(world, request, world, 1)
    second = stub.Runner(world, request, world, 2)
    first.start()
    second.start()
    (s1, b1), _ = first.outcome()
    (s2, b2), _ = second.outcome()
    statuses = sorted([s1, s2])
    assert statuses == [200, 403], (b1, b2)
    refused = b1 if s1 == 403 else b2
    # The limit message a later click gets today
    assert 'already' in refused['error'].lower() or 'limit' in refused['error'].lower(), refused
    assert len(world.docker.created) == 1
    assert_clean(world, live_expected=1)


def test_second_fetch_during_a_start_waits_for_it(world):
    gate = pause_start_in_verification(world)
    first = stub.Runner(world, request, world, 1)
    first.start()
    assert gate.reached.wait(10)
    # The row is 'provisioning' now: the second click waits for the start
    second = stub.Runner(world, request, world, 1)
    second.start()
    time.sleep(0.5)
    assert second.is_alive()
    gate.open()
    (s1, b1), _ = first.outcome()
    (s2, b2), _ = second.outcome()
    assert (s1, s2) == (200, 200)
    assert b2['status'] == 'existing' and b2['instance_uuid'] == b1['instance_uuid']
    assert b2['connection']['port'] == b1['connection']['port']
    assert_clean(world, live_expected=1)


def test_without_redis_the_lock_inside_the_worker_serialises(tmp_path):
    world = stub.make_world(tmp_path, snapshot=False, redis=False)
    both_read_before_either_locks(world)
    runners = [stub.Runner(world, request, world, 1) for _ in range(2)]
    for r in runners:
        r.start()
    answers = [r.outcome()[0] for r in runners]
    assert [s for s, _ in answers] == [200, 200]
    assert len({b['instance_uuid'] for _, b in answers}) == 1
    assert len(world.docker.created) == 1


def test_stale_snapshot_is_what_the_fresh_read_prevents(tmp_path):
    """
    The test above fails without the fix: with the start lock but without
    the new transaction after it, the second request still reads its old
    snapshot and does not see the first request's instance.
    """
    world = stub.make_world(tmp_path, snapshot=True)
    world.service._fresh_read = lambda: None
    both_read_before_either_locks(world)
    seen = []
    original = world.service.get_active_instance

    def spy(*args, **kwargs):
        found = original(*args, **kwargs)
        seen.append(found.uuid if found else None)
        return found
    world.service.get_active_instance = spy

    runners = [stub.Runner(world, request, world, 1) for _ in range(2)]
    for r in runners:
        r.start()
    answers = [r.outcome()[0] for r in runners]
    assert seen == [None, None]  # the second request saw no instance
    # ...and could not answer with it (SQLite refuses the write from the
    # old snapshot; MariaDB accepted it and two instances ran)
    assert not ([s for s, _ in answers] == [200, 200]
                and answers[0][1]['instance_uuid'] == answers[1][1]['instance_uuid'])


def test_without_the_lock_both_start(tmp_path):
    """The race itself: without the account lock both requests start an instance."""
    world = stub.make_world(tmp_path, snapshot=False)
    world.service._account_start_lock = lambda account_id, **kw: _nothing()
    barrier = threading.Barrier(2, timeout=20)
    original = world.service.check_concurrent_limit

    def checked(account_id):
        original(account_id)
        barrier.wait()  # both passed the checks before either inserts
    world.service.check_concurrent_limit = checked
    runners = [stub.Runner(world, request, world, 1) for _ in range(2)]
    for r in runners:
        r.start()
    answers = [r.outcome()[0] for r in runners]
    assert [s for s, _ in answers] == [200, 200]
    assert len(live_rows(world)) == 2


@contextmanager
def _nothing():
    yield


def test_two_restarts_at_once_leave_one_instance(world):
    s, b = request(world, 1)
    assert s == 200
    old = b['instance_uuid']
    runners = [stub.Runner(world, restart, world, 1) for _ in range(2)]
    for r in runners:
        r.start()
    answers = [r.outcome()[0] for r in runners]
    # Usually both get the same instance. When the second restart comes just
    # as the first one finishes, it stops that instance and starts its own:
    # the first is then told so (409), not given an address that is gone.
    refused = [b for s, b in answers if s != 200]
    assert len(refused) <= 1 and all(b.get('code') == 'stopped' for b in refused), answers
    uuids = {b['instance_uuid'] for s, b in answers if s == 200}
    live = live_rows(world)
    assert len(live) == 1
    assert live[0][0] in uuids and old not in uuids
    assert status_of(world, old) == 'stopped'
    assert stub.stop_events(world, old) == ['instance_stopped_restart']
    assert_clean(world, live_expected=1)


# ---------------------------------------------------------------------------
# B. A stop while the instance is starting


def test_terminate_during_start_wins(world):
    gate = pause_start_in_verification(world)
    start = stub.Runner(world, request, world, 1)
    start.start()
    assert gate.reached.wait(10)
    uuid, status, _, _ = only_row(world)
    assert status == 'provisioning'
    assert world.docker.live()  # the container exists already

    assert stop(world, 1) == (200, {'success': True})
    gate.open()
    (s, b), err = start.outcome()
    assert err is None
    assert s == 409 and b['code'] == 'stopped', b
    assert status_of(world, uuid) == 'stopped'
    assert stub.flags(world, uuid) == ['invalidated']
    assert stub.stop_events(world, uuid) == ['instance_stopped_manual']
    assert uuid not in world.expiry.scheduled
    assert_clean(world)


def test_terminate_before_provisioning_starts_nothing(world):
    gate = pause_start_before_provisioning(world)
    start = stub.Runner(world, request, world, 1)
    start.start()
    assert gate.reached.wait(10)
    uuid, status, _, _ = only_row(world)
    assert status == 'pending'
    assert stop(world, 1) == (200, {'success': True})
    gate.open()
    (s, b), _ = start.outcome()
    assert s == 409 and b['code'] == 'stopped'
    assert world.docker.created == []
    assert status_of(world, uuid) == 'stopped'
    assert stub.flags(world, uuid) == ['invalidated']
    assert_clean(world)


def test_terminate_while_the_reconcile_job_removes_the_container(world):
    """
    v2.1.2: an early stop let the reconcile job remove the new container
    as an orphan; the start then failed with a 500 and left an 'error' row.
    """
    def stop_and_reconcile(cid):
        assert stop(world, 1)[0] == 200
        with world.docker.lock:
            world.docker.containers.pop(cid)  # removed as an orphan
    world.docker.verify_hook = stop_and_reconcile
    s, b = request(world, 1)
    assert s == 409 and b['code'] == 'stopped'
    uuid, status, _, _ = only_row(world)
    assert status == 'stopped'
    assert stub.flags(world, uuid) == ['invalidated']
    assert_clean(world)


def test_expiry_during_start_wins(world):
    gate = pause_start_in_verification(world)
    start = stub.Runner(world, request, world, 1)
    start.start()
    assert gate.reached.wait(10)
    uuid = only_row(world)[0]

    def expire():
        inst = world.Instance.query.filter_by(uuid=uuid).one()
        return world.service.stop_instance(inst, user_id=None, reason='expired')
    assert stub.in_app(world, expire) is True
    gate.open()
    (s, b), _ = start.outcome()
    assert s == 409
    assert status_of(world, uuid) == 'stopped'
    assert stub.stop_events(world, uuid) == ['instance_stopped_expired']
    assert_clean(world)


def test_restart_during_start_gives_one_fresh_instance(world):
    gate = pause_start_in_verification(world)
    start = stub.Runner(world, request, world, 1, name='start')
    start.start()
    assert gate.reached.wait(10)
    first_uuid = only_row(world)[0]

    again = stub.Runner(world, restart, world, 1, name='restart')
    again.start()
    wait_for(lambda: status_of(world, first_uuid) in ('stopping', 'stopped'), what='restart to claim the start')
    gate.open()
    (s1, b1), _ = start.outcome()
    (s2, b2), _ = again.outcome()
    assert s1 == 409 and b1['code'] == 'stopped'
    assert s2 == 200 and b2['status'] == 'restarted'
    new_uuid = b2['instance_uuid']
    assert new_uuid != first_uuid
    assert status_of(world, first_uuid) == 'stopped'
    assert stub.flags(world, first_uuid) == ['invalidated']
    assert status_of(world, new_uuid) == 'running'
    assert stub.flags(world, new_uuid) == ['temporary']
    assert stub.stop_events(world, first_uuid) == ['instance_stopped_restart']
    assert world.expiry.scheduled.keys() == {new_uuid}
    assert_clean(world, live_expected=1)


def test_double_terminate_stops_once(world):
    s, b = request(world, 1)
    uuid = b['instance_uuid']
    cid = only_row(world)[3]
    gate = Gate()
    world.docker.stop_hook = gate
    first = stub.Runner(world, stop, world, 1)
    first.start()
    assert gate.reached.wait(10)
    assert status_of(world, uuid) == 'stopping'
    # Second click while the first stop is removing the container
    assert stop(world, 1) == (200, {'success': True})
    gate.open()
    assert first.outcome()[0] == (200, {'success': True})
    assert world.docker.stop_calls == [cid]
    assert stub.stop_events(world, uuid) == ['instance_stopped_manual']
    assert status_of(world, uuid) == 'stopped'
    assert_clean(world)


def test_background_job_leaves_a_stop_in_progress_alone(world):
    """v2.1.2: the stale-stop job stopped an old instance a second time while it was being stopped."""
    s, b = request(world, 1)
    uuid = b['instance_uuid']

    def age():
        inst = world.Instance.query.filter_by(uuid=uuid).one()
        inst.created_at = datetime.utcnow() - timedelta(minutes=30)
        world.db.session.commit()
    stub.in_app(world, age)

    gate = Gate()
    world.docker.stop_hook = gate
    first = stub.Runner(world, stop, world, 1)
    first.start()
    assert gate.reached.wait(10)
    stub.in_app(world, world.service.recover_stale_instances)
    gate.open()
    assert first.outcome()[0][0] == 200
    assert len(world.docker.stop_calls) == 1
    assert stub.stop_events(world, uuid) == ['instance_stopped_manual']


def test_interrupted_stop_is_taken_over_after_five_minutes(world):
    s, b = request(world, 1)
    uuid = b['instance_uuid']

    def interrupted(minutes):
        inst = world.Instance.query.filter_by(uuid=uuid).one()
        inst.status = 'stopping'
        inst.stopped_at = datetime.utcnow() - timedelta(minutes=minutes)
        world.db.session.commit()

    stub.in_app(world, interrupted, 2)
    stub.in_app(world, world.service.recover_stale_instances)
    assert status_of(world, uuid) == 'stopping'
    assert world.docker.stop_calls == []
    # A player's stop of an instance being stopped answers success, no second stop
    assert stop(world, 1) == (200, {'success': True})
    assert world.docker.stop_calls == []

    stub.in_app(world, interrupted, 6)
    stub.in_app(world, world.service.recover_stale_instances)
    assert status_of(world, uuid) == 'stopped'
    assert len(world.docker.stop_calls) == 1
    assert stub.stop_events(world, uuid) == ['instance_stopped_stale']
    assert_clean(world)


def test_concurrent_stops_from_many_requests_stop_once(world):
    s, b = request(world, 1)
    uuid = b['instance_uuid']
    runners = [stub.Runner(world, stop, world, 1) for _ in range(4)]

    def expire():
        inst = world.Instance.query.filter_by(uuid=uuid).one()
        return world.service.stop_instance(inst, user_id=None, reason='expired')
    runners.append(stub.Runner(world, expire))
    for r in runners:
        r.start()
    for r in runners:
        result, err = r.outcome()
        assert err is None
    assert len(world.docker.stop_calls) == 1
    assert len(stub.stop_events(world, uuid)) == 1
    assert status_of(world, uuid) == 'stopped'
    assert_clean(world)


def test_start_after_a_stopped_start_works(world):
    gate = pause_start_in_verification(world)
    start = stub.Runner(world, request, world, 1)
    start.start()
    assert gate.reached.wait(10)
    assert stop(world, 1)[0] == 200
    gate.open()
    assert start.outcome()[0][0] == 409
    world.docker.verify_hook = None
    s, b = request(world, 1)
    assert s == 200 and b['status'] == 'created'
    assert_clean(world, live_expected=1)


# ---------------------------------------------------------------------------
# C. A stop or delete just after the instance was marked running, before the
#    player's request has answered


def admin_delete(world):
    inst = world.Instance.query.one()
    assert world.service.delete_instance(inst, user_id=None, reason='admin_delete') is True


def user_stop(world):
    inst = world.Instance.query.filter_by(status='running').one()
    assert world.service.stop_instance(inst, user_id=None, reason='admin') is True


def before_after_start(world, action):
    """The action finishes between the 'running' write and the start's last steps."""
    original = world.service._after_start

    def wrapped(*args, **kwargs):
        world.service._after_start = original
        assert stub.Runner(world, action, world).run_now() is None
        return original(*args, **kwargs)
    world.service._after_start = wrapped


def after_after_start(world, action):
    """The action finishes after them, just before the answer."""
    original = world.service._after_start

    def wrapped(*args, **kwargs):
        world.service._after_start = original
        original(*args, **kwargs)
        assert stub.Runner(world, action, world).run_now() is None
    world.service._after_start = wrapped


@pytest.mark.parametrize('path', ['request', 'restart'])
@pytest.mark.parametrize('when', [before_after_start, after_after_start], ids=['before', 'after'])
@pytest.mark.parametrize('action,left', [(admin_delete, []), (user_stop, ['stopped'])],
                         ids=['delete', 'stop'])
@pytest.mark.parametrize('snapshot', [True, False], ids=['repeatable-read', 'sqlite-default'])
def test_ended_just_as_the_start_finishes(tmp_path, snapshot, action, left, when, path):
    world = stub.make_world(tmp_path, snapshot=snapshot, audit_on_delete='CASCADE')
    when(world, action)
    s, b = {'request': request, 'restart': restart}[path](world, 1)
    assert (s, b.get('code')) == (409, 'stopped'), b
    assert [r[1] for r in stub.rows(world)] == left
    assert_clean(world)
    # The account's start lock is free again: the next start works
    assert request(world, 1)[0] == 200
    assert_clean(world, live_expected=1)
