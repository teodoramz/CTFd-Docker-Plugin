"""
Lifecycle rules shared by starts and stops (utils/lifecycle.py): when a
stop counts as interrupted, and the per-account lock used without Redis.
"""
import threading
import time
from datetime import datetime, timedelta
from types import SimpleNamespace

from utils.lifecycle import (FINAL_STATES, STOP_TAKEOVER_AFTER, STOPPABLE_STATES, LocalLocks,
                             stop_began, stop_interrupted)

NOW = datetime(2026, 12, 1, 12, 0, 0)


def row(status, stopped_at=None, created_at=NOW - timedelta(hours=1)):
    return SimpleNamespace(status=status, stopped_at=stopped_at, created_at=created_at)


def test_a_stop_in_progress_is_never_interrupted():
    assert not stop_interrupted(row('stopping', stopped_at=NOW - timedelta(seconds=5)), NOW)
    assert not stop_interrupted(row('stopping', stopped_at=NOW - STOP_TAKEOVER_AFTER + timedelta(seconds=1)), NOW)


def test_a_stop_that_began_long_ago_was_interrupted():
    assert stop_interrupted(row('stopping', stopped_at=NOW - STOP_TAKEOVER_AFTER), NOW)
    assert stop_interrupted(row('stopping', stopped_at=NOW - timedelta(hours=2)), NOW)


def test_old_instance_whose_stop_just_began_is_not_stale():
    # Before v2.1.3 an instance created more than five minutes ago counted
    # as a stale stop the moment it began stopping: a second stop ran
    old = row('stopping', stopped_at=NOW - timedelta(seconds=2), created_at=NOW - timedelta(minutes=40))
    assert not stop_interrupted(old, NOW)


def test_rows_from_older_versions_fall_back_to_created_at():
    assert stop_began(row('stopping', created_at=NOW - timedelta(minutes=1))) == NOW - timedelta(minutes=1)
    assert not stop_interrupted(row('stopping', created_at=NOW - timedelta(minutes=1)), NOW)
    assert stop_interrupted(row('stopping', created_at=NOW - timedelta(minutes=6)), NOW)


def test_only_stopping_rows_can_be_interrupted():
    for status in STOPPABLE_STATES + FINAL_STATES:
        assert not stop_interrupted(row(status, stopped_at=NOW - timedelta(hours=1)), NOW)


def test_states_a_stop_acts_on():
    assert set(STOPPABLE_STATES) == {'pending', 'provisioning', 'running', 'error'}
    assert 'stopping' not in STOPPABLE_STATES
    assert set(FINAL_STATES) == {'stopped', 'solved'}


def test_local_lock_serialises_one_name():
    locks = LocalLocks()
    first = locks.acquire('containers:start_lock:7', 1)
    assert first is not None
    started = time.monotonic()
    assert locks.acquire('containers:start_lock:7', 0.2) is None
    assert time.monotonic() - started >= 0.15
    locks.release(first)
    again = locks.acquire('containers:start_lock:7', 0.2)
    assert again is not None
    locks.release(again)


def test_local_locks_of_different_accounts_are_independent():
    locks = LocalLocks()
    a = locks.acquire('containers:start_lock:1', 0.1)
    b = locks.acquire('containers:start_lock:2', 0.1)
    assert a is not None and b is not None
    locks.release(a)
    locks.release(b)


def test_local_lock_waiter_gets_it_when_released():
    locks = LocalLocks()
    held = locks.acquire('k', 1)
    got = []

    def waiter():
        lock = locks.acquire('k', 5)
        got.append(lock is not None)
        if lock is not None:
            locks.release(lock)

    t = threading.Thread(target=waiter)
    t.start()
    time.sleep(0.1)
    assert got == []
    locks.release(held)
    t.join(5)
    assert got == [True]
