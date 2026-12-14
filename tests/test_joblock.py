"""
With several gunicorn workers each worker runs the plugin's scheduler and
Redis listener; a lease per job lets one worker run it.
"""
from fake_redis import Clock, FakeRedis
from utils.joblock import JobLease, claim_once, lease_ttl


def workers(count=2):
    clock = Clock()
    redis = FakeRedis(clock)
    return clock, redis, [JobLease(lambda: redis) for _ in range(count)]


def test_only_one_worker_runs_a_job():
    clock, redis, (a, b) = workers()
    ttl = lease_ttl(60)
    for _ in range(5):  # five minutes of ticks in both workers
        ran = [a.acquire('reconcile_docker', ttl), b.acquire('reconcile_docker', ttl)]
        assert ran == [True, False]
        clock.advance(60)


def test_jobs_are_leased_separately():
    clock, redis, (a, b) = workers()
    assert a.acquire('reconcile_docker', 120)
    assert b.acquire('cleanup_old', 120)
    assert not b.acquire('reconcile_docker', 120)
    assert not a.acquire('cleanup_old', 120)


def test_another_worker_takes_over_when_the_holder_stops():
    clock, redis, (a, b) = workers()
    ttl = lease_ttl(60)
    assert a.acquire('cleanup_expired', ttl)
    clock.advance(60)
    assert not b.acquire('cleanup_expired', ttl)
    clock.advance(ttl)  # worker a died: no renewal
    assert b.acquire('cleanup_expired', ttl)
    assert not a.acquire('cleanup_expired', ttl)


def test_lease_outlives_the_interval():
    assert lease_ttl(60) > 60
    assert lease_ttl(3600) > 3600


def test_without_redis_every_worker_runs_the_job():
    a, b = JobLease(lambda: None), JobLease(lambda: None)
    assert a.acquire('reconcile_docker', 120) and b.acquire('reconcile_docker', 120)


def test_redis_failure_runs_the_job_instead_of_skipping_it():
    clock, redis, (a, b) = workers()
    redis.fail = True
    assert a.acquire('cleanup_expired', 120) and b.acquire('cleanup_expired', 120)


def test_workers_have_different_owner_names():
    _, _, (a, b) = workers()
    assert a.owner != b.owner


def test_an_expiry_event_is_handled_once():
    clock = Clock()
    redis = FakeRedis(clock)
    key = 'containers:expiry_claim:abc'
    assert claim_once(redis, key, 120)
    assert not claim_once(redis, key, 120)  # the second worker
    clock.advance(121)
    assert claim_once(redis, key, 120)
    assert claim_once(None, key, 120)
    redis.fail = True
    assert claim_once(redis, 'other', 120)
