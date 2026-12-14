"""
Player route limits are per account, with a per-address ceiling.

Load test finding: CTFd's ratelimit decorator keys on the client address,
so 50 students behind one school NAT address shared 10 starts per minute,
and "busy" answers used that budget up too.
"""
import pytest

from fake_redis import Clock, FakeRedis
from utils import ratelimit as rl
from utils.errors import DockerUnavailable, ProvisioningBusy, StartInProgress

ENDPOINT = 'containers_user.request_container'
NAT = '198.51.100.7'
LIMIT = 10
CEILING = 300


@pytest.fixture(params=['memory', 'redis'])
def store(request):
    clock = Clock()
    if request.param == 'memory':
        counter = rl.MemoryCounter(clock=clock)
    else:
        counter = rl.RedisCounter(FakeRedis(clock))
    counter.test_clock = clock
    return counter


def ask(store, account, address=NAT, limit=LIMIT, ceiling=CEILING, endpoint=ENDPOINT):
    own, addr = rl.limit_keys(endpoint, address, account)
    return rl.check(store, own, limit, addr, ceiling, 60)


def test_two_accounts_behind_one_address_do_not_throttle_each_other(store):
    alice, bob = ('user', 1), ('user', 2)
    for _ in range(LIMIT):
        assert ask(store, alice).allowed
    assert not ask(store, alice).allowed
    for _ in range(LIMIT):
        assert ask(store, bob).allowed


def test_a_class_of_fifty_behind_one_address_all_start(store):
    for n in range(50):
        assert ask(store, ('user', 100 + n)).allowed


def test_one_account_is_still_limited(store):
    alice = ('user', 1)
    for _ in range(LIMIT):
        assert ask(store, alice).allowed
    refused = ask(store, alice)
    assert not refused.allowed
    assert 1 <= refused.retry_after <= 60
    # Another address does not help the same account
    assert not ask(store, alice, address='203.0.113.9').allowed


def test_the_window_does_not_grow_and_ends(store):
    alice = ('user', 1)
    for _ in range(LIMIT):
        ask(store, alice)
    store.test_clock.advance(30)
    refused = ask(store, alice)
    assert not refused.allowed and refused.retry_after <= 31
    store.test_clock.advance(31)
    assert ask(store, alice).allowed


def test_team_mode_counts_the_team(store):
    for _ in range(LIMIT):
        assert ask(store, ('team', 7)).allowed
    assert not ask(store, ('team', 7)).allowed
    assert ask(store, ('team', 8)).allowed
    assert ask(store, ('user', 7)).allowed  # a user id is not a team id


def test_the_address_ceiling_applies(store):
    ceiling = 25
    for n in range(ceiling):
        assert ask(store, ('user', n), ceiling=ceiling).allowed
    refused = ask(store, ('user', 999), ceiling=ceiling)
    assert not refused.allowed and refused.retry_after >= 1
    # other addresses and other routes keep their own ceiling
    assert ask(store, ('user', 999), address='203.0.113.9', ceiling=ceiling).allowed
    assert ask(store, ('user', 999), ceiling=ceiling, endpoint='containers_user.stop_container').allowed


def test_ceiling_refusal_does_not_use_the_account_budget(store):
    ceiling = 10
    for n in range(ceiling):
        ask(store, ('user', n), ceiling=ceiling)
    for _ in range(5):
        assert not ask(store, ('user', 50), ceiling=ceiling).allowed
    store.test_clock.advance(61)
    for _ in range(LIMIT):
        assert ask(store, ('user', 50), ceiling=ceiling).allowed


def test_one_noisy_account_cannot_use_up_the_class_ceiling(store):
    ceiling = 20
    for _ in range(200):
        ask(store, ('user', 1), ceiling=ceiling)  # 10 counted, the rest refused by its own limit
    for n in range(2, 12):
        assert ask(store, ('user', n), ceiling=ceiling).allowed


def test_anonymous_requests_are_keyed_on_the_address(store):
    for _ in range(LIMIT):
        assert ask(store, None).allowed
    assert not ask(store, None).allowed
    assert ask(store, None, address='203.0.113.9').allowed
    own, addr = rl.limit_keys(ENDPOINT, NAT, None)
    assert NAT in own and NAT in addr


def test_busy_answers_are_refunded(store):
    alice = ('user', 1)
    for _ in range(40):  # waiting in the start queue
        decision = ask(store, alice)
        assert decision.allowed
        rl.refund(store, decision)
    for _ in range(LIMIT):
        assert ask(store, alice).allowed
    assert not ask(store, alice).allowed


def test_busy_answers_do_not_fill_the_address_ceiling(store):
    ceiling = 30
    for _ in range(5):  # 50 students retrying, five rounds
        for n in range(50):
            decision = ask(store, ('user', n), ceiling=ceiling)
            assert decision.allowed
            rl.refund(store, decision)


def test_refused_requests_have_nothing_to_refund(store):
    alice = ('user', 1)
    for _ in range(LIMIT):
        ask(store, alice)
    refused = ask(store, alice)
    assert refused.counted == []
    rl.refund(store, refused)
    assert not ask(store, alice).allowed


def test_refund_after_the_window_ended_leaves_no_stuck_counter():
    clock = Clock()
    redis = FakeRedis(clock)
    counter = rl.RedisCounter(redis)
    decision = ask(counter, ('user', 1))
    clock.advance(61)
    rl.refund(counter, decision)  # DECR on a missing key would create one without expiry
    assert all(redis.ttl(k) != -1 for k in list(redis.data))
    assert ask(counter, ('user', 1)).allowed


def test_counter_without_expiry_is_repaired():
    clock = Clock()
    redis = FakeRedis(clock)
    own, addr = rl.limit_keys(ENDPOINT, NAT, ('user', 1))
    redis.set(own, 99)  # left behind without expiry
    decision = rl.check(rl.RedisCounter(redis), own, LIMIT, addr, CEILING, 60)
    assert not decision.allowed
    assert redis.ttl(own) > 0
    clock.advance(61)
    assert rl.check(rl.RedisCounter(redis), own, LIMIT, addr, CEILING, 60).allowed


def test_address_limit_setting_parsing():
    assert rl.address_limit(None) == rl.DEFAULT_ADDRESS_LIMIT == 300
    assert rl.address_limit('500') == 500
    assert rl.address_limit('abc') == 300
    assert rl.address_limit('1') == 300  # below the minimum: default


def test_player_errors_say_when_to_ask_again():
    assert ProvisioningBusy.status_code == 503 and ProvisioningBusy.code == 'busy'
    assert 3 <= ProvisioningBusy.retry_after <= 5
    assert DockerUnavailable.status_code == 503 and DockerUnavailable.code != 'busy'
    assert DockerUnavailable.retry_after
    assert StartInProgress.status_code == 429 and StartInProgress.retry_after
