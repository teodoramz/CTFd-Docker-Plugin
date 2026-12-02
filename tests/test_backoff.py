from utils.backoff import Backoff


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_first_attempt_is_immediate():
    assert Backoff(clock=FakeClock()).ready()


def test_delays_double_and_cap():
    clock = FakeClock()
    b = Backoff(initial=2, maximum=60, clock=clock)
    delays = [b.failed() for _ in range(8)]
    assert delays == [2, 4, 8, 16, 32, 60, 60, 60]


def test_not_ready_until_delay_passed():
    clock = FakeClock()
    b = Backoff(initial=5, maximum=60, clock=clock)
    b.failed()
    assert not b.ready()
    assert b.seconds_until_retry() == 5
    clock.now += 4.9
    assert not b.ready()
    clock.now += 0.2
    assert b.ready()


def test_success_resets():
    clock = FakeClock()
    b = Backoff(initial=2, maximum=60, clock=clock)
    for _ in range(4):
        b.failed()
    b.succeeded()
    assert b.ready()
    assert b.failed() == 2
