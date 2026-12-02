import pytest

from utils.port_alloc import choose_ports


class Locks:
    def __init__(self, taken=()):
        self.held = set(taken)
        self.released = []

    def lock(self, port):
        if port in self.held:
            return False
        self.held.add(port)
        return True

    def release(self, port):
        self.held.discard(port)
        self.released.append(port)


def no_shuffle(items):
    pass


def test_skips_used_and_locked_ports():
    locks = Locks(taken={30001})
    ports = choose_ports(30000, 30005, {30000, 30002}, 2, locks.lock, locks.release, no_shuffle)
    assert ports == [30003, 30004]


def test_ports_are_distinct_and_in_range():
    locks = Locks()
    ports = choose_ports(30000, 30099, set(), 10, locks.lock, locks.release)
    assert len(set(ports)) == 10
    assert all(30000 <= p <= 30099 for p in ports)


def test_order_is_randomised():
    seen = set()
    for _ in range(20):
        seen.add(tuple(choose_ports(30000, 30999, set(), 1, Locks().lock, lambda p: None)))
    assert len(seen) > 1


def test_partial_allocation_is_rolled_back():
    locks = Locks(taken={30001, 30002})
    with pytest.raises(ValueError, match='Not enough'):
        choose_ports(30000, 30003, set(), 3, locks.lock, locks.release, no_shuffle)
    assert sorted(locks.released) == [30000, 30003]
    assert locks.held == {30001, 30002}


def test_zero_ports():
    assert choose_ports(1, 2, set(), 0, None, None) == []
