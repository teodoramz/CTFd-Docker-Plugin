"""
Retry schedule for reconnecting to the Docker host.
"""
import time


class Backoff:
    """
    Exponential backoff: after the n-th consecutive failure the next attempt
    is allowed ``initial * 2**(n-1)`` seconds later, capped at ``maximum``.
    A success resets the schedule, so the first retry after a drop is
    immediate.
    """

    def __init__(self, initial=2.0, maximum=60.0, clock=time.monotonic):
        self.initial = float(initial)
        self.maximum = float(maximum)
        self.clock = clock
        self.failures = 0
        self.next_attempt = 0.0

    def ready(self) -> bool:
        return self.clock() >= self.next_attempt

    def seconds_until_retry(self) -> float:
        return max(0.0, self.next_attempt - self.clock())

    def failed(self) -> float:
        """Record a failure; returns the delay before the next attempt."""
        self.failures += 1
        delay = min(self.maximum, self.initial * (2 ** (self.failures - 1)))
        self.next_attempt = self.clock() + delay
        return delay

    def succeeded(self):
        self.failures = 0
        self.next_attempt = 0.0
