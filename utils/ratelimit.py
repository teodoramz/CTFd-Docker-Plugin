"""
Rate limits of the player routes (/request, /renew, /stop, /restart).

CTFd's own ``ratelimit`` decorator keys on the client address only, so a
class behind one NAT address shares one budget. Here a request counts
twice:

- against its **account** (the user, or the team in team mode): the real
  limit, e.g. 10 starts per minute. Anonymous requests use the address;
- against its **client address**: a generous ceiling (setting
  ``rate_limit_per_address``, default 300 per minute per route) that only
  stops abuse from one address.

Counters are fixed windows: the first request starts the window, later ones
do not extend it, and a refused request is told the seconds left
(Retry-After). A request refused by its account limit is taken off the
address count again, so one account cannot use up a whole class's ceiling.
Answers that are not the player's doing (503: all provisioning slots busy,
Docker host unreachable) are refunded on both counters, so waiting in the
start queue costs nothing.

The Flask glue is in routes/user.py; the keys, the counting and the
decision live here so they can be tested without CTFd.
"""
import math
import threading
import time
from collections import namedtuple

KEY_PREFIX = 'containers:rl'

#: Default and allowed range of the per-address ceiling (requests per
#: minute per route)
DEFAULT_ADDRESS_LIMIT = 300
MIN_ADDRESS_LIMIT = 10
MAX_ADDRESS_LIMIT = 100000

Decision = namedtuple('Decision', 'allowed retry_after counted')


def limit_keys(endpoint, address, account=None):
    """
    (account key, address key) for one route.

    Args:
        endpoint: Flask endpoint name of the route
        address: client address as CTFd resolves it (get_ip)
        account: ('user' | 'team', id), or None for an anonymous request,
            which is then limited by its address
    """
    address = str(address or 'unknown')
    if account is None:
        own = f'{KEY_PREFIX}:anon:{address}:{endpoint}'
    else:
        kind, ident = account
        own = f'{KEY_PREFIX}:{kind}:{ident}:{endpoint}'
    return own, f'{KEY_PREFIX}:addr:{address}:{endpoint}'


def address_limit(value):
    """The stored ceiling setting as an int (default when unset or invalid)."""
    try:
        limit = int(str(value).strip())
    except (TypeError, ValueError):
        return DEFAULT_ADDRESS_LIMIT
    if limit < MIN_ADDRESS_LIMIT or limit > MAX_ADDRESS_LIMIT:
        return DEFAULT_ADDRESS_LIMIT
    return limit


def check(store, own_key, own_limit, address_key, address_ceiling, interval):
    """
    Count one request and decide.

    Returns:
        Decision(allowed, retry_after seconds when refused, counted keys).
        ``counted`` are the keys to refund if the answer turns out not to be
        the player's doing.
    """
    count, ttl = store.hit(own_key, interval)
    if count > own_limit:
        return Decision(False, ttl, [])
    count, address_ttl = store.hit(address_key, interval)
    if count > address_ceiling:
        store.refund(own_key)
        return Decision(False, address_ttl, [])
    return Decision(True, 0, [own_key, address_key])


def refund(store, decision):
    for key in decision.counted:
        store.refund(key)


def _to_int(value):
    if isinstance(value, bytes):
        value = value.decode()
    return int(value)


class RedisCounter:
    """Fixed-window counters shared by every worker (atomic in Redis)."""

    def __init__(self, redis):
        self.redis = redis

    def hit(self, key, interval):
        pipe = self.redis.pipeline()  # MULTI/EXEC
        pipe.set(key, 0, ex=interval, nx=True)  # a new window
        pipe.incr(key)
        pipe.ttl(key)
        _, count, ttl = pipe.execute()
        ttl = _to_int(ttl) if ttl is not None else -1
        if ttl < 0:
            # A counter without expiry would block for good: repair it
            self.redis.expire(key, interval)
            ttl = interval
        return _to_int(count), max(1, ttl)

    def refund(self, key):
        pipe = self.redis.pipeline()
        pipe.decr(key)
        pipe.ttl(key)
        _, ttl = pipe.execute()
        if ttl is None or _to_int(ttl) < 0:
            # The window ended meanwhile and DECR created a new key
            # without expiry: drop it
            self.redis.delete(key)


class MemoryCounter:
    """
    Fixed-window counters in this process, for CTFd without Redis (one
    worker only).
    """

    #: Expired windows are dropped once this many keys are held
    PURGE_AT = 10000

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._lock = threading.Lock()
        self._windows = {}  # key -> [count, window end]

    def hit(self, key, interval):
        with self._lock:
            now = self.clock()
            if len(self._windows) >= self.PURGE_AT:
                self._windows = {k: w for k, w in self._windows.items() if w[1] > now}
            window = self._windows.get(key)
            if window is None or window[1] <= now:
                window = [0, now + interval]
                self._windows[key] = window
            window[0] += 1
            return window[0], max(1, math.ceil(window[1] - now))

    def refund(self, key):
        with self._lock:
            window = self._windows.get(key)
            if window and window[1] > self.clock() and window[0] > 0:
                window[0] -= 1
