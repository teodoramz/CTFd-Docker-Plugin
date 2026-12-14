"""
In-memory stand-in for the redis-py client the plugin uses (CTFd's
``cache.cache._write_client``): bytes values, expiry on a fake clock,
SET NX/EX, INCR/DECR, TTL, EXPIRE, DELETE and MULTI/EXEC pipelines.
"""


class Clock:
    def __init__(self, start=1000.0):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakeRedis:
    def __init__(self, clock=None):
        self.clock = clock or Clock()
        self.data = {}
        self.expires = {}  # key -> absolute time
        self.fail = False  # raise on every call (Redis down)

    def _check(self):
        if self.fail:
            raise ConnectionError('redis is down')

    def _alive(self, key):
        at = self.expires.get(key)
        if at is not None and at <= self.clock():
            self.data.pop(key, None)
            self.expires.pop(key, None)
        return key in self.data

    @staticmethod
    def _bytes(value):
        return value if isinstance(value, bytes) else str(value).encode()

    def set(self, key, value, ex=None, nx=False):
        self._check()
        if nx and self._alive(key):
            return None
        self.data[key] = self._bytes(value)
        if ex is not None:
            self.expires[key] = self.clock() + ex
        else:
            self.expires.pop(key, None)
        return True

    def get(self, key):
        self._check()
        return self.data.get(key) if self._alive(key) else None

    def _add(self, key, amount):
        self._check()
        if not self._alive(key):
            self.data[key] = b'0'
            self.expires.pop(key, None)
        value = int(self.data[key]) + amount
        self.data[key] = self._bytes(value)
        return value

    def incr(self, key):
        return self._add(key, 1)

    def decr(self, key):
        return self._add(key, -1)

    def ttl(self, key):
        self._check()
        if not self._alive(key):
            return -2
        at = self.expires.get(key)
        if at is None:
            return -1
        return int(round(at - self.clock()))

    def expire(self, key, seconds):
        self._check()
        if not self._alive(key):
            return False
        self.expires[key] = self.clock() + seconds
        return True

    def delete(self, *keys):
        self._check()
        removed = 0
        for key in keys:
            if self._alive(key):
                removed += 1
            self.data.pop(key, None)
            self.expires.pop(key, None)
        return removed

    def pipeline(self, transaction=True):
        return FakePipeline(self)


class FakePipeline:
    def __init__(self, redis):
        self.redis = redis
        self.calls = []

    def __getattr__(self, name):
        def queue(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            return self
        return queue

    def execute(self):
        self.redis._check()
        results = [getattr(self.redis, name)(*args, **kwargs) for name, args, kwargs in self.calls]
        self.calls = []
        return results
