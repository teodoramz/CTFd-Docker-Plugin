"""
One worker at a time for the background work, through Redis.

With several gunicorn workers every worker loads the plugin, so every
worker starts its own scheduler and its own Redis expiry listener:

- ``JobLease``: a scheduled job runs in one worker only. The worker that
  holds a job's lease keeps it while it is alive (each run renews it);
  another worker takes over once the lease expires.
- ``claim_once``: an event every worker receives (a Redis key expiry) is
  handled by the first worker that claims it.

Without Redis, or when Redis fails, every worker runs the work itself (the
single-worker behaviour), so cleanup and expiry never stop because of a
Redis problem.
"""
import logging
import os
import socket
import uuid

logger = logging.getLogger(__name__)

LEASE_PREFIX = 'containers:job'


def _text(value):
    return value.decode() if isinstance(value, bytes) else value


def lease_ttl(interval_seconds):
    """Lease lifetime for a job that runs every ``interval_seconds``."""
    return int(interval_seconds * 1.5) + 30


class JobLease:
    def __init__(self, redis_getter, prefix=LEASE_PREFIX):
        """
        Args:
            redis_getter: callable returning a Redis client or None
        """
        self.redis_getter = redis_getter
        self.prefix = prefix
        self._nonce = uuid.uuid4().hex[:8]

    @property
    def owner(self):
        # The pid is read each time: workers forked from a preloaded
        # master must not share one owner name.
        return f'{socket.gethostname()}:{os.getpid()}:{self._nonce}'

    def acquire(self, job, ttl):
        """True when this worker should run ``job`` now."""
        try:
            redis = self.redis_getter()
        except Exception:
            redis = None
        if redis is None:
            return True
        key = f'{self.prefix}:{job}'
        owner = self.owner
        try:
            if redis.set(key, owner, nx=True, ex=ttl):
                return True
            if _text(redis.get(key)) == owner:
                redis.expire(key, ttl)
                return True
            return False
        except Exception as e:
            logger.warning(f"Job lease for {job} unavailable ({e}); running it here")
            return True


def claim_once(redis, key, ttl):
    """True for the first caller within ``ttl`` seconds (always without Redis)."""
    if redis is None:
        return True
    try:
        return bool(redis.set(key, '1', nx=True, ex=ttl))
    except Exception as e:
        logger.warning(f"Claim {key} unavailable ({e}); handling it here")
        return True
