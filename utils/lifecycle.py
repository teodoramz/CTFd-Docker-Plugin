"""
Rules for changing an instance's status, without Docker or the database.
services/container_service.py applies them with compare-and-set UPDATEs
(``UPDATE ... WHERE id = :id AND status IN (...)``), so the database decides
who wins when two requests, two workers or a request and a background job
act on one instance at the same moment.

Lifecycle:

    pending -> provisioning -> running -> stopping -> stopped | solved
         \\            \\           \\          \\
          `------------`-----------`----------`--> error (and error -> stopping)

- A stop claims the row first (``stopping``, ``stopped_at`` = when the stop
  began). Only the request that made that change stops the containers,
  releases the ports, invalidates the flag and writes the audit entry. A
  second stop of the same instance (double click, the expiry job, the
  reconcile job) finds it ``stopping`` or ``stopped`` and does nothing.
- A start writes ``running`` only while the row is still ``provisioning``.
  When a stop claimed it meanwhile, the start removes the container(s),
  network and ports it created and answers "stopped before it finished
  starting" (utils/errors.StoppedDuringStart): the stop wins, no container
  is left behind and the flag stays invalidated.
- A stop that has been ``stopping`` for STOP_TAKEOVER_AFTER (the worker died
  in the middle) may be taken over by another stop; a stop in progress is
  never run twice.
"""
import threading
from datetime import timedelta

#: States a stop may claim
STOPPABLE_STATES = ('pending', 'provisioning', 'running', 'error')
#: States a stop leaves behind
FINAL_STATES = ('stopped', 'solved')
#: A stop that began this long ago and is still 'stopping' was interrupted
STOP_TAKEOVER_AFTER = timedelta(minutes=5)


def stop_began(instance):
    """When the stop of a 'stopping' instance began (older rows: when it was created)."""
    return getattr(instance, 'stopped_at', None) or getattr(instance, 'created_at', None)


def stop_interrupted(instance, now):
    """True for a 'stopping' instance whose stop began STOP_TAKEOVER_AFTER ago or earlier."""
    if getattr(instance, 'status', None) != 'stopping':
        return False
    began = stop_began(instance)
    return began is not None and began <= now - STOP_TAKEOVER_AFTER


class LocalLocks:
    """
    Named locks inside one process: the per-account start lock when Redis is
    unavailable. Requests of one gunicorn worker run concurrently (gevent),
    so even a single worker needs it; several workers need Redis.
    """

    def __init__(self):
        self._guard = threading.Lock()
        self._locks = {}

    def acquire(self, name, timeout):
        """The held lock, or None when it could not be taken within ``timeout`` seconds."""
        with self._guard:
            lock = self._locks.get(name)
            if lock is None:
                lock = self._locks[name] = threading.Lock()
        return lock if lock.acquire(timeout=max(0.0, float(timeout))) else None

    @staticmethod
    def release(lock):
        try:
            lock.release()
        except RuntimeError:
            pass
