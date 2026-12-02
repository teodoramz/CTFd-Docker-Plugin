"""
Picking host ports for an instance (the Redis/DB plumbing is in
services/port_manager.py).
"""
import random


def choose_ports(start, end, used, count, try_lock, release, shuffle=random.shuffle):
    """
    Reserve ``count`` distinct free ports from [start, end].

    Candidates are tried in random order, so a port that was just freed is
    unlikely to be handed out again right away (a player's old browser tab
    or ssh session would otherwise reach someone else's new instance).

    Args:
        used: ports held by live instances
        try_lock: callable(port) -> bool, atomically reserves a port
        release: callable(port), undoes try_lock
        shuffle: in-place shuffle (injectable for tests)

    Returns:
        list of reserved ports

    Raises:
        ValueError: not enough free ports; every port reserved by this
            call has been released again.
    """
    if count <= 0:
        return []
    candidates = [p for p in range(int(start), int(end) + 1) if p not in used]
    shuffle(candidates)
    chosen = []
    for port in candidates:
        if try_lock(port):
            chosen.append(port)
            if len(chosen) == count:
                return chosen
    for port in chosen:
        release(port)
    raise ValueError(f"Not enough available ports in range {start}-{end} (requested {count})")
