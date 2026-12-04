"""
Instance lifetime and renewals.

A challenge may set its own ``timeout_minutes`` (how long an instance lives
before it expires) and ``max_renewals`` (how many times a player may press
"Extend"). Empty, NULL or 0 means "use the global setting" (Admin ->
Containers -> Settings: ``default_timeout`` and ``max_renewals``). The
renewal length (``renew_extension_minutes``) is global only.
"""

DEFAULT_TIMEOUT = 60
DEFAULT_MAX_RENEWALS = 3
DEFAULT_RENEW_MINUTES = 5
#: Same bounds as the global settings (utils/settings.py)
MAX_TIMEOUT = 7 * 24 * 60
MAX_RENEWALS = 1000


def _as_int(value):
    """int(value), or None for empty/unparsable values."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def effective_timeout(challenge_value, global_value) -> int:
    """
    Minutes an instance of the challenge lives: the challenge's own value
    when it is 1 or more, else the global setting, else 60. There is no
    "never expires": a global value below 1 also falls back to 60.
    """
    own = _as_int(challenge_value)
    if own is not None and own >= 1:
        return min(own, MAX_TIMEOUT)
    glob = _as_int(global_value)
    if glob is not None and glob >= 1:
        return glob
    return DEFAULT_TIMEOUT


def effective_max_renewals(challenge_value, global_value) -> int:
    """
    Renewals allowed for an instance of the challenge: the challenge's own
    value when it is 1 or more, else the global setting (0 allowed there),
    else 3.
    """
    own = _as_int(challenge_value)
    if own is not None and own >= 1:
        return min(own, MAX_RENEWALS)
    glob = _as_int(global_value)
    if glob is not None and glob >= 0:
        return glob
    return DEFAULT_MAX_RENEWALS


def renewals_left(renewal_count, max_renewals) -> int:
    """How many more times an instance may be extended (never negative)."""
    return max(0, (_as_int(max_renewals) or 0) - (_as_int(renewal_count) or 0))


def renew_minutes(global_value) -> int:
    """Minutes one renewal adds (global setting, 1-1440, default 5)."""
    minutes = _as_int(global_value)
    return minutes if minutes is not None and 1 <= minutes <= 1440 else DEFAULT_RENEW_MINUTES


def clean_override(value, field, maximum):
    """
    A per-challenge override as submitted by a form, the CSV import or the
    API: empty, None or 0 give None ("use the global setting"), a whole
    number from 1 to ``maximum`` is kept. Raises ValueError otherwise.
    """
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, bool):
        raise ValueError(f'{field} must be a whole number')
    if isinstance(value, float):
        if not value.is_integer():
            raise ValueError(f'{field} must be a whole number')
        value = int(value)
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError(f'{field} must be a whole number (empty or 0 = global setting)')
    if number == 0:
        return None
    if number < 0 or number > maximum:
        raise ValueError(f'{field} must be from 1 to {maximum} (empty or 0 = global setting)')
    return number


def clean_lifetime_fields(data: dict) -> dict:
    """
    Validate ``timeout_minutes`` / ``max_renewals`` present in ``data``.
    Returns only the keys that were present, cleaned (None = global).
    """
    out = {}
    if 'timeout_minutes' in data:
        out['timeout_minutes'] = clean_override(data['timeout_minutes'], 'Instance lifetime (minutes)', MAX_TIMEOUT)
    if 'max_renewals' in data:
        out['max_renewals'] = clean_override(data['max_renewals'], 'Max renewals', MAX_RENEWALS)
    return out


def lifetime_summary(challenge_timeout, challenge_renewals, global_timeout, global_renewals) -> dict:
    """What admins see: the effective values and where they come from."""
    return {
        'timeout_minutes': effective_timeout(challenge_timeout, global_timeout),
        'timeout_source': 'challenge' if (_as_int(challenge_timeout) or 0) >= 1 else 'global',
        'max_renewals': effective_max_renewals(challenge_renewals, global_renewals),
        'max_renewals_source': 'challenge' if (_as_int(challenge_renewals) or 0) >= 1 else 'global',
    }
