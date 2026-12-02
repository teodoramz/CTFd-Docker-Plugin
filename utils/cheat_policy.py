"""
What happens when an account submits another account's random flag.

``cheat_autoban`` setting:
    off        log, audit and alert only (default); admins decide on bans
    submitter  also ban the submitting account
    both       also ban the submitter and the flag owner (possible
               collaborator); the behaviour of earlier versions
"""

POLICIES = ('off', 'submitter', 'both')
DEFAULT = 'off'

ACTION_LABELS = {
    'off': 'Logged only (auto-ban off)',
    'submitter': 'Submitter banned',
    'both': 'Submitter and flag owner banned',
}


def parse_policy(value) -> str:
    value = str(value or '').strip().lower()
    return value if value in POLICIES else DEFAULT


def validate_policy(value) -> str:
    value = str(value or '').strip().lower()
    if value not in POLICIES:
        raise ValueError('Auto-ban must be one of: ' + ', '.join(POLICIES))
    return value


def ban_targets(policy, submitter_id, owner_id) -> list:
    """Account ids to ban for one detected reuse, in order."""
    policy = parse_policy(policy)
    if policy == 'submitter':
        return [submitter_id]
    if policy == 'both':
        return [submitter_id] + ([owner_id] if owner_id != submitter_id else [])
    return []


def flag_fingerprint(flag_hash) -> str:
    """Short, non-reversible reference to a submitted flag for alerts."""
    return f'sha256:{(flag_hash or "")[:12]}'
