"""
Whether a player may use a challenge, mirroring CTFd's own rules for
GET /api/v1/challenges/<id>: only visible challenges, and prerequisites
(that still exist) must all be solved by the account.
"""


def prerequisites_met(requirements, solved_ids, existing_ids) -> bool:
    """
    Args:
        requirements: the challenge's ``requirements`` JSON
            ({"prerequisites": [ids], "anonymize": bool}) or None
        solved_ids: challenge ids solved by the account
        existing_ids: ids of all challenges (deleted prerequisites are ignored,
            as CTFd does)
    """
    if not requirements:
        return True
    prereqs = (requirements or {}).get('prerequisites') or []
    wanted = {int(p) for p in prereqs if str(p).strip().lstrip('-').isdigit()}
    wanted &= {int(i) for i in existing_ids}
    return wanted <= {int(i) for i in solved_ids}


def is_playable(state, requirements, solved_ids, existing_ids, admin=False) -> bool:
    """Visible (not hidden/locked) and unlocked, or the caller is an admin."""
    if admin:
        return True
    if state != 'visible':
        return False
    return prerequisites_met(requirements, solved_ids, existing_ids)
