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


def start_allowed_after_solve(setting) -> bool:
    """The ``allow_start_after_solve`` setting ("true"/"false", default off)."""
    return str(setting or '').strip().lower() in ('true', '1', 'yes', 'on')


def may_start(already_solved: bool, allow_after_solve_setting) -> bool:
    """
    Whether an account may start (or restart) an instance of a challenge.
    By default a solved challenge cannot be started again; with
    ``allow_start_after_solve`` on, players may replay it. CTFd never awards
    a challenge twice, and the plugin's flag checks treat a replay as
    described in utils/flag_check.py.
    """
    return not already_solved or start_allowed_after_solve(allow_after_solve_setting)
