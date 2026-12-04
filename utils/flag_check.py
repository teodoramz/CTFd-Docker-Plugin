"""
Flag verdicts for container challenges.

The database lookups stay in services/anticheat_service.py; this module only
decides what a submission means, so the rules can be tested on their own.
"""
import hmac
from collections import namedtuple

#: is_correct / message are handed back to CTFd; is_cheating marks a
#: cross-account reuse; kind is a stable identifier for logging and tests.
Verdict = namedtuple('Verdict', 'is_correct message is_cheating kind')

CORRECT = 'correct'
ALREADY_SOLVED = 'already_solved'
INCORRECT = 'incorrect'
EXPIRED = 'expired'
REUSE = 'reuse'
#: Another account's flag, submitted by an account that has already solved
#: the challenge: it cannot earn anything, so it is not counted as cheating
OTHER_AFTER_SOLVE = 'other_account_after_solve'


def check_static(submitted: str, expected: str) -> Verdict:
    """
    Verdict for a static-mode challenge (one flag for everybody), compared
    in constant time so response timing does not leak a matching prefix.
    """
    if hmac.compare_digest(str(submitted or '').encode('utf-8'), str(expected or '').encode('utf-8')):
        return Verdict(True, "Correct", False, CORRECT)
    return Verdict(False, "Incorrect", False, INCORRECT)


def check_random(flag_hash: str, challenge_id: int, account_id: int, lookup, submitter_solved=False):
    """
    Verdict for a random-mode challenge (one flag per account and instance).

    Args:
        flag_hash: hash of the submitted flag
        challenge_id: the challenge the flag was submitted to
        account_id: the submitting account (team in team mode)
        lookup: callable(flag_hash, challenge_id) returning the issued flag
            record for *that challenge* (attributes ``account_id`` and
            ``flag_status``) or None
        submitter_solved: the submitting account has already solved this
            challenge. CTFd still asks the plugin about such submissions (for
            its "... but you already solved this" message), and with
            ``allow_start_after_solve`` players replay solved challenges.
            Another account's flag can earn them nothing then, so it is
            reported as OTHER_AFTER_SOLVE, not as reuse.

    The lookup is always scoped to the challenge being submitted. A flag that
    was issued for a different challenge is therefore just incorrect here,
    whoever owns it: it can never solve this challenge, and a player pasting
    their own flag into the wrong challenge is a mistake, not cheating.
    Cross-account reuse is still detected per challenge.

    Returns:
        (Verdict, record or None)
    """
    record = lookup(flag_hash, challenge_id)
    if record is None:
        return Verdict(False, "Incorrect", False, INCORRECT), None

    if record.account_id != account_id:
        if submitter_solved:
            # Nothing to gain: no cheat alert, no ban
            return Verdict(False, "Incorrect", False, OTHER_AFTER_SOLVE), record
        # Another account's flag for this very challenge: shared flag.
        # The submitter only ever sees "Incorrect".
        return Verdict(False, "Incorrect", True, REUSE), record

    if record.flag_status == 'invalidated':
        return Verdict(False, "This flag has expired", False, EXPIRED), record

    if record.flag_status == 'submitted_correct':
        return Verdict(True, "Already solved", False, ALREADY_SOLVED), record

    return Verdict(True, "Correct!", False, CORRECT), record
