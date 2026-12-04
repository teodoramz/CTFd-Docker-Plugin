from types import SimpleNamespace

from utils.flag_check import (
    ALREADY_SOLVED, CORRECT, EXPIRED, INCORRECT, OTHER_AFTER_SOLVE, REUSE, check_random, check_static,
)


class FakeFlagTable:
    """Stands in for container_flags: rows keyed by (flag_hash, challenge_id)."""

    def __init__(self):
        self.rows = {}
        self.calls = []

    def add(self, flag_hash, challenge_id, account_id, status='temporary'):
        self.rows[(flag_hash, challenge_id)] = SimpleNamespace(
            flag_hash=flag_hash, challenge_id=challenge_id,
            account_id=account_id, flag_status=status,
        )

    def lookup(self, flag_hash, challenge_id):
        self.calls.append((flag_hash, challenge_id))
        return self.rows.get((flag_hash, challenge_id))


def test_own_flag_on_its_challenge_is_correct():
    table = FakeFlagTable()
    table.add('h1', challenge_id=1, account_id=10)
    verdict, record = check_random('h1', 1, 10, table.lookup)
    assert verdict.kind == CORRECT
    assert verdict.is_correct and not verdict.is_cheating
    assert record.account_id == 10


def test_own_flag_from_another_challenge_is_incorrect_not_cheating():
    # The bug: a random flag of challenge 1 was accepted on challenge 2.
    table = FakeFlagTable()
    table.add('h1', challenge_id=1, account_id=10)
    verdict, record = check_random('h1', 2, 10, table.lookup)
    assert verdict.kind == INCORRECT
    assert verdict.message == "Incorrect"
    assert not verdict.is_correct
    assert not verdict.is_cheating
    assert record is None


def test_already_solved_flag_from_another_challenge_is_incorrect():
    # Previously reported "Already solved" (= correct) on the wrong challenge.
    table = FakeFlagTable()
    table.add('h1', challenge_id=1, account_id=10, status='submitted_correct')
    verdict, _ = check_random('h1', 2, 10, table.lookup)
    assert verdict.kind == INCORRECT
    assert not verdict.is_correct


def test_lookup_is_always_scoped_to_the_submitted_challenge():
    table = FakeFlagTable()
    check_random('whatever', 7, 10, table.lookup)
    assert table.calls == [('whatever', 7)]


def test_other_accounts_flag_on_same_challenge_is_reuse():
    table = FakeFlagTable()
    table.add('h1', challenge_id=1, account_id=10)
    verdict, record = check_random('h1', 1, 11, table.lookup)
    assert verdict.kind == REUSE
    assert verdict.is_cheating
    assert not verdict.is_correct
    assert verdict.message == "Incorrect"
    assert record.account_id == 10


def test_other_accounts_flag_from_another_challenge_is_plain_incorrect():
    table = FakeFlagTable()
    table.add('h1', challenge_id=1, account_id=10)
    verdict, _ = check_random('h1', 2, 11, table.lookup)
    assert verdict.kind == INCORRECT
    assert not verdict.is_cheating


def test_already_solved_on_same_challenge():
    table = FakeFlagTable()
    table.add('h1', challenge_id=1, account_id=10, status='submitted_correct')
    verdict, _ = check_random('h1', 1, 10, table.lookup)
    assert verdict.kind == ALREADY_SOLVED
    assert verdict.is_correct


def test_invalidated_own_flag_is_expired():
    table = FakeFlagTable()
    table.add('h1', challenge_id=1, account_id=10, status='invalidated')
    verdict, _ = check_random('h1', 1, 10, table.lookup)
    assert verdict.kind == EXPIRED
    assert not verdict.is_correct and not verdict.is_cheating


def test_invalidated_flag_of_another_account_is_still_reuse():
    table = FakeFlagTable()
    table.add('h1', challenge_id=1, account_id=10, status='invalidated')
    verdict, _ = check_random('h1', 1, 11, table.lookup)
    assert verdict.kind == REUSE


def test_unknown_flag_is_incorrect():
    verdict, record = check_random('nope', 1, 10, FakeFlagTable().lookup)
    assert verdict.kind == INCORRECT and record is None


def test_static_flags():
    assert check_static('CTF{a}', 'CTF{a}').is_correct
    assert not check_static('CTF{b}', 'CTF{a}').is_correct
    assert not check_static('', 'CTF{a}').is_correct


def test_static_compare_is_constant_time(monkeypatch):
    import hmac
    calls = []
    real = hmac.compare_digest
    monkeypatch.setattr(hmac, 'compare_digest', lambda a, b: calls.append((a, b)) or real(a, b))
    assert check_static('CTF{ü}', 'CTF{ü}').is_correct
    assert calls == [('CTF{ü}'.encode(), 'CTF{ü}'.encode())]
    assert not check_static(None, 'CTF{a}').is_correct


# --- replay (allow_start_after_solve) ------------------------------------------
# CTFd 3.8 still calls the plugin's attempt() for an account that has already
# solved the challenge (it answers "<message> but you already solved this" and
# never records a second solve). These are the verdicts the plugin gives then.

def replay_table():
    table = FakeFlagTable()
    table.add('first', challenge_id=1, account_id=10, status='submitted_correct')  # the solve
    table.add('replay', challenge_id=1, account_id=10)                             # new instance
    table.add('other', challenge_id=1, account_id=11)                              # another player
    return table


def test_replay_flag_of_the_new_instance_is_correct_not_cheating():
    verdict, record = check_random('replay', 1, 10, replay_table().lookup, submitter_solved=True)
    assert verdict.kind == CORRECT and not verdict.is_cheating
    assert record.flag_status == 'temporary'


def test_old_flag_during_a_replay_is_already_solved():
    # must not be mistaken for a fresh solve (the plugin only stops the
    # instance on CORRECT, so the replay instance keeps running)
    verdict, _ = check_random('first', 1, 10, replay_table().lookup, submitter_solved=True)
    assert verdict.kind == ALREADY_SOLVED and not verdict.is_cheating


def test_other_players_flag_after_solving_is_not_a_cheat_alert():
    verdict, record = check_random('other', 1, 10, replay_table().lookup, submitter_solved=True)
    assert verdict.kind == OTHER_AFTER_SOLVE
    assert not verdict.is_correct and not verdict.is_cheating
    assert verdict.message == "Incorrect"
    assert record.account_id == 11


def test_replay_flag_given_to_a_player_who_has_not_solved_is_still_reuse():
    # account 11 has not solved: sharing the replay flag is still cheating
    verdict, record = check_random('replay', 1, 11, replay_table().lookup, submitter_solved=False)
    assert verdict.kind == REUSE and verdict.is_cheating
    assert record.account_id == 10
