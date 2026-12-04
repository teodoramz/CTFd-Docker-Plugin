from utils.access import is_playable, may_start, prerequisites_met, start_allowed_after_solve


def test_no_requirements():
    assert prerequisites_met(None, [], [1, 2])
    assert prerequisites_met({}, [], [1, 2])
    assert prerequisites_met({'prerequisites': []}, [], [1, 2])


def test_prerequisites_must_be_solved():
    req = {'prerequisites': [1, 2]}
    assert not prerequisites_met(req, [], [1, 2, 3])
    assert not prerequisites_met(req, [1], [1, 2, 3])
    assert prerequisites_met(req, [1, 2], [1, 2, 3])
    assert prerequisites_met(req, [2, 1, 5], [1, 2, 3, 5])


def test_deleted_prerequisites_are_ignored():
    assert prerequisites_met({'prerequisites': [1, 99]}, [1], [1, 2])


def test_hidden_and_locked_are_not_playable():
    assert not is_playable('hidden', None, [], [1])
    assert not is_playable('locked', None, [], [1])
    assert is_playable('visible', None, [], [1])


def test_locked_by_prerequisite_is_not_playable():
    assert not is_playable('visible', {'prerequisites': [1]}, [], [1, 2])
    assert is_playable('visible', {'prerequisites': [1]}, [1], [1, 2])


def test_admin_bypasses_everything():
    assert is_playable('hidden', {'prerequisites': [1]}, [], [1], admin=True)


def test_solved_challenge_cannot_be_started_by_default():
    assert may_start(False, None)
    assert may_start(False, 'false')
    assert not may_start(True, None)
    assert not may_start(True, 'false')
    assert not may_start(True, '')


def test_allow_start_after_solve_lets_players_replay():
    assert may_start(True, 'true')
    assert may_start(False, 'true')
    assert start_allowed_after_solve('TRUE') and start_allowed_after_solve('on')
    assert not start_allowed_after_solve('nope')
