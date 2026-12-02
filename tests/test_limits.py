from utils.limits import limit_message, parse_limit


def test_under_limit_allows_start():
    assert limit_message([], 3) is None
    assert limit_message(['A', 'B'], 3) is None


def test_at_limit_names_the_blocking_challenges():
    msg = limit_message(['A', 'B', 'C'], 3)
    assert msg is not None
    assert '(3)' in msg and '"A", "B", "C"' in msg


def test_limit_of_one_names_the_running_challenge():
    msg = limit_message(['Web 1'], 1)
    assert msg.startswith('You have one container running already')
    assert '"Web 1"' in msg


def test_over_limit_still_refuses():
    # e.g. the limit was lowered while instances were running
    assert limit_message(['A', 'B', 'C'], 2) is not None


def test_parse_limit():
    assert parse_limit('2') == 2
    assert parse_limit(None) == 3
    assert parse_limit('abc') == 3
    assert parse_limit('0') == 3
    assert parse_limit('-1', default=1) == 1
