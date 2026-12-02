from utils.cheat_policy import ban_targets, flag_fingerprint, parse_policy, validate_policy

import pytest


def test_default_is_log_only():
    assert parse_policy(None) == 'off'
    assert parse_policy('') == 'off'
    assert parse_policy('bogus') == 'off'
    assert ban_targets(None, 1, 2) == []
    assert ban_targets('off', 1, 2) == []


def test_ban_scopes():
    assert ban_targets('submitter', 1, 2) == [1]
    assert ban_targets('both', 1, 2) == [1, 2]
    assert ban_targets('BOTH', 1, 2) == [1, 2]


def test_validate_policy():
    assert validate_policy(' Submitter ') == 'submitter'
    with pytest.raises(ValueError):
        validate_policy('yes')


def test_fingerprint_does_not_contain_the_flag():
    fp = flag_fingerprint('a' * 64)
    assert fp == 'sha256:aaaaaaaaaaaa'
    assert len(fp) < 30
