from datetime import datetime, timedelta

import pytest

from utils.lifetime import (
    clean_lifetime_fields, clean_override, effective_max_renewals, effective_timeout,
    lifetime_summary, renew_minutes, renewals_left,
)


# --- creation: how long a new instance lives --------------------------------------

@pytest.mark.parametrize('own', [None, '', 0, '0', 'x', -5])
def test_unset_challenge_timeout_uses_the_global_setting(own):
    assert effective_timeout(own, '45') == 45


def test_challenge_timeout_wins_over_the_global_setting():
    assert effective_timeout(3, '60') == 3
    assert effective_timeout('3', 60) == 3
    # also when the challenge asks for more than the global value
    assert effective_timeout(120, '45') == 120


def test_bad_global_timeout_falls_back_to_60():
    for bad in (None, '', '0', '-1', 'abc'):
        assert effective_timeout(None, bad) == 60


def test_expiry_at_creation_follows_the_challenge_value():
    # container_service: expires_at = now + timedelta(minutes=get_timeout_minutes())
    now = datetime(2026, 12, 4, 10, 0, 0)
    assert now + timedelta(minutes=effective_timeout(3, '30')) == datetime(2026, 12, 4, 10, 3, 0)
    assert now + timedelta(minutes=effective_timeout(None, '30')) == datetime(2026, 12, 4, 10, 30, 0)


# --- renew: how many extensions -----------------------------------------------------

@pytest.mark.parametrize('own', [None, '', 0, '0'])
def test_unset_challenge_renewals_use_the_global_setting(own):
    assert effective_max_renewals(own, '3') == 3
    assert effective_max_renewals(own, '0') == 0  # global 0 = no renewals at all


def test_challenge_renewals_win_over_the_global_setting():
    assert effective_max_renewals(1, '3') == 1
    assert effective_max_renewals(10, '0') == 10


def test_renewal_limit_check_uses_the_effective_value():
    # container_service.renew_instance refuses when no renewal is left
    limit = effective_max_renewals(1, '3')
    assert renewals_left(0, limit) == 1
    assert renewals_left(1, limit) == 0
    assert renewals_left(5, limit) == 0
    assert renewals_left(None, effective_max_renewals(None, '3')) == 3


def test_bad_global_renewals_fall_back_to_3():
    assert effective_max_renewals(None, 'x') == 3
    assert effective_max_renewals(None, '-1') == 3


def test_renew_minutes_stays_global():
    assert renew_minutes('10') == 10
    assert renew_minutes('0') == 5
    assert renew_minutes(None) == 5


# --- forms, CSV import and API: what may be saved ----------------------------------

@pytest.mark.parametrize('value', [None, '', '  ', 0, '0'])
def test_empty_or_zero_override_means_global(value):
    assert clean_override(value, 'Lifetime', 100) is None


def test_override_values_are_whole_numbers_in_range():
    assert clean_override('3', 'Lifetime', 100) == 3
    assert clean_override(7, 'Lifetime', 100) == 7
    assert clean_override(7.0, 'Lifetime', 100) == 7
    for bad in ('-1', '101', 'abc', '2.5', 2.5, True):
        with pytest.raises(ValueError):
            clean_override(bad, 'Lifetime', 100)


def test_clean_lifetime_fields_only_returns_sent_keys():
    assert clean_lifetime_fields({'name': 'x'}) == {}
    assert clean_lifetime_fields({'timeout_minutes': '3'}) == {'timeout_minutes': 3}
    assert clean_lifetime_fields({'timeout_minutes': '', 'max_renewals': '0'}) == {
        'timeout_minutes': None, 'max_renewals': None}
    with pytest.raises(ValueError, match='Instance lifetime'):
        clean_lifetime_fields({'timeout_minutes': '99999'})
    with pytest.raises(ValueError, match='Max renewals'):
        clean_lifetime_fields({'max_renewals': '-2'})


# --- admin views: effective values and their source --------------------------------

def test_lifetime_summary_names_the_source():
    assert lifetime_summary(3, None, '60', '3') == {
        'timeout_minutes': 3, 'timeout_source': 'challenge',
        'max_renewals': 3, 'max_renewals_source': 'global'}
    assert lifetime_summary(0, 2, '60', '3') == {
        'timeout_minutes': 60, 'timeout_source': 'global',
        'max_renewals': 2, 'max_renewals_source': 'challenge'}
