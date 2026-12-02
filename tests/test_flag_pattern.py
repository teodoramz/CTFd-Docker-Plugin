import pytest

from utils.flag_pattern import (FlagPatternError, build_flag_pattern, flag_fields,
                                parse_flag_pattern, validate_flag_fields)


def test_static_pattern():
    assert parse_flag_pattern('CTF{hello}') == {
        'flag_mode': 'static', 'flag_prefix': 'CTF{hello}', 'flag_suffix': '', 'random_flag_length': 0}


def test_random_pattern():
    assert parse_flag_pattern('CTF{web_<ran_16>_x}') == {
        'flag_mode': 'random', 'flag_prefix': 'CTF{web_', 'flag_suffix': '_x}', 'random_flag_length': 16}


@pytest.mark.parametrize('pattern, message', [
    ('', 'must not be empty'),
    ('   ', 'must not be empty'),
    (' CTF{x}', 'spaces'),
    ('CTF{<ran_4>}', '8-128'),
    ('CTF{<ran_500>}', '8-128'),
    ('CTF{<ran_8><ran_8>}', 'exactly one'),
    ('CTF{<ran_x>}', 'exactly one'),
    ('CTF{a\nb}', 'line breaks'),
    ('C' * 1025, 'too long'),
])
def test_invalid_patterns(pattern, message):
    with pytest.raises(FlagPatternError, match=message):
        parse_flag_pattern(pattern)


def test_quotes_and_markup_are_allowed():
    flag = 'CTF{"quoted" & <b>}'
    assert parse_flag_pattern(flag)['flag_prefix'] == flag


def test_round_trip():
    for pattern in ('CTF{a_<ran_8>_b}', 'flag{static}', '<ran_32>'):
        f = parse_flag_pattern(pattern)
        assert build_flag_pattern(f['flag_mode'], f['flag_prefix'], f['flag_suffix'],
                                  f['random_flag_length']) == pattern


def test_stored_fields_are_validated():
    assert validate_flag_fields('random', 'CTF{', '}', '12')['random_flag_length'] == 12
    with pytest.raises(FlagPatternError, match='mode'):
        validate_flag_fields('dynamic', 'CTF{', '}', 12)
    with pytest.raises(FlagPatternError, match='number'):
        validate_flag_fields('random', 'CTF{', '}', 'abc')


def test_flag_fields_partial_update_keeps_current():
    current = {'flag_mode': 'random', 'flag_prefix': 'CTF{', 'flag_suffix': '}', 'random_flag_length': 16}
    assert flag_fields({'name': 'x'}, current) is None
    assert flag_fields({'random_flag_length': '20'}, current)['random_flag_length'] == 20
    assert flag_fields({'flag_pattern': 'CTF{s}', 'flag_mode': 'random'}, current)['flag_mode'] == 'static'
    with pytest.raises(FlagPatternError):
        flag_fields({'random_flag_length': '3'}, current)
