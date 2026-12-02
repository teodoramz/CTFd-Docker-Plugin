"""
Flag patterns, as admins write them in the forms and the CSV import:

    CTF{static_flag}              one flag for everybody
    CTF{prefix_<ran_16>_suffix}   unique per instance; <ran_N> becomes N
                                  random characters

Stored as flag_mode / flag_prefix / flag_suffix / random_flag_length.
Values are checked before they are saved, so a typo cannot produce an
empty flag or a random part short enough to guess.
"""
import re

RANDOM_TOKEN = re.compile(r'<ran_(\d+)>')
MODES = ('static', 'random')
#: Up to half of the random part is a per-account fingerprint that the
#: account can learn from its own flags, so fewer than 8 characters would
#: leave only a handful of truly random ones.
MIN_RANDOM_LENGTH = 8
MAX_RANDOM_LENGTH = 128
MAX_TEXT = 1024  # size of the flag_prefix / flag_suffix columns
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')
FIELDS = ('flag_mode', 'flag_prefix', 'flag_suffix', 'random_flag_length')


class FlagPatternError(ValueError):
    """Invalid flag settings; the message is meant for the admin."""


def _check_text(text, what):
    if _CONTROL.search(text):
        raise FlagPatternError(f'{what} must not contain line breaks or control characters')
    if len(text) > MAX_TEXT:
        raise FlagPatternError(f'{what} is too long (at most {MAX_TEXT} characters)')
    if '<ran_' in text:
        raise FlagPatternError('Use exactly one <ran_N> token, with N a number, e.g. CTF{<ran_16>}')


def validate_flag_fields(mode, prefix, suffix, length) -> dict:
    """Check stored-form flag settings; returns them normalised."""
    mode = str(mode or 'static').strip().lower()
    if mode not in MODES:
        raise FlagPatternError('Flag mode must be "static" or "random"')
    prefix = '' if prefix is None else str(prefix)
    suffix = '' if suffix is None else str(suffix)
    _check_text(prefix, 'Flag')
    _check_text(suffix, 'Flag')
    if mode == 'static':
        if not (prefix + suffix).strip():
            raise FlagPatternError('Static flag must not be empty')
        if prefix + suffix != (prefix + suffix).strip():
            raise FlagPatternError('Static flag must not start or end with spaces')
        return {'flag_mode': 'static', 'flag_prefix': prefix, 'flag_suffix': suffix,
                'random_flag_length': 0}
    try:
        length = int(str(length).strip())
    except (TypeError, ValueError):
        raise FlagPatternError('Random flag length must be a number')
    if not MIN_RANDOM_LENGTH <= length <= MAX_RANDOM_LENGTH:
        raise FlagPatternError(
            f'Random part must be {MIN_RANDOM_LENGTH}-{MAX_RANDOM_LENGTH} characters '
            f'(<ran_{MIN_RANDOM_LENGTH}> or more), got {length}'
        )
    return {'flag_mode': 'random', 'flag_prefix': prefix, 'flag_suffix': suffix,
            'random_flag_length': length}


def parse_flag_pattern(pattern) -> dict:
    """``CTF{x_<ran_16>}`` -> validated stored-form fields."""
    pattern = '' if pattern is None else str(pattern)
    tokens = RANDOM_TOKEN.findall(pattern)
    if len(tokens) > 1:
        raise FlagPatternError('Use exactly one <ran_N> token, with N a number, e.g. CTF{<ran_16>}')
    match = RANDOM_TOKEN.search(pattern)
    if not match:
        return validate_flag_fields('static', pattern, '', 0)
    return validate_flag_fields('random', pattern[:match.start()], pattern[match.end():], match.group(1))


def build_flag_pattern(mode, prefix, suffix, length) -> str:
    """Inverse of parse_flag_pattern (for the edit form)."""
    prefix, suffix = prefix or '', suffix or ''
    if mode == 'random' and length:
        return f'{prefix}<ran_{int(length)}>{suffix}'
    return f'{prefix}{suffix}'


def flag_fields(data, current=None):
    """
    Flag columns to store from submitted form/API data, or None when no flag
    field was submitted. ``flag_pattern`` wins over the four stored-form
    fields; fields that are not submitted keep their ``current`` value.

    Raises:
        FlagPatternError
    """
    if data.get('flag_pattern') not in (None, ''):
        return parse_flag_pattern(data['flag_pattern'])
    if not any(k in data for k in FIELDS):
        return None
    merged = dict(current or {})
    merged.update({k: data[k] for k in FIELDS if k in data})
    return validate_flag_fields(merged.get('flag_mode'), merged.get('flag_prefix'),
                                merged.get('flag_suffix'), merged.get('random_flag_length'))
