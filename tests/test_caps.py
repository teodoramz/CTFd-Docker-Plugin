import os
import re

import pytest

from utils.caps import (
    ALLOWED_CAPS, FORBIDDEN_CAPS, LINUX_CAPS, CapabilityError, caps_text, filter_caps, split_caps,
    validate_caps,
)
from utils.compose import ComposeValidationError, parse_compose

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_host_level_caps_are_not_allowed():
    assert 'SYS_MODULE' not in ALLOWED_CAPS
    assert 'SYS_TIME' not in ALLOWED_CAPS
    allowed, dropped = filter_caps(['SYS_MODULE', 'sys_time', 'CHOWN'])
    assert allowed == ['CHOWN']
    assert dropped == ['SYS_MODULE', 'SYS_TIME']


def test_normalisation():
    allowed, dropped = filter_caps([' net_raw ', 'CAP_SETUID', 'NET_RAW', '', 'BOGUS'])
    assert allowed == ['NET_RAW', 'SETUID']
    assert dropped == ['BOGUS']


def test_empty():
    assert filter_caps(None) == ([], [])


def test_allowed_set_is_a_subset_of_linux_caps():
    assert ALLOWED_CAPS <= LINUX_CAPS
    assert len(LINUX_CAPS) == 41
    assert not ALLOWED_CAPS & FORBIDDEN_CAPS


def test_split_accepts_the_separators_admins_use():
    assert split_caps('CHOWN, setuid;cap_setgid  SYS_CHROOT\nCHOWN') == [
        'CHOWN', 'SETUID', 'SETGID', 'SYS_CHROOT']
    assert split_caps(['kill', ' CAP_NET_RAW ']) == ['KILL', 'NET_RAW']
    assert split_caps('') == [] and split_caps(None) == []


def test_valid_lists_are_normalised_for_storage():
    assert caps_text('chown,cap_setuid, SETGID') == 'CHOWN,SETUID,SETGID'
    assert caps_text('') == ''
    assert validate_caps(['KILL']) == ['KILL']


@pytest.mark.parametrize('value, words', [
    ('SYS_MODULE', ['not allowed: SYS_MODULE']),
    ('CHOWN,SYS_TIME', ['not allowed: SYS_TIME']),
    ('ALL', ['not allowed: ALL']),
    ('CHWON', ['not a Linux capability: CHWON']),
    ('NET_RAW,FOO,MKNOD', ['not allowed: MKNOD', 'not a Linux capability: FOO']),
])
def test_unknown_and_forbidden_caps_are_clear_errors(value, words):
    with pytest.raises(CapabilityError) as err:
        validate_caps(value)
    message = str(err.value)
    for word in words:
        assert word in message
    # the admin sees what would have been accepted
    assert 'Allowed: AUDIT_WRITE, CHOWN' in message


def test_compose_cap_add_is_validated_at_save_time():
    ok = parse_compose('services:\n  app:\n    image: a/b:1\n    ports: [80]\n    cap_add: [chown, CAP_SETUID]\n')
    assert ok[0]['cap_add'] == ['CHOWN', 'SETUID']
    with pytest.raises(ComposeValidationError, match="Service 'app'.*SYS_MODULE"):
        parse_compose('services:\n  app:\n    image: a/b:1\n    ports: [80]\n    cap_add: [SYS_MODULE]\n')
    with pytest.raises(ComposeValidationError, match='not a Linux capability: NOPE'):
        parse_compose('services:\n  app:\n    image: a/b:1\n    ports: [80]\n    cap_add: [NOPE]\n')


@pytest.mark.parametrize('form', ['assets/create.html', 'assets/update.html'])
def test_form_checkboxes_cover_exactly_the_allowed_set(form):
    # A capability missing from the grid would be dropped the next time an
    # admin edits the challenge and touches a checkbox.
    html = open(os.path.join(ROOT, form)).read()
    grid = set(re.findall(r'cap-checkbox" type="checkbox" value="([A-Z_]+)"', html))
    assert grid == ALLOWED_CAPS
