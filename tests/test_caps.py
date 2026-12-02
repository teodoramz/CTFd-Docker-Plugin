from utils.caps import ALLOWED_CAPS, filter_caps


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
