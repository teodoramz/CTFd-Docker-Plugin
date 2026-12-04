import pytest

from utils.rootfs import (
    TmpfsError, clean_rootfs_fields, format_tmpfs, normalize_tmpfs, parse_bool, parse_tmpfs,
    tmpfs_mounts,
)


def test_example_from_the_docs():
    assert parse_tmpfs('/tmp:size=16m, /run') == [('/tmp', 'size=16m'), ('/run', '')]
    assert tmpfs_mounts('/tmp:size=16m, /run') == {'/tmp': 'size=16m', '/run': ''}


def test_options_with_commas_stay_with_their_path():
    text = '/tmp:size=16m,mode=1777, /var/cache/nginx:size=8m,uid=101,gid=101,exec ,/run'
    assert parse_tmpfs(text) == [
        ('/tmp', 'size=16m,mode=1777'),
        ('/var/cache/nginx', 'size=8m,uid=101,gid=101,exec'),
        ('/run', ''),
    ]


def test_newlines_and_semicolons_separate_entries():
    assert parse_tmpfs('/tmp:size=1m\n/run;/var/run:SIZE=2M') == [
        ('/tmp', 'size=1m'), ('/run', ''), ('/var/run', 'size=2m')]


def test_canonical_form_round_trips():
    text = ' /tmp : size=16m ,/run '.replace(' : ', ':')
    canonical = normalize_tmpfs(text)
    assert canonical == '/tmp:size=16m, /run'
    assert normalize_tmpfs(canonical) == canonical
    assert format_tmpfs(parse_tmpfs(canonical)) == canonical


@pytest.mark.parametrize('empty', [None, '', '   ', ' , '])
def test_empty_means_no_tmpfs(empty):
    assert parse_tmpfs(empty) == []
    assert normalize_tmpfs(empty) is None
    assert tmpfs_mounts(empty) == {}


def test_list_input_is_accepted():
    assert normalize_tmpfs(['/tmp:size=16m', '/run']) == '/tmp:size=16m, /run'


@pytest.mark.parametrize('bad, why', [
    ('tmp', 'absolute path'),
    ('/', 'not allowed'),
    ('/proc', 'not allowed'),
    ('/proc/sys', 'not allowed'),
    ('/sys/fs', 'not allowed'),
    ('/dev', 'not allowed'),
    ('/dev/shm', 'not allowed'),
    ('/tmp/../etc', '".."'),
    ('//tmp', '".."'),
    ('/tmp/./x', '".."'),
    ('/tm p', 'letters'),
    ('/tmp;rm -rf', 'letters'),
    ('/tmp:size=lots', 'bad value'),
    ('/tmp:mode=999', 'bad value'),
    ('/tmp:suid', 'not allowed'),
    ('/tmp:dev', 'not allowed'),
    ('/tmp:bind', 'not allowed'),
    ('/tmp:size', 'needs a value'),
    ('/tmp:foo=1', 'unknown option'),
    ('/tmp:size=1m,size=2m', 'twice'),
    ('/tmp, /tmp:size=1m', 'twice'),
])
def test_refused_entries(bad, why):
    with pytest.raises(TmpfsError, match=why):
        parse_tmpfs(bad)


def test_too_many_mounts():
    with pytest.raises(TmpfsError, match='at most'):
        parse_tmpfs(', '.join(f'/m{i}' for i in range(11)))


def test_parse_bool():
    for yes in (True, 'true', 'TRUE', '1', 'yes', 'on'):
        assert parse_bool(yes) is True
    for no in (False, 'false', '0', 'no', 'off'):
        assert parse_bool(no) is False
    assert parse_bool('', default=False) is False
    assert parse_bool(None, default=True) is True
    with pytest.raises(ValueError):
        parse_bool('maybe')


def test_clean_rootfs_fields_for_forms_csv_and_api():
    assert clean_rootfs_fields({'name': 'x'}) == {}
    assert clean_rootfs_fields({'read_only_rootfs': 'true', 'tmpfs': '/tmp:size=16m, /run'}) == {
        'read_only_rootfs': True, 'tmpfs': '/tmp:size=16m, /run'}
    # clearing the list in the update form
    assert clean_rootfs_fields({'tmpfs': ''}) == {'tmpfs': None}
    assert clean_rootfs_fields({'read_only_rootfs': ''}) == {'read_only_rootfs': False}
    with pytest.raises(ValueError, match='Read-only root filesystem'):
        clean_rootfs_fields({'read_only_rootfs': 'perhaps'})
    with pytest.raises(ValueError, match='tmpfs'):
        clean_rootfs_fields({'tmpfs': '/proc'})
