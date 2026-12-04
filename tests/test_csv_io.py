import csv
import io
import os
import re

from utils.caps import validate_caps
from utils.csv_io import HEADERS, export_row, template_rows
from utils.lifetime import clean_lifetime_fields
from utils.rootfs import clean_rootfs_fields

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _import_js_columns():
    html = open(os.path.join(ROOT, 'templates', 'container_import.html')).read()
    return set(re.findall(r'\bdata\.([a-z_]+)', html))


def test_import_reads_every_exported_column():
    # The importer runs in the browser; a column it ignores would be lost on
    # the way from export to import.
    assert set(HEADERS) <= _import_js_columns()


def test_new_columns_are_part_of_the_format():
    for column in ('timeout_minutes', 'max_renewals', 'read_only_rootfs', 'tmpfs', 'pids_limit'):
        assert column in HEADERS


def test_sample_and_template_rows_pass_the_server_checks():
    with open(os.path.join(ROOT, 'sample_import.csv'), newline='') as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == HEADERS
        rows = list(reader)
    for row in rows + template_rows():
        validate_caps(row['capabilities'])
        clean_lifetime_fields(row)
        clean_rootfs_fields(row)
    web = next(r for r in rows if r['name'] == 'Web Shell Challenge')
    assert clean_rootfs_fields(web) == {
        'read_only_rootfs': True, 'tmpfs': '/tmp:size=16m, /var/cache/nginx:size=16m, /run'}
    assert clean_lifetime_fields(web) == {'timeout_minutes': 30, 'max_renewals': None}


def test_export_row_keeps_overrides_and_leaves_global_values_empty():
    row = export_row({
        'name': 'Ro web', 'category': 'Web', 'image': 'web:1', 'port_spec': 'web:80:http',
        'capabilities': 'CHOWN,SETUID', 'drop_all_caps': True, 'no_new_privileges': True,
        'cpu_limit': 1.0, 'pids_limit': 100, 'timeout_minutes': 3, 'max_renewals': None,
        'read_only_rootfs': True, 'tmpfs': '/tmp:size=16m, /run', 'flag_pattern': 'CTF{<ran_16>}',
        'value': 100, 'decay': 0, 'state': 'visible',
    })
    assert set(row) == set(HEADERS)
    assert row['timeout_minutes'] == '3' and row['max_renewals'] == ''
    assert row['read_only_rootfs'] == 'true' and row['tmpfs'] == '/tmp:size=16m, /run'
    assert row['cpu_limit'] == '1' and row['scoring_type'] == 'standard' and row['value'] == '100'
    assert row['initial'] == ''


def test_export_row_dynamic_scoring_and_zero_overrides():
    row = export_row({'name': 'd', 'value': 480, 'initial': 500, 'decay': 20, 'minimum': 100,
                      'decay_function': 'linear', 'timeout_minutes': 0, 'read_only_rootfs': None})
    assert row['scoring_type'] == 'dynamic' and row['value'] == ''
    assert (row['initial'], row['decay'], row['minimum'], row['decay_function']) == ('500', '20', '100', 'linear')
    assert row['timeout_minutes'] == '' and row['read_only_rootfs'] == 'false'


def test_exported_csv_round_trips_through_a_csv_reader():
    row = export_row({'name': 'Multi\nline', 'description': 'a, "quoted" text\nsecond line',
                      'port_spec': 'terminal:7681:http, ssh:22:ssh', 'tmpfs': '/tmp:size=1m,mode=1777, /run'})
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=HEADERS, lineterminator='\n')
    writer.writeheader()
    writer.writerow(row)
    back = list(csv.DictReader(io.StringIO(out.getvalue())))[0]
    assert back == row
