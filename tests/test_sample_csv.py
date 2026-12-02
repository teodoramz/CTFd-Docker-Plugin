import csv
import os

from utils.ports import parse_port_spec
from utils.validation import validate_ssh_user

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_sample_import_rows_have_valid_ports():
    with open(os.path.join(ROOT, 'sample_import.csv'), newline='') as f:
        rows = list(csv.DictReader(f))
    assert rows
    for row in rows:
        endpoints = parse_port_spec(row['port_spec'], row['connection_type'])
        assert endpoints, row['name']
        if row.get('ssh_username'):
            validate_ssh_user(row['ssh_username'])
    multi = next(r for r in rows if r['name'] == 'Web Terminal Lab')
    assert [e['label'] for e in parse_port_spec(multi['port_spec'])] == ['terminal', 'ssh', 'web']
