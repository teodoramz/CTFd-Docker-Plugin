#!/usr/bin/env python3
"""
Random-flag rules against the running plugin:
  1. a player's own flag of challenge A submitted to challenge B -> Incorrect, not cheating
  2. another player's flag for the same challenge -> Incorrect, logged as cheat,
     nobody banned while auto-ban is off (the default)
  3. the player's own flag -> Correct
Challenge names can be overridden: check_flags.py "Chal A" "Chal B"
"""
import sys

import requests

from ctfdlib import Ctfd, load_env

A = sys.argv[1] if len(sys.argv) > 1 else 'Legacy multiport'
B = sys.argv[2] if len(sys.argv) > 2 else 'Legacy single http'
players = load_env('players.env')
admin = Ctfd().login_admin()
# p1 = submitter (must not have solved A or B yet), p2 = other account
p1 = Ctfd().login(players['PLAYER3_NAME'], players['PLAYER3_PASSWORD'])
p2 = Ctfd().login(players['PLAYER2_NAME'], players['PLAYER2_PASSWORD'])
chals = {c['name']: c['id'] for c in admin.get('/api/v1/challenges?view=admin').json()['data']}
a, b = chals[A], chals[B]


def http_endpoint(conn):
    """(host, port) of the http service of an instance, from either API shape."""
    for ep in conn.get('endpoints') or []:
        if ep.get('protocol') in ('http', 'https') and ep.get('port'):
            return ep['host'], ep['port']
    ports = conn.get('ports') or {}
    return conn['host'], int(ports.get('80') or conn['port'])


def flag_of(player, cid):
    player.post('/api/v1/containers/stop', {'challenge_id': cid})
    r = player.post('/api/v1/containers/request', {'challenge_id': cid})
    assert r.status_code == 200, r.text
    host, port = http_endpoint(r.json()['connection'])
    return requests.get(f'http://{host}:{port}/flag', timeout=10).text.strip()


def submit(player, cid, flag):
    return player.post('/api/v1/challenges/attempt', {'challenge_id': cid, 'submission': flag}).json()['data']


def cheats():
    return admin.get('/admin/containers/api/cheats').json()


before = cheats()
flag_a = flag_of(p1, a)
print('1. own flag of A on B   :', submit(p1, b, flag_a))
flag_b2 = flag_of(p2, b)
print('2. p2 flag of B by p1   :', submit(p1, b, flag_b2))
after = cheats()
n_before = len(before.get('cheats', before.get('data', [])))
n_after = len(after.get('cheats', after.get('data', [])))
print('   cheat log entries     :', n_before, '->', n_after)
ids = {u['name']: u['id'] for u in admin.get('/api/v1/users').json()['data']}


def banned(name):
    return admin.get(f"/api/v1/users/{ids[name]}").json()['data'].get('banned')


print('   banned submitter/other:', banned(players['PLAYER3_NAME']), '/', banned(players['PLAYER2_NAME']))
entries = after.get('cheats') or after.get('data') or []
if entries:
    print('   latest cheat entry    :', {k: v for k, v in entries[0].items() if 'flag' not in k or 'hash' in k})
print('3. own flag of A on A   :', submit(p1, a, flag_a))
print('   instance after solve :', p1.get(f'/api/v1/containers/info/{a}').json().get('status'))
for p, c in ((p1, b), (p2, b), (p1, a)):
    p.post('/api/v1/containers/stop', {'challenge_id': c})
