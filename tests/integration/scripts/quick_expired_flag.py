#!/usr/bin/env python3
"""A flag of a stopped (unsolved) instance answers "This flag has expired"; restart issues a new flag."""
import requests
from ctfdlib import Ctfd, load_env

players = load_env('players.env')
p = Ctfd().login(players['PLAYER2_NAME'], players['PLAYER2_PASSWORD'])
cid = {c['name']: c['id'] for c in p.get('/api/v1/challenges').json()['data']}['Legacy single http']


def flag():
    c = p.post('/api/v1/containers/request', {'challenge_id': cid}).json()['connection']
    return requests.get(f"http://{c['host']}:{c['port']}/flag", timeout=10).text.strip()


f1 = flag()
p.post('/api/v1/containers/stop', {'challenge_id': cid})
print('old flag after stop:', p.post('/api/v1/challenges/attempt', {'challenge_id': cid, 'submission': f1}).json()['data'])
f2 = flag()
print('new instance has a new flag:', f1 != f2)
p.post('/api/v1/containers/stop', {'challenge_id': cid})
