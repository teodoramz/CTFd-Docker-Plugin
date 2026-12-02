#!/usr/bin/env python3
"""Show the cross-challenge random flag bug (run against the plugin from main)."""
import requests
from ctfdlib import Ctfd, load_env

players = load_env('players.env')
p1 = Ctfd().login(players['PLAYER1_NAME'], players['PLAYER1_PASSWORD'])
chals = {c['name']: c['id'] for c in p1.get('/api/v1/challenges').json()['data']}
info = p1.get(f"/api/v1/containers/info/{chals['Legacy multiport']}").json()
flag = requests.get(f"http://{info['connection']['host']}:{info['connection']['ports']['80']}/flag", timeout=5).text.strip()
print('flag of "Legacy multiport":', flag[:5] + '...')
r = p1.post('/api/v1/challenges/attempt', {'challenge_id': chals['Legacy single http'], 'submission': flag})
print('submitted to "Legacy single http":', r.status_code, r.json()['data'])
