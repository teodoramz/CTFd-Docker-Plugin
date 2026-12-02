#!/usr/bin/env python3
"""cheat_autoban=submitter bans only the submitter; restores the default and unbans afterwards."""
import requests
from ctfdlib import Ctfd, load_env

players = load_env('players.env')
admin = Ctfd().login_admin()
ids = {u['name']: u['id'] for u in admin.get('/api/v1/users').json()['data']}
chals = {c['name']: c['id'] for c in admin.get('/api/v1/challenges?view=admin').json()['data']}
b = chals['Legacy single http']
p2 = Ctfd().login(players['PLAYER2_NAME'], players['PLAYER2_PASSWORD'])
p3 = Ctfd().login(players['PLAYER3_NAME'], players['PLAYER3_PASSWORD'])
r = p2.post('/api/v1/containers/request', {'challenge_id': b}).json()['connection']
flag = requests.get(f"http://{r['host']}:{r['port']}/flag", timeout=10).text.strip()
print('set policy:', admin.post('/admin/containers/api/config', {'cheat_autoban': 'submitter'}).json())
try:
    print('submit other flag:', p3.post('/api/v1/challenges/attempt', {'challenge_id': b, 'submission': flag}).json()['data'])
    for name in (players['PLAYER3_NAME'], players['PLAYER2_NAME']):
        print(f'  {name} banned:', admin.get(f'/api/v1/users/{ids[name]}').json()['data']['banned'])
finally:
    admin.post('/admin/containers/api/config', {'cheat_autoban': 'off'})
    admin.api('PATCH', f"/api/v1/users/{ids[players['PLAYER3_NAME']]}", json={'banned': False})
    p2.post('/api/v1/containers/stop', {'challenge_id': b})
    print('restored: policy off, player3 unbanned:', not admin.get(f"/api/v1/users/{ids[players['PLAYER3_NAME']]}").json()['data']['banned'])
