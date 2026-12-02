#!/usr/bin/env python3
"""Player challenge payload must not contain admin-only container fields."""
from ctfdlib import Ctfd, load_env
admin = Ctfd().login_admin()
players = load_env('players.env')
p = Ctfd().login(players['PLAYER3_NAME'], players['PLAYER3_PASSWORD'])
cid = {c['name']: c['id'] for c in p.get('/api/v1/challenges').json()['data']}['Legacy multiport']
pd = p.get(f'/api/v1/challenges/{cid}').json()['data']
ad = admin.get(f'/api/v1/challenges/{cid}').json()['data']
print('player keys:', sorted(pd))
print('player leaks:', sorted({'image', 'compose_yaml', 'capabilities', 'memory_limit', 'cpu_limit', 'internal_ports', 'command'} & set(pd)))
print('admin has image:', ad.get('image'), '| caps:', ad.get('capabilities'))
