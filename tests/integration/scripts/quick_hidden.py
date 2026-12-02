#!/usr/bin/env python3
"""Hidden and prerequisite-locked challenges cannot be started by ID."""
from ctfdlib import Ctfd, load_env

admin = Ctfd().login_admin()
allc = {c['name']: c for c in admin.get('/api/v1/challenges?view=admin').json()['data']}
base = dict(category='Dev', type='container', image='plugindev/multiport:1', internal_port=80,
            connection_type='http', capabilities='CHOWN,SETUID,SETGID,SYS_CHROOT,AUDIT_WRITE,NET_BIND_SERVICE',
            flag_mode='random', flag_prefix='CTF{', flag_suffix='}', random_flag_length=16, value=50)
ids = {}
for name, state in (('Hidden chal', 'hidden'), ('Locked chal', 'visible')):
    if name in allc:
        ids[name] = allc[name]['id']
    else:
        r = admin.post('/api/v1/challenges', dict(base, name=name, description=name, state=state))
        ids[name] = r.json()['data']['id']
# lock "Locked chal" behind "Legacy single http"
admin.api('PATCH', f"/api/v1/challenges/{ids['Locked chal']}",
          json={'requirements': {'prerequisites': [allc['Legacy single http']['id']], 'anonymize': False}})

players = load_env('players.env')
p = Ctfd().login(players['PLAYER3_NAME'], players['PLAYER3_PASSWORD'])
for name in ('Hidden chal', 'Locked chal'):
    for ep in ('request', 'restart', 'renew'):
        r = p.post(f'/api/v1/containers/{ep}', {'challenge_id': ids[name]})
        print(f'{name:12s} {ep:8s}', r.status_code, r.json())
print('admin can still dry-run hidden:', admin.post("/api/v1/containers/request", {'challenge_id': ids['Hidden chal']}).status_code)
admin.post('/api/v1/containers/stop', {'challenge_id': ids['Hidden chal']})
