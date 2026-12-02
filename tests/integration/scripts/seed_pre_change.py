#!/usr/bin/env python3
"""
Seed the dev CTFd while it still runs the plugin from `main` (before the
labelled-ports change): plugin settings for local Docker on host A, two
container challenges in the old format and one running instance. The
migration check later starts the new plugin on this same database.
"""
import json

from ctfdlib import Ctfd, load_env

admin = Ctfd().login_admin()
r = admin.post('/admin/containers/api/config', {
    'docker_type': 'local', 'connection_host': load_env('hosts.env')['A_HOST'],
    'port_range_start': '32000', 'port_range_end': '32099',
    'default_timeout': '30', 'max_renewals': '3',
    'container_max_concurrent_count': '2',
})
print('config', r.status_code, r.text[:200])

caps = 'CHOWN,SETUID,SETGID,SYS_CHROOT,AUDIT_WRITE,NET_BIND_SERVICE'
chals = [
    dict(name='Legacy multiport', category='Dev', description='old-style 80,22 ports',
         type='container', image='plugindev/multiport:1', internal_port=80, internal_ports='80,22',
         connection_type='ssh', connection_info='user ctf / password ctf', capabilities=caps,
         drop_all_caps='true', no_new_privileges='true', flag_mode='random', flag_prefix='CTF{',
         flag_suffix='}', random_flag_length=16, value=100, state='visible'),
    dict(name='Legacy single http', category='Dev', description='old-style single port',
         type='container', image='plugindev/multiport:1', internal_port=80, internal_ports='',
         connection_type='http', connection_info='', capabilities=caps,
         drop_all_caps='true', no_new_privileges='true', flag_mode='random', flag_prefix='CTF{',
         flag_suffix='}', random_flag_length=16, value=100, state='visible'),
]
existing = {c['name']: c['id'] for c in admin.get('/api/v1/challenges?view=admin').json()['data']}
ids = []
for chal in chals:
    if chal['name'] in existing:
        ids.append(existing[chal['name']])
        continue
    r = admin.post('/api/v1/challenges', chal)
    print('create', chal['name'], r.status_code)
    ids.append(r.json()['data']['id'])

players = load_env('players.env')
p1 = Ctfd().login(players['PLAYER1_NAME'], players['PLAYER1_PASSWORD'])
r = p1.post('/api/v1/containers/request', {'challenge_id': ids[0]})
print('request', r.status_code, json.dumps(r.json())[:400])
