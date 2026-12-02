#!/usr/bin/env python3
"""
Labelled ports end to end against the running plugin:
  - invalid port specs are refused with a clear message
  - a challenge "web:80:http, ssh:22:ssh" gives the player both endpoints, in
    that order, with an http URL and an "ssh user@host -p PORT" command
  - each endpoint is reachable: GET the URL, log in over ssh and read the flag
  - reversed order stays reversed; a legacy "80,22" challenge gets labels too
"""
import os
import subprocess

import requests

from ctfdlib import Ctfd, load_env

HERE = os.path.dirname(os.path.abspath(__file__))
CAPS = 'CHOWN,SETUID,SETGID,SYS_CHROOT,AUDIT_WRITE,NET_BIND_SERVICE'
admin = Ctfd().login_admin()
players = load_env('players.env')
p = Ctfd().login(players['PLAYER1_NAME'], players['PLAYER1_PASSWORD'])


def upsert(name, **fields):
    existing = {c['name']: c['id'] for c in admin.get('/api/v1/challenges?view=admin').json()['data']}
    base = dict(category='Dev', description=name, type='container', image='plugindev/multiport:1',
                connection_type='http', capabilities=CAPS, drop_all_caps='true',
                no_new_privileges='true', flag_mode='random', flag_prefix='CTF{', flag_suffix='}',
                random_flag_length=16, value=100, state='visible')
    base.update(fields)
    if name in existing:
        r = admin.api('PATCH', f'/api/v1/challenges/{existing[name]}', json=base)
        return existing[name], r
    r = admin.post('/api/v1/challenges', dict(base, name=name))
    return (r.json().get('data') or {}).get('id'), r


def start(player, cid):
    """POST /request, waiting out the per-IP rate limit if needed."""
    import time
    for _ in range(4):
        r = player.post('/api/v1/containers/request', {'challenge_id': cid})
        if r.status_code != 429:
            body = r.json()
            if 'connection' not in body:
                raise SystemExit(f'request failed: HTTP {r.status_code} {body}')
            return body
        time.sleep(20)
    raise SystemExit('still rate limited')


def ssh_flag(command):
    """Run the endpoint's ssh command (password ctf) and read the flag file."""
    parts = command.split()            # ssh user@host -p PORT
    env = dict(os.environ, SSH_ASKPASS=os.path.join(HERE, 'askpass-env.sh'),
               SSH_ASKPASS_REQUIRE='force', DISPLAY=':0', ASKPASS_PASSWORD='ctf')
    res = subprocess.run(parts[:1] + ['-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
                                      '-o', 'PubkeyAuthentication=no', '-o', 'ConnectTimeout=10', '-o', 'LogLevel=ERROR']
                         + parts[1:] + ['cat', '/www/flag'],
                         capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL, timeout=60)
    return res.stdout.strip() or res.stderr.strip()[-200:]


print('== validation')
for bad in ('web:80:ftp', 'web:80:http, web:81:http', 'web:0:http', 'w/eb:80:http'):
    cid, r = upsert('Bad ports', port_spec=bad)
    print(f'  {bad!r:32} -> HTTP {r.status_code}', r.json().get('errors'))
cid, r = upsert('Bad user', port_spec='ssh:22:ssh', ssh_username='root; id')
print('  ssh_username "root; id"          -> HTTP', r.status_code, r.json().get('errors'))

print('== web:80:http, ssh:22:ssh')
cid, r = upsert('Multiport labelled', port_spec='web:80:http, ssh:22:ssh', ssh_username='ctf')
print('  create:', r.status_code, '| stored:', admin.get(f'/api/v1/challenges/{cid}').json()['data'].get('port_spec'))
p.post('/api/v1/containers/stop', {'challenge_id': cid})
conn = start(p, cid)['connection']
for ep in conn['endpoints']:
    print('  endpoint:', ep)
web, ssh = conn['endpoints']
http_flag = requests.get(web['url'] + 'flag', timeout=10).text.strip()
print('  GET', web['url'], '->', requests.get(web['url'], timeout=10).status_code, '| /flag', http_flag[:6] + '...')
got = ssh_flag(ssh['command'])
print('  ssh login + cat /www/flag ->', (got[:6] + '...') if got.startswith('CTF{') else got, '| same flag as http:', got == http_flag)
info = p.get(f'/api/v1/containers/info/{cid}').json()['connection']['endpoints']
print('  /info returns the same endpoints:', info == conn['endpoints'])
again = start(p, cid)
print('  /request on the running instance (existing branch):', again.get('status'), again['connection']['endpoints'] == conn['endpoints'])
p.post('/api/v1/containers/stop', {'challenge_id': cid})

print('== reversed order: ssh:22:ssh, web:80:http')
cid2, r = upsert('Multiport reversed', port_spec='ssh:22:ssh, web:80:http')
conn = start(p, cid2)['connection']
print('  labels:', [e['label'] for e in conn['endpoints']])
p.post('/api/v1/containers/stop', {'challenge_id': cid2})

print('== legacy challenge (internal_ports "80,22", no port_spec, connection_type ssh)')
legacy = {c['name']: c['id'] for c in p.get('/api/v1/challenges').json()['data']}['Legacy multiport']
p3 = Ctfd().login(players['PLAYER2_NAME'], players['PLAYER2_PASSWORD'])
p3.post('/api/v1/containers/stop', {'challenge_id': legacy})
conn = start(p3, legacy)
print('  endpoints:', [(e['label'], e['protocol'], e.get('url') or e.get('command')) for e in conn['connection']['endpoints']])
p3.post('/api/v1/containers/stop', {'challenge_id': legacy})
