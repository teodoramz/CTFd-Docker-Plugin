#!/usr/bin/env python3
"""
Labelled ports with compose and with subdomain routing.

compose: two services from the multiport image; "site:80:http" on web,
"shell:22:ssh" plus a bare "80" on shell (default label shell_80). Each
endpoint is fetched / logged into.

subdomain: subdomain routing switched on for a moment; an admin dry run of
"web:80:http, ssh:22:ssh" must give the http endpoint a https://<sub>/ URL
(Traefik labels on the container, no published port) and keep ssh on
host:port. Settings are restored afterwards. No Traefik runs on the Docker
host, so the subdomain URL itself is not fetched.
"""
import os
import subprocess
import time

import requests

from ctfdlib import Ctfd, load_env

HERE = os.path.dirname(os.path.abspath(__file__))
admin = Ctfd().login_admin()
players = load_env('players.env')
p = Ctfd().login(players['PLAYER2_NAME'], players['PLAYER2_PASSWORD'])

COMPOSE = """services:
  web:
    image: plugindev/multiport:1
    ports: ["site:80:http"]
  shell:
    image: plugindev/multiport:1
    ports: ["shell:22:ssh", "80"]
    cap_add: [CHOWN, SETUID, SETGID, SYS_CHROOT, AUDIT_WRITE, NET_BIND_SERVICE]
"""


def challenges():
    return {c['name']: c['id'] for c in admin.get('/api/v1/challenges?view=admin').json()['data']}


def ssh_run(command, remote):
    env = dict(os.environ, SSH_ASKPASS=os.path.join(HERE, 'askpass-env.sh'),
               SSH_ASKPASS_REQUIRE='force', DISPLAY=':0', ASKPASS_PASSWORD='ctf')
    parts = command.split()
    res = subprocess.run(parts[:1] + ['-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
                                      '-o', 'PubkeyAuthentication=no', '-o', 'ConnectTimeout=10',
                                      '-o', 'LogLevel=ERROR'] + parts[1:] + [remote],
                         capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL, timeout=60)
    return (res.stdout.strip() or res.stderr.strip())[-120:]


def start(player, cid):
    for _ in range(4):
        r = player.post('/api/v1/containers/request', {'challenge_id': cid})
        if r.status_code != 429:
            body = r.json()
            if 'connection' not in body:
                raise SystemExit(f'request failed: HTTP {r.status_code} {body}')
            return body
        time.sleep(20)
    raise SystemExit('still rate limited')


print('== compose')
fields = dict(category='Dev', description='compose labelled', type='container', image='plugindev/multiport:1',
              connection_type='http', compose_yaml=COMPOSE, flag_pattern='CTF{<ran_16>}', value=100,
              capabilities='CHOWN,SETUID,SETGID,SYS_CHROOT,AUDIT_WRITE,NET_BIND_SERVICE',
              drop_all_caps='true', no_new_privileges='true', state='visible')
cid = challenges().get('Compose labelled')
r = (admin.api('PATCH', f'/api/v1/challenges/{cid}', json=fields) if cid
     else admin.post('/api/v1/challenges', dict(fields, name='Compose labelled')))
cid = cid or r.json()['data']['id']
print('  save:', r.status_code, r.json().get('errors'))
bad = admin.api('PATCH', f'/api/v1/challenges/{cid}', json={'compose_yaml': COMPOSE.replace('"80"', '"site:81:http"')})
print('  duplicate label across services ->', bad.status_code, bad.json().get('errors'))
p.post('/api/v1/containers/stop', {'challenge_id': cid})
conn = start(p, cid)['connection']
for ep in conn['endpoints']:
    print('  endpoint:', ep)
for ep in conn['endpoints']:
    if ep['protocol'] == 'http':
        r = requests.get(ep['url'] + 'flag', timeout=10)
        print(f'  GET {ep["label"]} /flag ->', r.status_code, r.text.strip()[:6] + '...')
    else:
        print(f'  {ep["command"]} -> cat /www/flag:', ssh_run(ep['command'], 'cat /www/flag')[:6] + '...')
p.post('/api/v1/containers/stop', {'challenge_id': cid})

if os.environ.get('SKIP_SUBDOMAIN'):
    raise SystemExit(0)
print('== subdomain routing (dry run)')
before = admin.get('/admin/containers/api/config').json()['config']
keep = {k: before.get(k, '') for k in ('subdomain_enabled', 'subdomain_base_domain', 'subdomain_network')}
r = admin.post('/admin/containers/api/config', {'subdomain_enabled': 'true', 'subdomain_base_domain': 'ctf.test',
                                                 'subdomain_network': 'plugindev-traefik'})
print('  enable:', r.status_code, r.json().get('error'))
try:
    mid = challenges()['Multiport labelled']
    t = admin.post(f'/admin/containers/api/challenges/{mid}/test').json()
    print('  dry run:', t.get('success'), t.get('error'))
    for ep in (t.get('connection') or {}).get('endpoints') or []:
        print('  endpoint:', ep)
    ssh_ep = next(e for e in t['connection']['endpoints'] if e['protocol'] == 'ssh')
    print('  ssh endpoint reachable:', ssh_run(ssh_ep['command'], 'echo ok'), flush=True)
    time.sleep(int(os.environ.get('PAUSE', '0')))  # time to inspect the container's labels
finally:
    admin.post('/api/v1/containers/stop', {'challenge_id': challenges()['Multiport labelled']})
    r = admin.post('/admin/containers/api/config', {k: v or ('false' if k == 'subdomain_enabled' else v)
                                                     for k, v in keep.items() if k != 'subdomain_network' or v})
    print('  restored:', r.status_code, admin.get('/admin/containers/api/config').json()['config'].get('subdomain_enabled'))
