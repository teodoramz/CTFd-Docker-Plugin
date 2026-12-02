#!/usr/bin/env python3
"""
Instance expiry: a challenge with a 1-minute timeout is started; the
instance must be stopped and its container removed by the plugin shortly
after expires_at (Redis expiry listener, with the 1-minute sweep behind it).
Prints the container id so the caller can confirm on the Docker host that it
is gone.
"""
import time

from ctfdlib import Ctfd, load_env

admin = Ctfd().login_admin()
players = load_env('players.env')
p = Ctfd().login(players['PLAYER1_NAME'], players['PLAYER1_PASSWORD'])
cid = {c['name']: c['id'] for c in admin.get('/api/v1/challenges?view=admin').json()['data']}['Multiport reversed']
# Instance lifetime is the global "default_timeout" setting
previous = admin.get('/admin/containers/api/config').json()['config'].get('default_timeout') or '30'
print('set default_timeout 1 min:', admin.post('/admin/containers/api/config', {'default_timeout': '1'}).status_code)
p.post('/api/v1/containers/stop', {'challenge_id': cid})
try:
    started = p.post('/api/v1/containers/request', {'challenge_id': cid}).json()
finally:
    admin.post('/admin/containers/api/config', {'default_timeout': str(previous)})
expires = started['expires_at'] / 1000
inst = [i for i in admin.get('/admin/containers/api/instances?status=running').json()['instances']
        if i['challenge_id'] == cid]
container = inst[0]['container_id']
print('started, container', container[:12], 'expires in', round(expires - time.time()), 's', flush=True)
print('CONTAINER', container, flush=True)
while time.time() < expires + 150:
    info = p.get(f'/api/v1/containers/info/{cid}').json()
    if info.get('status') not in ('running', 'provisioning'):
        print(f'instance status "{info.get("status")}" {round(time.time() - expires)}s after expires_at')
        break
    time.sleep(3)
else:
    print('still running 150s after expiry')
admin.post('/admin/containers/api/config', {'default_timeout': str(previous)})
