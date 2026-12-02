#!/usr/bin/env python3
"""
Docker host outage and recovery without restarting CTFd.

  check_docker_outage.py proxy      # stop/start the Docker proxy on host B
  check_docker_outage.py partition  # drop CTFd -> B:22 traffic on host A

Host passwords (lab hosts only) are read from secrets/hosts.env; SSH to B
uses askpass.sh, so nothing extra has to be installed on A.
"""
import os
import subprocess
import sys
import time

import requests

from ctfdlib import Ctfd, load_env

hosts = load_env('hosts.env')
mode = sys.argv[1] if len(sys.argv) > 1 else 'proxy'


HERE = os.path.dirname(os.path.abspath(__file__))


def sh(cmd, host=None):
    if host:
        env = dict(os.environ, SSH_ASKPASS=os.path.join(HERE, 'askpass.sh'),
                   SSH_ASKPASS_REQUIRE='force', DISPLAY=':0')
        cmd = ['ssh', '-o', f"UserKnownHostsFile={os.path.join(HERE, '..', 'secrets', 'b-known_hosts')}",
               '-o', 'PubkeyAuthentication=no', f"{hosts['B_USER']}@{host}", cmd]
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL)
    else:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if res.returncode != 0:
        print('  command failed:', res.stderr.strip()[-200:])
    return res


def ctfd_ip():
    return sh("docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' plugindev-ctfd-1").stdout.strip()


def outage_start():
    if mode == 'proxy':
        sh(f"echo {hosts['B_PASSWORD']} | sudo -S -p '' systemctl stop plugindev-docker-proxy", hosts['B_HOST'])
    else:
        sh(f"echo {hosts['A_PASSWORD']} | sudo -S -p '' iptables -I DOCKER-USER -s {ctfd_ip()} -d {hosts['B_HOST']} -p tcp --dport 22 -j DROP")


def outage_end():
    if mode == 'proxy':
        sh(f"echo {hosts['B_PASSWORD']} | sudo -S -p '' systemctl start plugindev-docker-proxy", hosts['B_HOST'])
    else:
        sh(f"echo {hosts['A_PASSWORD']} | sudo -S -p '' iptables -D DOCKER-USER -s {ctfd_ip()} -d {hosts['B_HOST']} -p tcp --dport 22 -j DROP")


players = load_env('players.env')
admin = Ctfd().login_admin()
p = Ctfd().login(players['PLAYER3_NAME'], players['PLAYER3_PASSWORD'])
cid = {c['name']: c['id'] for c in p.get('/api/v1/challenges').json()['data']}['Legacy single http']
p.post('/api/v1/containers/stop', {'challenge_id': cid})


def request(label):
    t = time.time()
    r = p.post('/api/v1/containers/request', {'challenge_id': cid}, timeout=120)
    body = r.json()
    conn = body.get('connection') or {}
    print(f'{label}: HTTP {r.status_code} in {time.time() - t:.1f}s ->',
          body.get('error') or (conn.get('host'), conn.get('port')) if conn else body)
    return r, body


r, body = request('before outage')
url = f"http://{body['connection']['host']}:{body['connection']['port']}/"
print('  instance reachable:', requests.get(url, timeout=5).status_code)
p.post('/api/v1/containers/stop', {'challenge_id': cid})

outage_start()
try:
    for i in range(2):
        request(f'during outage #{i + 1}')
    h = admin.get('/admin/containers/api/docker/health').json()
    print('admin health during outage:', {k: h.get(k) for k in ('connected', 'last_error', 'retry_in_seconds')})
finally:
    outage_end()
    print('outage ended at', time.strftime('%H:%M:%S'))

start = time.time()
while time.time() - start < 150:
    r, body = request(f'after outage +{time.time() - start:.0f}s')
    if r.status_code == 200 and body.get('connection'):
        print(f'recovered {time.time() - start:.0f}s after the outage ended, CTFd not restarted')
        print('  instance reachable:', requests.get(f"http://{body['connection']['host']}:{body['connection']['port']}/", timeout=5).status_code)
        p.post('/api/v1/containers/stop', {'challenge_id': cid})
        break
    time.sleep(8)
else:
    print('NOT recovered within 150s')
