#!/usr/bin/env python3
"""
Switch the dev CTFd between Docker on host A (local socket) and Docker on
host B over SSH, through the plugin's settings API.

  configure_mode.py local     # /var/run/docker.sock of the CTFd host, ports 32000-32099
  configure_mode.py ssh       # plugindev@$B_HOST with secrets/b-docker-key, ports 33000-33099
  configure_mode.py ssh --keep-key   # same, without sending the key again

Host addresses come from secrets/hosts.env (A_HOST = CTFd host, B_HOST =
remote Docker host).
"""
import os
import sys

from ctfdlib import Ctfd, SECRETS, load_env

hosts = load_env('hosts.env')

mode = sys.argv[1]
admin = Ctfd().login_admin()
if mode == 'local':
    payload = {'docker_type': 'local', 'connection_host': hosts['A_HOST'],
               'port_range_start': '32000', 'port_range_end': '32099'}
else:
    payload = {'docker_type': 'ssh', 'ssh_hostname': hosts['B_HOST'], 'ssh_port': '22',
               'ssh_user': 'plugindev',
               'ssh_known_hosts': open(os.path.join(SECRETS, 'b-known_hosts')).read(),
               'connection_host': hosts['B_HOST'],
               'port_range_start': '33000', 'port_range_end': '33099'}
    if '--keep-key' not in sys.argv:
        payload['ssh_key_content'] = open(os.path.join(SECRETS, 'b-docker-key')).read()
r = admin.post('/admin/containers/api/config', payload)
print(mode, r.status_code, r.json())
