#!/usr/bin/env python3
"""
One-time setup of the dev CTFd: runs the setup wizard with the throwaway
admin from secrets/admin.env and creates player accounts whose passwords are
written to secrets/players.env (both files are mode 600, outside any repo).
"""
import os
import secrets as pysecrets
import sys

from ctfdlib import Ctfd, SECRETS, load_env, wait_http

admin = load_env('admin.env')
c = Ctfd()
if not wait_http(c.base + '/'):
    sys.exit('CTFd not reachable')

r = c.s.get(c.base + '/setup', allow_redirects=False)
if r.status_code == 200 and 'setup' in r.url:
    nonce = c._nonce(r.text)
    form = {
        'ctf_name': 'plugindev', 'ctf_description': 'containers plugin dev instance',
        'user_mode': 'users', 'challenge_visibility': 'private',
        'account_visibility': 'public', 'score_visibility': 'public',
        'registration_visibility': 'private', 'verify_emails': 'false',
        'team_size': '', 'name': admin['ADMIN_NAME'], 'email': admin['ADMIN_EMAIL'],
        'password': admin['ADMIN_PASSWORD'], 'ctf_theme': 'core', 'theme_color': '',
        'start': '', 'end': '', 'social_shares': 'false', 'nonce': nonce,
    }
    r = c.s.post(c.base + '/setup', data=form, allow_redirects=False)
    print('setup:', r.status_code)
else:
    print('already set up')

c = Ctfd().login_admin()
players_path = os.path.join(SECRETS, 'players.env')
players = load_env('players.env')
lines = []
for i in (1, 2, 3):
    name = f'player{i}'
    pw = players.get(f'PLAYER{i}_PASSWORD') or pysecrets.token_urlsafe(12)
    r = c.post('/api/v1/users', {'name': name, 'email': f'{name}@plugindev.invalid', 'password': pw})
    print(name, r.status_code, (r.json().get('errors') if r.status_code != 200 else 'created'))
    lines.append(f'PLAYER{i}_NAME={name}\nPLAYER{i}_PASSWORD={pw}\n')
old = os.umask(0o077)
open(players_path, 'w').write(''.join(lines))
os.umask(old)
print('players written to secrets/players.env')
