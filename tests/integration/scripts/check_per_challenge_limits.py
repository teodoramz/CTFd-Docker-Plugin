#!/usr/bin/env python3
"""
Per-challenge limits against the running plugin:
  1. lifetime: with the global default_timeout at 30 min, a challenge with
     timeout_minutes=3 gets a 3-minute instance and is stopped (container
     removed) about 3 minutes later; a challenge without its own value uses
     the global 30; max_renewals=1 allows one renewal while the global allows 3
  2. read-only root filesystem: nginx with read_only_rootfs and tmpfs
     /tmp, /var/cache/nginx, /run serves its page (inspect the printed
     container on the Docker host: ReadonlyRootfs and Tmpfs)
  3. invalid capabilities, lifetime values and tmpfs mounts are refused on
     create and on update with a clear message (CTFd answers a refused
     challenge with HTTP 500 and {"errors": {"": [message]}}) and nothing is saved
  4. allow_start_after_solve: off -> starting a solved challenge gives 409;
     on -> it starts, its flag is answered "already solved" without a second
     solve or points, a solved player's submission of someone else's flag is
     "Incorrect" without a cheat entry, while that player's replay flag
     submitted by another player still is one
Prints CONTAINER <id> lines for the checks on the Docker host. Needs
plugindev/multiport:1 and nginx:1.27-alpine on the Docker host.
"""
import time

import requests

from ctfdlib import Ctfd, load_env

CAPS = 'CHOWN,SETUID,SETGID,SYS_CHROOT,AUDIT_WRITE,NET_BIND_SERVICE'
admin = Ctfd().login_admin()
players = load_env('players.env')
p1 = Ctfd().login(players['PLAYER1_NAME'], players['PLAYER1_PASSWORD'])
p2 = Ctfd().login(players['PLAYER2_NAME'], players['PLAYER2_PASSWORD'])
p3 = Ctfd().login(players['PLAYER3_NAME'], players['PLAYER3_PASSWORD'])
failures = []


def check(label, ok, detail=''):
    print(f"  [{'ok' if ok else 'FAIL'}] {label}" + (f' ({detail})' if detail else ''), flush=True)
    if not ok:
        failures.append(label)


def challenge_ids():
    return {c['name']: c['id'] for c in admin.get('/api/v1/challenges?view=admin').json()['data']}


def upsert(name, **fields):
    base = dict(category='Dev', description=name, type='container', image='plugindev/multiport:1',
                port_spec='web:80:http', connection_type='http', capabilities=CAPS,
                drop_all_caps='true', no_new_privileges='true', flag_mode='random',
                flag_prefix='CTF{', flag_suffix='}', random_flag_length=16, value=100, state='visible')
    base.update(fields)
    existing = challenge_ids()
    if name in existing:
        r = admin.api('PATCH', f'/api/v1/challenges/{existing[name]}', json=base)
        return existing[name], r
    r = admin.post('/api/v1/challenges', dict(base, name=name))
    return (r.json().get('data') or {}).get('id'), r


def start(player, cid, expect=200):
    """POST /request, waiting out the per-IP rate limit if needed."""
    for _ in range(6):
        r = player.post('/api/v1/containers/request', {'challenge_id': cid})
        if r.status_code != 429:
            if expect == 200 and 'connection' not in r.json():
                raise SystemExit(f'request failed: HTTP {r.status_code} {r.json()}')
            return r
        time.sleep(20)
    raise SystemExit('still rate limited')


def http_url(body):
    return next(ep['url'] for ep in body['connection']['endpoints'] if ep['protocol'] == 'http')


def flag_of(body):
    for _ in range(10):
        try:
            return requests.get(http_url(body) + 'flag', timeout=10).text.strip()
        except requests.RequestException:
            time.sleep(2)
    raise SystemExit('flag not reachable')


def submit(player, cid, flag):
    return player.post('/api/v1/challenges/attempt', {'challenge_id': cid, 'submission': flag}).json()['data']


def admin_instance(cid, account_id=None):
    for i in admin.get('/admin/containers/api/instances?status=running').json()['instances']:
        if i['challenge_id'] == cid and (account_id is None or i['account_id'] == account_id):
            return i
    return None


def cheat_count():
    return len(admin.get('/admin/containers/api/cheats?limit=500').json()['cheats'])


def me(player):
    return player.get('/api/v1/users/me').json()['data']


def set_config(**values):
    r = admin.post('/admin/containers/api/config', {k: str(v) for k, v in values.items()})
    assert r.status_code == 200, r.text


config = admin.get('/admin/containers/api/config').json()['config']
saved = {k: config.get(k) for k in ('default_timeout', 'max_renewals', 'allow_start_after_solve')}
set_config(default_timeout=30, max_renewals=3, allow_start_after_solve='false')
try:
    print('== 1. lifetime (global: 30 min, 3 renewals)')
    short, r = upsert('Limits 3 min', timeout_minutes=3, max_renewals=1)
    check('create timeout_minutes=3 max_renewals=1', r.status_code == 200, r.status_code)
    glob, r = upsert('Limits global', timeout_minutes='', max_renewals='')
    for player in (p1, p2):
        for cid in (short, glob):
            player.post('/api/v1/containers/stop', {'challenge_id': cid})

    body = start(p1, short).json()
    left = body['expires_at'] / 1000 - time.time()
    check('player sees a 3-minute instance', 170 <= left <= 185, f'{round(left)} s left, '
          f"timeout_minutes={body.get('timeout_minutes')}, renewals_left={body.get('renewals_left')}")
    inst = admin_instance(short)
    check('admin api shows the challenge values',
          inst and inst.get('timeout_minutes') == 3 and inst.get('max_renewals') == 1,
          inst and f"timeout_minutes={inst.get('timeout_minutes')} max_renewals={inst.get('max_renewals')}")
    short_expires = body['expires_at'] / 1000
    print('CONTAINER', inst['container_id'], '(3-minute instance)', flush=True)

    body = start(p2, glob).json()
    left = body['expires_at'] / 1000 - time.time()
    check('challenge without own value uses the global 30 min', 1780 <= left <= 1805,
          f"{round(left)} s left, renewals_left={body.get('renewals_left')}")
    p2.post('/api/v1/containers/stop', {'challenge_id': glob})

    start(p2, short)
    r1 = p2.post('/api/v1/containers/renew', {'challenge_id': short})
    r2 = p2.post('/api/v1/containers/renew', {'challenge_id': short})
    check('one renewal allowed (challenge max_renewals=1)', r1.status_code == 200 and r2.status_code == 409,
          f"first {r1.status_code} renewals_left={r1.json().get('renewals_left')}, "
          f"second {r2.status_code} {r2.json().get('error')}")
    p2.post('/api/v1/containers/stop', {'challenge_id': short})

    print('== 2. read-only root filesystem')
    ro, r = upsert('Limits read-only nginx', image='nginx:1.27-alpine',
                   capabilities='CHOWN,SETUID,SETGID,NET_BIND_SERVICE', read_only_rootfs='true',
                   tmpfs='/tmp:size=16m, /var/cache/nginx:size=16m, /run', flag_mode='static',
                   flag_prefix='CTF{readonly}', flag_suffix='', random_flag_length=0)
    stored = admin.get(f'/api/v1/challenges/{ro}').json()['data']
    check('stored read_only_rootfs and tmpfs', r.status_code == 200 and stored.get('read_only_rootfs') is True,
          f"tmpfs={stored.get('tmpfs')!r}")
    p3.post('/api/v1/containers/stop', {'challenge_id': ro})
    body = start(p3, ro).json()
    page = None
    for _ in range(10):
        try:
            page = requests.get(http_url(body), timeout=10)
            break
        except requests.RequestException:
            time.sleep(2)
    check('nginx serves its page', page is not None and page.status_code == 200 and 'nginx' in page.text,
          page is not None and page.status_code)
    print('CONTAINER', admin_instance(ro)['container_id'], '(read-only nginx)', flush=True)

    print('== 3. refused values')
    for fields in ({'capabilities': 'CHOWN,SYS_MODULE'}, {'capabilities': 'CHOWN,BOGUS'},
                   {'capabilities': 'ALL'}, {'timeout_minutes': '-5'}, {'max_renewals': 'many'},
                   {'tmpfs': '/proc/x'}, {'tmpfs': 'tmp:size=1m'}, {'tmpfs': '/tmp:suid'}):
        r = admin.post('/api/v1/challenges', dict(name='Limits refused', category='Dev', type='container',
                                                  image='plugindev/multiport:1', port_spec='web:80:http',
                                                  flag_pattern='CTF{x}', value=1, state='hidden', **fields))
        message = '; '.join(sum((r.json().get('errors') or {}).values(), []))
        check(f'create {fields}', r.status_code in (400, 500) and message, f'{r.status_code} {message[:150]}')
    r = admin.api('PATCH', f'/api/v1/challenges/{ro}', json={'capabilities': 'NET_ADMIN,SYS_MODULE'})
    message = '; '.join(sum((r.json().get('errors') or {}).values(), []))
    check('update with SYS_MODULE', r.status_code in (400, 500) and 'SYS_MODULE' in message,
          f'{r.status_code} {message[:80]}')
    stored = admin.get(f'/api/v1/challenges/{ro}').json()['data']
    check('update refused as a whole', stored.get('capabilities') == 'CHOWN,SETUID,SETGID,NET_BIND_SERVICE',
          stored.get('capabilities'))
    check('no "Limits refused" challenge was created', 'Limits refused' not in challenge_ids())

    print('== 4. start after solve')
    replay, r = upsert(f'Limits replay {int(time.time())}')
    p3.post('/api/v1/containers/stop', {'challenge_id': ro})
    first = start(p3, replay).json()
    first_flag = flag_of(first)
    check('first solve', submit(p3, replay, first_flag)['status'] == 'correct')
    score, solves = me(p3)['score'], len(admin.get(f'/api/v1/challenges/{replay}/solves').json()['data'])
    r = start(p3, replay, expect=409)
    check('setting off: start refused', r.status_code == 409, f'{r.status_code} {r.json().get("error")}')

    set_config(allow_start_after_solve='true')
    cheats = cheat_count()
    body = start(p3, replay).json()
    replay_flag = flag_of(body)
    check('setting on: solved player gets a new instance', replay_flag != first_flag)
    other = start(p2, replay).json()
    p2_flag = flag_of(other)
    res = submit(p3, replay, p2_flag)
    # CTFd answers every submission of a solved account with "already_solved"
    # and the plugin's verdict in the message
    check("solved player submits another player's flag: incorrect, no cheat entry",
          res['message'].startswith('Incorrect') and cheat_count() == cheats,
          f"{res['status']} \"{res['message']}\", cheats {cheats}->{cheat_count()}")
    res = submit(p2, replay, replay_flag)
    check("another player submits the replay flag: still a cheat entry",
          res['status'] == 'incorrect' and cheat_count() == cheats + 1, f"{res['status']}, cheats {cheats}->{cheat_count()}")
    res = submit(p3, replay, replay_flag)
    check('replay flag: already solved', res['status'] == 'already_solved', res['message'])
    res = submit(p3, replay, first_flag)
    check('first flag again: already solved', res['status'] == 'already_solved', res['message'])
    solves_after = len(admin.get(f'/api/v1/challenges/{replay}/solves').json()['data'])
    check('no second solve, no extra points', me(p3)['score'] == score and solves_after == solves,
          f"score {score}->{me(p3)['score']}, solves {solves}->{solves_after}")
    info = p3.get(f'/api/v1/containers/info/{replay}').json()
    check('replay instance stopped after its flag', info.get('status') not in ('running', 'provisioning'),
          info.get('status'))
    p2.post('/api/v1/containers/stop', {'challenge_id': replay})
    admin.api('PATCH', f'/api/v1/challenges/{replay}', json={'state': 'hidden'})
    set_config(allow_start_after_solve='false')

    print('== 1b. waiting for the 3-minute instance to expire')
    while time.time() < short_expires + 150:
        info = p1.get(f'/api/v1/containers/info/{short}').json()
        if info.get('status') not in ('running', 'provisioning'):
            check('3-minute instance expired', True,
                  f'status "{info.get("status")}" {round(time.time() - short_expires)} s after expires_at, '
                  f'{round(time.time() - short_expires + 180)} s after start')
            break
        time.sleep(3)
    else:
        check('3-minute instance expired', False, 'still running 150 s after expires_at')
finally:
    p3.post('/api/v1/containers/stop', {'challenge_id': challenge_ids().get('Limits read-only nginx')})
    set_config(**{k: v for k, v in saved.items() if v is not None})

print('FAILURES:', failures or 'none')
