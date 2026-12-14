#!/usr/bin/env python3
"""
Fixes from the 50-student load test, against the dev CTFd, from one client
address (as a class behind one school NAT address):

  setup        create players lt-01..lt-08 (passwords in secrets/load-fixes.json)
  limits       ceiling setting validated, 8 provisions accepted; two accounts
               from one address do not throttle each other; one account is
               limited (429 + Retry-After); the per-address ceiling applies
  busy         with one provisioning slot, parallel starts get 503 with code
               "busy" and Retry-After; a busy answer is not counted
  churn [s]    two players stop and start instances for s seconds (default
               150) while the reconcile job runs; four other instances survive
  watch <uuid> poll an instance's status in the database (no self-healing
               read) after removing its container with `docker rm -f`:
               reconcile marks it stopped within about two minutes

CHALLENGE_ID (environment) is a single-image container challenge with an
http port (default 10). Restores max_concurrent_provisions 4 and
rate_limit_per_address 300 when done.
"""
import json
import os
import secrets as pysecrets
import sys
import threading
import time

from ctfdlib import Ctfd, SECRETS

CH = int(os.environ.get('CHALLENGE_ID', '10'))
STATE = os.path.join(SECRETS, 'load-fixes.json')
failed = []


def check(cond, label):
    print(('PASS ' if cond else 'FAIL ') + label)
    if not cond:
        failed.append(label)


def _login(fn):
    # CTFd's own /login limit: 10 per 5 s per address
    for _ in range(6):
        try:
            return fn()
        except RuntimeError as e:
            if '429' not in str(e):
                raise
            time.sleep(5)
    return fn()


def admin():
    return _login(lambda: Ctfd().login_admin())


def load():
    return json.load(open(STATE))


def player(state, name):
    return _login(lambda: Ctfd().login(name, state['players'][name]))


def config(a, **values):
    return a.post('/admin/containers/api/config', {k: str(v) for k, v in values.items()})


def instances(a, status=''):
    query = f'?status={status}&limit=200' if status else '?limit=200'
    return a.get('/admin/containers/api/instances' + query).json()['instances']


def setup():
    a = admin()
    state = {'players': {}, 'ids': {}}
    for n in range(1, 9):
        name = f'lt-{n:02d}'
        password = pysecrets.token_urlsafe(16)
        r = a.post('/api/v1/users', {'name': name, 'email': f'{name}@example.org', 'password': password,
                                     'type': 'user', 'verified': True, 'hidden': True})
        check(r.status_code == 200, f'player {name} created')
        if r.status_code == 200:
            state['players'][name] = password
            state['ids'][name] = r.json()['data']['id']
    fd = os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(state, f)


def limits():
    state = load()
    a = admin()
    r = config(a, rate_limit_per_address=9)
    check(r.status_code == 400 and 'per client address' in r.json().get('error', ''), 'ceiling below 10 refused')
    check(config(a, rate_limit_per_address=300, max_concurrent_provisions=8).status_code == 200,
          'ceiling 300 and 8 provisions accepted')

    p1, p2 = player(state, 'lt-01'), player(state, 'lt-02')
    codes = [p1.post('/api/v1/containers/stop', {'challenge_id': CH}).status_code for _ in range(10)]
    check(codes == [200] * 10, f'lt-01: ten stops allowed {codes}')
    r = p1.post('/api/v1/containers/stop', {'challenge_id': CH})
    check(r.status_code == 429 and r.headers.get('Retry-After', '').isdigit(),
          f'lt-01: eleventh stop 429, Retry-After {r.headers.get("Retry-After")}')
    codes = [p2.post('/api/v1/containers/stop', {'challenge_id': CH}).status_code for _ in range(10)]
    check(codes == [200] * 10, f'lt-02 from the same address not throttled {codes}')

    # The ceiling is per route: every renewal counts, with or without an instance
    check(config(a, rate_limit_per_address=10).status_code == 200, 'ceiling set to 10')
    seen = []
    for name, count in (('lt-03', 4), ('lt-04', 4), ('lt-05', 2)):
        p = player(state, name)
        seen += [p.post('/api/v1/containers/renew', {'challenge_id': CH}).status_code for _ in range(count)]
    check(len(seen) == 10 and 429 not in seen, f'ten renewals from three accounts allowed {seen}')
    r = player(state, 'lt-06').post('/api/v1/containers/renew', {'challenge_id': CH})
    check(r.status_code == 429 and r.headers.get('Retry-After'), 'eleventh renewal from the address: 429')
    check(config(a, rate_limit_per_address=300, max_concurrent_provisions=4).status_code == 200,
          'ceiling back to 300, four provisioning slots')


def busy():
    state = load()
    a = admin()
    check(config(a, max_concurrent_provisions=1).status_code == 200, 'one provisioning slot')
    names = ['lt-03', 'lt-04', 'lt-05']
    sessions = {n: player(state, n) for n in names}
    for s in sessions.values():  # no instance left from an earlier run
        s.post('/api/v1/containers/stop', {'challenge_id': CH})
    results = {}

    def go(n):
        r = sessions[n].post('/api/v1/containers/request', {'challenge_id': CH})
        results[n] = (r.status_code, r.headers.get('Retry-After'), r.json().get('code'))

    threads = [threading.Thread(target=go, args=(n,)) for n in names]
    for t in threads:
        t.start()
        time.sleep(0.05)
    for t in threads:
        t.join()
    busy_ones = [n for n, v in results.items() if v[0] == 503]
    check(len(busy_ones) == 2 and sum(v[0] == 200 for v in results.values()) == 1,
          f'one start, two busy {results}')
    check(all(results[n][1] == '3' and results[n][2] == 'busy' for n in busy_ones),
          'busy answers carry code "busy" and Retry-After: 3')

    n = busy_ones[0]
    codes = []
    for _ in range(10):
        r = sessions[n].post('/api/v1/containers/request', {'challenge_id': CH})
        codes.append(r.status_code)
        if r.status_code == 503:
            time.sleep(3)
    check(429 not in codes and codes[-1] == 200, f'{n}: ten requests after a busy answer allowed {codes}')
    check(sessions[n].post('/api/v1/containers/request', {'challenge_id': CH}).status_code == 429,
          f'{n}: then limited')
    check(config(a, max_concurrent_provisions=4).status_code == 200, 'four provisioning slots again')


def churn(seconds):
    state = load()
    a = admin()
    keep = ['lt-03', 'lt-04', 'lt-05', 'lt-06']
    for n in keep:
        r = player(state, n).post('/api/v1/containers/request', {'challenge_id': CH})
        print('keep', n, r.status_code)
    ids = [state['ids'][n] for n in keep]
    kept = {i['uuid'] for i in instances(a, 'running') if i['account_id'] in ids}
    deadline = time.time() + seconds
    stops = []

    def loop(name):
        s = player(state, name)
        while time.time() < deadline:
            r = s.post('/api/v1/containers/request', {'challenge_id': CH})
            if r.status_code == 429:
                time.sleep(int(r.headers.get('Retry-After', '5')))
                continue
            time.sleep(1)
            if s.post('/api/v1/containers/stop', {'challenge_id': CH}).status_code == 200:
                stops.append(name)
            time.sleep(0.5)

    workers = [threading.Thread(target=loop, args=(n,)) for n in ('lt-07', 'lt-08')]
    for t in workers:
        t.start()
    for t in workers:
        t.join()
    running = {i['uuid'] for i in instances(a, 'running')}
    check(kept and kept <= running,
          f'{len(kept)} kept instances still running after {len(stops)} stops in {seconds} s')


def watch(uuid, seconds=240):
    a = admin()
    start = time.time()
    while time.time() - start < seconds:
        rows = [i for i in instances(a) if i['uuid'] == uuid]
        status = rows[0]['status'] if rows else None
        if status != 'running':
            check(status == 'stopped', f'{uuid} {status} after {time.time() - start:.0f} s')
            return
        time.sleep(5)
    check(False, f'{uuid} still running after {seconds} s')


if __name__ == '__main__':
    what = sys.argv[1] if len(sys.argv) > 1 else ''
    if what == 'setup':
        setup()
    elif what == 'limits':
        limits()
    elif what == 'busy':
        busy()
    elif what == 'churn':
        churn(int(sys.argv[2]) if len(sys.argv) > 2 else 150)
    elif what == 'watch':
        watch(sys.argv[2])
    else:
        sys.exit(__doc__)
    sys.exit(1 if failed else 0)
