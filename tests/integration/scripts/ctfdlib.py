"""
Tiny CTFd client for the plugin dev stack: session login (players and admin)
with the CSRF nonce, plus JSON helpers. Credentials come from env files under
../secrets, never from this code.
"""
import os
import re
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
SECRETS = os.path.join(HERE, '..', 'secrets')


def load_env(name):
    values = {}
    path = os.path.join(SECRETS, name)
    if os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                values[k] = v
    return values


class Ctfd:
    def __init__(self, base=None):
        admin = load_env('admin.env')
        self.base = (base or os.environ.get('CTFD_URL') or admin.get('CTFD_URL') or 'http://127.0.0.1:8100').rstrip('/')
        self.s = requests.Session()
        self.nonce = None

    @staticmethod
    def _nonce(html):
        m = re.search(r"csrfNonce['\"]?\s*:\s*\"([0-9a-f]+)\"", html)
        if m:
            return m.group(1)
        m = re.search(r'name="nonce"(?:[^>]*?)value="([0-9a-f]+)"', html)
        return m.group(1) if m else None

    def refresh_nonce(self, path='/challenges'):
        r = self.s.get(self.base + path)
        self.nonce = self._nonce(r.text)
        return self.nonce

    def login(self, name, password):
        r = self.s.get(self.base + '/login')
        nonce = self._nonce(r.text)
        r = self.s.post(self.base + '/login', data={'name': name, 'password': password, 'nonce': nonce},
                        allow_redirects=False)
        if r.status_code not in (302, 303):
            raise RuntimeError(f'login failed for {name}: HTTP {r.status_code}')
        self.refresh_nonce()
        return self

    def login_admin(self):
        env = load_env('admin.env')
        return self.login(env['ADMIN_NAME'], env['ADMIN_PASSWORD'])

    def api(self, method, path, json=None, **kw):
        headers = {'CSRF-Token': self.nonce or '', 'Accept': 'application/json'}
        if json is not None:
            headers['Content-Type'] = 'application/json'
        return self.s.request(method, self.base + path, json=json, headers=headers, **kw)

    def get(self, path, **kw):
        return self.api('GET', path, **kw)

    def post(self, path, json=None, **kw):
        return self.api('POST', path, json=json if json is not None else {}, **kw)


def wait_http(url, timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            requests.get(url, timeout=5)
            return True
        except requests.RequestException:
            time.sleep(2)
    return False
