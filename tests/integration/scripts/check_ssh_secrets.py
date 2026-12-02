#!/usr/bin/env python3
"""The SSH key must not appear in the settings page, the config API or a CTFd export."""
import io
import re
import zipfile

from ctfdlib import Ctfd

admin = Ctfd().login_admin()
html = admin.s.get(admin.base + '/admin/containers/settings').text
print('settings page contains a private key:', 'PRIVATE KEY-----\n' in html or 'b3BlbnNzaC1rZXktdjE' in html)
m = re.search(r'Key installed: <code>([^<]+)</code>', html)
print('settings page shows fingerprint:', m.group(1) if m else None)
cfg = admin.get('/admin/containers/api/config').json()
print('config API keys with secrets:', sorted({'ssh_key_content', 'flag_encryption_key'} & set(cfg['config'])),
      '| ssh_key status:', cfg.get('ssh_key'))
r = admin.s.get(admin.base + '/admin/export', timeout=120)
z = zipfile.ZipFile(io.BytesIO(r.content))
blob = b''.join(z.read(n) for n in z.namelist() if n.startswith('db/'))
print('export HTTP', r.status_code, '| files:', len(z.namelist()),
      '| contains container_config:', any('container_config' in n for n in z.namelist()),
      '| contains private key:', b'PRIVATE KEY' in blob or b'b3BlbnNzaC1rZXktdjE' in blob)
