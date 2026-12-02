#!/usr/bin/env python3
"""Restart must not bypass the per-account concurrent limit (limit set to 1 here)."""
from ctfdlib import Ctfd, load_env

admin = Ctfd().login_admin()
admin.post('/admin/containers/api/config', {'container_max_concurrent_count': '1', 'docker_type': 'local'})
players = load_env('players.env')
p = Ctfd().login(players['PLAYER2_NAME'], players['PLAYER2_PASSWORD'])
chals = {c['name']: c['id'] for c in p.get('/api/v1/challenges').json()['data']}
a, b = chals['Legacy multiport'], chals['Legacy single http']
r = p.post('/api/v1/containers/request', {'challenge_id': a}); print('request A', r.status_code, r.json().get('status'), r.json().get('error'))
r = p.post('/api/v1/containers/restart', {'challenge_id': b}); print('restart B (no instance, at limit)', r.status_code, r.json())
r = p.post('/api/v1/containers/restart', {'challenge_id': a}); print('restart A (own instance)', r.status_code, r.json().get('status'), r.json().get('error'))
r = p.post('/api/v1/containers/stop', {'challenge_id': a}); print('stop A', r.status_code, r.json())
admin.post('/admin/containers/api/config', {'container_max_concurrent_count': '2', 'docker_type': 'local'})
