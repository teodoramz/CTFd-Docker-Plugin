#!/bin/bash
# Docker host side of the plugin SSH-mode test. Run with sudo.
# Arguments: public key file, address of the CTFd host (only it may use the key).
set -euo pipefail
PUB="$1"
CTFD_HOST="$2"
id plugindev >/dev/null 2>&1 || useradd -m -s /bin/sh plugindev
install -d -m 700 -o plugindev -g plugindev /home/plugindev/.ssh
KEY=$(cat "$PUB")
echo "from=\"$CTFD_HOST\",restrict,command=\"docker -H unix:///run/plugindev-docker/docker.sock system dial-stdio\" $KEY" > /home/plugindev/.ssh/authorized_keys
chown plugindev:plugindev /home/plugindev/.ssh/authorized_keys
chmod 600 /home/plugindev/.ssh/authorized_keys
install -d -m 755 /opt/plugindev
install -m 755 "$(dirname "$0")/docker-proxy.py" /opt/plugindev/docker-proxy.py
cat > /etc/systemd/system/plugindev-docker-proxy.service <<'UNIT'
[Unit]
Description=Docker socket proxy for the CTFd plugin test user (stop = simulated Docker outage)
After=docker.service

[Service]
ExecStart=/usr/bin/python3 /opt/plugindev/docker-proxy.py
Restart=no

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now plugindev-docker-proxy
systemctl is-active plugindev-docker-proxy
