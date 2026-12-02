#!/bin/bash
# Generate throwaway secrets for the dev stack (only if missing).
set -e
cd "$(dirname "$0")"
umask 077
if [ ! -f .env ]; then
  cat > .env <<EOT
CTFD_SECRET_KEY=$(openssl rand -hex 32)
DB_PASSWORD=$(openssl rand -hex 16)
DB_ROOT_PASSWORD=$(openssl rand -hex 16)
DOCKER_GID=$(getent group docker | cut -d: -f3)
EOT
fi
mkdir -p secrets
if [ ! -f secrets/admin.env ]; then
  cat > secrets/admin.env <<EOT
CTFD_URL=http://127.0.0.1:8100
ADMIN_NAME=devadmin
ADMIN_EMAIL=devadmin@plugindev.invalid
ADMIN_PASSWORD=$(openssl rand -base64 18 | tr -d '/+=')
EOT
fi
umask 022
mkdir -p data/uploads data/logs data/mysql data/redis data/ctfd-ssh plugin
sudo chown 1001:1001 data/uploads data/logs data/ctfd-ssh
sudo chmod 700 data/ctfd-ssh
echo "env ready"
