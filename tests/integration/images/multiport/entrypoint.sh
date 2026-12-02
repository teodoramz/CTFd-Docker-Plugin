#!/bin/sh
# Host keys are generated per container start; nothing secret is baked in.
ssh-keygen -A >/dev/null 2>&1
mkdir -p /www
echo "<h1>plugindev multiport</h1>" > /www/index.html
echo "${FLAG:-noflag}" > /www/flag
echo "${FLAG:-noflag}" > /home/ctf/flag.txt
chown ctf /home/ctf/flag.txt
httpd -p 80 -h /www
exec /usr/sbin/sshd -D -e
