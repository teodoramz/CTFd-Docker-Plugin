#!/usr/bin/env python3
"""
Unix-socket proxy to the Docker daemon, used only by the plugin test user.

The CTFd plugin test reaches Docker on this host as user `plugindev`, whose
SSH key is forced to `docker -H unix:///run/plugindev-docker/docker.sock
system dial-stdio`. Stopping this proxy (systemctl stop plugindev-docker-proxy)
looks to the plugin exactly like the Docker daemon going away, without
stopping the real daemon that other workloads on this host depend on.
"""
import asyncio
import grp
import os
import pwd

LISTEN = '/run/plugindev-docker/docker.sock'
UPSTREAM = '/var/run/docker.sock'
OWNER = 'plugindev'


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle(client_reader, client_writer):
    try:
        up_reader, up_writer = await asyncio.open_unix_connection(UPSTREAM)
    except OSError:
        client_writer.close()
        return
    await asyncio.gather(pipe(client_reader, up_writer), pipe(up_reader, client_writer))


async def main():
    os.makedirs(os.path.dirname(LISTEN), exist_ok=True)
    if os.path.exists(LISTEN):
        os.unlink(LISTEN)
    server = await asyncio.start_unix_server(handle, path=LISTEN)
    uid = pwd.getpwnam(OWNER).pw_uid
    gid = grp.getgrnam(OWNER).gr_gid
    os.chown(os.path.dirname(LISTEN), 0, gid)
    os.chmod(os.path.dirname(LISTEN), 0o750)
    os.chown(LISTEN, uid, gid)
    os.chmod(LISTEN, 0o600)
    try:
        async with server:
            await server.serve_forever()
    finally:
        if os.path.exists(LISTEN):
            os.unlink(LISTEN)


asyncio.run(main())
