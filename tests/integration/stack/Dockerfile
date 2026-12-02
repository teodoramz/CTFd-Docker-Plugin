# Dev image: stock CTFd plus the plugin's Python requirements, installed the
# same way CTFd's own Dockerfile installs plugin requirements at build time.
FROM ctfd/ctfd:3.8.9
USER root
COPY plugin-requirements.txt /tmp/plugin-requirements.txt
RUN pip install --no-cache-dir -r /tmp/plugin-requirements.txt && pip check
USER 1001
