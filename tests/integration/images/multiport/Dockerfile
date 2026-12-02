# Trivial two-port challenge image for plugin tests: busybox httpd on 80
# (serves /flag) and OpenSSH on 22 (user ctf / password ctf).
FROM alpine:3.20
RUN apk add --no-cache openssh-server busybox-extras \
 && adduser -D -s /bin/sh ctf \
 && echo 'ctf:ctf' | chpasswd \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 80 22
CMD ["/entrypoint.sh"]
