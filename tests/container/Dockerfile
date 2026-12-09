FROM alpine:edge
RUN echo https://dl-cdn.alpinelinux.org/alpine/edge/testing >> /etc/apk/repositories \
 && apk add --no-cache openrc python3 ansible openssh-client openssh-keygen openssh-server-krb5 \
      openldap openldap-back-mdb openldap-clients cyrus-sasl-gssapiv2 krb5 krb5-server krb5-server-ldap py3-ldap \
      sssd musl-nscd linux-pam sudo-rs docker-cli \
 && sed -i 's/^#\?rc_sys=.*/rc_sys="docker"/' /etc/rc.conf \
 && ssh-keygen -A && mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519 \
 && cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys \
 && echo 'Port 2222' >> /etc/ssh/sshd_config
CMD ["sh", "-c", "mkdir -p /run/openrc && touch /run/openrc/softlevel && exec sleep infinity"]
