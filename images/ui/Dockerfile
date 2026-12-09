# freebeer-ui: web front end for FreeBeer people and groups (Flask, no JS).
#
# Build (the context is this directory):
#   docker build -t freebeer-ui images/ui
#
# It holds no credentials: people sign in with Kerberos and every change runs
# with their own ticket. Configuration (environment):
#   FREEBEER_REALM, FREEBEER_DOMAIN, FREEBEER_BASE_DN   realm settings
#   FREEBEER_LDAP_URI      e.g. ldap://idm1.example.lan (the primary server)
#   FREEBEER_KADMIN_SERVER the admin server (kadmind) FQDN, e.g. idm1.example.lan
#   FREEBEER_UI_BIND       listen address, default 0.0.0.0:8443
#   FREEBEER_CA_URL        step-ca URL (shown, and used to renew the UI cert)
#   FREEBEER_UID_MIN / FREEBEER_GID_MIN   first ids handed out (10001 / 20001)
#   FREEBEER_CA_PROVISIONER   step-ca provisioner used to issue (default admin)
#   FREEBEER_UI_INSECURE_HTTP=1           plain HTTP (development only)
# Files: /etc/krb5.conf; TLS in /var/lib/freebeer-ui/tls/{ui.crt,ui.key,root_ca.crt}
#   (renewed from step-ca while running); /var/lib/freebeer-ui/state holds the
#   list of certificates issued through the UI (a volume).
ARG ALPINE_VERSION=3.24
FROM alpine:${ALPINE_VERSION}

RUN apk add --no-cache python3 py3-flask py3-gunicorn py3-ldap \
      krb5 cyrus-sasl-gssapiv2 step-cli ca-certificates \
 && addgroup -S -g 1000 ui \
 && adduser -S -D -u 1000 -G ui -h /var/lib/freebeer-ui -s /sbin/nologin ui \
 && install -d -o ui -g ui -m 0700 /run/freebeer-ui /var/lib/freebeer-ui/state

COPY freebeer_ui /opt/freebeer-ui/freebeer_ui
COPY --chmod=0755 entrypoint.sh /usr/local/bin/freebeer-ui

ENV PYTHONPATH=/opt/freebeer-ui \
    PYTHONDONTWRITEBYTECODE=1 \
    FREEBEER_UI_BIND=0.0.0.0:8443 \
    FREEBEER_CA_ROOT=/var/lib/freebeer-ui/tls/root_ca.crt
USER ui
WORKDIR /var/lib/freebeer-ui
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python3 -c "import os,ssl,urllib.request as u; s='http' if os.environ.get('FREEBEER_UI_INSECURE_HTTP')=='1' else 'https'; p=os.environ['FREEBEER_UI_BIND'].rsplit(':',1)[1]; u.urlopen(f'{s}://127.0.0.1:{p}/healthz', context=ssl._create_unverified_context(), timeout=4)"
ENTRYPOINT ["/usr/local/bin/freebeer-ui"]
