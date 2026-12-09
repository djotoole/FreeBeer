# FreeBeer server: OpenLDAP + MIT Kerberos (LDAP backend) under s6-overlay.
# Build from the repository root:
#   docker build -f images/server/Dockerfile -t freebeer-server .
# Multi-arch (Pi 4 = linux/arm64):
#   docker buildx build -f images/server/Dockerfile \
#     --platform linux/arm64,linux/amd64 -t <registry>/freebeer-server --push .
#
# Configuration is mounted, not baked in (rendered from the Ansible role
# templates): /etc/openldap/slapd.conf, /etc/krb5.conf, /etc/krb5kdc/kdc.conf.
# State lives in two volumes: /var/lib/openldap and /var/lib/krb5kdc.
FROM alpine:edge

RUN apk add --no-cache \
      s6-overlay \
      openldap openldap-back-mdb openldap-clients cyrus-sasl-gssapiv2 \
      krb5 krb5-server krb5-server-ldap \
      python3 py3-ldap

COPY roles/identity_server/files/openssh-lpk.schema /etc/openldap/schema/
COPY roles/identity_server/files/kerberos-schema.sh /usr/local/sbin/
RUN /usr/local/sbin/kerberos-schema.sh /usr/share/kerberos/kerberos.openldap.ldif \
      /etc/openldap/schema/kerberos.schema >/dev/null \
 && mkdir -p /etc/krb5kdc

COPY images/server/rootfs/ /

ENV KRB5_KDC_PROFILE=/etc/krb5kdc/kdc.conf \
    S6_KEEP_ENV=1 \
    S6_BEHAVIOUR_IF_STAGE2_FAILS=2 \
    S6_CMD_WAIT_FOR_SERVICES_MAXTIME=0

VOLUME ["/var/lib/openldap", "/var/lib/krb5kdc"]
EXPOSE 88/tcp 88/udp 389/tcp 464/tcp 464/udp 749/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
  CMD ["/usr/libexec/freebeer/healthcheck"]
ENTRYPOINT ["/init"]
