# Smallstep step-ca: the FreeBeer certificate authority (X.509, ACME, and
# optionally SSH certificates). Initialises itself on first start.
#
# Build (the context is this directory):
#   docker build -t freebeer-step-ca images/step-ca
#
# Configuration (environment):
#   STEP_CA_NAME       CA name, e.g. "FreeBeer example.lan"          (required)
#   STEP_CA_DNS        comma-separated names/IPs in the CA's TLS cert (required)
#   STEP_CA_PORT       listen port, default 9000
#   STEP_CA_PROVISIONER  name of the JWK admin provisioner, default "admin"
#   STEP_CA_ACME       1 = add an ACME provisioner named "acme" (default 1)
#   STEP_CA_SSH        1 = also create SSH user and host CA keys (default 0)
#   STEP_CA_MAX_CERT_DURATION  longest X.509 lifetime for the admin provisioner
#                      (default 2160h = 90 days; applied at every start)
# Secrets (files):
#   /run/secrets/step_ca_password              decrypts the CA keys (every start)
#   /run/secrets/step_ca_provisioner_password  protects the admin provisioner key
# State: /home/step ($STEPPATH), a volume owned by uid 1000.
ARG ALPINE_VERSION=3.24
FROM alpine:${ALPINE_VERSION}

RUN apk add --no-cache step-certificates step-cli ca-certificates \
 && addgroup -S -g 1000 step \
 && adduser -S -D -u 1000 -G step -h /home/step -s /sbin/nologin step

COPY --chmod=0755 entrypoint.sh /usr/local/bin/step-ca-entrypoint

ENV STEPPATH=/home/step \
    STEP_CA_PORT=9000 \
    STEP_CA_PROVISIONER=admin \
    STEP_CA_ACME=1 \
    STEP_CA_SSH=0 \
    STEP_CA_MAX_CERT_DURATION=2160h
WORKDIR /home/step
USER step
VOLUME ["/home/step"]
EXPOSE 9000

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
  CMD step ca health --ca-url "https://127.0.0.1:${STEP_CA_PORT}" --root "${STEPPATH}/certs/root_ca.crt"
ENTRYPOINT ["/usr/local/bin/step-ca-entrypoint"]
