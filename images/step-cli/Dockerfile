# Smallstep CLI (`step`) in its own container: certificates, CA bootstrap,
# ACME and SSH certificate tooling, kept apart from the FreeBeer server.
#
# Build (the context is this directory):
#   docker build -t freebeer-step images/step-cli
# Multi-arch (Pi 4 = linux/arm64):
#   docker buildx build --platform linux/arm64,linux/amd64 \
#     -t <registry>/freebeer-step --push images/step-cli
#
# Use (state such as CA roots and config lives in the volume, $STEPPATH):
#   docker run --rm -it -v freebeer-step:/home/step freebeer-step version
#   docker run --rm -it -v freebeer-step:/home/step -v "$PWD:/work" -w /work \
#     freebeer-step certificate inspect cert.pem
ARG ALPINE_VERSION=3.24
FROM alpine:${ALPINE_VERSION}

RUN apk add --no-cache step-cli ca-certificates \
 && addgroup -S -g 1000 step \
 && adduser -S -D -u 1000 -G step -h /home/step -s /sbin/nologin step

ENV STEPPATH=/home/step
WORKDIR /home/step
USER step
VOLUME ["/home/step"]

ENTRYPOINT ["step"]
CMD ["--help"]
