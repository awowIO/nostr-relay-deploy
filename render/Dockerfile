# The single container (docs/deploy-to-render.md): the pinned ncli relay and its edge, Caddy, in
# one image, for a platform that gives a service one host name, TLS, one port and one disk. Build
# it with the repository's root as the context, which is what render.yaml asks Render for:
#
#   docker build -f render/Dockerfile -t crosswire-relay .
#
# Everything in it is pinned by digest: the relay release nostr-mailbox is tested against
# (NCLI_IMAGE in scripts/hydrate.py), the Caddy the compose target's Caddyfile is tested with, and
# python:3.12-slim (the gateway's and the reconciler's base). No package is installed: the start
# (render/entrypoint.py) and the renderer (scripts/hydrate.py) are standard library only. It holds
# no gateway and no reconciler, so no sign-in provider, no database of accounts and no user's key
# is ever on this host: members' keys and room keys stay on their own devices.
ARG NCLI_IMAGE=ghcr.io/ohstr/ncli:0.8.0-rc.54@sha256:fc131ffc2de36b54e2e7598f2ee0cddec1e64a113d85491632c51e3dc988516a
ARG CADDY_IMAGE=docker.io/library/caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
ARG PYTHON_IMAGE=docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

FROM ${NCLI_IMAGE} AS ncli
FROM ${CADDY_IMAGE} AS caddy

FROM ${PYTHON_IMAGE}
# Each is one static binary.
COPY --from=ncli /bin/ncli /usr/local/bin/ncli
COPY --from=caddy /usr/bin/caddy /usr/local/bin/caddy
# The renderer with the two templates and the example settings it reads, laid out as in the
# repository (hydrate.py looks for templates/ and relay.toml.example beside scripts/).
COPY scripts/hydrate.py /opt/relay/scripts/hydrate.py
COPY templates/shared/relay.yaml /opt/relay/templates/shared/relay.yaml
COPY templates/compose/Caddyfile /opt/relay/templates/compose/Caddyfile
COPY relay.toml.example /opt/relay/relay.toml.example
COPY render/entrypoint.py /opt/relay/entrypoint.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/app/ncli/data
# /app/ncli is the relay's folder on every target: relay.yaml there, the store under data/. The
# build then renders both files from example values and has ncli and Caddy check them, so a
# template either program refuses fails the build, not the first start. The values are examples:
# a key of zeros nobody holds and a host that is not one; the secret derives no key that is used.
RUN install -d -o 65532 -g 65532 -m 0700 /app/ncli /app/ncli/data \
 && printf '#!/bin/sh\nexec python3 /opt/relay/entrypoint.py admin "$@"\n' > /usr/local/bin/relay-admin \
 && chmod 0755 /usr/local/bin/relay-admin \
 && PORT=10000 RELAY_HOST=relay.example.com \
    OWNER_NPUB=0000000000000000000000000000000000000000000000000000000000000000 \
    RELAY_SIGNING_SECRET=build-check-only-this-derives-no-key-in-use \
    python3 /opt/relay/entrypoint.py check
WORKDIR /app/ncli
EXPOSE 10000
# No USER: the start runs as root only to hand the mounted disk to 65532:65532 where the platform
# mounts it for another user, then drops to it for good. The relay and the edge never run as root.
CMD ["python3", "/opt/relay/entrypoint.py"]
