# syntax=docker/dockerfile:1
# The signup gateway (gateway/README.md). Build with this directory as the context, the
# nostr-mailbox package directory (the one holding nostr_mailbox/) as the `nostr-mailbox`
# build context, and templates/console/ as the `console` build context (the hosted page,
# SERVE_HOSTED_CONSOLE=true, is assembled from it at start), from the repository's root:
#
#   docker build --build-context nostr-mailbox=<nostr-mailbox checkout>/src \
#     --build-context console=templates/console -t nostr-relay-gateway gateway/
#
# python:3.12-slim (3.12.16 on Debian trixie), pinned by its multi-arch index digest.
ARG PYTHON_IMAGE=docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
COPY requirements.txt /tmp/requirements.txt
# Every dependency, coincurve's libsecp256k1 included, from a wheel whose hash is pinned.
RUN /opt/venv/bin/pip install --require-hashes --only-binary=:all: -r /tmp/requirements.txt
COPY --from=nostr-mailbox nostr_mailbox /opt/app/nostr_mailbox
COPY *.py /opt/app/gateway/
# Where gateway/hosted_console.py looks for it: templates/console/ beside the package.
COPY --from=console . /opt/app/templates/console/
RUN find /opt/app -name __pycache__ -prune -exec rm -rf {} + \
 && cd /opt/app && /opt/venv/bin/python -c "import gateway.app; from nostr_mailbox import secp256k1; \
assert secp256k1.BACKEND == 'coincurve', 'coincurve did not load: ' + secp256k1.BACKEND; \
from gateway import hosted_console; hosted_console.hosted_page('/wire', 'wss://relay.example.com/wire')"

FROM ${PYTHON_IMAGE}
COPY --from=build /opt/venv /opt/venv
COPY --from=build /opt/app /opt/app
# DATA_DIR: gateway.db and the per-user nostr-mailbox homes. Mount a volume here.
RUN install -d -o 65532 -g 65532 -m 0700 /data
ENV PATH=/opt/venv/bin:$PATH PYTHONPATH=/opt/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data
USER 65532:65532
WORKDIR /opt/app
EXPOSE 8080
# One worker: MCP sessions (Mcp-Session-Id) live in the process that opened them.
CMD ["uvicorn", "gateway.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--no-server-header", "--timeout-graceful-shutdown", "10"]
