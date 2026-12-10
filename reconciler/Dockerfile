# syntax=docker/dockerfile:1
# The Crosswire BYOC reconciler (reconciler/README.md). Build with this directory as the context
# and the nostr-mailbox package directory (the one holding nostr_mailbox/) as the
# `nostr-mailbox` build context, then pin the image you push by its digest in [reconciler] image:
#
#   docker build --build-context nostr-mailbox=<nostr-mailbox checkout>/src \
#     -t crosswire-reconciler reconciler/
#
# python:3.12-slim, pinned by its multi-arch index digest: the gateway's base image.
ARG PYTHON_IMAGE=docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
# The relay's own admin CLI comes out of the pinned ncli release, NCLI_IMAGE in scripts/hydrate.py:
# the binary the relay beside it runs. A release moves both together.
ARG NCLI_IMAGE=ghcr.io/ohstr/ncli:0.8.0-rc.54@sha256:fc131ffc2de36b54e2e7598f2ee0cddec1e64a113d85491632c51e3dc988516a

FROM ${NCLI_IMAGE} AS ncli

FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
COPY requirements.txt /tmp/requirements.txt
# Every dependency, coincurve's libsecp256k1 included, from a wheel whose hash is pinned.
RUN /opt/venv/bin/pip install --require-hashes --only-binary=:all: -r /tmp/requirements.txt
COPY --from=nostr-mailbox nostr_mailbox /opt/app/nostr_mailbox
COPY *.py /opt/app/reconciler/
RUN find /opt/app -name __pycache__ -prune -exec rm -rf {} + \
 && cd /opt/app && /opt/venv/bin/python -c "import reconciler.__main__; from nostr_mailbox import secp256k1; \
assert secp256k1.BACKEND == 'coincurve', 'coincurve did not load: ' + secp256k1.BACKEND"

FROM ${PYTHON_IMAGE}
# ncli is one static binary; `ncli relay members …` and `ncli relay invites …` are all the
# reconciler runs of it.
COPY --from=ncli /bin/ncli /usr/local/bin/ncli
COPY --from=build /opt/venv /opt/venv
COPY --from=build /opt/app /opt/app
ENV PATH=/opt/venv/bin:$PATH PYTHONPATH=/opt/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 65532:65532
WORKDIR /opt/app
# No port: every connection this process has, it opened.
CMD ["python", "-m", "reconciler"]
