# Contributing

Changes to a deployment target should include a test of the generated files or the
operator command that uses them. For a change to an edge route, update the Caddy and
Traefik filters together and extend their shared route tests.

## Run the checks locally

Install Git, uv, Python 3.12 (`.python-version`), Node.js (CI uses 24), kubectl, and
Docker with a running daemon. The development dependency group supplies Ruff, pytest and
the signup gateway's dependencies. The hydrator uses only Python's standard library.

The mailbox integration tests use a second repository. With both repositories side
by side, check out the same client revision as CI in a fresh checkout. If you already
have a checkout, point the environment variable at its skill directory.

```bash
git clone https://github.com/awowIO/nostr-mailbox.git ../nostr-mailbox && \
  git -C ../nostr-mailbox checkout --detach 2b4c25fd9c9494b2fd2b4ae11f253b82e4f1a499
export NOSTR_MAILBOX_SRC="$(cd ../nostr-mailbox/src && pwd)"
```

Run the checks from the root of this repository.

```bash
uv sync --locked
uv run ruff check .
python3 scripts/hydrate.py --check-clean
uv run pytest -q
```

For full coverage, confirm Docker answers in this shell and kubectl is on PATH.
If using Colima or another Docker context, select its running daemon via
`DOCKER_CONTEXT` or `DOCKER_HOST`. A complete run reports zero skips. CI checks
out full Git history for the hygiene scan and fails if any test skips.

The suite exercises the CLI with real Git repositories, renders the manifests with
kustomize, checks NIP-11 on loopback, serves the hydrated Web Console from the pinned
nginx image, and starts the pinned ncli image in Docker. The console's script runs under
Node against a stand-in DOM. It runs nostr-mailbox's CLI (setup, invite, join, post,
watch) and the console against the pinned ncli relay and against nostr-mailbox's
in-process LoopbackRelay. The gateway's tests (`gateway/tests`) run the gateway against
LoopbackRelay with a stand-in OpenID provider. The reconciler's tests (`reconciler/tests`) run it
against LoopbackRelay and the pinned ncli, with stand-ins for the control plane and Azure's
identity endpoints; one of them waits half a minute for ncli's own rate limiter to refill.
The single container's test builds `render/Dockerfile` and runs the image on a volume. Where the
Docker daemon cannot reach the registries, `RENDER_BUILD_ARGS="NAME=value …"` passes build
arguments that name the same pinned digests under tags the daemon already holds.
Live Kubernetes changes, the Caddy/Traefik
binaries, a real OpenID provider, real ChatGPT or Claude.ai clients and browser
rendering are outside this suite.

## Submit a change

Keep machine-specific settings in `*.local.toml` files and generated files in
`.build/`. Use synthetic values in examples, tests, screenshots and commit messages.
The hygiene check also examines staged files and reachable history. It checks
identifying config values that differ from public example settings. Add any other
private identifiers to the config's `[hygiene].forbidden_tokens` list, or use the
repeatable `--forbid` option for a single run. For deployment
changes, describe the affected target, any operator action and the checks you ran
in the pull request. Record user-visible changes in [CHANGELOG.md](CHANGELOG.md).

Report security issues through the process in [SECURITY.md](SECURITY.md).
